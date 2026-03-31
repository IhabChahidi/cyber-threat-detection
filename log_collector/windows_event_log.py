# log_collector/windows_event_log.py
"""
Windows Event Log collector.

Supports two modes:
  1. Live collection  – reads from the live Windows Event Log service via
     the ``win32evtlog`` module (Windows hosts only).
  2. File-based (.evtx) – parses offline .evtx files with ``python-evtx``
     (cross-platform, useful for forensic analysis and testing).

Event ID mapping covers the most security-relevant Windows events:
  4624  – Successful logon
  4625  – Failed logon
  4634  – Logoff
  4648  – Explicit credential logon
  4688  – Process creation
  4689  – Process termination
  4697  – Service installation
  4698  – Scheduled task creation
  4720  – User account created
  4722  – User account enabled
  4723  – Password change attempt
  4724  – Password reset attempt
  4725  – User account disabled
  4726  – User account deleted
  4732  – Member added to security-enabled local group
  4756  – Member added to universal group
  4768  – Kerberos TGT request
  4769  – Kerberos service ticket request
  4776  – NTLM authentication
  4946  – Windows Firewall rule added
  4948  – Windows Firewall rule deleted
  5140  – Network share object accessed
  5145  – Network share object access check
  7045  – New service installed
"""

from __future__ import annotations

import datetime
import os
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

import structlog

from log_parser.ecs_mapper import create_ecs_event

log = structlog.get_logger()

# ---------------------------------------------------------------------------
# Event ID → (category, action, severity) mapping
# ---------------------------------------------------------------------------
_EVENT_ID_MAP: Dict[int, Dict[str, str]] = {
    4624: {"category": "authentication", "action": "logon_success",
           "severity": "informational"},
    4625: {"category": "authentication", "action": "logon_failure",
           "severity": "medium"},
    4634: {"category": "authentication", "action": "logoff",
           "severity": "informational"},
    4648: {"category": "authentication", "action": "explicit_credential_logon",
           "severity": "low"},
    4688: {"category": "process", "action": "process_created",
           "severity": "informational"},
    4689: {"category": "process", "action": "process_terminated",
           "severity": "informational"},
    4697: {"category": "process", "action": "service_installed",
           "severity": "high"},
    4698: {"category": "process", "action": "scheduled_task_created",
           "severity": "medium"},
    4720: {"category": "iam", "action": "user_account_created",
           "severity": "medium"},
    4722: {"category": "iam", "action": "user_account_enabled",
           "severity": "low"},
    4723: {"category": "iam", "action": "password_change_attempt",
           "severity": "low"},
    4724: {"category": "iam", "action": "password_reset_attempt",
           "severity": "medium"},
    4725: {"category": "iam", "action": "user_account_disabled",
           "severity": "low"},
    4726: {"category": "iam", "action": "user_account_deleted",
           "severity": "medium"},
    4732: {"category": "iam", "action": "group_member_added",
           "severity": "medium"},
    4756: {"category": "iam", "action": "universal_group_member_added",
           "severity": "medium"},
    4768: {"category": "authentication", "action": "kerberos_tgt_requested",
           "severity": "informational"},
    4769: {"category": "authentication", "action": "kerberos_svc_ticket_requested",
           "severity": "informational"},
    4776: {"category": "authentication", "action": "ntlm_authentication",
           "severity": "informational"},
    4946: {"category": "network", "action": "firewall_rule_added",
           "severity": "medium"},
    4948: {"category": "network", "action": "firewall_rule_deleted",
           "severity": "medium"},
    5140: {"category": "network", "action": "network_share_accessed",
           "severity": "low"},
    5145: {"category": "network", "action": "network_share_access_checked",
           "severity": "low"},
    7045: {"category": "process", "action": "service_installed",
           "severity": "high"},
}

# XML namespace used by Windows Event Log schema
_WEL_NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _ns(tag: str) -> str:
    """Prepend the Windows Event Log XML namespace to a tag name."""
    return f"{{{_WEL_NS}}}{tag}"


def _parse_evtx_record_xml(xml_str: str) -> Optional[Dict[str, Any]]:
    """
    Parse a single Windows Event Log record from its XML representation.

    Args:
        xml_str: Raw XML string of the event record.

    Returns:
        A flat dictionary of extracted fields, or None on parse failure.
    """
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as exc:
        log.warning("Failed to parse event XML.", error=str(exc))
        return None

    system = root.find(_ns("System"))
    if system is None:
        return None

    # Core system fields
    event_id_el = system.find(_ns("EventID"))
    event_id = int(event_id_el.text) if event_id_el is not None and event_id_el.text else 0

    time_created = system.find(_ns("TimeCreated"))
    timestamp = (
        time_created.get("SystemTime", datetime.datetime.now(
            datetime.timezone.utc).isoformat())
        if time_created is not None else
        datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

    computer_el = system.find(_ns("Computer"))
    computer = computer_el.text if computer_el is not None else "unknown"

    channel_el = system.find(_ns("Channel"))
    channel = channel_el.text if channel_el is not None else "unknown"

    provider_el = system.find(_ns("Provider"))
    provider_name = (
        provider_el.get("Name", "unknown") if provider_el is not None else "unknown"
    )

    # EventData — collect all named Data elements
    event_data: Dict[str, str] = {}
    event_data_el = root.find(_ns("EventData"))
    if event_data_el is not None:
        for data_el in event_data_el.findall(_ns("Data")):
            name = data_el.get("Name")
            value = data_el.text or ""
            if name:
                event_data[name] = value

    meta = _EVENT_ID_MAP.get(event_id, {
        "category": "process", "action": "unknown", "severity": "informational"
    })

    result: Dict[str, Any] = {
        "timestamp": timestamp,
        "message": (
            f"Windows EventID {event_id}: {meta['action']} on {computer}"
        ),
        "event_action": meta["action"],
        "host_hostname": computer,
        "win_event_id": event_id,
        "win_channel": channel,
        "win_provider": provider_name,
        "win_severity": meta["severity"],
    }

    # Map common EventData fields to ECS-ready keys
    _field_map = {
        "SubjectUserName": "user_name",
        "SubjectUserSid": "user_id",
        "TargetUserName": "target_user_name",
        "TargetUserSid": "target_user_id",
        "IpAddress": "source_ip",
        "IpPort": "source_port",
        "ProcessId": "process_pid",
        "NewProcessName": "process_name",
        "CommandLine": "process_command_line",
        "ParentProcessId": "process_parent_pid",
        "WorkstationName": "workstation_name",
        "LogonType": "logon_type",
    }
    for src_key, dst_key in _field_map.items():
        if src_key in event_data:
            result[dst_key] = event_data[src_key]

    # Store full EventData for completeness
    result["win_event_data"] = event_data

    return result


def collect_windows_event_logs(
    evtx_path: Optional[str] = None,
    max_records: int = 500,
) -> List[Dict[str, Any]]:
    """
    Collect and parse Windows Event Log records.

    When ``evtx_path`` is provided the file is parsed with ``python-evtx``
    (works on any OS).  When it is *None* the function attempts a live
    collection via ``win32evtlog`` (Windows only).  If neither is available,
    an empty list is returned with a warning.

    Args:
        evtx_path: Optional path to an offline .evtx file.
        max_records: Maximum number of records to return.

    Returns:
        A list of ECS-formatted event dictionaries.
    """
    raw_records: List[Dict[str, Any]] = []

    if evtx_path:
        raw_records = _collect_from_evtx_file(evtx_path, max_records)
    else:
        raw_records = _collect_live(max_records)

    events: List[Dict[str, Any]] = []
    for record in raw_records:
        category = record.pop("_category", "process")
        ecs_event = create_ecs_event(
            record,
            event_category=category,
            event_provider="windows_event_log",
        )
        events.append(ecs_event)

    log.info("Collected Windows Event Log records.", count=len(events))
    return events


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _collect_from_evtx_file(
    evtx_path: str, max_records: int
) -> List[Dict[str, Any]]:
    """Parse an offline .evtx file using python-evtx."""
    if not os.path.isfile(evtx_path):
        log.error("evtx file not found.", path=evtx_path)
        return []

    records: List[Dict[str, Any]] = []
    try:
        import Evtx.Evtx as evtx  # type: ignore[import]
        import Evtx.Views as e_views  # type: ignore[import]

        with evtx.Evtx(evtx_path) as log_file:
            for record in log_file.records():
                if len(records) >= max_records:
                    break
                xml_str = e_views.evtx_record_xml_view(record)
                parsed = _parse_evtx_record_xml(xml_str)
                if parsed is None:
                    continue
                event_id = parsed.get("win_event_id", 0)
                meta = _EVENT_ID_MAP.get(int(event_id), {})
                parsed["_category"] = meta.get("category", "process")
                records.append(parsed)

    except ImportError:
        log.warning(
            "python-evtx not installed. "
            "Run: pip install python-evtx"
        )
    except Exception as exc:
        log.error("Error reading evtx file.", path=evtx_path, error=str(exc))

    return records


def _collect_live(max_records: int) -> List[Dict[str, Any]]:
    """
    Collect events from the live Windows Event Log service.
    Requires pywin32 (``pip install pywin32``) and Windows OS.
    """
    records: List[Dict[str, Any]] = []
    try:
        import win32evtlog  # type: ignore[import]
        import win32evtlogutil  # type: ignore[import]
        import win32con  # type: ignore[import]

        channels = ["Security", "System", "Application"]
        for channel in channels:
            if len(records) >= max_records:
                break
            try:
                handle = win32evtlog.OpenEventLog(None, channel)
                flags = (
                    win32con.EVENTLOG_BACKWARDS_READ
                    | win32con.EVENTLOG_SEQUENTIAL_READ
                )
                while len(records) < max_records:
                    events = win32evtlog.ReadEventLog(handle, flags, 0)
                    if not events:
                        break
                    for ev in events:
                        if len(records) >= max_records:
                            break
                        event_id = ev.EventID & 0xFFFF
                        meta = _EVENT_ID_MAP.get(event_id, {
                            "category": "process",
                            "action": "unknown",
                            "severity": "informational",
                        })
                        record: Dict[str, Any] = {
                            "timestamp": ev.TimeGenerated.isoformat(),
                            "message": (
                                f"Windows EventID {event_id}: "
                                f"{meta['action']}"
                            ),
                            "event_action": meta["action"],
                            "host_hostname": ev.ComputerName or "unknown",
                            "win_event_id": event_id,
                            "win_channel": channel,
                            "win_severity": meta["severity"],
                            "_category": meta["category"],
                        }
                        try:
                            msg = win32evtlogutil.SafeFormatMessage(
                                ev, channel
                            )
                            if msg:
                                record["message"] = msg.strip()
                        except Exception:
                            pass
                        records.append(record)
                win32evtlog.CloseEventLog(handle)
            except Exception as exc:
                log.warning(
                    "Could not read Windows Event Log channel.",
                    channel=channel,
                    error=str(exc),
                )

    except ImportError:
        log.warning(
            "pywin32 not available or not running on Windows. "
            "Pass evtx_path to parse offline .evtx files."
        )

    return records
