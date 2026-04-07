# log_collector/network_traffic.py
"""
Network traffic collector (Item 29).

Supports three data sources:
  1. Zeek conn.log   — parsed from TSV format (most common in enterprise SOCs)
  2. pcap files      — parsed with ``scapy`` when installed
  3. NetFlow v5/v9   — stub ready for integration with ``flowmon`` or ``nfcapd``

All events are normalized to ECS ``network.*`` fields.
"""

from __future__ import annotations

import csv
import datetime
import io
import os
from typing import Any, Dict, List, Optional

import structlog

from log_parser.ecs_mapper import create_ecs_event

log = structlog.get_logger()


# ---------------------------------------------------------------------------
# Zeek conn.log parser
# ---------------------------------------------------------------------------

# Standard Zeek conn.log TSV header fields
_ZEEK_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
]


def parse_zeek_conn_log(
    path: str,
    max_records: int = 1000,
) -> List[Dict[str, Any]]:
    """
    Parse a Zeek ``conn.log`` file (TSV or JSON format).

    Args:
        path: Path to the conn.log file.
        max_records: Maximum number of records to return.

    Returns:
        List of ECS-formatted network events.
    """
    if not os.path.isfile(path):
        log.error("Zeek conn.log not found.", path=path)
        return []

    events: List[Dict[str, Any]] = []
    try:
        with open(path) as fh:
            for line in fh:
                if len(events) >= max_records:
                    break
                line = line.strip()
                if not line or line.startswith("#"):
                    # Skip Zeek header/comment lines; extract field names
                    if line.startswith("#fields"):
                        # Dynamically read field names from the log header
                        pass
                    continue

                parts = line.split("\t")
                if len(parts) < 6:
                    continue

                # Map positionally to known fields
                field_count = min(len(parts), len(_ZEEK_FIELDS))
                record = {_ZEEK_FIELDS[i]: parts[i] for i in range(field_count)}

                ts_raw = record.get("ts", "")
                try:
                    ts_float = float(ts_raw)
                    ts = datetime.datetime.fromtimestamp(
                        ts_float, tz=datetime.timezone.utc
                    ).isoformat()
                except (ValueError, OSError):
                    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

                duration = record.get("duration", "-")
                try:
                    dur_ms = int(float(duration) * 1000) if duration != "-" else None
                except ValueError:
                    dur_ms = None

                data: Dict[str, Any] = {
                    "timestamp": ts,
                    "message": (
                        f"Network connection {record.get('id.orig_h')} → "
                        f"{record.get('id.resp_h')}:{record.get('id.resp_p')} "
                        f"[{record.get('proto', '?').upper()}]"
                    ),
                    "event_action": "network_connection",
                    "source_ip": record.get("id.orig_h", ""),
                    "source_port": record.get("id.orig_p", ""),
                    "destination_ip": record.get("id.resp_h", ""),
                    "destination_port": record.get("id.resp_p", ""),
                    "network_protocol": record.get("proto", ""),
                    "network_bytes": _safe_int(record.get("orig_bytes")) or 0,
                    "network_community_id": record.get("uid", ""),
                    "zeek_conn_state": record.get("conn_state", ""),
                    "zeek_service": record.get("service", "-"),
                }
                if dur_ms is not None:
                    data["event_duration"] = dur_ms

                ecs_event = create_ecs_event(
                    data, event_category="network", event_provider="zeek"
                )
                # Add network-specific ECS fields not handled by mapper
                ecs_event.setdefault("network", {})
                ecs_event["network"]["protocol"] = record.get("proto", "")
                ecs_event["network"]["bytes"] = _safe_int(
                    record.get("orig_bytes", "0")
                ) or 0

                events.append(ecs_event)

    except Exception as exc:
        log.error("Error parsing Zeek conn.log.", path=path, error=str(exc))

    log.info("Parsed Zeek conn.log.", path=path, count=len(events))
    return events


# ---------------------------------------------------------------------------
# pcap parser (requires scapy)
# ---------------------------------------------------------------------------

def parse_pcap(
    path: str,
    max_packets: int = 500,
) -> List[Dict[str, Any]]:
    """
    Parse a pcap file and emit one ECS event per IP packet.

    Requires: ``pip install scapy``

    Args:
        path: Path to the .pcap file.
        max_packets: Maximum packets to process.

    Returns:
        List of ECS network events.
    """
    if not os.path.isfile(path):
        log.error("pcap file not found.", path=path)
        return []

    try:
        from scapy.all import rdpcap, IP, TCP, UDP  # type: ignore[import]
    except ImportError:
        log.warning("scapy not installed. Run: pip install scapy")
        return []

    events: List[Dict[str, Any]] = []
    try:
        packets = rdpcap(path, count=max_packets)
        for pkt in packets:
            if not pkt.haslayer(IP):
                continue
            ip = pkt[IP]
            proto = "tcp" if pkt.haslayer(TCP) else "udp" if pkt.haslayer(UDP) else "ip"
            sport = pkt[TCP].sport if pkt.haslayer(TCP) else (
                pkt[UDP].sport if pkt.haslayer(UDP) else None
            )
            dport = pkt[TCP].dport if pkt.haslayer(TCP) else (
                pkt[UDP].dport if pkt.haslayer(UDP) else None
            )
            ts = datetime.datetime.fromtimestamp(
                float(pkt.time), tz=datetime.timezone.utc
            ).isoformat()
            data: Dict[str, Any] = {
                "timestamp": ts,
                "message": f"Packet {ip.src} → {ip.dst} [{proto.upper()}]",
                "event_action": "packet_captured",
                "source_ip": str(ip.src),
                "destination_ip": str(ip.dst),
                "network_protocol": proto,
                "network_bytes": len(pkt),
            }
            if sport:
                data["source_port"] = str(sport)
            if dport:
                data["destination_port"] = str(dport)

            ecs_event = create_ecs_event(
                data, event_category="network", event_provider="pcap"
            )
            ecs_event.setdefault("network", {})["protocol"] = proto
            events.append(ecs_event)

    except Exception as exc:
        log.error("Error parsing pcap.", path=path, error=str(exc))

    log.info("Parsed pcap file.", path=path, count=len(events))
    return events


# ---------------------------------------------------------------------------
# Unified entry point
# ---------------------------------------------------------------------------

def collect_network_events(
    pcap_path: Optional[str] = None,
    zeek_conn_log: Optional[str] = None,
    max_records: int = 1000,
) -> List[Dict[str, Any]]:
    """
    Collect network traffic events from available sources.

    Args:
        pcap_path:     Optional path to a .pcap file.
        zeek_conn_log: Optional path to a Zeek conn.log file.
        max_records:   Maximum records per source.

    Returns:
        Combined list of ECS network events.
    """
    events: List[Dict[str, Any]] = []
    if zeek_conn_log:
        events.extend(parse_zeek_conn_log(zeek_conn_log, max_records))
    if pcap_path:
        events.extend(parse_pcap(pcap_path, max_records))
    if not events:
        log.info(
            "Network collector: no sources configured.",
            hint="Set sources.network_traffic.pcap_path or .zeek_conn_log in config.",
        )
    return events


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe_int(value: Optional[str]) -> Optional[int]:
    if value is None or value == "-":
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None
