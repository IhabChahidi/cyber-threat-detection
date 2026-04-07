# output_handler/syslog_writer.py
"""
Syslog output handler (RFC 5424).

Forwards ECS events as RFC 5424 syslog messages over UDP or TCP to a
remote syslog server (e.g. rsyslog, syslog-ng, or a SIEM ingestor).

Environment variables:
  SYSLOG_HOST  – Syslog server hostname (default: localhost)
  SYSLOG_PORT  – Syslog server port (default: 514)
  SYSLOG_PROTO – Transport protocol: udp or tcp (default: udp)
"""

from __future__ import annotations

import json
import os
import socket
import datetime
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

# RFC 5424 severity levels
_SEVERITY_MAP = {
    "informational": 6,
    "low": 5,
    "medium": 4,
    "high": 3,
    "critical": 2,
}
_DEFAULT_FACILITY = 1  # user-level messages
_HOSTNAME = socket.gethostname()
_APP_NAME = "cyber-threat-detection"


def _build_rfc5424(event: Dict[str, Any]) -> bytes:
    """Encode a single ECS event as an RFC 5424 syslog message."""
    severity_str = (
        event.get("detection", {})
        .get("highest_severity", "informational")
    )
    sev = _SEVERITY_MAP.get(severity_str, 6)
    pri = _DEFAULT_FACILITY * 8 + sev
    timestamp = event.get("@timestamp", datetime.datetime.utcnow().isoformat() + "Z")
    msg_id = event.get("event", {}).get("action", "-") or "-"
    # Structured data: embed the full event as escaped JSON
    sd_value = json.dumps(event).replace('"', '\\"').replace("]", "\\]")
    structured_data = f'[event@50000 data="{sd_value}"]'
    message = event.get("message", "")
    line = (
        f"<{pri}>1 {timestamp} {_HOSTNAME} {_APP_NAME} - {msg_id} "
        f"{structured_data} {message}\n"
    )
    return line.encode("utf-8")


def send_to_syslog(
    events: List[Dict[str, Any]],
    host: Optional[str] = None,
    port: Optional[int] = None,
    proto: Optional[str] = None,
) -> bool:
    """
    Forward events to a remote syslog server via UDP or TCP.

    Args:
        events: ECS event list.
        host: Syslog server hostname.  Falls back to ``SYSLOG_HOST``.
        port: Port number.  Falls back to ``SYSLOG_PORT``.
        proto: ``"udp"`` or ``"tcp"``.  Falls back to ``SYSLOG_PROTO``.

    Returns:
        True if all messages were sent without error.
    """
    target_host = host or os.environ.get("SYSLOG_HOST", "localhost")
    target_port = port or int(os.environ.get("SYSLOG_PORT", "514"))
    protocol = (proto or os.environ.get("SYSLOG_PROTO", "udp")).lower()

    if protocol not in ("udp", "tcp"):
        log.error("Invalid syslog protocol.", proto=protocol)
        return False

    success = True
    sock_type = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM

    try:
        with socket.socket(socket.AF_INET, sock_type) as sock:
            if protocol == "tcp":
                sock.connect((target_host, target_port))
            for event in events:
                msg = _build_rfc5424(event)
                if protocol == "udp":
                    sock.sendto(msg, (target_host, target_port))
                else:
                    sock.sendall(msg)
        log.info(
            "Syslog forwarding complete.",
            count=len(events),
            host=target_host,
            port=target_port,
            proto=protocol,
        )
    except OSError as exc:
        log.error(
            "Syslog send failed.",
            host=target_host,
            port=target_port,
            error=str(exc),
        )
        success = False

    return success
