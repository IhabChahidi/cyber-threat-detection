# detection/alerts.py
"""
Alert engine (Item 26) with SOAR integration stubs (Item 28).

When the rule engine produces findings above a configurable severity
threshold, this module:
  1. Emits a structured alert record.
  2. POSTs to a webhook (Slack, Teams, PagerDuty, custom SIEM).
  3. Calls SOAR platform stubs (TheHive, Cortex XSOAR).

Environment variables:
  ALERT_MIN_SEVERITY  – minimum severity to fire: informational|low|medium|high|critical
  ALERT_WEBHOOK_URL   – Slack/Teams/PagerDuty incoming webhook
  THEHIVE_URL         – TheHive base URL
  THEHIVE_API_KEY     – TheHive API key
  XSOAR_URL           – Cortex XSOAR base URL
  XSOAR_API_KEY       – Cortex XSOAR API key
"""

from __future__ import annotations

import datetime
import json
import os
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

_SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
_DEFAULT_MIN_SEVERITY = os.environ.get("ALERT_MIN_SEVERITY", "high")


def _severity_ge(sev: str, minimum: str) -> bool:
    """Return True if ``sev`` is at least as severe as ``minimum``."""
    try:
        return _SEVERITY_ORDER.index(sev) >= _SEVERITY_ORDER.index(minimum)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Alert record builder
# ---------------------------------------------------------------------------

def build_alert(event: Dict[str, Any], finding: Dict[str, Any]) -> Dict[str, Any]:
    """Create a structured alert dict from an event and its finding."""
    rule = finding.get("rule", {})
    f = finding.get("finding", {})
    threat = finding.get("threat", {})
    return {
        "@timestamp": event.get("@timestamp", datetime.datetime.now(datetime.timezone.utc).isoformat()),
        "alert": {
            "id": f"{rule.get('id','?')}-{int(datetime.datetime.now().timestamp())}",
            "rule_id": rule.get("id"),
            "rule_name": rule.get("name"),
            "severity": f.get("severity"),
            "confidence": f.get("confidence"),
            "description": rule.get("description"),
            "matched_field": f.get("matched_field"),
            "matched_value": f.get("matched_value"),
        },
        "host": event.get("host", {}),
        "process": event.get("process", {}),
        "source": event.get("source", {}),
        "threat": threat,
        "event": event.get("event", {}),
        "message": event.get("message", ""),
        "labels": event.get("labels", {}),
    }


# ---------------------------------------------------------------------------
# Webhook dispatcher
# ---------------------------------------------------------------------------

def send_alert_webhook(
    alert: Dict[str, Any],
    webhook_url: Optional[str] = None,
) -> bool:
    """
    POST an alert to a Slack-compatible incoming webhook or any JSON endpoint.

    Slack message format: ``{"text": "...", "attachments": [...]}``
    Generic format: plain JSON body.
    """
    url = webhook_url or os.environ.get("ALERT_WEBHOOK_URL")
    if not url:
        return False

    rule_name = alert.get("alert", {}).get("rule_name", "Unknown Rule")
    severity = alert.get("alert", {}).get("severity", "unknown")
    host = alert.get("host", {}).get("hostname", "unknown")
    ts = alert.get("@timestamp", "")

    # Slack-compatible payload
    payload = {
        "text": f":rotating_light: *{severity.upper()} Alert* — {rule_name}",
        "attachments": [
            {
                "color": _severity_color(severity),
                "fields": [
                    {"title": "Host", "value": host, "short": True},
                    {"title": "Severity", "value": severity, "short": True},
                    {"title": "Timestamp", "value": ts, "short": False},
                    {
                        "title": "Matched Field",
                        "value": alert.get("alert", {}).get("matched_field", ""),
                        "short": True,
                    },
                ],
            }
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            log.info("Alert webhook sent.", rule=rule_name, severity=severity)
            return True
    except Exception as exc:
        log.error("Alert webhook failed.", error=str(exc))
        return False


def _severity_color(severity: str) -> str:
    return {
        "critical": "#FF0000",
        "high": "#FF6600",
        "medium": "#FFCC00",
        "low": "#0099FF",
        "informational": "#808080",
    }.get(severity, "#808080")


# ---------------------------------------------------------------------------
# SOAR integration — TheHive (Item 28)
# ---------------------------------------------------------------------------

def create_thehive_alert(
    alert: Dict[str, Any],
    thehive_url: Optional[str] = None,
    api_key: Optional[str] = None,
) -> bool:
    """
    Create an alert in TheHive 5 via REST API.

    Docs: https://docs.thehive-project.org/thehive/api/alert/
    """
    url = (thehive_url or os.environ.get("THEHIVE_URL", "")).rstrip("/")
    key = api_key or os.environ.get("THEHIVE_API_KEY")
    if not url or not key:
        log.debug("TheHive not configured, skipping.")
        return False

    rule_name = alert.get("alert", {}).get("rule_name", "CTD Alert")
    severity_map = {"critical": 3, "high": 3, "medium": 2, "low": 1, "informational": 1}
    sev_int = severity_map.get(alert.get("alert", {}).get("severity", "low"), 1)

    payload = {
        "title": rule_name,
        "description": alert.get("alert", {}).get("description", ""),
        "type": "External",
        "source": "cyber-threat-detection",
        "sourceRef": alert.get("alert", {}).get("id", ""),
        "severity": sev_int,
        "tags": ["ctd", alert.get("alert", {}).get("severity", "unknown")],
        "observables": [
            {"dataType": "hostname", "data": alert.get("host", {}).get("hostname", "")}
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{url}/api/v1/alert",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status in (200, 201):
                log.info("TheHive alert created.", rule=rule_name)
                return True
            log.error("TheHive returned non-2xx.", status=resp.status)
            return False
    except Exception as exc:
        log.error("TheHive request failed.", error=str(exc))
        return False


# ---------------------------------------------------------------------------
# SOAR integration — Cortex XSOAR (Item 28)
# ---------------------------------------------------------------------------

def create_xsoar_incident(
    alert: Dict[str, Any],
    xsoar_url: Optional[str] = None,
    api_key: Optional[str] = None,
) -> bool:
    """
    Create an incident in Cortex XSOAR via REST API.

    Docs: https://xsoar.pan.dev/docs/reference/api/create-incident
    """
    url = (xsoar_url or os.environ.get("XSOAR_URL", "")).rstrip("/")
    key = api_key or os.environ.get("XSOAR_API_KEY")
    if not url or not key:
        log.debug("Cortex XSOAR not configured, skipping.")
        return False

    severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    sev_int = severity_map.get(alert.get("alert", {}).get("severity", "low"), 1)

    payload = {
        "name": alert.get("alert", {}).get("rule_name", "CTD Alert"),
        "severity": sev_int,
        "type": "Cyber Threat Detection",
        "details": json.dumps(alert, indent=2),
        "labels": [
            {"type": "Tool", "value": "cyber-threat-detection"},
            {"type": "Severity", "value": alert.get("alert", {}).get("severity", "")},
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{url}/incident",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status in (200, 201):
                log.info("XSOAR incident created.", rule=alert.get("alert", {}).get("rule_name"))
                return True
            log.error("XSOAR returned non-2xx.", status=resp.status)
            return False
    except Exception as exc:
        log.error("XSOAR request failed.", error=str(exc))
        return False


# ---------------------------------------------------------------------------
# Main dispatcher
# ---------------------------------------------------------------------------

def process_findings(
    events: List[Dict[str, Any]],
    min_severity: str = _DEFAULT_MIN_SEVERITY,
) -> List[Dict[str, Any]]:
    """
    Scan a list of events for detection findings and fire alerts as needed.

    Args:
        events: ECS events that have been through the rule engine.
        min_severity: Only fire alerts for findings at or above this level.

    Returns:
        List of alert records that were generated.
    """
    fired: List[Dict[str, Any]] = []
    for event in events:
        for finding in event.get("detection", {}).get("findings", []):
            sev = finding.get("finding", {}).get("severity", "informational")
            if not _severity_ge(sev, min_severity):
                continue
            alert = build_alert(event, finding)
            fired.append(alert)
            send_alert_webhook(alert)
            create_thehive_alert(alert)
            create_xsoar_incident(alert)

    if fired:
        log.info("Alerts fired.", count=len(fired))
    return fired
