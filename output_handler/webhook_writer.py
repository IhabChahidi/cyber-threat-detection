# output_handler/webhook_writer.py
"""
Webhook / HTTP output handler.

POSTs batches of ECS events to any HTTP endpoint that accepts JSON arrays.
Compatible with Splunk HEC, custom SIEM ingestors, Slack webhooks, and
generic REST receivers.

Environment variables:
  WEBHOOK_URL      – Target URL (required)
  WEBHOOK_TOKEN    – Bearer token (optional)
  WEBHOOK_BATCH_SIZE – Events per request (default 100)
"""

from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_BATCH_SIZE = 100


def send_to_webhook(
    events: List[Dict[str, Any]],
    url: Optional[str] = None,
    token: Optional[str] = None,
    batch_size: Optional[int] = None,
) -> bool:
    """
    POST events to a webhook endpoint in batches.

    Args:
        events: ECS event list.
        url: Webhook URL.  Falls back to ``WEBHOOK_URL`` env var.
        token: Bearer token.  Falls back to ``WEBHOOK_TOKEN`` env var.
        batch_size: Events per HTTP request.

    Returns:
        True if all batches succeeded.
    """
    target_url = url or os.environ.get("WEBHOOK_URL")
    if not target_url:
        log.error(
            "Webhook URL not configured. Set WEBHOOK_URL environment variable."
        )
        return False

    bearer = token or os.environ.get("WEBHOOK_TOKEN")
    size = batch_size or int(os.environ.get("WEBHOOK_BATCH_SIZE", _DEFAULT_BATCH_SIZE))

    headers: Dict[str, str] = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"

    success = True
    for i in range(0, len(events), size):
        batch = events[i: i + size]
        body = json.dumps(batch).encode("utf-8")
        req = urllib.request.Request(
            target_url, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status not in (200, 201, 202, 204):
                    log.error(
                        "Webhook returned non-2xx status.",
                        status=resp.status,
                        batch_start=i,
                    )
                    success = False
                else:
                    log.info(
                        "Webhook batch sent.",
                        batch_start=i,
                        count=len(batch),
                    )
        except urllib.error.URLError as exc:
            log.error("Webhook request failed.", error=str(exc), batch_start=i)
            success = False
        except Exception as exc:
            log.error("Unexpected webhook error.", error=str(exc))
            success = False

    return success


def send_splunk_hec(
    events: List[Dict[str, Any]],
    hec_url: Optional[str] = None,
    hec_token: Optional[str] = None,
) -> bool:
    """
    Send events to Splunk HTTP Event Collector (HEC).

    Each event is wrapped in the Splunk HEC JSON envelope
    ``{"event": <ecs_event>}``.

    Environment variables:
      SPLUNK_HEC_URL   – e.g. https://splunk:8088/services/collector/event
      SPLUNK_HEC_TOKEN – Splunk HEC token
    """
    url = hec_url or os.environ.get("SPLUNK_HEC_URL")
    token = hec_token or os.environ.get("SPLUNK_HEC_TOKEN")

    if not url:
        log.error("Splunk HEC URL not configured. Set SPLUNK_HEC_URL.")
        return False
    if not token:
        log.error("Splunk HEC token not configured. Set SPLUNK_HEC_TOKEN.")
        return False

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Splunk {token}",
    }

    # Splunk HEC accepts newline-delimited JSON envelopes
    body_lines = [
        json.dumps({"event": ev, "sourcetype": "_json"}) for ev in events
    ]
    body = "\n".join(body_lines).encode("utf-8")

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode())
            if result.get("text") == "Success":
                log.info("Splunk HEC send successful.", count=len(events))
                return True
            log.error("Splunk HEC error.", response=result)
            return False
    except Exception as exc:
        log.error("Splunk HEC request failed.", error=str(exc))
        return False
