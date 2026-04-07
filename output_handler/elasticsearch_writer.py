# output_handler/elasticsearch_writer.py
"""
Elasticsearch output handler.

Sends ECS events to an Elasticsearch / OpenSearch cluster using the
Bulk API for high throughput.  Credentials are read exclusively from
environment variables — never hardcoded.

Required environment variables:
  ELASTIC_URL      – Base URL, e.g. https://my-cluster:9200
  ELASTIC_API_KEY  – Base64-encoded API key (preferred), OR
  ELASTIC_USER / ELASTIC_PASSWORD – Basic auth fallback

Optional:
  ELASTIC_INDEX    – Index name pattern (default: cyber-threats-%Y.%m.%d)
  ELASTIC_CA_CERT  – Path to CA certificate bundle for TLS verification
"""

from __future__ import annotations

import datetime
import json
import os
import urllib.request
import urllib.error
from base64 import b64encode
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_INDEX_PATTERN = "cyber-threats-%Y.%m.%d"


def _build_index_name(pattern: str) -> str:
    return datetime.datetime.utcnow().strftime(pattern)


def _auth_header() -> Optional[str]:
    api_key = os.environ.get("ELASTIC_API_KEY")
    if api_key:
        return f"ApiKey {api_key}"
    user = os.environ.get("ELASTIC_USER")
    password = os.environ.get("ELASTIC_PASSWORD")
    if user and password:
        token = b64encode(f"{user}:{password}".encode()).decode()
        return f"Basic {token}"
    return None


def send_to_elasticsearch(
    events: List[Dict[str, Any]],
    url: Optional[str] = None,
    index_pattern: Optional[str] = None,
) -> bool:
    """
    Bulk-index ``events`` into Elasticsearch.

    Args:
        events: List of ECS-formatted event dicts.
        url: Elasticsearch base URL.  Falls back to ``ELASTIC_URL`` env var.
        index_pattern: ``strftime``-compatible index name pattern.

    Returns:
        True if all events were indexed successfully, False otherwise.
    """
    base_url = url or os.environ.get("ELASTIC_URL")
    if not base_url:
        log.error(
            "Elasticsearch URL not configured. "
            "Set ELASTIC_URL environment variable."
        )
        return False

    index = _build_index_name(index_pattern or _DEFAULT_INDEX_PATTERN)
    bulk_url = f"{base_url.rstrip('/')}/_bulk"

    auth = _auth_header()
    if not auth:
        log.warning(
            "No Elasticsearch credentials found. "
            "Set ELASTIC_API_KEY or ELASTIC_USER/ELASTIC_PASSWORD."
        )

    # Build NDJSON bulk body
    lines: List[str] = []
    for event in events:
        action = json.dumps({"index": {"_index": index}})
        lines.append(action)
        lines.append(json.dumps(event))
    body = "\n".join(lines) + "\n"
    body_bytes = body.encode("utf-8")

    headers: Dict[str, str] = {
        "Content-Type": "application/x-ndjson",
    }
    if auth:
        headers["Authorization"] = auth

    ca_cert = os.environ.get("ELASTIC_CA_CERT")

    try:
        import ssl
        ctx = ssl.create_default_context()
        if ca_cert:
            ctx.load_verify_locations(ca_cert)

        req = urllib.request.Request(
            bulk_url, data=body_bytes, headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            result = json.loads(resp.read().decode())
            if result.get("errors"):
                log.error(
                    "Elasticsearch bulk indexing reported errors.",
                    errors=[
                        item.get("index", {}).get("error")
                        for item in result.get("items", [])
                        if item.get("index", {}).get("error")
                    ][:5],
                )
                return False
            log.info(
                "Elasticsearch bulk index successful.",
                index=index,
                count=len(events),
            )
            return True
    except urllib.error.URLError as exc:
        log.error("Elasticsearch connection failed.", error=str(exc))
    except Exception as exc:
        log.error("Unexpected error sending to Elasticsearch.", error=str(exc))
    return False
