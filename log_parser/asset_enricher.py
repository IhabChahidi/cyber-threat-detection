# log_parser/asset_enricher.py
"""
Asset inventory enrichment (Item 30).

Enriches ECS events with contextual asset information — owner, criticality,
environment, location — by looking up the event's ``host.hostname`` or
``source.ip`` in a configurable asset inventory.

Inventory sources (in priority order):
  1. In-memory dict passed at construction time (unit tests / simple setups).
  2. JSON file at ``ASSET_INVENTORY_PATH`` environment variable.
  3. HTTP API at ``ASSET_INVENTORY_URL`` (e.g. CMDB, Netbox, custom API).

The enricher adds an ``asset`` object to each matching event:
  {
    "asset": {
      "id": "srv-042",
      "owner": "payments-team",
      "environment": "production",
      "criticality": "high",
      "location": "us-east-1",
      "tags": ["pci-dss", "internet-facing"]
    }
  }
"""

from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_INVENTORY_PATH = os.environ.get("ASSET_INVENTORY_PATH", "")
_DEFAULT_INVENTORY_URL = os.environ.get("ASSET_INVENTORY_URL", "")


class AssetEnricher:
    """
    Enriches events with asset context from the configured inventory.

    Args:
        inventory: Optional in-memory dict mapping hostname/IP → asset metadata.
        inventory_path: Path to a JSON file with the same mapping.
        inventory_url: HTTP endpoint returning JSON asset data.
    """

    def __init__(
        self,
        inventory: Optional[Dict[str, Dict[str, Any]]] = None,
        inventory_path: str = _DEFAULT_INVENTORY_PATH,
        inventory_url: str = _DEFAULT_INVENTORY_URL,
    ) -> None:
        self._inventory: Dict[str, Dict[str, Any]] = inventory or {}
        self._path = inventory_path
        self._url = inventory_url
        self._loaded = bool(inventory)

    def load(self) -> None:
        """Load the inventory from file or URL if not already loaded."""
        if self._loaded:
            return
        if self._path and os.path.isfile(self._path):
            self._load_from_file(self._path)
        elif self._url:
            self._load_from_url(self._url)
        else:
            log.debug("Asset enricher: no inventory source configured.")

    def enrich(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Look up the event's host or source IP and attach asset context.

        Mutates and returns ``event``.
        """
        if not self._loaded:
            self.load()

        keys_to_try = [
            event.get("host", {}).get("hostname", ""),
            event.get("source", {}).get("ip", ""),
            event.get("destination", {}).get("ip", ""),
        ]
        for key in keys_to_try:
            if key and key in self._inventory:
                asset = self._inventory[key]
                event["asset"] = asset
                log.debug("Asset enrichment hit.", key=key, owner=asset.get("owner"))
                return event

        return event

    def enrich_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not self._loaded:
            self.load()
        return [self.enrich(ev) for ev in events]

    # ------------------------------------------------------------------
    # Internal loaders
    # ------------------------------------------------------------------

    def _load_from_file(self, path: str) -> None:
        try:
            with open(path) as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self._inventory.update(data)
                self._loaded = True
                log.info("Asset inventory loaded from file.", path=path, count=len(data))
            else:
                log.error("Asset inventory file must be a JSON object.", path=path)
        except Exception as exc:
            log.error("Failed to load asset inventory.", path=path, error=str(exc))

    def _load_from_url(self, url: str) -> None:
        token = os.environ.get("ASSET_INVENTORY_TOKEN")
        headers: Dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
            if isinstance(data, dict):
                self._inventory.update(data)
                self._loaded = True
                log.info("Asset inventory loaded from URL.", url=url, count=len(data))
            else:
                log.error("Asset inventory API must return a JSON object.", url=url)
        except Exception as exc:
            log.error("Failed to fetch asset inventory.", url=url, error=str(exc))


# Default enricher instance (loads lazily on first use)
default_enricher = AssetEnricher()
