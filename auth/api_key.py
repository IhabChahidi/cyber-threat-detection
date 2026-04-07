# auth/api_key.py
"""
API key authentication and authorization for the pipeline.

API keys are stored as salted SHA-256 hashes in a key store file
(``api_keys.json`` by default).  The raw key is NEVER persisted — only
the hash and associated metadata.

Usage:
  1. Generate a key:
       from auth.api_key import KeyStore
       store = KeyStore()
       raw_key, record = store.create_key("analyst-alice", roles=["read"])
       # Share ``raw_key`` with the user once; it cannot be recovered later.

  2. Authenticate a request:
       store.authenticate(provided_key)  # returns KeyRecord or raises

  3. Authorize an action:
       store.authorize(record, required_role="write")  # raises if not allowed

File format (api_keys.json):
  {
    "<key_id>": {
      "name": "analyst-alice",
      "key_hash": "<hex sha256>",
      "salt": "<hex 16 bytes>",
      "roles": ["read"],
      "created_at": "ISO8601",
      "enabled": true
    }
  }
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import datetime
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_STORE_PATH = os.environ.get("API_KEY_STORE", "auth/api_keys.json")
_VALID_ROLES = {"read", "write", "admin"}


@dataclass
class KeyRecord:
    key_id: str
    name: str
    key_hash: str
    salt: str
    roles: List[str]
    created_at: str
    enabled: bool = True

    def has_role(self, role: str) -> bool:
        return role in self.roles or "admin" in self.roles

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AuthenticationError(Exception):
    """Raised when an API key cannot be authenticated."""


class AuthorizationError(Exception):
    """Raised when an authenticated key lacks the required role."""


def _hash_key(raw_key: str, salt: str) -> str:
    """Return SHA-256 hex digest of ``salt + raw_key``."""
    material = (salt + raw_key).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class KeyStore:
    """
    Manages API key lifecycle: creation, lookup, revocation, and
    persistence to a JSON file on disk.

    The store file is created automatically on first write.  It is
    protected with mode ``0o600`` (owner read/write only).

    Args:
        store_path: Path to the JSON key store file.
    """

    def __init__(self, store_path: str = _DEFAULT_STORE_PATH) -> None:
        self._path = store_path
        self._records: Dict[str, KeyRecord] = {}
        self._load()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_key(
        self,
        name: str,
        roles: Optional[List[str]] = None,
    ) -> tuple[str, KeyRecord]:
        """
        Generate a new API key.

        Args:
            name: Human-readable label (e.g. service name or user).
            roles: List of roles; defaults to ``["read"]``.

        Returns:
            A ``(raw_key, KeyRecord)`` tuple.  The raw key is shown **once**
            and must be shared immediately — it is not stored.
        """
        if roles is None:
            roles = ["read"]
        unknown = set(roles) - _VALID_ROLES
        if unknown:
            raise ValueError(f"Unknown roles: {unknown}. Valid: {_VALID_ROLES}")

        raw_key = secrets.token_urlsafe(32)
        salt = secrets.token_hex(16)
        key_hash = _hash_key(raw_key, salt)
        key_id = secrets.token_hex(8)

        record = KeyRecord(
            key_id=key_id,
            name=name,
            key_hash=key_hash,
            salt=salt,
            roles=roles,
            created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        )
        self._records[key_id] = record
        self._save()
        log.info("API key created.", key_id=key_id, name=name, roles=roles)
        return raw_key, record

    def authenticate(self, raw_key: str) -> KeyRecord:
        """
        Validate a raw API key.

        Args:
            raw_key: The key string provided by the caller.

        Returns:
            The matching ``KeyRecord``.

        Raises:
            ``AuthenticationError`` if the key is invalid or disabled.
        """
        # O(n) scan; acceptable for << 10k keys — use a lookup index for more
        for record in self._records.values():
            if not record.enabled:
                continue
            candidate_hash = _hash_key(raw_key, record.salt)
            if secrets.compare_digest(candidate_hash, record.key_hash):
                log.info(
                    "API key authenticated.", key_id=record.key_id, name=record.name
                )
                return record
        raise AuthenticationError("Invalid or disabled API key.")

    def authorize(self, record: KeyRecord, required_role: str) -> None:
        """
        Check that ``record`` has the required role.

        Raises:
            ``AuthorizationError`` if the role is absent.
        """
        if not record.has_role(required_role):
            raise AuthorizationError(
                f"Key '{record.name}' lacks required role '{required_role}'. "
                f"Has: {record.roles}"
            )

    def revoke(self, key_id: str) -> None:
        """Disable a key by ID (soft delete — record is retained)."""
        if key_id not in self._records:
            raise KeyError(f"Key ID not found: {key_id}")
        self._records[key_id].enabled = False
        self._save()
        log.info("API key revoked.", key_id=key_id)

    def list_keys(self) -> List[Dict[str, Any]]:
        """Return metadata for all keys (never includes the hash or salt)."""
        return [
            {
                "key_id": r.key_id,
                "name": r.name,
                "roles": r.roles,
                "created_at": r.created_at,
                "enabled": r.enabled,
            }
            for r in self._records.values()
        ]

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self) -> None:
        if not os.path.isfile(self._path):
            return
        try:
            with open(self._path, "r") as fh:
                data = json.load(fh)
            self._records = {
                kid: KeyRecord(**rec) for kid, rec in data.items()
            }
            log.info("API key store loaded.", count=len(self._records))
        except Exception as exc:
            log.error("Failed to load API key store.", error=str(exc))

    def _save(self) -> None:
        store_dir = os.path.dirname(self._path)
        if store_dir and not os.path.exists(store_dir):
            os.makedirs(store_dir, mode=0o700)
        with open(self._path, "w") as fh:
            json.dump(
                {kid: r.to_dict() for kid, r in self._records.items()},
                fh,
                indent=2,
            )
        os.chmod(self._path, 0o600)
