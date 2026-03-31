# pipeline/audit.py
"""
Pipeline audit trail (Item 16).

Every significant pipeline action — cycle start/end, collection counts,
output writes, errors, configuration changes — is appended to a structured
JSONL audit log.  The audit log is separate from the application log so
that it can be forwarded to an immutable store (S3, WORM drive) for
compliance purposes.

Audit log: ``output_data/audit.jsonl`` (append-only, mode 0o600).

Each entry is a JSON object with at minimum:
  {
    "ts":        "<ISO-8601 UTC>",
    "actor":     "<pipeline | user:<name> | api_key:<id>>",
    "action":    "<short verb>",
    "outcome":   "success | failure | info",
    "details":   { ... }
  }
"""

from __future__ import annotations

import datetime
import json
import os
import socket
import threading
from typing import Any, Dict, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_AUDIT_PATH = os.environ.get(
    "AUDIT_LOG_PATH", "output_data/audit.jsonl"
)
_HOSTNAME = socket.gethostname()


class AuditLogger:
    """
    Thread-safe append-only audit logger.

    Args:
        path: Path to the JSONL audit log file.
    """

    def __init__(self, path: str = _DEFAULT_AUDIT_PATH) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._ensure_dir()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def log(
        self,
        action: str,
        outcome: str = "info",
        actor: str = "pipeline",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Append one audit record.

        Args:
            action:  Short verb describing what happened (e.g. ``cycle_start``).
            outcome: ``"success"``, ``"failure"``, or ``"info"``.
            actor:   Who triggered the action (``"pipeline"``, ``"api_key:<id>"``, etc.).
            details: Arbitrary key/value context.
        """
        entry: Dict[str, Any] = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "host": _HOSTNAME,
            "actor": actor,
            "action": action,
            "outcome": outcome,
            "details": details or {},
        }
        self._write(entry)

    def cycle_start(self, cycle: int) -> None:
        self.log("cycle_start", outcome="info", details={"cycle": cycle})

    def cycle_end(self, cycle: int, event_count: int, findings: int) -> None:
        self.log(
            "cycle_end",
            outcome="success",
            details={"cycle": cycle, "events": event_count, "findings": findings},
        )

    def collection_error(self, source: str, error: str) -> None:
        self.log(
            "collection_error",
            outcome="failure",
            details={"source": source, "error": error},
        )

    def output_written(self, destination: str, count: int, path: str = "") -> None:
        self.log(
            "output_written",
            outcome="success",
            details={"destination": destination, "count": count, "path": path},
        )

    def key_created(self, key_id: str, name: str, roles: list) -> None:
        self.log(
            "api_key_created",
            outcome="success",
            actor=f"admin",
            details={"key_id": key_id, "name": name, "roles": roles},
        )

    def key_revoked(self, key_id: str, actor: str = "admin") -> None:
        self.log(
            "api_key_revoked",
            outcome="success",
            actor=actor,
            details={"key_id": key_id},
        )

    def config_loaded(self, path: str) -> None:
        self.log("config_loaded", outcome="info", details={"path": path})

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _ensure_dir(self) -> None:
        audit_dir = os.path.dirname(self._path)
        if audit_dir and not os.path.exists(audit_dir):
            os.makedirs(audit_dir, exist_ok=True)

    def _write(self, entry: Dict[str, Any]) -> None:
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        with self._lock:
            try:
                with open(self._path, "a") as fh:
                    fh.write(line)
                os.chmod(self._path, 0o600)
            except OSError as exc:
                # Don't let audit failures crash the pipeline
                log.error("Audit write failed.", error=str(exc))


# Singleton used across the application
audit = AuditLogger()
