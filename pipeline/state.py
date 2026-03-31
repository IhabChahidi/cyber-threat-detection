# pipeline/state.py
"""
State management — checkpoint / last-processed position (Item 11).

Persists the pipeline's progress so that restarts resume from where they
left off instead of re-processing every event.  Each log source can store
an opaque ``cursor`` (e.g. file offset, record number, timestamp).

State file: ``output_data/.pipeline_state.json`` (owner r/w only, 0o600).
"""

from __future__ import annotations

import json
import os
import datetime
import threading
from typing import Any, Dict, Optional

import structlog

log = structlog.get_logger()

_DEFAULT_STATE_PATH = os.environ.get(
    "PIPELINE_STATE_FILE", "output_data/.pipeline_state.json"
)


class StateManager:
    """
    Thread-safe key/value store backed by a JSON file.

    Each log source registers a *cursor* — an opaque value that marks the
    last successfully processed position (file offset, event record ID,
    ISO timestamp, etc.).

    Usage::

        state = StateManager()
        cursor = state.get_cursor("linux_syslog")   # None on first run
        # ... collect events starting after cursor ...
        state.set_cursor("linux_syslog", new_cursor)
        state.save()
    """

    def __init__(self, state_path: str = _DEFAULT_STATE_PATH) -> None:
        self._path = state_path
        self._lock = threading.Lock()
        self._data: Dict[str, Any] = {
            "version": 1,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "updated_at": None,
            "cursors": {},
            "cycle_count": 0,
            "last_cycle_at": None,
        }
        self._load()

    # ------------------------------------------------------------------
    # Cursor API
    # ------------------------------------------------------------------

    def get_cursor(self, source: str) -> Optional[Any]:
        """Return the last saved cursor for ``source``, or None."""
        with self._lock:
            return self._data["cursors"].get(source)

    def set_cursor(self, source: str, cursor: Any) -> None:
        """Update the cursor for ``source`` (in-memory; call save() to persist)."""
        with self._lock:
            self._data["cursors"][source] = cursor
            self._data["updated_at"] = (
                datetime.datetime.now(datetime.timezone.utc).isoformat()
            )

    def increment_cycle(self) -> int:
        """Increment the cycle counter and return the new value."""
        with self._lock:
            self._data["cycle_count"] += 1
            self._data["last_cycle_at"] = (
                datetime.datetime.now(datetime.timezone.utc).isoformat()
            )
            return self._data["cycle_count"]

    @property
    def cycle_count(self) -> int:
        with self._lock:
            return self._data["cycle_count"]

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self) -> None:
        """Write current state to disk atomically (write-then-rename)."""
        state_dir = os.path.dirname(self._path)
        if state_dir and not os.path.exists(state_dir):
            os.makedirs(state_dir, exist_ok=True)

        tmp_path = self._path + ".tmp"
        with self._lock:
            data_copy = dict(self._data)

        try:
            with open(tmp_path, "w") as fh:
                json.dump(data_copy, fh, indent=2)
            os.replace(tmp_path, self._path)
            os.chmod(self._path, 0o600)
            log.debug("Pipeline state saved.", path=self._path)
        except OSError as exc:
            log.error("Failed to save pipeline state.", error=str(exc))
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _load(self) -> None:
        if not os.path.isfile(self._path):
            return
        try:
            with open(self._path) as fh:
                saved = json.load(fh)
            with self._lock:
                self._data.update(saved)
            log.info(
                "Pipeline state loaded.",
                cycle_count=self._data.get("cycle_count", 0),
                sources=list(self._data.get("cursors", {}).keys()),
            )
        except Exception as exc:
            log.error("Failed to load pipeline state.", error=str(exc))

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._data)
