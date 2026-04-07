# output_handler/retention.py
"""
Data retention and log rotation policy (Item 18).

Provides:
  - ``RotatingJsonlWriter``  — wraps the basic file writer with size-based
    rotation (like ``logging.RotatingFileHandler`` but for JSONL).
  - ``purge_old_files``      — deletes output files older than a configurable
    retention window, keeping the pipeline's disk footprint bounded.
"""

from __future__ import annotations

import datetime
import glob
import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()


class RotatingJsonlWriter:
    """
    Writes ECS events to a JSONL file and rotates when the file exceeds
    ``max_bytes``.  Up to ``backup_count`` rotated files are kept.

    Rotation naming: ``events.jsonl`` → ``events.jsonl.1``, ``.2``, …

    Args:
        base_path: Path to the active output file.
        max_bytes: Rotate when file size exceeds this value (default 10 MB).
        backup_count: Number of rotated files to retain (default 5).
    """

    def __init__(
        self,
        base_path: str,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ) -> None:
        self._path = Path(base_path)
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, events: List[Dict[str, Any]]) -> None:
        """Append events, rotating beforehand if the file is too large."""
        with self._lock:
            if self._should_rotate():
                self._rotate()
            self._append(events)

    def _should_rotate(self) -> bool:
        try:
            return self._path.exists() and self._path.stat().st_size >= self._max_bytes
        except OSError:
            return False

    def _rotate(self) -> None:
        # Shift existing backups: .5 → deleted, .4 → .5, …, .1 → .2
        for i in range(self._backup_count - 1, 0, -1):
            src = Path(f"{self._path}.{i}")
            dst = Path(f"{self._path}.{i + 1}")
            if src.exists():
                if dst.exists():
                    dst.unlink()
                src.rename(dst)
        # Rotate active file to .1
        if self._path.exists():
            rotated = Path(f"{self._path}.1")
            self._path.rename(rotated)
            os.chmod(rotated, 0o600)
        log.info("Log file rotated.", path=str(self._path))

    def _append(self, events: List[Dict[str, Any]]) -> None:
        with open(self._path, "a") as fh:
            for ev in events:
                fh.write(json.dumps(ev) + "\n")
        os.chmod(self._path, 0o600)
        log.info("Events written.", path=str(self._path), count=len(events))


def purge_old_files(
    directory: str,
    pattern: str = "*.jsonl*",
    retention_days: int = 90,
    dry_run: bool = False,
) -> List[str]:
    """
    Delete output files in ``directory`` older than ``retention_days``.

    Args:
        directory: Directory to scan.
        pattern:   Glob pattern for files to consider.
        retention_days: Files older than this are deleted.
        dry_run:   When True, log what would be deleted but don't delete.

    Returns:
        List of file paths that were (or would be) deleted.
    """
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
        days=retention_days
    )
    cutoff_ts = cutoff.timestamp()

    purged: List[str] = []
    search = os.path.join(directory, pattern)
    for fpath in glob.glob(search):
        try:
            mtime = os.path.getmtime(fpath)
        except OSError:
            continue
        if mtime < cutoff_ts:
            purged.append(fpath)
            if dry_run:
                log.info("Retention (dry-run): would delete.", path=fpath)
            else:
                try:
                    os.unlink(fpath)
                    log.info("Retention: deleted old file.", path=fpath)
                except OSError as exc:
                    log.error("Retention: delete failed.", path=fpath, error=str(exc))

    if purged:
        log.info(
            "Retention purge complete.",
            deleted=len(purged) if not dry_run else 0,
            dry_run=dry_run,
            retention_days=retention_days,
        )
    return purged
