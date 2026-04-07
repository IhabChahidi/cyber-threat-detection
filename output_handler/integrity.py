# output_handler/integrity.py
"""
Log integrity — SHA-256 hash manifest (Item 14).

After every write, a sidecar ``.sha256`` manifest is generated next to the
output file.  Downstream consumers (SIEM, compliance auditors) can verify
that the file has not been tampered with since collection.

Manifest format (one line per file):
  <hex-sha256>  <filename>

Compatible with ``sha256sum --check``.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import List

import structlog

log = structlog.get_logger()

_CHUNK = 65536  # 64 KiB read chunks


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(output_paths: List[str]) -> str:
    """
    Create a ``sha256sum``-compatible manifest file alongside the outputs.

    The manifest is written to ``<parent_dir>/.integrity.sha256`` and
    protected with mode ``0o600``.

    Args:
        output_paths: List of file paths to include in the manifest.

    Returns:
        Path to the manifest file.
    """
    if not output_paths:
        raise ValueError("output_paths must not be empty")

    parent = Path(output_paths[0]).parent
    manifest_path = parent / ".integrity.sha256"

    lines: List[str] = []
    for path in output_paths:
        if not os.path.isfile(path):
            log.warning("Integrity: file not found, skipping.", path=path)
            continue
        digest = sha256_file(path)
        filename = os.path.basename(path)
        lines.append(f"{digest}  {filename}")
        log.info("Integrity hash computed.", file=filename, sha256=digest[:16] + "…")

    manifest_path.write_text("\n".join(lines) + "\n")
    os.chmod(manifest_path, 0o600)
    log.info("Integrity manifest written.", path=str(manifest_path), files=len(lines))
    return str(manifest_path)


def verify_manifest(manifest_path: str) -> bool:
    """
    Verify all entries in a manifest file.

    Returns:
        True if every file matches its recorded hash, False otherwise.
    """
    manifest = Path(manifest_path)
    if not manifest.exists():
        log.error("Integrity manifest not found.", path=manifest_path)
        return False

    parent = manifest.parent
    all_ok = True

    for line in manifest.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            log.warning("Malformed manifest line.", line=line)
            all_ok = False
            continue
        expected_hash, filename = parts
        file_path = parent / filename
        if not file_path.exists():
            log.error("Integrity check FAILED — file missing.", file=filename)
            all_ok = False
            continue
        actual_hash = sha256_file(str(file_path))
        if actual_hash != expected_hash:
            log.error(
                "Integrity check FAILED — hash mismatch.",
                file=filename,
                expected=expected_hash[:16] + "…",
                actual=actual_hash[:16] + "…",
            )
            all_ok = False
        else:
            log.info("Integrity check OK.", file=filename)

    return all_ok
