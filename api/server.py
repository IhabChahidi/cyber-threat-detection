# api/server.py
"""
FastAPI REST API (Item 25).

Endpoints:
  GET  /health          – liveness / readiness probe
  GET  /metrics         – Prometheus text exposition
  GET  /status          – pipeline state, cycle count, uptime
  POST /scan            – trigger an immediate collection cycle
  GET  /events          – query recent events from the output file
  GET  /findings        – recent detection findings
  POST /keys            – create an API key  (requires admin role)
  GET  /keys            – list API keys      (requires admin role)
  DELETE /keys/{key_id} – revoke an API key  (requires admin role)

Authentication: Bearer token = raw API key in Authorization header.
  Authorization: Bearer <raw_api_key>

Run standalone:
  uvicorn api.server:app --host 0.0.0.0 --port 8000

Or start via main.py with ``api.enabled: true`` in config.yaml.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

log = structlog.get_logger()

try:
    from fastapi import FastAPI, HTTPException, Depends, status, Request
    from fastapi.responses import PlainTextResponse, JSONResponse
    from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
    from pydantic import BaseModel as PydanticBaseModel
    _FASTAPI_AVAILABLE = True
except ImportError:
    _FASTAPI_AVAILABLE = False
    log.warning("FastAPI not installed. API server unavailable. Run: pip install 'cyber-threat-detection[api]'")

from auth.api_key import KeyStore, AuthenticationError, AuthorizationError, KeyRecord
from metrics.counters import default_registry, pipeline_metrics
from pipeline.state import StateManager

# Shared singletons — injected by main.py before the server starts
_key_store: Optional[KeyStore] = None
_state_manager: Optional[StateManager] = None
_collect_trigger: Optional[threading.Event] = None
_output_path: str = "output_data/collected_events.jsonl"


def configure(
    key_store: KeyStore,
    state_manager: StateManager,
    collect_trigger: Optional[threading.Event] = None,
    output_path: str = "output_data/collected_events.jsonl",
) -> None:
    """Inject dependencies before starting the server."""
    global _key_store, _state_manager, _collect_trigger, _output_path
    _key_store = key_store
    _state_manager = state_manager
    _collect_trigger = collect_trigger
    _output_path = output_path


if _FASTAPI_AVAILABLE:
    app = FastAPI(
        title="Cyber Threat Detection API",
        description="REST API for the cyber threat detection pipeline.",
        version="0.2.0",
        docs_url="/docs",
        redoc_url="/redoc",
    )

    _bearer = HTTPBearer(auto_error=False)

    # ------------------------------------------------------------------
    # Auth helpers
    # ------------------------------------------------------------------

    def _authenticate(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    ) -> KeyRecord:
        if _key_store is None:
            raise HTTPException(status_code=503, detail="Key store not configured")
        if not credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return _key_store.authenticate(credentials.credentials)
        except AuthenticationError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired API key",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def _require_role(role: str):
        def dep(record: KeyRecord = Depends(_authenticate)) -> KeyRecord:
            try:
                _key_store.authorize(record, role)
            except AuthorizationError as exc:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
            return record
        return dep

    # ------------------------------------------------------------------
    # Health / metrics
    # ------------------------------------------------------------------

    @app.get("/health", tags=["observability"])
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "uptime_seconds": round(pipeline_metrics.uptime_seconds(), 1),
            "cycle_count": _state_manager.cycle_count if _state_manager else 0,
        }

    @app.get("/metrics", response_class=PlainTextResponse, tags=["observability"])
    def metrics() -> str:
        return default_registry.exposition()

    @app.get("/status", tags=["observability"])
    def pipeline_status(_: KeyRecord = Depends(_authenticate)) -> Dict[str, Any]:
        state_data = _state_manager.to_dict() if _state_manager else {}
        return {
            "pipeline": state_data,
            "metrics": default_registry.to_dict(),
            "uptime_seconds": round(pipeline_metrics.uptime_seconds(), 1),
        }

    # ------------------------------------------------------------------
    # Scan trigger
    # ------------------------------------------------------------------

    @app.post("/scan", tags=["pipeline"], status_code=202)
    def trigger_scan(_: KeyRecord = Depends(_require_role("write"))) -> Dict[str, str]:
        if _collect_trigger:
            _collect_trigger.set()
            return {"status": "accepted", "message": "Collection cycle triggered."}
        return {"status": "unavailable", "message": "Daemon mode not active."}

    # ------------------------------------------------------------------
    # Events query
    # ------------------------------------------------------------------

    @app.get("/events", tags=["data"])
    def list_events(
        limit: int = 100,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        _: KeyRecord = Depends(_authenticate),
    ) -> Dict[str, Any]:
        events = _read_events_from_file(_output_path, limit * 5)
        if category:
            events = [
                e for e in events
                if e.get("event", {}).get("category") == category
            ]
        if severity:
            events = [
                e for e in events
                if e.get("detection", {}).get("highest_severity") == severity
            ]
        events = events[-limit:]
        return {"count": len(events), "events": events}

    @app.get("/findings", tags=["data"])
    def list_findings(
        limit: int = 50,
        _: KeyRecord = Depends(_authenticate),
    ) -> Dict[str, Any]:
        events = _read_events_from_file(_output_path, limit * 10)
        findings = [e for e in events if e.get("detection", {}).get("findings")]
        findings = findings[-limit:]
        return {"count": len(findings), "findings": findings}

    # ------------------------------------------------------------------
    # Key management
    # ------------------------------------------------------------------

    class KeyCreateRequest(PydanticBaseModel):
        name: str
        roles: List[str] = ["read"]

    @app.post("/keys", tags=["auth"], status_code=201)
    def create_key(
        body: KeyCreateRequest,
        _: KeyRecord = Depends(_require_role("admin")),
    ) -> Dict[str, Any]:
        if _key_store is None:
            raise HTTPException(status_code=503, detail="Key store not configured")
        try:
            raw_key, record = _key_store.create_key(body.name, roles=body.roles)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {
            "key_id": record.key_id,
            "name": record.name,
            "roles": record.roles,
            "raw_key": raw_key,   # shown once only
            "warning": "Store this key securely — it cannot be retrieved again.",
        }

    @app.get("/keys", tags=["auth"])
    def list_keys(_: KeyRecord = Depends(_require_role("admin"))) -> Dict[str, Any]:
        if _key_store is None:
            raise HTTPException(status_code=503, detail="Key store not configured")
        return {"keys": _key_store.list_keys()}

    @app.delete("/keys/{key_id}", tags=["auth"])
    def revoke_key(
        key_id: str,
        actor: KeyRecord = Depends(_require_role("admin")),
    ) -> Dict[str, str]:
        if _key_store is None:
            raise HTTPException(status_code=503, detail="Key store not configured")
        try:
            _key_store.revoke(key_id)
        except KeyError:
            raise HTTPException(status_code=404, detail=f"Key {key_id} not found")
        return {"status": "revoked", "key_id": key_id}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _read_events_from_file(path: str, limit: int) -> List[Dict[str, Any]]:
        """Read the last ``limit`` events from the JSONL output file."""
        events: List[Dict[str, Any]] = []
        fpath = Path(path)
        if not fpath.exists():
            return events
        try:
            with open(fpath) as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            events.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        except OSError as exc:
            log.error("API: could not read events file.", error=str(exc))
        return events[-limit:]


def start_api_server(
    host: str = "0.0.0.0",
    port: int = 8000,
    daemon: bool = True,
) -> Optional[threading.Thread]:
    """
    Start the uvicorn API server in a background daemon thread.

    Returns the thread (or None if FastAPI is unavailable).
    """
    if not _FASTAPI_AVAILABLE:
        log.warning("FastAPI unavailable — API server not started.")
        return None

    try:
        import uvicorn  # type: ignore[import]
    except ImportError:
        log.warning("uvicorn not installed. Run: pip install uvicorn")
        return None

    config = uvicorn.Config(
        app, host=host, port=port, log_level="warning", access_log=False
    )
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=daemon, name="api-server")
    thread.start()
    log.info("API server started.", host=host, port=port)
    return thread
