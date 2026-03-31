# config/settings.py
"""
Configuration management with Pydantic validation + env var overrides
(Items 15 & 21).

Priority (highest → lowest):
  1. Environment variables (prefixed CTD_)
  2. YAML config file (--config / CTD_CONFIG_FILE)
  3. Built-in defaults

Secrets (API keys, passwords, tokens) are NEVER loaded from the YAML file.
They must be provided via environment variables or a secrets manager.
An optional .env file is supported for local development only — it must
never be committed to version control.

Usage::

    from config.settings import load_settings
    cfg = load_settings()
    cfg.output.file_path       # validated Path
    cfg.elastic.url            # None if not configured
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
import structlog

log = structlog.get_logger()

# ---------------------------------------------------------------------------
# .env loader (dev only — no third-party dependency required)
# ---------------------------------------------------------------------------

def _load_dotenv(path: str = ".env") -> None:
    """
    Parse a .env file and populate os.environ for keys not already set.
    Lines starting with # and blank lines are ignored.
    """
    env_path = Path(path)
    if not env_path.exists():
        return
    with open(env_path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    log.debug("Loaded .env file.", path=path)


# ---------------------------------------------------------------------------
# Settings dataclasses (hand-rolled — no Pydantic required at runtime)
# Pydantic v2 is used when installed; falls back gracefully.
# ---------------------------------------------------------------------------

try:
    from pydantic import BaseModel, Field, validator  # type: ignore[import]
    _PYDANTIC = True
except ImportError:
    _PYDANTIC = False

if _PYDANTIC:
    from pydantic import BaseModel, Field  # noqa: F811

    class OutputSettings(BaseModel):
        file_path: str = Field("output_data/collected_events.jsonl")
        rotate_max_bytes: int = Field(10 * 1024 * 1024, ge=0)   # 10 MB
        rotate_backup_count: int = Field(5, ge=0)
        retention_days: int = Field(90, ge=1)

    class ElasticSettings(BaseModel):
        url: Optional[str] = Field(None)
        index_pattern: str = Field("cyber-threats-%Y.%m.%d")
        # Secrets come ONLY from env — never from YAML
        api_key: Optional[str] = Field(None)

    class WebhookSettings(BaseModel):
        url: Optional[str] = Field(None)
        batch_size: int = Field(100, ge=1)

    class KafkaSettings(BaseModel):
        bootstrap_servers: Optional[str] = Field(None)
        topic: str = Field("cyber-threat-events")
        security_protocol: str = Field("PLAINTEXT")

    class SyslogSettings(BaseModel):
        host: str = Field("localhost")
        port: int = Field(514, ge=1, le=65535)
        proto: str = Field("udp")

    class SourcesSettings(BaseModel):
        windows_event_log: Any = Field(False)
        linux_syslog: bool = Field(True)
        ssh_log: bool = Field(True)
        process_activity: Any = Field(True)
        network_traffic: Any = Field(False)

    class DaemonSettings(BaseModel):
        enabled: bool = Field(False)
        interval_seconds: float = Field(60.0, ge=1.0)
        max_cycles: Optional[int] = Field(None)

    class DetectionSettings(BaseModel):
        enabled: bool = Field(True)
        drop_ioc_samples_from_metrics: bool = Field(True)

    class ApiSettings(BaseModel):
        enabled: bool = Field(False)
        host: str = Field("0.0.0.0")
        port: int = Field(8000, ge=1, le=65535)

    class TenantSettings(BaseModel):
        id: Optional[str] = Field(None)
        name: Optional[str] = Field(None)

    class Settings(BaseModel):
        output: OutputSettings = Field(default_factory=OutputSettings)
        elastic: ElasticSettings = Field(default_factory=ElasticSettings)
        webhook: WebhookSettings = Field(default_factory=WebhookSettings)
        kafka: KafkaSettings = Field(default_factory=KafkaSettings)
        syslog: SyslogSettings = Field(default_factory=SyslogSettings)
        sources: SourcesSettings = Field(default_factory=SourcesSettings)
        daemon: DaemonSettings = Field(default_factory=DaemonSettings)
        detection: DetectionSettings = Field(default_factory=DetectionSettings)
        api: ApiSettings = Field(default_factory=ApiSettings)
        tenant: TenantSettings = Field(default_factory=TenantSettings)
        # Legacy key kept for backward compat
        num_process_events: int = Field(10, ge=0)

else:
    # Minimal fallback when pydantic is absent
    class Settings:  # type: ignore[no-redef]
        def __init__(self, **kwargs: Any) -> None:
            self.__dict__.update(kwargs)


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

def _env(key: str, default: Any = None) -> Any:
    """Read CTD_<KEY> from environment (case-insensitive key suffix)."""
    return os.environ.get(f"CTD_{key.upper()}", default)


def load_settings(
    config_path: Optional[str] = None,
    load_dotenv: bool = True,
) -> "Settings":
    """
    Build a validated Settings object from YAML + environment variables.

    Args:
        config_path: Path to YAML config file.  Falls back to
            ``CTD_CONFIG_FILE`` env var, then ``config.yaml``.
        load_dotenv: When True, attempt to load ``.env`` before reading env vars.

    Returns:
        A fully validated ``Settings`` instance.
    """
    if load_dotenv:
        _load_dotenv()

    yaml_path = (
        config_path
        or os.environ.get("CTD_CONFIG_FILE")
        or "config.yaml"
    )
    yaml_data: Dict[str, Any] = {}
    try:
        with open(yaml_path) as fh:
            yaml_data = yaml.safe_load(fh) or {}
        log.info("Configuration loaded.", path=yaml_path)
    except FileNotFoundError:
        log.warning("Config file not found, using defaults.", path=yaml_path)
    except yaml.YAMLError as exc:
        log.error("YAML parse error.", path=yaml_path, error=str(exc))

    # Merge env overrides (CTD_ prefix)
    # Env vars take precedence over YAML values
    out = yaml_data.get("output", {})
    if _env("OUTPUT_FILE"):
        out["file_path"] = _env("OUTPUT_FILE")

    elastic = yaml_data.get("elastic", {})
    if _env("ELASTIC_URL"):
        elastic["url"] = _env("ELASTIC_URL")
    # Never read secrets from YAML — only from env
    elastic.pop("api_key", None)
    elastic.pop("password", None)

    webhook = yaml_data.get("webhook", {})
    if _env("WEBHOOK_URL"):
        webhook["url"] = _env("WEBHOOK_URL")

    kafka = yaml_data.get("kafka", {})
    if _env("KAFKA_BOOTSTRAP_SERVERS"):
        kafka["bootstrap_servers"] = _env("KAFKA_BOOTSTRAP_SERVERS")

    daemon = yaml_data.get("daemon", {})
    if _env("DAEMON_ENABLED"):
        daemon["enabled"] = _env("DAEMON_ENABLED", "false").lower() == "true"

    api_cfg = yaml_data.get("api", {})
    if _env("API_ENABLED"):
        api_cfg["enabled"] = _env("API_ENABLED", "false").lower() == "true"
    if _env("API_PORT"):
        api_cfg["port"] = int(_env("API_PORT", "8000"))

    tenant = yaml_data.get("tenant", {})
    if _env("TENANT_ID"):
        tenant["id"] = _env("TENANT_ID")

    merged: Dict[str, Any] = {
        **yaml_data,
        "output": out,
        "elastic": elastic,
        "webhook": webhook,
        "kafka": kafka,
        "daemon": daemon,
        "api": api_cfg,
        "tenant": tenant,
    }

    if _PYDANTIC:
        return Settings(**merged)

    # Fallback: return a plain object
    cfg = Settings()
    cfg.__dict__.update(merged)
    return cfg
