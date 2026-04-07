# Changelog

All notable changes to **cyber-threat-detection** are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
and [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Unreleased]

## [0.2.0] — 2026-03-31

### Added — Tier 1 (Critical gaps)
- **Item 1** — Real Windows Event Log collector: `.evtx` file parsing via
  `python-evtx` and live collection via `win32evtlog`.  Maps 25+ security-
  relevant Event IDs (4624, 4625, 4688, 4697, 7045, …).
- **Item 2** — Real process activity collection via `psutil`.  Replaces the
  previously hardcoded single command with live OS process snapshots.
  IOC test samples are now clearly labeled with `is_ioc_sample: true` and
  `ioc_description` so they can be filtered from production metrics.
- **Item 3** — `PipelineDaemon` in `pipeline/daemon.py`: continuous polling
  loop with configurable interval, max cycles, and inter-cycle sleep that
  respects stop signals.
- **Item 4** — Threat detection rule engine (`detection/rules.py`):
  `PatternRule`, `ThresholdRule`, `CompositeRule`, and a 13-rule default
  library covering reverse shells, encoded PowerShell, sudo escalation,
  brute force, firewall blocks, and Windows persistence techniques.
- **Item 5** — Multiple output destinations: Elasticsearch bulk API
  (`output_handler/elasticsearch_writer.py`), generic webhook + Splunk HEC
  (`output_handler/webhook_writer.py`), RFC 5424 syslog over UDP/TCP
  (`output_handler/syslog_writer.py`).
- **Item 6** — API key authentication/authorization (`auth/api_key.py`):
  salted SHA-256 hashing, role-based access (`read`/`write`/`admin`),
  key revocation, and JSON persistence at `0o600`.

### Added — Tier 2 (Architecture & scalability)
- **Item 7** — Concurrent collection via `ThreadPoolExecutor` in
  `pipeline/collector.py`.  Per-collector timing stats returned.
- **Item 8** — Plugin registry: `@register_collector` decorator allows
  adding new log sources without touching core pipeline code.
- **Item 9** — `EventQueue` with disk overflow buffer and optional Kafka
  producer stub (`pipeline/queue_buffer.py`).
- **Item 10** — ECS schema validation (`log_parser/schema_validator.py`):
  required-field checks, type validation, allowed-value warnings.
- **Item 11** — State management (`pipeline/state.py`): atomic JSON
  checkpoint file, per-source cursor storage, cycle counter.
- **Item 12** — Prometheus-compatible metrics registry (`metrics/counters.py`):
  `Counter`, `Gauge`, `Histogram` with text exposition format.

### Added — Tier 3 (Security & compliance)
- **Item 13** — IOC samples clearly documented and labeled (see Item 2 above).
- **Item 14** — Log integrity (`output_handler/integrity.py`): SHA-256
  manifest written alongside every output file; `verify_manifest` detects
  tampering.  Compatible with `sha256sum --check`.
- **Item 15** — Secrets management: all credentials read exclusively from
  environment variables (`CTD_` prefix).  `.env` file support for local dev.
  Secrets are rejected if present in YAML config.
- **Item 16** — Audit trail (`pipeline/audit.py`): append-only JSONL log of
  every pipeline action (cycle start/end, errors, key operations).
- **Item 17** — MITRE ATT&CK TTP tagging embedded in every detection finding
  (tactic, technique, sub-technique ID + reference URL).
- **Item 18** — Data retention: `RotatingJsonlWriter` (size-based rotation)
  and `purge_old_files` (age-based deletion) in `output_handler/retention.py`.

### Added — Tier 4 (Operational readiness)
- **Item 19** — Kubernetes manifests (`deploy/k8s/`): DaemonSet, RBAC,
  ConfigMap, Service.  Helm chart skeleton (`deploy/helm/`).
- **Item 20** — Packaging improvements: `pyproject.toml` updated to v0.2.0
  with optional dependency groups (`api`, `elastic`, `kafka`, `ml`,
  `pydantic`, `dev`, `all`).  New CLI entry points: `ctd`, `ctd-keygen`,
  `ctd-verify`.
- **Item 21** — Pydantic-validated settings with env-var overrides
  (`config/settings.py`).  Falls back gracefully when Pydantic absent.
- **Item 22** — Graceful shutdown (`pipeline/shutdown.py`): SIGTERM/SIGINT
  handlers with ordered cleanup callbacks.
- **Item 23** — Rate limiting (`pipeline/rate_limiter.py`): token-bucket
  limiter and `BatchThrottle` for output backpressure.
- **Item 24** — Multi-tenant support: `tenant.id` / `tenant.name` in config
  injected as `labels.tenant_id` into every event.

### Added — Tier 5 (Enterprise features)
- **Item 25** — FastAPI REST API (`api/server.py`): `/health`, `/metrics`,
  `/status`, `/scan` (trigger), `/events`, `/findings`, `/keys` (CRUD).
  Bearer token auth on all endpoints.
- **Item 26** — Alert engine (`detection/alerts.py`): severity-threshold
  filtering, Slack-compatible webhook notifications, severity-to-color mapping.
- **Item 27** — ML anomaly detection (`detection/anomaly.py`): per-feature
  streaming z-score with Welford's online algorithm.  No heavy ML framework
  required; optional numpy/scipy supported.
- **Item 28** — SOAR integration stubs: TheHive 5 alert creation and
  Cortex XSOAR incident creation (both in `detection/alerts.py`).
- **Item 29** — Network traffic collector (`log_collector/network_traffic.py`):
  Zeek `conn.log` TSV parser and optional pcap parser via `scapy`.
- **Item 30** — Asset inventory enrichment (`log_parser/asset_enricher.py`):
  hostname/IP lookup from in-memory dict, JSON file, or HTTP CMDB API.
  Adds `asset.owner`, `asset.criticality`, `asset.environment` to events.

### Added — Tier 6 (Developer experience)
- **Item 31** — `from __future__ import annotations` + full type hints on all
  new modules.  `.mypy.ini` with per-module ignore rules for optional deps.
- **Item 32** — Pydantic v2 ECS document models (`log_parser/ecs_models.py`):
  `EcsDocument`, `EcsEvent`, `EcsProcess`, `EcsThreat`, etc.  Plain dataclass
  fallback when Pydantic not installed.
- **Item 33** — Integration test suite (`tests/test_integration.py`): 20+
  tests covering collection → validation → detection → output → auth → daemon.
- **Item 34** — Performance benchmarks (`tests/benchmarks/test_performance.py`):
  rule engine, anomaly detector, ECS mapper, syslog parser, JSON serialization.
- **Item 35** — This CHANGELOG.
- **Item 36** — `SECURITY.md` with vulnerability disclosure process.
- **Item 37** — Extended CI/CD: Dependabot config, SBOM generation (cyclonedx),
  Trivy container scanning, multi-Python matrix including 3.11/3.12.

### Changed
- `config.yaml` expanded with sections for all new features.
- `pyproject.toml` version bumped from `0.1.0` → `0.2.0`.
- `log_collector/process_activity.py`: live collection via psutil; IOC samples
  labeled and documented (was a hardcoded reverse shell with no context).
- `log_collector/windows_event_log.py`: full implementation (was a stub).

### Security
- All secrets now sourced exclusively from environment variables.
- Output files protected with `0o600` permissions throughout.
- API keys stored as salted SHA-256 hashes only.

---

## [0.1.0] — 2024-06-01

### Added
- Initial prototype: simulated log collection from 4 sources, ECS normalization,
  JSONL output, pytest suite, GitHub Actions CI, Dockerfile.

[Unreleased]: https://github.com/ihabchahidi/cyber-threat-detection/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/ihabchahidi/cyber-threat-detection/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ihabchahidi/cyber-threat-detection/releases/tag/v0.1.0
