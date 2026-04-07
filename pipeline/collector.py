# pipeline/collector.py
"""
Concurrent collection orchestrator and plugin system.

Items 7 & 8: collectors run in parallel via ThreadPoolExecutor, and each
collector is registered as a plugin using a simple decorator-based registry.
New sources can be added without touching the core pipeline:

    from pipeline.collector import register_collector

    @register_collector(name="my_source", enabled_config_key="sources.my_source")
    def collect_my_source(config):
        return [...]

The orchestrator discovers all registered collectors, filters by the
config file's ``sources`` section, and executes them concurrently.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed, Future
from typing import Any, Callable, Dict, List, Optional, Tuple

import structlog

from metrics.counters import pipeline_metrics

log = structlog.get_logger()

# ---------------------------------------------------------------------------
# Plugin registry
# ---------------------------------------------------------------------------

CollectorFn = Callable[[Dict[str, Any]], List[Dict[str, Any]]]

_REGISTRY: Dict[str, Dict[str, Any]] = {}


def register_collector(
    name: str,
    enabled_config_key: Optional[str] = None,
) -> Callable[[CollectorFn], CollectorFn]:
    """
    Decorator that registers a function as a named log-source collector.

    Args:
        name: Unique identifier for this source (used in logs/metrics).
        enabled_config_key: Dot-separated path in the config dict that, when
            present and False-y, disables this collector.  If None the
            collector is always run.

    Example::

        @register_collector(name="linux_syslog", enabled_config_key="sources.linux_syslog")
        def collect_linux(config):
            from log_collector.linux_syslog import collect_linux_syslogs
            return collect_linux_syslogs()
    """
    def decorator(fn: CollectorFn) -> CollectorFn:
        _REGISTRY[name] = {
            "fn": fn,
            "enabled_config_key": enabled_config_key,
        }
        return fn
    return decorator


def list_collectors() -> List[str]:
    """Return names of all registered collectors."""
    return list(_REGISTRY.keys())


def _is_enabled(name: str, config: Dict[str, Any]) -> bool:
    meta = _REGISTRY.get(name, {})
    key_path = meta.get("enabled_config_key")
    if not key_path:
        return True
    keys = key_path.split(".")
    cur: Any = config
    for k in keys:
        if not isinstance(cur, dict):
            return True  # key absent → enabled by default
        cur = cur.get(k)
    # Absent or None → enabled; explicit False → disabled
    return cur is not False


# ---------------------------------------------------------------------------
# Default collector registrations
# ---------------------------------------------------------------------------

@register_collector(name="windows_event_log", enabled_config_key="sources.windows_event_log")
def _collect_windows(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    from log_collector.windows_event_log import collect_windows_event_logs
    evtx_path = (
        config.get("sources", {})
        .get("windows_event_log", {})
        .get("evtx_path") if isinstance(
            config.get("sources", {}).get("windows_event_log"), dict
        ) else None
    )
    max_records = (
        config.get("sources", {})
        .get("windows_event_log", {})
        .get("max_records", 500) if isinstance(
            config.get("sources", {}).get("windows_event_log"), dict
        ) else 500
    )
    return collect_windows_event_logs(evtx_path=evtx_path, max_records=max_records)


@register_collector(name="linux_syslog", enabled_config_key="sources.linux_syslog")
def _collect_linux(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    from log_collector.linux_syslog import collect_linux_syslogs
    return collect_linux_syslogs()


@register_collector(name="ssh_log", enabled_config_key="sources.ssh_log")
def _collect_ssh(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    from log_collector.ssh_log import collect_ssh_logs
    return collect_ssh_logs()


@register_collector(name="process_activity", enabled_config_key="sources.process_activity")
def _collect_process(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    from log_collector.process_activity import collect_process_activity
    src_cfg = config.get("sources", {}).get("process_activity", {})
    num_events = src_cfg.get("num_events", 10) if isinstance(src_cfg, dict) else 10
    use_live = src_cfg.get("use_live", True) if isinstance(src_cfg, dict) else True
    return collect_process_activity(
        num_events=num_events, use_live=use_live
    )


@register_collector(name="network_traffic", enabled_config_key="sources.network_traffic")
def _collect_network(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    from log_collector.network_traffic import collect_network_events
    src_cfg = config.get("sources", {}).get("network_traffic", {})
    pcap_path = src_cfg.get("pcap_path") if isinstance(src_cfg, dict) else None
    zeek_path = src_cfg.get("zeek_conn_log") if isinstance(src_cfg, dict) else None
    return collect_network_events(pcap_path=pcap_path, zeek_conn_log=zeek_path)


# ---------------------------------------------------------------------------
# Concurrent orchestrator
# ---------------------------------------------------------------------------

def run_collectors(
    config: Dict[str, Any],
    max_workers: int = 4,
    timeout: Optional[float] = 30.0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Execute all enabled collectors concurrently.

    Args:
        config: Full pipeline configuration dict.
        max_workers: Thread pool size.
        timeout: Per-collector timeout in seconds.

    Returns:
        A ``(events, stats)`` tuple where ``stats`` contains per-collector
        counts and timing information.
    """
    enabled = [n for n in _REGISTRY if _is_enabled(n, config)]
    log.info(
        "Starting concurrent collection.",
        enabled_collectors=enabled,
        max_workers=max_workers,
    )

    all_events: List[Dict[str, Any]] = []
    stats: Dict[str, Any] = {}

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="collector") as pool:
        future_map: Dict[Future[List[Dict[str, Any]]], str] = {}
        for name in enabled:
            fn = _REGISTRY[name]["fn"]
            future = pool.submit(fn, config)
            future_map[future] = name

        for future in as_completed(future_map, timeout=timeout):
            name = future_map[future]
            t0 = time.monotonic()
            try:
                events = future.result(timeout=1.0)
                elapsed = time.monotonic() - t0
                all_events.extend(events)
                stats[name] = {"count": len(events), "elapsed_s": round(elapsed, 3), "error": None}
                pipeline_metrics.increment("events_collected", len(events), source=name)
                log.info("Collector finished.", source=name, count=len(events))
            except Exception as exc:
                elapsed = time.monotonic() - t0
                stats[name] = {"count": 0, "elapsed_s": round(elapsed, 3), "error": str(exc)}
                pipeline_metrics.increment("collector_errors", 1, source=name)
                log.error("Collector failed.", source=name, error=str(exc))

    pipeline_metrics.increment("total_events", len(all_events))
    log.info("Collection complete.", total=len(all_events), stats=stats)
    return all_events, stats
