# metrics/counters.py
"""
Lightweight Prometheus-compatible metrics.

Provides thread-safe counters, gauges, and histograms that can be
scraped via the ``/metrics`` endpoint (see ``api/server.py``) or
exported to a Prometheus push gateway.

No third-party library is required; the output format is plain-text
Prometheus exposition format (compatible with Grafana / Prometheus).
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

import structlog

log = structlog.get_logger()


class _Metric:
    def __init__(self, name: str, help_text: str, metric_type: str) -> None:
        self.name = name
        self.help_text = help_text
        self.metric_type = metric_type
        self._lock = threading.Lock()

    def exposition_lines(self) -> List[str]:  # pragma: no cover
        raise NotImplementedError


class Counter(_Metric):
    """A monotonically increasing counter, optionally labelled."""

    def __init__(self, name: str, help_text: str = "") -> None:
        super().__init__(name, help_text, "counter")
        self._values: Dict[Tuple[Tuple[str, str], ...], float] = defaultdict(float)

    def inc(self, value: float = 1.0, **labels: str) -> None:
        key = tuple(sorted(labels.items()))
        with self._lock:
            self._values[key] += value

    def get(self, **labels: str) -> float:
        key = tuple(sorted(labels.items()))
        with self._lock:
            return self._values.get(key, 0.0)

    def exposition_lines(self) -> List[str]:
        lines = [f"# HELP {self.name} {self.help_text}", f"# TYPE {self.name} counter"]
        with self._lock:
            for label_tuple, value in self._values.items():
                label_str = ",".join(f'{k}="{v}"' for k, v in label_tuple)
                suffix = f"{{{label_str}}}" if label_str else ""
                lines.append(f"{self.name}{suffix} {value}")
        return lines


class Gauge(_Metric):
    """A value that can go up or down."""

    def __init__(self, name: str, help_text: str = "") -> None:
        super().__init__(name, help_text, "gauge")
        self._value = 0.0

    def set(self, value: float) -> None:
        with self._lock:
            self._value = value

    def inc(self, value: float = 1.0) -> None:
        with self._lock:
            self._value += value

    def dec(self, value: float = 1.0) -> None:
        with self._lock:
            self._value -= value

    def get(self) -> float:
        with self._lock:
            return self._value

    def exposition_lines(self) -> List[str]:
        return [
            f"# HELP {self.name} {self.help_text}",
            f"# TYPE {self.name} gauge",
            f"{self.name} {self._value}",
        ]


class Histogram(_Metric):
    """A simple histogram with configurable bucket boundaries."""

    _DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

    def __init__(
        self,
        name: str,
        help_text: str = "",
        buckets: Optional[Tuple[float, ...]] = None,
    ) -> None:
        super().__init__(name, help_text, "histogram")
        self._buckets = sorted(buckets or self._DEFAULT_BUCKETS)
        self._counts: Dict[float, int] = {b: 0 for b in self._buckets}
        self._total = 0.0
        self._sum = 0.0

    def observe(self, value: float) -> None:
        with self._lock:
            self._total += 1
            self._sum += value
            for b in self._buckets:
                if value <= b:
                    self._counts[b] += 1

    def exposition_lines(self) -> List[str]:
        lines = [f"# HELP {self.name} {self.help_text}", f"# TYPE {self.name} histogram"]
        with self._lock:
            for b, count in self._counts.items():
                lines.append(f'{self.name}_bucket{{le="{b}"}} {count}')
            lines.append(f'{self.name}_bucket{{le="+Inf"}} {int(self._total)}')
            lines.append(f"{self.name}_sum {self._sum}")
            lines.append(f"{self.name}_count {int(self._total)}")
        return lines


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

class MetricsRegistry:
    """Central registry for all metrics."""

    def __init__(self) -> None:
        self._metrics: Dict[str, _Metric] = {}
        self._lock = threading.Lock()

    def register(self, metric: _Metric) -> _Metric:
        with self._lock:
            self._metrics[metric.name] = metric
        return metric

    def exposition(self) -> str:
        """Render all metrics in Prometheus text exposition format."""
        lines: List[str] = []
        with self._lock:
            for metric in self._metrics.values():
                lines.extend(metric.exposition_lines())
                lines.append("")
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        """Return metrics as a plain dict for JSON health endpoint."""
        result: Dict[str, Any] = {}
        with self._lock:
            for name, metric in self._metrics.items():
                if isinstance(metric, Counter):
                    result[name] = {
                        k: v for k, v in metric._values.items()
                    }
                elif isinstance(metric, Gauge):
                    result[name] = metric._value
                elif isinstance(metric, Histogram):
                    result[name] = {
                        "sum": metric._sum, "count": metric._total
                    }
        return result


# ---------------------------------------------------------------------------
# Application-level metric objects
# ---------------------------------------------------------------------------

class PipelineMetrics:
    """Named metrics used throughout the pipeline."""

    def __init__(self, registry: MetricsRegistry) -> None:
        self.events_collected = registry.register(
            Counter("pipeline_events_collected_total",
                    "Total events collected by source")
        )
        self.collector_errors = registry.register(
            Counter("pipeline_collector_errors_total",
                    "Collector errors by source")
        )
        self.total_events = registry.register(
            Counter("pipeline_total_events_total",
                    "Total events processed across all sources")
        )
        self.detection_findings = registry.register(
            Counter("pipeline_detection_findings_total",
                    "Threat detection findings by severity")
        )
        self.output_errors = registry.register(
            Counter("pipeline_output_errors_total",
                    "Output handler errors by destination")
        )
        self.cycle_duration = registry.register(
            Histogram("pipeline_cycle_duration_seconds",
                      "Duration of each collection cycle in seconds")
        )
        self.active_cycles = registry.register(
            Gauge("pipeline_active_cycles", "Currently running collection cycles")
        )
        self._start_time = time.time()

    def increment(self, metric_name: str, value: float = 1.0, **labels: str) -> None:
        """Convenience method to increment a named counter."""
        metric = getattr(self, metric_name, None)
        if isinstance(metric, Counter):
            metric.inc(value, **labels)

    def uptime_seconds(self) -> float:
        return time.time() - self._start_time


# Singleton instances used across the application
default_registry = MetricsRegistry()
pipeline_metrics = PipelineMetrics(default_registry)
