# tests/benchmarks/test_performance.py
"""
Performance benchmarks (Item 34).

Uses pytest-benchmark.  Run with:
  pytest tests/benchmarks/ --benchmark-only

Each benchmark measures throughput or latency of a core pipeline stage.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from detection.rules import RuleEngine, build_default_rules
from detection.anomaly import AnomalyDetector
from log_parser.schema_validator import validate_batch
from log_collector.linux_syslog import collect_linux_syslogs, parse_syslog_line
from log_parser.ecs_mapper import create_ecs_event


def _make_event(
    category: str = "process",
    cmd: str = "ls -la /tmp",
) -> Dict[str, Any]:
    return {
        "@timestamp": "2026-01-01T00:00:00+00:00",
        "message": "benchmark event",
        "event": {"kind": "event", "category": category, "action": "test"},
        "process": {"command_line": cmd, "pid": 1234},
    }


# ---------------------------------------------------------------------------
# Rule engine benchmarks
# ---------------------------------------------------------------------------

@pytest.mark.benchmark(group="detection")
def test_bench_rule_engine_clean_event(benchmark):
    engine = RuleEngine(build_default_rules())
    event = _make_event()
    result = benchmark(engine.evaluate, event)
    assert isinstance(result, dict)


@pytest.mark.benchmark(group="detection")
def test_bench_rule_engine_ioc_event(benchmark):
    engine = RuleEngine(build_default_rules())
    event = _make_event(
        cmd="/usr/bin/python3 -c 'import socket; s=socket.socket(); s.connect((\"10.0.0.1\",4242))'"
    )
    result = benchmark(engine.evaluate, event)
    assert result["detection"]["finding_count"] >= 1


@pytest.mark.benchmark(group="detection")
def test_bench_rule_engine_batch_100(benchmark):
    engine = RuleEngine(build_default_rules())
    events = [_make_event() for _ in range(100)]
    results = benchmark(engine.evaluate_batch, events)
    assert len(results) == 100


# ---------------------------------------------------------------------------
# Anomaly detector benchmarks
# ---------------------------------------------------------------------------

@pytest.mark.benchmark(group="anomaly")
def test_bench_anomaly_observe(benchmark):
    detector = AnomalyDetector()
    # Pre-warm baseline
    for _ in range(50):
        detector.observe(_make_event())
    event = _make_event()
    result = benchmark(detector.observe, event)
    assert "anomaly" in result


# ---------------------------------------------------------------------------
# ECS mapper benchmarks
# ---------------------------------------------------------------------------

@pytest.mark.benchmark(group="ecs")
def test_bench_ecs_mapper(benchmark):
    data = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "message": "test",
        "event_action": "process_started",
        "process_pid": 1234,
        "process_name": "python3",
        "process_command_line": "python3 /app/main.py",
        "host_hostname": "myhost",
    }
    result = benchmark(create_ecs_event, data, "process", "event", "test_provider")
    assert "@timestamp" in result


# ---------------------------------------------------------------------------
# Validation benchmarks
# ---------------------------------------------------------------------------

@pytest.mark.benchmark(group="validation")
def test_bench_validate_batch_100(benchmark):
    events = [_make_event() for _ in range(100)]
    valid, results = benchmark(validate_batch, events)
    assert len(valid) == 100


# ---------------------------------------------------------------------------
# Syslog parser benchmarks
# ---------------------------------------------------------------------------

@pytest.mark.benchmark(group="collection")
def test_bench_syslog_parse_line(benchmark):
    line = (
        "<13>Feb 25 10:05:33 server01 sshd[25011]: Accepted publickey for "
        "user from 192.168.1.10 port 22 ssh2"
    )
    result = benchmark(parse_syslog_line, line)
    assert result is not None


@pytest.mark.benchmark(group="collection")
def test_bench_collect_linux_syslogs(benchmark):
    results = benchmark(collect_linux_syslogs)
    assert len(results) > 0


# ---------------------------------------------------------------------------
# JSON serialization benchmark
# ---------------------------------------------------------------------------

@pytest.mark.benchmark(group="output")
def test_bench_json_serialize_100(benchmark):
    events = [_make_event() for _ in range(100)]

    def serialize():
        return "\n".join(json.dumps(e) for e in events)

    result = benchmark(serialize)
    assert len(result) > 0
