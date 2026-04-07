# tests/test_integration.py
"""
Integration tests — end-to-end pipeline with mock data (Item 33).

These tests exercise the full collection → validation → detection →
output chain without requiring live OS access, external APIs, or real
log files.  All external dependencies are mocked or stubbed.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch, MagicMock

import pytest

from log_collector.linux_syslog import collect_linux_syslogs
from log_collector.ssh_log import collect_ssh_logs
from log_collector.process_activity import collect_process_activity
from log_parser.schema_validator import validate_batch
from detection.rules import RuleEngine, build_default_rules
from detection.anomaly import AnomalyDetector
from output_handler.file_writer import write_events_to_json_lines
from output_handler.integrity import write_manifest, verify_manifest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_ecs_event(
    category: str = "process",
    action: str = "test",
    message: str = "test event",
) -> Dict[str, Any]:
    """Return a minimal valid ECS event dict."""
    return {
        "@timestamp": "2026-01-01T00:00:00+00:00",
        "message": message,
        "event": {"kind": "event", "category": category, "action": action},
    }


# ---------------------------------------------------------------------------
# Collection integration
# ---------------------------------------------------------------------------

class TestCollectionPipeline:
    def test_linux_syslog_produces_valid_ecs(self):
        events = collect_linux_syslogs()
        assert len(events) > 0
        valid_events, results = validate_batch(events)
        errors = [e for r in results for e in r.errors]
        assert errors == [], f"Validation errors: {errors}"

    def test_ssh_log_produces_valid_ecs(self):
        events = collect_ssh_logs()
        assert len(events) == 2
        for ev in events:
            assert ev.get("event", {}).get("category") == "authentication"
            assert ev.get("event", {}).get("action") in (
                "login_success", "login_failure"
            )

    def test_process_activity_live_false_ioc_only(self):
        events = collect_process_activity(use_live=False, include_ioc_samples=True)
        assert len(events) > 0
        # Every event must have the IOC marker
        for ev in events:
            assert ev.get("is_ioc_sample") is True

    def test_process_activity_live_no_ioc(self):
        events = collect_process_activity(
            num_events=3, use_live=True, include_ioc_samples=False
        )
        # May be 0 if psutil can't enumerate (CI sandbox), but must not error
        assert isinstance(events, list)

    def test_windows_event_log_missing_file(self):
        from log_collector.windows_event_log import collect_windows_event_logs
        events = collect_windows_event_logs(evtx_path="/nonexistent/file.evtx")
        assert events == []


# ---------------------------------------------------------------------------
# Detection integration
# ---------------------------------------------------------------------------

class TestDetectionPipeline:
    def setup_method(self):
        self.engine = RuleEngine(build_default_rules())

    def test_reverse_shell_detected(self):
        event = _minimal_ecs_event("process")
        event["process"] = {
            "command_line": "/usr/bin/python3 -c 'import socket; s=socket.socket(); s.connect((\"10.0.0.1\",4242))'"
        }
        result = self.engine.evaluate(event)
        assert result["detection"]["finding_count"] >= 1
        rule_ids = [
            f["rule"]["id"]
            for f in result["detection"]["findings"]
        ]
        assert "PROC-001" in rule_ids

    def test_encoded_powershell_detected(self):
        event = _minimal_ecs_event("process")
        event["process"] = {"command_line": "powershell.exe -EncodedCommand aGVsbG8="}
        result = self.engine.evaluate(event)
        rule_ids = [f["rule"]["id"] for f in result["detection"]["findings"]]
        assert "PROC-002" in rule_ids

    def test_ufw_block_detected(self):
        event = _minimal_ecs_event("network", message="[UFW BLOCK] SRC=1.2.3.4")
        result = self.engine.evaluate(event)
        rule_ids = [f["rule"]["id"] for f in result["detection"]["findings"]]
        assert "NET-001" in rule_ids

    def test_clean_event_no_findings(self):
        event = _minimal_ecs_event("authentication", action="login_success", message="Normal login")
        result = self.engine.evaluate(event)
        assert "detection" not in result or result["detection"]["finding_count"] == 0

    def test_batch_evaluation(self):
        events = [
            _minimal_ecs_event("process"),
            _minimal_ecs_event("authentication"),
        ]
        events[0]["process"] = {"command_line": "nc -lvp 4444 -e /bin/bash"}
        results = self.engine.evaluate_batch(events)
        assert len(results) == 2
        # First event should have findings
        assert results[0]["detection"]["finding_count"] >= 1
        # Second should be clean
        assert "detection" not in results[1] or results[1].get("detection", {}).get("finding_count", 0) == 0


# ---------------------------------------------------------------------------
# Anomaly detection integration
# ---------------------------------------------------------------------------

class TestAnomalyDetector:
    def test_normal_events_not_flagged(self):
        detector = AnomalyDetector(threshold_sigma=3.0, min_samples=5)
        # Feed 10 identical events to build baseline
        for _ in range(10):
            ev = _minimal_ecs_event("process", message="A" * 50)
            ev["process"] = {"command_line": "ls -la", "pid": 100}
            detector.observe(ev)
        # 11th identical event should NOT be anomalous
        ev = _minimal_ecs_event("process", message="A" * 50)
        ev["process"] = {"command_line": "ls -la", "pid": 100}
        result = detector.observe(ev)
        assert result["anomaly"]["is_anomaly"] is False

    def test_outlier_flagged_after_baseline(self):
        detector = AnomalyDetector(threshold_sigma=2.0, min_samples=5)
        for _ in range(15):
            ev = _minimal_ecs_event("process", message="short")
            ev["process"] = {"command_line": "ls", "pid": 100}
            detector.observe(ev)
        # Inject a wildly different event
        ev = _minimal_ecs_event("process", message="X" * 5000)
        ev["process"] = {"command_line": "X" * 2000, "pid": 100}
        result = detector.observe(ev)
        assert result["anomaly"]["is_anomaly"] is True


# ---------------------------------------------------------------------------
# Output integration
# ---------------------------------------------------------------------------

class TestOutputPipeline:
    def test_write_and_verify_integrity(self, tmp_path):
        output_file = str(tmp_path / "events.jsonl")
        events = [_minimal_ecs_event() for _ in range(5)]
        write_events_to_json_lines(events, output_file)
        assert Path(output_file).exists()
        # Verify integrity
        manifest_path = write_manifest([output_file])
        assert verify_manifest(manifest_path) is True

    def test_integrity_fails_after_tampering(self, tmp_path):
        output_file = str(tmp_path / "events.jsonl")
        events = [_minimal_ecs_event()]
        write_events_to_json_lines(events, output_file)
        manifest_path = write_manifest([output_file])
        # Tamper
        with open(output_file, "a") as fh:
            fh.write('{"tampered": true}\n')
        assert verify_manifest(manifest_path) is False

    def test_jsonl_is_valid_json_per_line(self, tmp_path):
        output_file = str(tmp_path / "events.jsonl")
        events = [_minimal_ecs_event() for _ in range(3)]
        write_events_to_json_lines(events, output_file)
        lines = Path(output_file).read_text().strip().split("\n")
        assert len(lines) == 3
        for line in lines:
            parsed = json.loads(line)
            assert "@timestamp" in parsed
            assert "message" in parsed

    def test_rotating_writer(self, tmp_path):
        from output_handler.retention import RotatingJsonlWriter
        writer = RotatingJsonlWriter(
            str(tmp_path / "events.jsonl"),
            max_bytes=100,  # tiny threshold to force rotation
            backup_count=2,
        )
        for _ in range(5):
            writer.write([_minimal_ecs_event(message="x" * 50)])
        # At least one rotation should have happened
        rotated = list(tmp_path.glob("events.jsonl.*"))
        assert len(rotated) >= 1


# ---------------------------------------------------------------------------
# Schema validation integration
# ---------------------------------------------------------------------------

class TestSchemaValidation:
    def test_valid_events_pass(self):
        events = [_minimal_ecs_event("authentication", "login_success")]
        valid, results = validate_batch(events, drop_invalid=True)
        assert len(valid) == 1
        assert all(r.valid for r in results)

    def test_missing_timestamp_fails(self):
        event = {"message": "no timestamp", "event": {"kind": "event", "category": "process"}}
        from log_parser.schema_validator import validate_event
        result = validate_event(event)
        assert not result.valid
        assert any("@timestamp" in e for e in result.errors)

    def test_invalid_category_warns(self):
        event = _minimal_ecs_event(category="not_a_real_category")
        from log_parser.schema_validator import validate_event
        result = validate_event(event)
        assert len(result.warnings) > 0


# ---------------------------------------------------------------------------
# Auth integration
# ---------------------------------------------------------------------------

class TestAuthPipeline:
    def test_create_and_authenticate(self, tmp_path):
        from auth.api_key import KeyStore, AuthenticationError
        store = KeyStore(store_path=str(tmp_path / "keys.json"))
        raw_key, record = store.create_key("test-user", roles=["read"])
        authenticated = store.authenticate(raw_key)
        assert authenticated.key_id == record.key_id

    def test_revoked_key_rejected(self, tmp_path):
        from auth.api_key import KeyStore, AuthenticationError
        store = KeyStore(store_path=str(tmp_path / "keys.json"))
        raw_key, record = store.create_key("to-revoke", roles=["read"])
        store.revoke(record.key_id)
        with pytest.raises(AuthenticationError):
            store.authenticate(raw_key)

    def test_wrong_key_rejected(self, tmp_path):
        from auth.api_key import KeyStore, AuthenticationError
        store = KeyStore(store_path=str(tmp_path / "keys.json"))
        store.create_key("someone", roles=["read"])
        with pytest.raises(AuthenticationError):
            store.authenticate("totally-wrong-key")

    def test_authorization_role_check(self, tmp_path):
        from auth.api_key import KeyStore, AuthorizationError
        store = KeyStore(store_path=str(tmp_path / "keys.json"))
        raw_key, record = store.create_key("reader", roles=["read"])
        authed = store.authenticate(raw_key)
        with pytest.raises(AuthorizationError):
            store.authorize(authed, "write")


# ---------------------------------------------------------------------------
# Daemon integration
# ---------------------------------------------------------------------------

class TestDaemon:
    def test_daemon_runs_and_stops(self):
        from pipeline.daemon import PipelineDaemon
        collected: list = []
        output: list = []

        def fake_collect():
            collected.append(1)
            return [_minimal_ecs_event()]

        def fake_output(events, cycle):
            output.append((events, cycle))

        daemon = PipelineDaemon(
            collect_fn=fake_collect,
            output_fn=fake_output,
            interval_seconds=0.05,
            max_cycles=3,
        )
        daemon.start(blocking=False)
        daemon.join(timeout=5.0)
        assert daemon.cycle_count == 3
        assert len(collected) == 3
        assert len(output) == 3
