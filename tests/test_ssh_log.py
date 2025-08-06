# tests/test_ssh_log.py
from log_collector.ssh_log import collect_ssh_logs


def test_collect_ssh_logs():
    """
    Tests that SSH log events are generated correctly.
    """
    events = collect_ssh_logs()

    assert len(events) > 0
    for event in events:
        assert "event" in event
        assert event["event"]["category"] == "authentication"
        assert "message" in event
