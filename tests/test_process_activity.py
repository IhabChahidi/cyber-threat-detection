# tests/test_process_activity.py
from log_collector.process_activity import collect_process_activity


def test_collect_process_activity():
    """
    Tests that process activity events are generated correctly.
    """
    num_events = 5
    events = collect_process_activity(num_events, include_ioc_samples=False)

    assert len(events) == num_events
    for event in events:
        assert "event" in event
        assert event["event"]["category"] == "process"
        assert "process" in event
        assert "pid" in event["process"]
        assert "command_line" in event["process"]
        # Check that the command line is sanitized
        assert ";" not in event["process"]["command_line"]
