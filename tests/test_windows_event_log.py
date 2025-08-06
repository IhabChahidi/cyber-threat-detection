# tests/test_windows_event_log.py
from log_collector.windows_event_log import collect_windows_event_logs


def test_collect_windows_event_logs():
    """
    Tests that the windows_event_log collector returns an empty list.
    """
    events = collect_windows_event_logs()
    assert events == []
