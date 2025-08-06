# tests/test_linux_syslog.py
import datetime
from log_collector.linux_syslog import parse_syslog_line, collect_linux_syslogs


def test_parse_rfc3164_like_line_success():
    line = (
        "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on "
        "/dev/pts/8"
    )
    parsed = parse_syslog_line(line)
    assert parsed is not None
    assert parsed['host_hostname'] == "mymachine"
    assert parsed['process_name'] == "su"
    assert parsed.get('process_pid') is None
    assert parsed['message'] == "'su root' failed for lonvick on /dev/pts/8"
    assert parsed['timestamp'].startswith(str(datetime.datetime.now().year))
    assert parsed['event_action'] == "failure"
    assert parsed['original_log'] == line


def test_parse_line_with_pid():
    line = (
        "<13>Feb 25 10:05:33 server01 sshd[25011]: "
        "Accepted publickey for user"
    )
    parsed = parse_syslog_line(line)
    assert parsed is not None
    assert parsed['host_hostname'] == "server01"
    assert parsed['process_name'] == "sshd"
    assert parsed['process_pid'] == "25011"
    assert parsed['message'] == "Accepted publickey for user"
    assert parsed['event_action'] == "success"


def test_parse_invalid_line():
    line = "This is not a syslog line"
    parsed = parse_syslog_line(line)
    assert parsed is None


def test_collect_linux_syslogs_simulated():
    # This tests the collection and processing through ECS mapper
    events = collect_linux_syslogs()  # Uses internal simulated data
    assert len(events) > 0
    for event in events:
        assert "@timestamp" in event
        assert "message" in event
        assert "event" in event
        assert event['event']['provider'] == "linux_syslog"
        assert "host" in event
        # Check if original log is captured
        assert event['event']['original'].startswith("<")
