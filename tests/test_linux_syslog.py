# tests/test_linux_syslog.py
import unittest
import datetime
from log_collector.linux_syslog import parse_syslog_line, collect_linux_syslogs

class TestLinuxSyslog(unittest.TestCase):

    def test_parse_rfc3164_like_line_success(self):
        line = "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"
        parsed = parse_syslog_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['host_hostname'], "mymachine")
        self.assertEqual(parsed['process_name'], "su")
        self.assertIsNone(parsed.get('process_pid')) # No PID in this specific log
        self.assertEqual(parsed['message'], "'su root' failed for lonvick on /dev/pts/8")
        self.assertTrue(parsed['timestamp_ecs'].startswith(str(datetime.datetime.now().year)))
        self.assertEqual(parsed['event_action'], "failure")
        self.assertEqual(parsed['original_log'], line)

    def test_parse_line_with_pid(self):
        line = "<13>Feb 25 10:05:33 server01 sshd[25011]: Accepted publickey for user"
        parsed = parse_syslog_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['host_hostname'], "server01")
        self.assertEqual(parsed['process_name'], "sshd")
        self.assertEqual(parsed['process_pid'], "25011")
        self.assertEqual(parsed['message'], "Accepted publickey for user")
        self.assertEqual(parsed['event_action'], "success")

    def test_parse_invalid_line(self):
        line = "This is not a syslog line"
        parsed = parse_syslog_line(line)
        self.assertIsNone(parsed)

    def test_collect_linux_syslogs_simulated(self):
        # This tests the collection and processing through ECS mapper
        events = collect_linux_syslogs() # Uses internal simulated data
        self.assertTrue(len(events) > 0)
        for event in events:
            self.assertIn("@timestamp", event)
            self.assertIn("message", event)
            self.assertIn("event", event)
            self.assertEqual(event['event']['provider'], "linux_syslog")
            self.assertIn("host", event)
            # Check if original log is captured
            self.assertTrue(event['event']['original'].startswith("<"))

if __name__ == '__main__':
    unittest.main()
