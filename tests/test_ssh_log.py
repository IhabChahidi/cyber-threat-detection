# tests/test_ssh_log.py
import unittest
import datetime
from log_collector.ssh_log import parse_ssh_log_line, collect_ssh_logs

class TestSshLog(unittest.TestCase):

    def test_parse_accepted_pubkey(self):
        line = "Oct 27 10:00:01 server01 sshd[1234]: Accepted publickey for john from 192.168.1.100 port 22000 ssh2"
        parsed = parse_ssh_log_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['host_hostname'], "server01")
        self.assertEqual(parsed['user_name'], "john")
        self.assertEqual(parsed['source_ip'], "192.168.1.100")
        self.assertEqual(parsed['event_action'], "accepted_pubkey")
        self.assertTrue(parsed['timestamp_ecs'].startswith(str(datetime.datetime.now().year)))
        self.assertEqual(parsed['original_log'], line)

    def test_parse_failed_password_invalid_user(self):
        line = "Oct 27 10:05:00 server02 sshd[2345]: Failed password for invalid user attacker from 10.0.0.5 port 54321 ssh2"
        parsed = parse_ssh_log_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['host_hostname'], "server02")
        self.assertEqual(parsed['user_name'], "attacker")
        self.assertEqual(parsed['source_ip'], "10.0.0.5")
        self.assertEqual(parsed['event_action'], "failed_password_invalid_user")

    def test_parse_pam_session_opened(self):
        line = "Oct 27 10:00:05 server01 sshd[1235]: pam_unix(sshd:session): session opened for user john by (uid=0)"
        parsed = parse_ssh_log_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed['host_hostname'], "server01")
        self.assertEqual(parsed['user_name'], "john")
        self.assertEqual(parsed['event_action'], "pam_session_opened")
        self.assertIsNone(parsed.get('source_ip')) # No IP in this specific log type

    def test_parse_invalid_line(self):
        line = "This is not an ssh log line"
        parsed = parse_ssh_log_line(line)
        self.assertIsNone(parsed)

    def test_collect_ssh_logs_simulated(self):
        events = collect_ssh_logs() # Uses internal simulated data
        self.assertTrue(len(events) > 0)
        for event in events:
            self.assertIn("@timestamp", event)
            self.assertIn("message", event)
            self.assertIn("event", event)
            self.assertEqual(event['event']['provider'], "ssh_log")
            self.assertIn("host", event)
            self.assertIsNotNone(event['event']['original'])

if __name__ == '__main__':
    unittest.main()
