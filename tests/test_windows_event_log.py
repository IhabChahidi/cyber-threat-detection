# tests/test_windows_event_log.py
import unittest
from log_collector.windows_event_log import collect_windows_event_logs
# No specific parsing function to test here as it's simulated data structure
# and direct mapping to create_ecs_event.

class TestWindowsEventLog(unittest.TestCase):

    def test_collect_windows_event_logs_simulated(self):
        events = collect_windows_event_logs() # Uses internal simulated data
        self.assertTrue(len(events) > 0)

        # Check a sample event (e.g., the first one)
        first_event = events[0]
        self.assertIn("@timestamp", first_event)
        self.assertIn("message", first_event)
        self.assertEqual(first_event['message'], "An account was successfully logged on.")
        self.assertIn("event", first_event)
        self.assertEqual(first_event['event']['provider'], "windows_event_log")
        self.assertEqual(first_event['event']['category'], "windows")
        self.assertEqual(first_event['event']['action'], "4624") # Event ID as action

        self.assertIn("host", first_event)
        self.assertEqual(first_event['host']['hostname'], "WORKSTATION01")

        self.assertIn("user", first_event)
        self.assertEqual(first_event['user']['id'], "S-1-5-21-...")

        # Check that original fields are present
        self.assertIn("winlog_event_id", first_event['event']['original'])
        self.assertEqual(first_event['event']['original']['winlog_event_id'], 4624)

    def test_collect_windows_event_logs_with_simulated_file_path(self):
        # This test currently relies on the simulated data even if a path is given,
        # as per the current implementation of collect_windows_event_logs.
        events = collect_windows_event_logs(evtx_file_path="dummy/path.evtx")
        self.assertTrue(len(events) > 0)
        first_event = events[0]
        self.assertEqual(first_event['event']['provider'], "windows_event_log")
        # Further checks could be similar to the above method.

if __name__ == '__main__':
    unittest.main()
