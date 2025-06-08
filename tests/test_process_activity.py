# tests/test_process_activity.py
import unittest
from log_collector.process_activity import generate_simulated_process_event, collect_process_activity

class TestProcessActivity(unittest.TestCase):

    def test_generate_simulated_process_event(self):
        # Test the raw data generation before ECS mapping
        simulated_data = generate_simulated_process_event()
        self.assertIn("message", simulated_data)
        self.assertIn("timestamp", simulated_data) # This is pre-ECS mapping timestamp
        self.assertIn("host_hostname", simulated_data)
        self.assertIn("user_name", simulated_data)
        self.assertIn("process_pid", simulated_data)
        self.assertIn("process_name", simulated_data)
        self.assertIn("process_command_line", simulated_data)
        self.assertIn("event_action", simulated_data)
        self.assertIn("original_log", simulated_data)

    def test_collect_process_activity_simulated(self):
        events = collect_process_activity(num_events=3)
        self.assertEqual(len(events), 3)
        for event in events:
            self.assertIn("@timestamp", event)
            self.assertIn("message", event)
            self.assertIn("event", event)
            self.assertEqual(event['event']['provider'], "process_activity_simulator")
            self.assertEqual(event['event']['category'], "process")
            self.assertIn("host", event)
            self.assertIn("process", event)
            self.assertIn("pid", event['process'])
            self.assertIn("name", event['process'])
            self.assertIn("command_line", event['process'])
            self.assertIsNotNone(event['event']['original'])

if __name__ == '__main__':
    unittest.main()
