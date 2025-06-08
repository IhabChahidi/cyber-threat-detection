# tests/test_file_writer.py
import unittest
import os
import json
from output_handler.file_writer import write_events_to_json_lines

class TestFileWriter(unittest.TestCase):

    def setUp(self):
        self.test_output_dir = "test_output_data_dir" # Unique name for test
        self.test_output_file = os.path.join(self.test_output_dir, "test_events.jsonl")
        # Clean up before each test if the directory or file exists
        if os.path.exists(self.test_output_file):
            os.remove(self.test_output_file)
        if os.path.exists(self.test_output_dir) and not os.listdir(self.test_output_dir): # only remove if empty
            os.rmdir(self.test_output_dir)


    def tearDown(self):
        # Clean up after tests
        if os.path.exists(self.test_output_file):
            os.remove(self.test_output_file)
        if os.path.exists(self.test_output_dir) and not os.listdir(self.test_output_dir):
             os.rmdir(self.test_output_dir)
        elif os.path.exists(self.test_output_dir) and os.listdir(self.test_output_dir): # if other files are there
            print(f"Warning: Test directory {self.test_output_dir} not empty after test.")


    def test_write_events_to_json_lines_creates_file_and_dir(self):
        sample_events = [
            {"@timestamp": "2023-01-01T00:00:00Z", "message": "Event 1"},
            {"@timestamp": "2023-01-01T00:00:01Z", "message": "Event 2"}
        ]

        self.assertFalse(os.path.exists(self.test_output_dir)) # Check dir doesn't exist initially
        write_events_to_json_lines(sample_events, self.test_output_file)

        self.assertTrue(os.path.exists(self.test_output_file))

        with open(self.test_output_file, 'r') as f:
            lines = f.readlines()

        self.assertEqual(len(lines), 2)
        event1_loaded = json.loads(lines[0])
        event2_loaded = json.loads(lines[1])

        self.assertEqual(event1_loaded['message'], "Event 1")
        self.assertEqual(event2_loaded['message'], "Event 2")

    def test_write_empty_list_creates_empty_file(self):
        write_events_to_json_lines([], self.test_output_file)
        self.assertTrue(os.path.exists(self.test_output_file))
        with open(self.test_output_file, 'r') as f:
            content = f.read()
        self.assertEqual(content, "")

    def test_directory_already_exists(self):
        os.makedirs(self.test_output_dir, exist_ok=True) # Create dir before call
        sample_events = [{"message": "Event 1"}]
        write_events_to_json_lines(sample_events, self.test_output_file)
        self.assertTrue(os.path.exists(self.test_output_file))


if __name__ == '__main__':
    unittest.main()
