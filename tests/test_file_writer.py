# tests/test_file_writer.py
import json
import os
import stat
from output_handler.file_writer import write_events_to_json_lines


def test_write_events_to_json_lines(tmp_path):
    """
    Tests that events are written correctly to a JSON Lines file
    with secure permissions.
    """
    events = [
        {"event": {"category": "process"}, "process": {"pid": 123}},
        {"event": {"category": "network"}, "source": {"ip": "1.2.3.4"}},
    ]
    output_file = tmp_path / "output.jsonl"

    write_events_to_json_lines(events, output_file)

    assert output_file.exists()

    # Check file permissions
    file_stat = os.stat(output_file)
    assert stat.S_IMODE(file_stat.st_mode) == 0o600

    # Check file content
    with open(output_file, 'r') as f:
        lines = f.readlines()
        assert len(lines) == 2
        assert json.loads(lines[0])["process"]["pid"] == 123
        assert json.loads(lines[1])["source"]["ip"] == "1.2.3.4"


def test_write_events_to_invalid_path():
    """
    Tests that the file writer handles an invalid path gracefully.
    """
    # This is a basic test. A more advanced test could mock the `open` call
    # to simulate an IOError.
    events = [{"event": {"category": "process"}}]
    # This path is invalid on most systems
    output_file = "/non_existent_dir/output.jsonl"

    # We expect this to fail, but not crash the program.
    # The function should log an error, which we could capture with
    # pytest's caplog fixture if we wanted to be more thorough.
    write_events_to_json_lines(events, output_file)
