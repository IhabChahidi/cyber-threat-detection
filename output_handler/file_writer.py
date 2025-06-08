# output_handler/file_writer.py
import json
import os

def write_events_to_json_lines(events_list, output_file_path):
    """
    Writes a list of event dictionaries to a file in JSON Lines format.
    Each event is written as a JSON object on a new line.

    Args:
        events_list (list): A list of dictionaries, where each dictionary is an ECS-formatted event.
        output_file_path (str): The path to the output file.
    """
    try:
        # Ensure the directory for the output file exists
        output_dir = os.path.dirname(output_file_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)
            print(f"Created directory: {output_dir}")

        with open(output_file_path, 'w') as f:
            for event in events_list:
                json.dump(event, f)
                f.write('\n')
        print(f"Successfully wrote {len(events_list)} events to {output_file_path}")
    except IOError as e:
        print(f"Error writing to file {output_file_path}: {e}")
    except Exception as e:
        print(f"An unexpected error occurred during file writing: {e}")

if __name__ == '__main__':
    # Example Usage
    sample_events = [
        {
            "@timestamp": "2023-10-27T10:00:00Z",
            "event": {"category": "process", "action": "process_started", "provider": "simulator"},
            "process": {"pid": 123, "name": "test.exe"},
            "message": "Process test.exe started"
        },
        {
            "@timestamp": "2023-10-27T10:00:05Z",
            "event": {"category": "network", "action": "connection_attempt", "provider": "firewall_sim"},
            "source": {"ip": "192.168.1.10"},
            "destination": {"ip": "10.0.0.1"},
            "message": "Connection attempt from 192.168.1.10 to 10.0.0.1"
        }
    ]

    # Define an output path (e.g., in a 'data' subdirectory)
    # For testing, this will be created relative to where the script is run.
    # In a real application, this path might be configurable.
    test_output_dir = "output_data"
    test_output_file = os.path.join(test_output_dir, "simulated_events.jsonl")

    write_events_to_json_lines(sample_events, test_output_file)

    # Verify by reading the file (optional)
    try:
        with open(test_output_file, 'r') as f:
            print("\n--- Content of the output file ---")
            for line in f:
                print(line, end='')
    except FileNotFoundError:
        print(f"Test output file not found: {test_output_file}")
