"""
Handles the output of collected events to a file.
"""
# output_handler/file_writer.py
import json
import os
import structlog


log = structlog.get_logger()


def write_events_to_json_lines(events_list, output_file_path):
    """
    Writes a list of event dictionaries to a file in JSON Lines format.
    Each event is written as a JSON object on a new line.
    Args:
        events_list (list): A list of dictionaries, where each dictionary is
                            an ECS-formatted event.
        output_file_path (str): The path to the output file.
    """
    try:
        # Ensure the directory for the output file exists
        output_dir = os.path.dirname(output_file_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)
            log.info("Created output directory.", path=output_dir)

        with open(output_file_path, 'w') as f:
            for event in events_list:
                json.dump(event, f)
                f.write('\n')

        # Set secure file permissions (owner read/write only)
        os.chmod(output_file_path, 0o600)

        log.info(
            "Successfully wrote events to file.",
            count=len(events_list), path=output_file_path)
    except IOError as e:
        log.error(
            "Error writing to file.", path=output_file_path, error=str(e))
    except Exception as e:
        log.error(
            "An unexpected error occurred during file writing.", error=str(e))
