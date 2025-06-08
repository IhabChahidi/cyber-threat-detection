# log_collector/windows_event_log.py
import Evtx.Evtx as evtx
import Evtx.Views as e_views
# from ecs_py import Base # No longer needed here
from log_parser.ecs_mapper import create_ecs_event # Import the central mapper
import datetime # For timestamp ensuring

# The local map_to_ecs function is removed.

def collect_windows_event_logs(evtx_file_path=None):
    """
    Collects and parses Windows Event Logs from an .evtx file or simulates data.
    Uses the central ecs_mapper to convert to ECS format.
    """
    simulated_events_data = [
        {
            "event_id": 4624,
            "message": "An account was successfully logged on.",
            "computer_name": "WORKSTATION01",
            "user_sid": "S-1-5-21-...",
            "timestamp": "2023-10-26T10:00:00Z"
        },
        {
            "event_id": 4625,
            "message": "An account failed to log on.",
            "computer_name": "SERVER01",
            "user_sid": "S-1-5-18",
            "timestamp": "2023-10-26T10:05:00Z"
        },
        {
            "event_id": 7045,
            "message": "A new service was installed in the system.",
            "computer_name": "DC01",
            "service_name": "MaliciousService", # Custom field for this event
            "service_file_name": "C:\Windows\Temp\evil.exe", # Custom field
            "timestamp": "2023-10-26T11:00:00Z"
        }
    ]

    processed_ecs_events = []

    if evtx_file_path:
        # This part is for future implementation if actual .evtx files are used.
        print(f"Simulating reading from EVTX file: {evtx_file_path}")
        # For now, if a path is given, just use the simulated events for testing purposes
        # In a real scenario, you would parse records from the EVTX file here.
        # Example:
        # try:
        #     with evtx.Evtx(evtx_file_path) as log:
        #         for record in log.records():
        #             xml_content = record.xml()
        #             # Parse xml_content to extract relevant fields into a dictionary 'event_data'
        #             # Ensure 'event_data["timestamp"]' is ISO 8601
        #             # ...
        #             # ecs_ready_dict = { ... } based on parsed XML
        #             # ecs_event = create_ecs_event(ecs_ready_dict, ...)
        #             # processed_ecs_events.append(ecs_event)
        # except Exception as e:
        #     print(f"Error reading EVTX file {evtx_file_path}: {e}")
        # For this simulation, we use the predefined list:
        for event_data in simulated_events_data:
            # Ensure timestamp is in ISO 8601 format
            # The simulated data already is, but real data might need conversion
            ts = event_data.get('timestamp', datetime.datetime.utcnow().isoformat() + "Z")

            ecs_ready_dict = {
                'message': event_data.get('message', 'N/A'),
                'timestamp': ts,
                'host_hostname': event_data.get('computer_name'),
                'user_id': event_data.get('user_sid'),
                'event_action': str(event_data.get('event_id')),
                'original_log': f"Windows Event ID {event_data.get('event_id')}: {event_data.get('message')}",
                # Add any other specific windows fields here, they will go into event.original.*
                'winlog_event_id': event_data.get('event_id'), # explicit field for event.original
                'winlog_computer_name': event_data.get('computer_name'), # explicit
            }
            # Add other non-standard fields from event_data to be captured in event.original
            for key, value in event_data.items():
                if key not in ['message', 'timestamp', 'computer_name', 'user_sid', 'event_id']:
                    ecs_ready_dict[key] = value

            ecs_event = create_ecs_event(ecs_ready_dict,
                                         event_category='windows',
                                         event_kind='event',
                                         event_provider='windows_event_log')
            processed_ecs_events.append(ecs_event)
        return processed_ecs_events
    else:
        # Simulate data if no file path is provided
        for event_data in simulated_events_data:
            ts = event_data.get('timestamp', datetime.datetime.utcnow().isoformat() + "Z")

            ecs_ready_dict = {
                'message': event_data.get('message', 'N/A'),
                'timestamp': ts,
                'host_hostname': event_data.get('computer_name'),
                'user_id': event_data.get('user_sid'),
                'event_action': str(event_data.get('event_id')),
                'original_log': f"Windows Event ID {event_data.get('event_id')}: {event_data.get('message')}",
                'winlog_event_id': event_data.get('event_id'),
                'winlog_computer_name': event_data.get('computer_name'),
            }
            for key, value in event_data.items():
                if key not in ['message', 'timestamp', 'computer_name', 'user_sid', 'event_id']:
                    ecs_ready_dict[key] = value

            ecs_event = create_ecs_event(ecs_ready_dict,
                                         event_category='windows',
                                         event_kind='event',
                                         event_provider='windows_event_log')
            processed_ecs_events.append(ecs_event)
        return processed_ecs_events

if __name__ == '__main__':
    # Example usage:
    # For actual file processing (currently simulated using the predefined list):
    # events_from_file = collect_windows_event_logs(evtx_file_path="path/to/your/security.evtx")
    # print("\n--- Events (from simulated file processing) ---")
    # for event in events_from_file:
    #     print(json.dumps(event, indent=2))

    # For purely simulated data (no file path argument):
    import json # Make sure json is imported for the __main__ block
    print("\n--- Events (from purely simulated data) ---")
    events_simulated = collect_windows_event_logs()
    for event in events_simulated:
        print(json.dumps(event, indent=2))
