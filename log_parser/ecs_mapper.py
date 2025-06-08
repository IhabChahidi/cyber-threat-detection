# log_parser/ecs_mapper.py
from ecs_py import Base
import datetime

def create_ecs_event(data_dict, event_category, event_kind="event", event_provider=None): # Added event_provider
    """
    Creates an ECS event from a dictionary, mapping common fields
    and placing unmapped fields under event.original.
    """
    ecs_event = Base()

    # Core ECS Fields: @timestamp, message, labels, tags
    # @timestamp - expecting 'timestamp' in ISO 8601 format in data_dict
    # If not provided, defaults to now.
    ecs_event.timestamp = data_dict.get('timestamp', datetime.datetime.utcnow().isoformat() + "Z")
    ecs_event.message = data_dict.get('message', 'N/A')

    # Event Categorization Fields (https://www.elastic.co/guide/en/ecs/current/ecs-event.html)
    ecs_event.add('event.kind', event_kind)
    ecs_event.add('event.category', event_category) # e.g., authentication, process, network
    ecs_event.add('event.action', data_dict.get('event_action', 'unknown')) # e.g., login_success, process_started
    if event_provider:
        ecs_event.add('event.provider', event_provider) # e.g., 'windows_event_log', 'linux_syslog'

    # Original event log, if provided
    if 'original_log' in data_dict:
        ecs_event.add('event.original', data_dict.get('original_log'))

    # Host Information (https://www.elastic.co/guide/en/ecs/current/ecs-host.html)
    if 'host_hostname' in data_dict:
        ecs_event.add('host.hostname', data_dict.get('host_hostname'))
    # Potentially add: host.ip, host.os.type, etc. if available

    # User Information (https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
    if 'user_id' in data_dict:
        ecs_event.add('user.id', data_dict.get('user_id'))
    if 'user_name' in data_dict:
        ecs_event.add('user.name', data_dict.get('user_name'))
    # Potentially add: user.domain, user.full_name, etc.

    # Source and Destination IPs (https://www.elastic.co/guide/en/ecs/current/ecs-source.html, https://www.elastic.co/guide/en/ecs/current/ecs-destination.html)
    if 'source_ip' in data_dict:
        ecs_event.add('source.ip', data_dict.get('source_ip'))
    if 'source_port' in data_dict: # Added source_port
        try: # Ensure port is an integer
            ecs_event.add('source.port', int(data_dict.get('source_port')))
        except (ValueError, TypeError):
            ecs_event.add('source.port', data_dict.get('source_port')) # Store as is if conversion fails

    if 'destination_ip' in data_dict:
        ecs_event.add('destination.ip', data_dict.get('destination_ip'))
    if 'destination_port' in data_dict: # Added destination_port
        try: # Ensure port is an integer
            ecs_event.add('destination.port', int(data_dict.get('destination_port')))
        except (ValueError, TypeError):
            ecs_event.add('destination.port', data_dict.get('destination_port')) # Store as is if conversion fails


    # Process Information (https://www.elastic.co/guide/en/ecs/current/ecs-process.html)
    if 'process_pid' in data_dict:
        try: # Ensure PID is an integer
            ecs_event.add('process.pid', int(data_dict.get('process_pid')))
        except (ValueError, TypeError):
            ecs_event.add('process.pid', data_dict.get('process_pid'))
    if 'process_name' in data_dict:
        ecs_event.add('process.name', data_dict.get('process_name'))
    if 'process_command_line' in data_dict:
        ecs_event.add('process.command_line', data_dict.get('process_command_line'))
    if 'process_parent_pid' in data_dict:
        try: # Ensure PPID is an integer
            ecs_event.add('process.parent.pid', int(data_dict.get('process_parent_pid')))
        except (ValueError, TypeError):
            ecs_event.add('process.parent.pid', data_dict.get('process_parent_pid'))

    # Add other custom fields from data_dict under a specific namespace (e.g., data_dict_original)
    # to avoid conflicts and clearly separate them from ECS standard fields.
    # The previous loop added them to `event.original.<key>`, which is fine too.
    # Let's refine to put non-ECS mapped raw values into a sub-dictionary if they are not already standard ECS.

    # Iterate through all items in data_dict
    for key, value in data_dict.items():
        # Check if the key corresponds to an already mapped ECS field (simplistic check)
        # A more robust check would involve inspecting the ecs_event object's actual fields
        is_mapped = key in ['timestamp', 'message', 'event_action', 'host_hostname',
                           'user_id', 'user_name', 'source_ip', 'source_port',
                           'destination_ip', 'destination_port', 'process_pid',
                           'process_name', 'process_command_line', 'process_parent_pid',
                           'original_log']

        if not is_mapped and value is not None:
            # If not directly mapped, add it to the custom namespace
            # Ensure no clashes with top-level ECS fields by this mechanism.
            # The previous version used event.original.key, which is also a valid approach.
            # This alternative is to group them.
            # For simplicity and consistency with previous behavior, let's stick to event.original.key
            # if the key is simple (no dots).
            if '.' not in key:
                 ecs_event.add(f"event.original.{key}", value)


    return ecs_event.to_dict()

if __name__ == '__main__':
    sample_data_process = {
        "message": "Process evil.exe started",
        "event_action": "process_started",
        "host_hostname": "victim-pc",
        "user_name": "jdoe",
        "process_pid": 1234,
        "process_name": "evil.exe",
        "process_command_line": "evil.exe --infect",
        "process_parent_pid": 567,
        "timestamp": "2023-10-27T14:00:00Z",
        "original_log": "Oct 27 14:00:00 victim-pc procevent: ID 1, evil.exe, pid 1234, ppid 567, user jdoe, cmd evil.exe --infect",
        "custom_field_1": "some_value",
        "weird.field.name": "another_value" # This won't be added by the current loop to event.original
    }
    ecs_representation = create_ecs_event(sample_data_process,
                                          event_category="process",
                                          event_provider="simulated_process_monitor")
    import json
    print("--- Process Event ---")
    print(json.dumps(ecs_representation, indent=2))

    sample_data_network = {
        "message": "Connection to malicious IP",
        "event_action": "network_flow",
        "host_hostname": "compromised_server",
        "source_ip": "192.168.1.100",
        "source_port": "54321",
        "destination_ip": "1.2.3.4", # "Malicious" IP
        "destination_port": "80",
        "timestamp": "2023-10-27T14:05:00Z",
        "original_log": "Oct 27 14:05:00 compromised_server firewall: Denied TCP 192.168.1.100:54321 -> 1.2.3.4:80",
        "bytes_out": 1204,
        "bytes_in": 300
    }
    ecs_representation_net = create_ecs_event(sample_data_network,
                                              event_category="network",
                                              event_kind="event", # could be 'alert' if it was a detection
                                              event_provider="simulated_firewall")
    print("\n--- Network Event ---")
    print(json.dumps(ecs_representation_net, indent=2))
