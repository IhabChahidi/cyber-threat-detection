import json
import os
from collections import defaultdict

# General Note: The 'event.provider' field (e.g., 'windows_event_log', 'sysmon', 'ssh_log')
# can be crucial for more nuanced feature extraction. For instance, knowing the provider
# can help interpret event actions or fields more accurately, especially when different
# log sources have slightly different conventions or available data.
# This script uses 'N/A' for missing string fields and None for missing numerical/boolean/object fields
# where absence is meaningful or the type is not strictly string.

# Assume this is the path to the preprocessed data
# In a real scenario, this might come from a config file or command-line argument
PREPROCESSED_DATA_FILE = "output_data/simulated_events.jsonl"
# Create a dummy data file for development if it doesn't exist
# This part would not be in the final script, but is useful for standalone development/testing.
DUMMY_DATA_DIR = "output_data"
DUMMY_DATA_FILE = os.path.join(DUMMY_DATA_DIR, "simulated_events.jsonl")

def create_dummy_data_if_not_exists():
    if not os.path.exists(DUMMY_DATA_FILE):
        print(f"Warning: {DUMMY_DATA_FILE} not found. Creating a dummy file for development.")
        if not os.path.exists(DUMMY_DATA_DIR):
            os.makedirs(DUMMY_DATA_DIR)

        sample_events = [
            { # Login success (Windows - Remote)
                "@timestamp": "2023-10-28T10:00:00Z", "event": {"kind": "event", "category": "authentication", "action": "user_login", "provider": "windows_event_log", "outcome": "success"},
                "user": {"name": "alice", "id": "S-1-5-21-XYZ"}, "host": {"hostname": "desktop-alice"}, "source": {"ip": "192.168.1.101"},
                "message": "Successful login for user alice from 192.168.1.101"
            },
            { # Added: Login success (Windows - Local-like, no source.ip)
                "@timestamp": "2023-10-28T10:00:30Z", "event": {"kind": "event", "category": "authentication", "action": "user_login", "provider": "windows_event_log", "outcome": "success"},
                "user": {"name": "admin_local", "id": "S-1-5-21-ABC"}, "host": {"hostname": "server-important"},
                "message": "Successful login for user admin_local"
            },
            { # Added: Login success (Windows - Local via loopback)
                "@timestamp": "2023-10-28T10:00:35Z", "event": {"kind": "event", "category": "authentication", "action": "user_login", "provider": "windows_event_log", "outcome": "success"},
                "user": {"name": "svc_account", "id": "S-1-5-21-DEF"}, "host": {"hostname": "server-important"}, "source": {"ip": "127.0.0.1"},
                "message": "Successful login for user svc_account from 127.0.0.1"
            },
            { # SSH Login success
                "@timestamp": "2023-10-28T10:00:05Z", "event": {"kind": "event", "category": "authentication", "action": "login_success", "provider": "ssh_log", "outcome": "success"},
                "user": {"name": "bob"}, "host": {"hostname": "server-main"}, "source": {"ip": "10.0.0.5"},
                "message": "Accepted publickey for bob from 10.0.0.5 port 12345 ssh2"
            },
            { # Login failure
                "@timestamp": "2023-10-28T10:01:00Z", "event": {"kind": "event", "category": "authentication", "action": "user_login", "provider": "windows_event_log", "outcome": "failure"},
                "user": {"name": "mallory"}, "host": {"hostname": "desktop-alice"}, "source": {"ip": "192.168.1.102"},
                "message": "Failed login for user mallory"
            },
            { # Command execution (PowerShell)
                "@timestamp": "2023-10-28T10:02:00Z", "event": {"kind": "event", "category": "process", "action": "process_started", "provider": "sysmon"},
                "process": {"pid": 1234, "name": "powershell.exe", "command_line": "powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACcASABlAGwAbABvACc=", "parent": {"pid": 567}},
                "user": {"name": "alice"}, "host": {"hostname": "desktop-alice"},
                "message": "powershell.exe started"
            },
            { # Command execution (net use for lateral movement)
                "@timestamp": "2023-10-28T10:03:00Z", "event": {"kind": "event", "category": "process", "action": "process_started", "provider": "sysmon"},
                "process": {"pid": 1238, "name": "net.exe", "command_line": "net use \\\\fileserver\\share /user:domain\\bob password123", "parent": {"pid": 1234}},
                "user": {"name": "alice"}, "host": {"hostname": "desktop-alice"},
                "message": "net.exe started to map network drive"
            },
            { # Process relationship
                "@timestamp": "2023-10-28T10:02:05Z", "event": {"kind": "event", "category": "process", "action": "process_started", "provider": "sysmon"},
                "process": {"pid": 7890, "name": "whoami.exe", "command_line": "whoami.exe", "parent": {"pid": 1234}},
                "user": {"name": "alice"}, "host": {"hostname": "desktop-alice"},
                "message": "whoami.exe started"
            },
            { # File access (Conceptual - assuming fields)
                "@timestamp": "2023-10-28T10:05:00Z", "event": {"kind": "event", "category": "file", "action": "file_access", "provider": "file_monitor"},
                "file": {"path": "C:\\Users\\alice\\documents\\secret.docx", "name": "secret.docx"},
                "process": {"name": "explorer.exe", "pid": 1000}, "user": {"name": "alice"}, "host": {"hostname": "desktop-alice"},
                "message": "explorer.exe accessed secret.docx"
            },
            { # File creation (Conceptual - assuming fields)
                "@timestamp": "2023-10-28T10:06:00Z", "event": {"kind": "event", "category": "file", "action": "file_creation", "provider": "file_monitor"},
                "file": {"path": "C:\\windows\\temp\\evil.exe", "name": "evil.exe"},
                "process": {"name": "powershell.exe", "pid": 1234}, "user": {"name": "alice"}, "host": {"hostname": "desktop-alice"},
                "message": "powershell.exe created evil.exe"
            },
            { # Network connection (potential C2)
                "@timestamp": "2023-10-28T10:07:00Z", "event": {"kind": "event", "category": "network", "action": "network_flow", "provider": "firewall"},
                "source": {"ip": "192.168.1.101", "port": 54321},
                "destination": {"ip": "1.2.3.4", "port": 443},
                "host": {"hostname": "desktop-alice"}, "user": {"name": "alice"},
                "message": "Network connection from desktop-alice to 1.2.3.4:443"
            },
            { # Logout
                "@timestamp": "2023-10-28T11:00:00Z", "event": {"kind": "event", "category": "authentication", "action": "user_logout", "provider": "windows_event_log", "outcome": "success"},
                "user": {"name": "alice"}, "host": {"hostname": "desktop-alice"},
                "message": "User alice logged out"
            }
        ]
        with open(DUMMY_DATA_FILE, 'w') as f:
            for event in sample_events:
                json.dump(event, f)
                f.write('\n')
        print(f"Dummy data written to {DUMMY_DATA_FILE}")

def load_ecs_events(file_path):
    '''Loads ECS events from a JSON Lines file.'''
    events = []
    try:
        with open(file_path, 'r') as f:
            for line in f:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as e:
                    print(f"Warning: Skipping line due to JSON decode error: {e} - Line: {line.strip()}")
    except FileNotFoundError:
        print(f"Error: Data file not found at {file_path}")
    return events

def extract_login_logout_patterns(events):
    '''Extracts login/logout related activities.'''
    features = []
    # Sort events by timestamp to correctly identify session boundaries
    events.sort(key=lambda x: x.get('@timestamp', ''))
    # Expected event.action values (lowercased) include variations of:
    # 'user_login', 'login_success', 'login_failed', 'user_logon',
    # 'user_logout', 'logoff', 'user_session_start', 'user_session_end'
    # The provider (e.g. windows_event_log, ssh_log) often dictates the exact action string.

    for event in events:
        evt = event.get('event', {})
        provider = evt.get('provider', 'N/A')
        evt_category = evt.get('category')
        # Normalize action string, providing an empty string if 'action' is None
        evt_action = str(evt.get('action', '')).lower()
        evt_outcome = evt.get('outcome')

        if evt_category in ['authentication', 'session']:
            # Check for keywords related to login or logout
            is_login_attempt = 'login' in evt_action or 'logon' in evt_action
            is_logout = 'logout' in evt_action or 'logoff' in evt_action

            if is_login_attempt or is_logout:
                login_type = 'unknown'
                source_ip = event.get('source', {}).get('ip')

                if 'ssh' in provider.lower():
                    login_type = 'remote'
                elif provider == 'windows_event_log':
                    # For Windows, Logon Type from original event data (e.g., Event ID 4624) is the most reliable.
                    # Common Logon Types:
                    # 2: Interactive (local console)
                    # 3: Network (e.g., file share access)
                    # 4: Batch (scheduled task)
                    # 5: Service
                    # 7: Unlock
                    # 8: NetworkCleartext (IIS Basic Auth)
                    # 9: NewCredentials (RunAs)
                    # 10: RemoteInteractive (Remote Desktop, Remote Assistance)
                    # 11: CachedInteractive (login with cached domain creds)
                    # This is a simplified check based on source.ip.
                    # A comment below highlights the need for deeper inspection for accuracy.
                    if source_ip and source_ip not in ['127.0.0.1', '::1']:
                        login_type = 'remote_interactive_or_network' # Could be RDP or network logon like net use
                    else: # No source_ip or loopback
                        login_type = 'local_or_service_or_batch'
                        # Could be console login, service startup, scheduled task, etc.
                        # Without Logon Type from event.original, it's hard to distinguish.
                # Add more provider-specific logic here as needed

                feature = {
                    'timestamp': event.get('@timestamp'),
                    'user': event.get('user', {}).get('name', 'N/A'),
                    'host': event.get('host', {}).get('hostname', 'N/A'),
                    'source_ip': source_ip, # Might be None if not applicable
                    'action_type': 'login' if is_login_attempt else 'logout',
                    'login_type': login_type if is_login_attempt else None, # Only for logins
                    'outcome': evt_outcome if evt_outcome else 'N/A', # Outcome might not always be present
                    'provider': provider,
                    'original_message': event.get('message') # Original message can be None
                    # For Windows: To get accurate logon type (Interactive, Network, RDP, etc.),
                    # one would typically need to parse specific event data fields from
                    # event.original. bijvoorbeeld, for Event ID 4624, the 'LogonType' field.
                }
                features.append(feature)
    return features

def extract_command_executions(events):
    '''Extracts command execution details.'''
    # The `event.provider` (e.g., 'sysmon', 'auditd', 'powershell_logging') offers context
    # on the source and reliability/granularity of the command execution event.
    features = []
    for event in events:
        evt = event.get('event', {})
        # Check if the event is a process-related event and action indicates creation/start
        if evt.get('category') == 'process' and \
           str(evt.get('action', '')).startswith('process_'): # e.g. process_started, process_created

            proc = event.get('process', {})
            # Note: ECS `process.args` is an array. If not directly available but command_line is,
            # one might need to parse `proc.get('command_line')` to extract arguments,
            # though this can be complex due to quoting and escaping.

            feature = {
                'timestamp': event.get('@timestamp'),
                'user': event.get('user', {}).get('name', 'N/A'),
                'host': event.get('host', {}).get('hostname', 'N/A'),
                'process_name': proc.get('name'), # Could be None
                'command_line': proc.get('command_line'), # Could be None
                'pid': proc.get('pid'), # Could be None
                'parent_pid': event.get('process', {}).get('parent', {}).get('pid'), # Safely access parent PID
                'provider': evt.get('provider', 'N/A'), # Provides context (e.g. sysmon, auditd)
                'original_message': event.get('message') # Could be None
            }
            features.append(feature)
    return features

def extract_file_activities(events):
    '''Extracts file access and modification details.'''
    features = []
    # IMPORTANT: This function assumes that certain file-related fields (e.g., `file.path`, `file.name`)
    # are present in the incoming ECS-like events. Standard ECS mapping (as per ecs_mapper.py)
    # might not directly populate these exact fields under `file.*` from all log sources.
    # These fields might be:
    #   1. Pre-processed and added by an upstream tool.
    #   2. Available in `event.original.*` if the original log contained them.
    #   3. Specific to certain log providers that offer richer file event details (e.g. Sysmon FileCreate).
    # Always verify the actual field names in your data or adjust mapping accordingly.
    # The `event.provider` gives context to the source of this file event.
    for event in events:
        evt = event.get('event', {})
        if evt.get('category') == 'file':
            file_details = event.get('file', {})
            process_details = event.get('process', {}) # Process performing the action

            feature = {
                'timestamp': event.get('@timestamp'),
                'user': event.get('user', {}).get('name', 'N/A'),
                'host': event.get('host', {}).get('hostname', 'N/A'),
                'file_path': file_details.get('path'), # Assumed field, may be None
                'file_name': file_details.get('name'), # Assumed field, may be None
                'action': evt.get('action'), # e.g., file_creation, file_access, file_deletion
                'process_name': process_details.get('name'), # Name of process acting on file, may be None
                'provider': evt.get('provider', 'N/A'), # Context for event source (e.g. sysmon, custom_file_monitor)
                'original_message': event.get('message') # Could be None
            }
            features.append(feature)
    return features

def extract_process_relationships(events):
    '''Extracts parent-child process relationships.'''
    features = []
    # The `event.provider` (e.g., 'sysmon', 'auditd') is important for context, as different
    # providers might have varying levels of detail or reliability for process relationship data.
    for event in events:
        evt = event.get('event', {})
        proc = event.get('process', {}) # Main process details
        parent_proc = event.get('process', {}).get('parent', {}) # Parent process details

        if evt.get('category') == 'process' and \
           proc.get('pid') is not None and \
           parent_proc.get('pid') is not None: # Ensure both child and parent PIDs exist
            feature = {
                'timestamp': event.get('@timestamp'),
                'host': event.get('host', {}).get('hostname', 'N/A'),
                'child_pid': proc.get('pid'),
                'child_name': proc.get('name'), # Could be None
                'child_command_line': proc.get('command_line'), # Could be None
                'parent_pid': parent_proc.get('pid'),
                # 'parent_name': parent_proc.get('name'), # Could be added if available/needed
                # 'parent_command_line': parent_proc.get('command_line'), # Could be added
                'provider': evt.get('provider', 'N/A'), # Context for process event (e.g. sysmon)
                # Original message not typically included here as focus is on structured PIDs
            }
            features.append(feature)
    return features

def extract_lateral_movement_indicators(events):
    '''Extracts potential lateral movement indicators.'''
    events.sort(key=lambda x: x.get('@timestamp', ''))

    features = []
    remote_admin_tools_keywords = ['psexec', 'wmic', 'invoke-command', 'enter-pssession', 'schtasks /s', 'net use \\\\'] # Escaped backslashes for net use
    # Note: `event.provider` for a process creation event (e.g., 'sysmon', 'security_event_log',
    # 'powershell_detailed_logging', or a specific EDR tool's log) can influence confidence.
    # For example, a detection from a specialized security tool might be higher confidence
    # than a generic OS log entry for the same command.

    for event in events:
        evt = event.get('event', {})
        # Indicator 1: Remote admin tool usage
        # The `event.provider` of the process creation event can add context. For example,
        # if `event.provider` is 'Microsoft-Windows-PowerShell/Operational' (for PowerShell script block logging),
        # it might give more insight into `Invoke-Command` or `Enter-PSSession` usage.
        if evt.get('category') == 'process':
            proc = event.get('process', {})
            # Ensure command_line and process_name are strings before lowercasing
            command_line = str(proc.get('command_line', '') or '').lower()
            process_name = str(proc.get('name', '') or '').lower()

            matched_keyword = None
            for keyword in remote_admin_tools_keywords:
                if keyword in command_line or keyword in process_name:
                    # Special check for "net use \\" to avoid matching "net use C:"
                    if keyword == 'net use \\\\' and not command_line.startswith('net use \\\\'):
                        continue
                    matched_keyword = keyword
                    break

            if matched_keyword:
                features.append({
                    'timestamp': event.get('@timestamp'),
                    'indicator_type': 'remote_admin_tool_usage',
                    'user': event.get('user', {}).get('name', 'N/A'),
                    'host': event.get('host', {}).get('hostname', 'N/A'),
                    'process_name': proc.get('name'), # Original case
                    'command_line': proc.get('command_line'), # Original case
                    'matched_keyword': matched_keyword,
                    'provider': evt.get('provider', 'N/A'),
                    'original_message': event.get('message') # Could be None
                })

        # Indicator 2: External network connection
        # `event.provider` (e.g., 'firewall', 'zeek', 'suricata') can give context.
        destination_details = event.get('destination', {})
        if evt.get('category') == 'network' and destination_details.get('ip'):
            dest_ip = destination_details.get('ip')

            # Simplified check for private IP ranges. A more robust solution would use
            # Python's `ipaddress` module (e.g., `ipaddress.ip_address(dest_ip).is_private`).
            # This current check might misclassify some IPs or fail on non-IPv4.
            is_internal_dest = False
            if isinstance(dest_ip, str): # Ensure dest_ip is a string before using startswith
                is_internal_dest = (dest_ip.startswith('192.168.') or
                                    dest_ip.startswith('10.') or
                                    (dest_ip.startswith('172.') and 16 <= int(dest_ip.split('.')[1]) <= 31 if '.' in dest_ip else False)
                                   )

            if not is_internal_dest:
                 features.append({
                    'timestamp': event.get('@timestamp'),
                    'indicator_type': 'external_network_connection',
                    'user': event.get('user', {}).get('name', 'N/A'),
                    'host': event.get('host', {}).get('hostname', 'N/A'),
                    'source_ip': event.get('source', {}).get('ip'), # Could be None
                    'destination_ip': dest_ip,
                    'destination_port': destination_details.get('port'), # Could be None
                    'protocol': event.get('network', {}).get('protocol'), # Could be None
                    'provider': evt.get('provider', 'N/A'),
                    'original_message': event.get('message') # Could be None
                })

    # Indicator 3: Multiple logins by the same user (could be across different hosts or rapid)
    # Indicator 3: Multiple logins by the same user (could be across different hosts or rapid)
    # This type of indicator often requires stateful analysis or aggregation across multiple events,
    # typically done by post-processing the output of `extract_login_logout_patterns`.
    # For instance, one could group login features by user, sort by time, and then look for
    # logins from different IPs/hosts in rapid succession.
    # The `event.provider` (e.g. 'ssh_log' vs 'windows_event_log') could also be a factor in
    # how such patterns are interpreted (e.g. concurrent SSH sessions might be normal).

    return features


def main():
    # Define output file path
    OUTPUT_FEATURES_DIR = "output_features"
    OUTPUT_FEATURES_FILE = os.path.join(OUTPUT_FEATURES_DIR, "extracted_behavioral_features.json")

    create_dummy_data_if_not_exists()
    all_events = load_ecs_events(PREPROCESSED_DATA_FILE)
    if not all_events:
        print("No events loaded. Exiting.")
        return

    print(f"Loaded {len(all_events)} events for feature extraction.\n")

    # --- Extract all defined behavioral features ---
    login_features = extract_login_logout_patterns(all_events)
    command_features = extract_command_executions(all_events)
    file_features = extract_file_activities(all_events)
    process_relationship_features = extract_process_relationships(all_events)
    lateral_movement_features = extract_lateral_movement_indicators(all_events)

    # --- Consolidate all extracted features into a single dictionary ---
    all_extracted_features = {
        "login_logout_patterns": login_features,
        "command_executions": command_features,
        "file_activities": file_features,
        "process_relationships": process_relationship_features,
        "lateral_movement_indicators": lateral_movement_features
    }

    # --- Optional: Print individual feature sets for verbose logging during development ---
    print(f"--- Login/Logout Patterns ({len(login_features)}) ---")
    # for feature in login_features:
    #     print(json.dumps(feature, indent=2))
    # print("\n")

    print(f"--- Command Executions ({len(command_features)}) ---")
    # for feature in command_features:
    #     print(json.dumps(feature, indent=2))
    # print("\n")

    print(f"--- File Activities ({len(file_features)}) ---")
    # for feature in file_features:
    #     print(json.dumps(feature, indent=2))
    # print("\n")

    print(f"--- Process Relationships ({len(process_relationship_features)}) ---")
    # for feature in process_relationship_features:
    #     print(json.dumps(feature, indent=2))
    # print("\n")

    print(f"--- Lateral Movement Indicators ({len(lateral_movement_features)}) ---")
    # for feature in lateral_movement_features:
    #     print(json.dumps(feature, indent=2))
    # print("\n")

    # Ensure output directory exists
    try:
        if not os.path.exists(OUTPUT_FEATURES_DIR):
            os.makedirs(OUTPUT_FEATURES_DIR)
            print(f"Created output directory: {OUTPUT_FEATURES_DIR}")
    except OSError as e:
        print(f"Error creating directory {OUTPUT_FEATURES_DIR}: {e}")
        # Decide if you want to exit or try to continue without writing file
        # For now, we'll print error and continue to print to console

    # Write the consolidated features to a JSON file
    try:
        with open(OUTPUT_FEATURES_FILE, 'w') as f_out:
            json.dump(all_extracted_features, f_out, indent=2)
        print(f"\nSuccessfully wrote extracted features to: {OUTPUT_FEATURES_FILE}")
    except IOError as e:
        print(f"\nError writing features to file {OUTPUT_FEATURES_FILE}: {e}")
    except Exception as e: # Catch any other unexpected errors during file write
        print(f"\nAn unexpected error occurred while writing features to file {OUTPUT_FEATURES_FILE}: {e}")

    # Keep the console print for verbosity if desired
    # (The heading is slightly changed to reflect it's also in a file)
    print("\n--- Consolidated Extracted Features (also written to file) ---")
    print(json.dumps(all_extracted_features, indent=2))


if __name__ == "__main__":
    main()
