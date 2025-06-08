# log_collector/ssh_log.py
import datetime
import re
from log_parser.ecs_mapper import create_ecs_event

# Example regex patterns for common SSH log messages
# These are simplified and would need to be more robust for diverse real-world SSH logs.
SSH_LOG_PATTERNS = {
    "accepted_pubkey": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"Accepted publickey for (?P<user_name>\S+) from (?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) port \d+ ssh2"
    ),
    "accepted_password": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"Accepted password for (?P<user_name>\S+) from (?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) port \d+ ssh2"
    ),
    "failed_password_invalid_user": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"Failed password for invalid user (?P<user_name>\S+) from (?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) port \d+ ssh2"
    ),
    "failed_password_valid_user": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"Failed password for (?P<user_name>\S+) from (?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) port \d+ ssh2"
    ),
    "disconnect": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"Disconnected from user (?P<user_name>\S+) (?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) port \d+"
    ),
    "pam_session_opened": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"pam_unix\(sshd:session\): session opened for user (?P<user_name>\S+) by \(uid=\d+\)"
    ),
     "pam_session_closed": re.compile(
        r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+sshd(?:\[\d+\])?:\s+"
        r"pam_unix\(sshd:session\): session closed for user (?P<user_name>\S+)"
    ),
}

def parse_ssh_log_line(line):
    """
    Parses a single SSH log line using a set of regex patterns.
    Returns a dictionary of parsed fields and the event_action, or None.
    """
    for event_action_type, pattern in SSH_LOG_PATTERNS.items():
        match = pattern.match(line)
        if match:
            data = match.groupdict()

            # Convert timestamp
            try:
                ts_str = data['timestamp'] + " " + str(datetime.datetime.now().year)
                dt_obj = datetime.datetime.strptime(ts_str, '%b %d %H:%M:%S %Y')
                data['timestamp_ecs'] = dt_obj.isoformat() + "Z"
            except ValueError:
                data['timestamp_ecs'] = datetime.datetime.utcnow().isoformat() + "Z" # Fallback

            ecs_ready_data = {
                'message': line, # Full line as message
                'timestamp': data.get('timestamp_ecs'),
                'host_hostname': data.get('host_hostname'),
                'user_name': data.get('user_name'),
                'source_ip': data.get('source_ip'),
                'event_action': event_action_type, # Use the key from SSH_LOG_PATTERNS
                'original_log': line
            }
            return ecs_ready_data
    return None

def collect_ssh_logs(log_lines=None):
    """
    Collects and parses SSH log lines (simulated).
    If log_lines is None, uses predefined simulated data.
    """
    simulated_log_lines = [
        "Oct 27 10:00:01 server01 sshd[1234]: Accepted publickey for john from 192.168.1.100 port 22000 ssh2",
        "Oct 27 10:00:05 server01 sshd[1235]: pam_unix(sshd:session): session opened for user john by (uid=0)",
        "Oct 27 10:05:00 server02 sshd[2345]: Failed password for invalid user attacker from 10.0.0.5 port 54321 ssh2",
        "Oct 27 10:05:15 server01 sshd[3456]: Accepted password for jane from 192.168.1.101 port 22001 ssh2",
        "Oct 27 10:05:20 server01 sshd[3457]: pam_unix(sshd:session): session opened for user jane by (uid=0)",
        "Oct 27 10:10:00 server01 sshd[1235]: Disconnected from user john 192.168.1.100 port 22000",
        "Oct 27 10:10:05 server01 sshd[1236]: pam_unix(sshd:session): session closed for user john",
        "Oct 27 10:15:00 server01 sshd[3457]: pam_unix(sshd:session): session closed for user jane"
    ]

    if log_lines is None:
        log_lines_to_process = simulated_log_lines
    else:
        log_lines_to_process = log_lines

    processed_events = []
    for line in log_lines_to_process:
        parsed_data = parse_ssh_log_line(line)
        if parsed_data:
            # SSH logs are typically related to authentication or session
            category = "authentication"
            if "session" in parsed_data.get('event_action',''):
                category = "session"

            ecs_event = create_ecs_event(parsed_data, event_category=category, event_provider='ssh_log')
            processed_events.append(ecs_event)

    return processed_events

if __name__ == '__main__':
    events = collect_ssh_logs()
    import json
    for event in events:
        print(json.dumps(event, indent=2))
