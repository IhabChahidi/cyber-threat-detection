# flake8: noqa
# log_collector/linux_syslog.py
import datetime
import re
from log_parser.ecs_mapper import create_ecs_event  # Updated import


# Example of a simple regex for a common syslog format (RFC 3164-like)
# <PRI>MMM DD HH:MM:SS HOSTNAME TAG[PID]: MESSAGE
# Note: This is a simplified regex and might need to be more robust for
# real-world logs
SYSLOG_RFC3164_PATTERN = re.compile(
    r"<\d+>(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host_hostname>[a-zA-Z0-9.-]+)\s+"
    r"(?P<process_name>[a-zA-Z0-9._-]+)(?:\[(?P<process_pid>\d+)\])?:\s+"
    r"(?P<message>.+)"
)


def parse_syslog_line(line):
    """
    Parses a single syslog line (simulated to be RFC3164-like).
    Returns a dictionary of parsed fields or None if parsing fails.
    """
    match = SYSLOG_RFC3164_PATTERN.match(line)
    if match:
        data = match.groupdict()

        # Convert timestamp: Syslog year is missing, assume current year.
        # This is a common simplification; real systems might need more
        # context.
        try:
            ts_str = data['timestamp'] + " " + str(
                datetime.datetime.now().year)
            dt_obj = datetime.datetime.strptime(ts_str, '%b %d %H:%M:%S %Y')
            timestamp_ecs = dt_obj.isoformat() + "Z"  # ECS format
        except ValueError:
            timestamp_ecs = datetime.datetime.now(
                datetime.timezone.utc).isoformat()  # Fallback

        # Fields for ECS mapping
        ecs_ready_data = {
            'message': data.get('message'),
            'timestamp': timestamp_ecs,
            'host_hostname': data.get('host_hostname'),
            'process_name': data.get('process_name'),
            'process_pid': data.get('process_pid'),
            'original_log': line  # Keep the original log line
        }
        # Determine event_action (example, could be more sophisticated)
        message_lower = data.get('message', '').lower()
        if "failed" in message_lower:
            ecs_ready_data['event_action'] = "failure"
        elif "accepted" in message_lower or "opened" in message_lower:
            ecs_ready_data['event_action'] = "success"
        else:
            ecs_ready_data['event_action'] = "info"

        return ecs_ready_data
    return None


def collect_linux_syslogs(log_lines=None):
    """
    Collects and parses Linux syslog lines (simulated).
    If log_lines is None, uses predefined simulated data.
    """
    ufw_log = (
        "<13>Apr 01 12:00:00 host-db-01 kernel: [UFW BLOCK] IN=eth0 OUT= "
        "MAC=... SRC=1.2.3.4 DST=5.6.7.8 LEN=40 TOS=0x00 "
        "PREC=0x00 TTL=117 ID=... PROTO=TCP SPT=12345 "
        "DPT=80 WINDOW=0 RES=0x00 "
        "SYN URGP=0"
    )
    simulated_log_lines = [
        (
            "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on "
            "/dev/pts/8"
        ),
        (
            "<13>Feb 25 10:05:33 server01 sshd[25011]: Accepted publickey for "
            "user from 192.168.1.10 port 22 ssh2: RSA SHA256:..."
        ),
        "<166>Mar 15 09:30:00 appserver01 CRON[12345]: (user) CMD (command)",
        ufw_log,
    ]

    if log_lines is None:
        log_lines_to_process = simulated_log_lines
    else:
        log_lines_to_process = log_lines

    processed_events = []
    for line in log_lines_to_process:
        parsed_data = parse_syslog_line(line)
        if parsed_data:
            # Map to ECS using the central mapper
            # 'event_category' for syslog could be 'process', 'network',
            # 'authentication' depending on content For simplicity, we'll use a
            # generic one or try to infer
            category = "process"  # Default
            if "sshd" in parsed_data.get('process_name', ''):
                category = "authentication"
            elif "UFW BLOCK" in parsed_data.get('message', ''):
                category = "network"

            ecs_event = create_ecs_event(
                parsed_data, event_category=category,
                event_provider='linux_syslog')
            processed_events.append(ecs_event)

    return processed_events
