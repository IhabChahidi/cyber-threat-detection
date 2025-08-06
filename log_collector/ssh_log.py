# log_collector/ssh_log.py
from log_parser.ecs_mapper import create_ecs_event
import datetime


def collect_ssh_logs():
    """
    Simulates the collection of SSH logs.
    In a real implementation, this function would read from a log file
    like /var/log/auth.log or /var/log/secure.
    Returns:
        list: A list of dictionaries, where each dictionary represents a
              parsed SSH log event.
    """
    simulated_log_lines = [
        "sshd[1234]: Accepted password for user from 192.168.1.100 port "
        "12345 ssh2",
        "sshd[1235]: Failed password for invalid user admin from 10.0.0.1 "
        "port 54321 ssh2",
    ]

    events = []
    for line in simulated_log_lines:
        data = {
            "message": line,
            "timestamp": datetime.datetime.now(
                datetime.timezone.utc).isoformat(),
            "event_action": "login_attempt",
            "user_name": "unknown",
            "source_ip": "unknown",
        }
        if "Accepted" in line:
            data["event_action"] = "login_success"
        elif "Failed" in line:
            data["event_action"] = "login_failure"

        ecs_event = create_ecs_event(
            data, event_category="authentication",
            event_provider="ssh_log")
        events.append(ecs_event)

    return events
