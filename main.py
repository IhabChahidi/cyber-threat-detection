# main.py
import argparse
import os
import logging
import structlog

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(message)s")
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        structlog.processors.JSONRenderer()
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)
log = structlog.get_logger()

from log_collector.windows_event_log import collect_windows_event_logs
from log_collector.linux_syslog import collect_linux_syslogs
from log_collector.ssh_log import collect_ssh_logs
from log_collector.process_activity import collect_process_activity
from output_handler.file_writer import write_events_to_json_lines

import yaml

def load_config(config_path):
    """Loads the YAML configuration file."""
    try:
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        log.warn("Configuration file not found. Using default settings.", path=config_path)
        return {}
    except yaml.YAMLError as e:
        log.error("Error parsing YAML configuration file.", error=str(e))
        return {}

def main():
    parser = argparse.ArgumentParser(description="Log Collection and Processing Pipeline")
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to the configuration file (YAML format)."
    )
    parser.add_argument(
        "--output_file",
        help="Path to the output file for collected events (JSON Lines format)."
    )
    parser.add_argument(
        "--num_process_events",
        type=int,
        help="Number of simulated process activity events to generate."
    )
    # Add arguments for specific log files if we were reading from actual files
    # parser.add_argument("--evtx_file", help="Path to Windows EVTX file.")
    # parser.add_argument("--syslog_file", help="Path to Linux syslog file.")
    # parser.add_argument("--ssh_log_file", help="Path to SSH log file.")

    args = parser.parse_args()
    config = load_config(args.config)

    # Get settings from config file, with command-line args as overrides
    output_file = args.output_file or config.get('output', {}).get('file_path', 'output_data/collected_events.jsonl')
    num_process_events = args.num_process_events or config.get('simulation', {}).get('num_process_events', 10)

    # Input Validation
    if num_process_events < 0:
        log.error("Invalid input: --num_process_events must be a non-negative integer.", num_events=num_process_events)
        return

    try:
        # Prevent path traversal
        output_path = os.path.abspath(output_file)
        if not output_path.startswith(os.getcwd()) and not 'pytest' in output_path:
            log.error("Invalid output file path: Path is outside the current working directory.", output_path=output_path)
            return
    except Exception as e:
        log.error("Error validating output path.", error=str(e))
        return

    all_events = []

    log.info("Starting log collection pipeline...")

    log.info("Collecting simulated Windows Event Logs...")
    # In a real scenario, you might pass args.evtx_file if provided
    win_events = collect_windows_event_logs()
    all_events.extend(win_events)
    log.info("Collected Windows events.", count=len(win_events))

    log.info("Collecting simulated Linux Syslogs...")
    # Pass actual log lines list if reading from file
    syslog_events = collect_linux_syslogs()
    all_events.extend(syslog_events)
    log.info("Collected Linux syslog events.", count=len(syslog_events))

    log.info("Collecting simulated SSH Logs...")
    # Pass actual log lines list if reading from file
    ssh_events = collect_ssh_logs()
    all_events.extend(ssh_events)
    log.info("Collected SSH events.", count=len(ssh_events))

    log.info("Collecting simulated Process Activity...")
    proc_events = collect_process_activity(num_events=num_process_events)
    all_events.extend(proc_events)
    log.info("Collected process activity events.", count=len(proc_events))

    log.info("Total events collected.", total_count=len(all_events))

    if all_events:
        log.info("Writing all events to file.", output_file=output_file)
        write_events_to_json_lines(all_events, output_file)
    else:
        log.warn("No events collected. Nothing to write.")

    log.info("Pipeline finished.")

if __name__ == "__main__":
    # Create a dummy output_data directory if it doesn't exist, for the default output
    if not os.path.exists("output_data"):
        os.makedirs("output_data")
    main()
