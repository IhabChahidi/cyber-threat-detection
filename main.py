# main.py
import argparse
import os

from log_collector.windows_event_log import collect_windows_event_logs
from log_collector.linux_syslog import collect_linux_syslogs
from log_collector.ssh_log import collect_ssh_logs
from log_collector.process_activity import collect_process_activity
from output_handler.file_writer import write_events_to_json_lines

def main():
    parser = argparse.ArgumentParser(description="Log Collection and Processing Pipeline")
    parser.add_argument(
        "--output_file",
        default="output_data/collected_events.jsonl",
        help="Path to the output file for collected events (JSON Lines format)."
    )
    parser.add_argument(
        "--num_process_events",
        type=int,
        default=10, # Generate a few process events by default
        help="Number of simulated process activity events to generate."
    )
    # Add arguments for specific log files if we were reading from actual files
    # parser.add_argument("--evtx_file", help="Path to Windows EVTX file.")
    # parser.add_argument("--syslog_file", help="Path to Linux syslog file.")
    # parser.add_argument("--ssh_log_file", help="Path to SSH log file.")

    args = parser.parse_args()

    all_events = []

    print("Collecting simulated Windows Event Logs...")
    # In a real scenario, you might pass args.evtx_file if provided
    win_events = collect_windows_event_logs()
    all_events.extend(win_events)
    print(f"Collected {len(win_events)} Windows events.")

    print("\nCollecting simulated Linux Syslogs...")
    # Pass actual log lines list if reading from file
    syslog_events = collect_linux_syslogs()
    all_events.extend(syslog_events)
    print(f"Collected {len(syslog_events)} Linux syslog events.")

    print("\nCollecting simulated SSH Logs...")
    # Pass actual log lines list if reading from file
    ssh_events = collect_ssh_logs()
    all_events.extend(ssh_events)
    print(f"Collected {len(ssh_events)} SSH events.")

    print("\nCollecting simulated Process Activity...")
    proc_events = collect_process_activity(num_events=args.num_process_events)
    all_events.extend(proc_events)
    print(f"Collected {len(proc_events)} process activity events.")

    print(f"\nTotal events collected: {len(all_events)}")

    if all_events:
        print(f"\nWriting all events to {args.output_file}...")
        write_events_to_json_lines(all_events, args.output_file)
    else:
        print("\nNo events collected. Nothing to write.")

    print("\nPipeline finished.")

if __name__ == "__main__":
    # Create a dummy output_data directory if it doesn't exist, for the default output
    if not os.path.exists("output_data"):
        os.makedirs("output_data")
    main()
