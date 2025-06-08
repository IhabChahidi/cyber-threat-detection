This component is responsible for collecting raw data from various sources (e.g., network taps, host logs).

## Data Sources and Types

This system aims to analyze various types of data to detect behavioral anomalies. Potential data sources include:

*   **Network Traffic Data:**
    *   Sources: Network Taps, NetFlow, sFlow, PCAP files.
    *   Relevant Datasets:
        *   CICIDS2017 / CSE-CIC-IDS2018: Contains a wide variety of modern network attacks.
        *   UNSW-NB15: Another good dataset for network intrusion detection.
        *   KDD Cup '99: A classic dataset, though somewhat dated.
    *   Data Format: Typically CSV or PCAP. Features often include flow duration, protocol type, packet counts, byte counts, flags, etc.

*   **Host-based Logs:**
    *   Sources: Operating system event logs (Windows Event Logs, Linux syslog, auth.log), application logs.
    *   Relevant Datasets:
        *   Publicly available Windows Security Logs (e.g., from specific scenarios or sandboxes).
        *   ADFA-LD (Adversarial Detection and Forensics Analysis - Linux Dataset).
    *   Data Format: EVTX, XML, plain text logs. Features can include login attempts, process creation, file access, system calls.

*   **Authentication Logs:**
    *   Sources: LDAP logs, Active Directory logs, SSH logs.
    *   Relevant Datasets: Often part of broader host-based log datasets or enterprise-specific. LANL (Los Alamos National Laboratory) has released some anonymized authentication data.
    *   Data Format: Text-based logs. Features include source IP, username, success/failure, timestamp.

## Data Simulation

If real data or suitable public datasets are unavailable for certain scenarios, data simulation might be necessary. This could involve:
*   Using network traffic generators (e.g., `tcpreplay`, `D-ITG`).
*   Scripting user behavior and system events.

This component will include scripts and tools to download, parse, or generate these datasets.

## Scripts

*   `data_loader.py`: A Python script to manage the downloading, loading, and initial parsing of datasets. This script will evolve to handle various data sources identified.
