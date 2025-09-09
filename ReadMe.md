# Network Packet Sniffer

## Project overview

A compact network packet sniffer and analyzer built with Python and Scapy.  
The tool captures live network traffic, provides simple protocol and host summaries, and implements basic detection heuristics for suspicious activity (port scans and SYN flood-like behavior). This project demonstrates practical skills in packet analysis, network security fundamentals, and Python scripting.

## Features

- Live packet capture (PCAP) and save-to-file.
- Protocol counts (TCP/UDP/IP), top talkers (by packet count).
- Lightweight detection heuristics:
  - Port-scan detection (many distinct destination ports from same source within short time window).
  - SYN flood detection (burst of SYN packets from single source).
- Offline PCAP analysis tool for post-capture reporting.

## Methodology

1. **Capture** — use Scapy to capture packets on a selected interface or for a fixed duration.
2. **Analyze** — collect protocol counts, top talkers, and maintain short-time windows for detection.
3. **Detect** — flag suspicious patterns (port scans, SYN bursts) and print alerts in real time.
4. **Report** — save capture as `.pcap` and use the offline analyzer to summarize results.

## Requirements & setup

- Python 3.8+
- Install dependencies:
  ```bash
  pip install -r requirements.txt
  ```
