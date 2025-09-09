# config.py
# Simple config values you can tweak

DEFAULT_INTERFACE = None   # None -> scapy chooses default; or set string like "eth0" or "Wi-Fi"
CAPTURE_DURATION = 30      # seconds default when using duration mode
PCAP_OUTPUT = "sample_capture.pcap"
PORTSCAN_WINDOW = 10       # seconds window to check ports per IP
PORTSCAN_THRESHOLD = 10    # distinct ports in window -> flagged as possible port scan
SYN_THRESHOLD = 100        # number of SYNs from same IP in WINDOW to flag SYN flood
SYN_WINDOW = 10
