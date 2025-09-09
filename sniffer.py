# sniffer.py
"""
Network Packet Sniffer (basic) with simple analysis:
- capture packets (pcap)
- live summary: protocol counts, top talkers
- simple detection: port scans (many ports from same IP), SYN flood-like behavior
Usage:
    sudo python sniffer.py --duration 30
    python sniffer.py --pcap out.pcap --count 100
Notes:
- Requires scapy and libpcap (Npcap on Windows).
- Run as root/Administrator for live sniffing.
"""

import argparse
import time
from collections import defaultdict, Counter, deque
from scapy.all import sniff, wrpcap, IP, TCP, UDP, Raw
from config import DEFAULT_INTERFACE, CAPTURE_DURATION, PCAP_OUTPUT, PORTSCAN_WINDOW, PORTSCAN_THRESHOLD, SYN_THRESHOLD, SYN_WINDOW
from utils import ensure_dir, timestamp

# state
protocol_counter = Counter()
ip_counter = Counter()
port_activity = defaultdict(lambda: deque())  # src_ip -> deque of (timestamp, dst_port)
syn_activity = defaultdict(lambda: deque())   # src_ip -> deque of timestamps
captured_packets = []

def analyze_packet(pkt):
    """Collect stats and do basic detection."""
    ts = time.time()
    captured_packets.append(pkt)

    # Protocol counts
    if IP in pkt:
        protocol_counter['IP'] += 1
        src = pkt[IP].src
        dst = pkt[IP].dst
        ip_counter[src] += 1
        # TCP
        if pkt.haslayer(TCP):
            protocol_counter['TCP'] += 1
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            flags = pkt[TCP].flags
            # Track port activity for port-scan detection
            ports_deque = port_activity[src]
            ports_deque.append((ts, dport))
            # prune old entries
            while ports_deque and ts - ports_deque[0][0] > PORTSCAN_WINDOW:
                ports_deque.popleft()
            # detect port-scan (distinct ports in window)
            distinct_ports = {p for _, p in ports_deque}
            if len(distinct_ports) >= PORTSCAN_THRESHOLD:
                print_alert(f"[PORT-SCAN] {src} contacted {len(distinct_ports)} distinct ports within {PORTSCAN_WINDOW}s")
            # SYN flood-like detection (count SYNs)
            if flags & 0x02:  # SYN flag
                syn_deque = syn_activity[src]
                syn_deque.append(ts)
                while syn_deque and ts - syn_deque[0] > SYN_WINDOW:
                    syn_deque.popleft()
                if len(syn_deque) >= SYN_THRESHOLD:
                    print_alert(f"[SYN-FLOOD] High SYN count from {src}: {len(syn_deque)} SYNs in last {SYN_WINDOW}s")
        elif pkt.haslayer(UDP):
            protocol_counter['UDP'] += 1
        else:
            protocol_counter['OTHER_IP'] += 1
    else:
        # Non-IP packets (ARP, etc.)
        protocol_counter['NON_IP'] += 1

def print_alert(msg):
    print(f"\n*** ALERT: {msg}\n")

def live_summary(interval=10):
    """Print a short summary every interval seconds."""
    try:
        while True:
            time.sleep(interval)
            print("="*60)
            print(f"Live Summary @ {timestamp()}")
            print("Top protocols:", protocol_counter.most_common(6))
            print("Top talkers (by packets):")
            for ip, c in ip_counter.most_common(5):
                print(f"  {ip}: {c}")
            print(f"Captured packets: {len(captured_packets)}")
            print("="*60)
    except KeyboardInterrupt:
        pass

def run_capture(interface=None, duration=None, count=None, pcap_out=None):
    """
    Capture using scapy sniff()
    - duration: capture for N seconds
    - count: capture N packets
    - pcap_out: path to write pcap (if provided)
    """
    print(f"Starting capture on interface={interface} duration={duration} count={count}")
    # sniff will call the callback for every packet
    sniff_kwargs = {
        "iface": interface,
        "prn": analyze_packet,
        "store": False  # we append to captured_packets inside analyze_packet
    }
    if duration:
        sniff_kwargs["timeout"] = duration
    if count:
        sniff_kwargs["count"] = count

    sniff(**sniff_kwargs)

    if pcap_out:
        ensure_dir(pcap_out)
        print(f"Writing {len(captured_packets)} packets to {pcap_out} ...")
        wrpcap(pcap_out, captured_packets)
    print("Capture finished.")

def main():
    parser = argparse.ArgumentParser(description="Network Packet Sniffer — basic detection")
    parser.add_argument("--interface", "-i", default=DEFAULT_INTERFACE, help="Interface to sniff (optional)")
    parser.add_argument("--duration", "-d", type=int, default=None, help="Capture duration in seconds")
    parser.add_argument("--count", "-c", type=int, default=None, help="Capture a number of packets then exit")
    parser.add_argument("--pcap", "-p", default=PCAP_OUTPUT, help="File to save captured packets (.pcap)")
    parser.add_argument("--live-summary", action="store_true", help="Print live summaries while running")
    args = parser.parse_args()

    try:
        if args.live_summary:
            # run capture in background thread and summary in main thread
            import threading
            cap_thread = threading.Thread(target=run_capture, kwargs={"interface": args.interface, "duration": args.duration, "count": args.count, "pcap_out": args.pcap})
            cap_thread.start()
            live_summary()
            cap_thread.join()
        else:
            run_capture(interface=args.interface, duration=args.duration, count=args.count, pcap_out=args.pcap)
    except PermissionError:
        print("Permission error: you need to run as root/Administrator to sniff raw packets.")
    except Exception as e:
        print("Error:", e)

if __name__ == "__main__":
    main()
