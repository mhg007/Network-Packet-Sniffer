# analysis.py
"""
Simple offline analysis: load pcap and produce protocol counts, top talkers.
Usage:
    python analysis.py sample_capture.pcap
"""
import sys
from scapy.all import rdpcap, IP, TCP, UDP
from collections import Counter

def analyze_pcap(path):
    pkts = rdpcap(path)
    proto = Counter()
    ips = Counter()
    for p in pkts:
        if IP in p:
            proto['IP'] += 1
            ips[p[IP].src] += 1
            if p.haslayer(TCP):
                proto['TCP'] += 1
            elif p.haslayer(UDP):
                proto['UDP'] += 1
            else:
                proto['OTHER_IP'] += 1
        else:
            proto['NON_IP'] += 1
    print("Total packets:", len(pkts))
    print("Protocol counts:", proto.most_common())
    print("Top 10 talkers:", ips.most_common(10))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analysis.py <pcap_file>")
        sys.exit(1)
    analyze_pcap(sys.argv[1])
