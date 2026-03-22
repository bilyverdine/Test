#!/usr/bin/env python3
"""
TCP Dump Analyzer
Analyzes .pcap / .pcapng files: statistics, session reconstruction, anomaly detection.

Requirements:
    pip install scapy
"""

import sys
import argparse
import json
from collections import defaultdict, Counter
from datetime import datetime

try:
    from scapy.all import rdpcap, TCP, UDP, IP, ICMP, Raw
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except ImportError:
    print("Error: scapy is required. Run: pip install scapy")
    sys.exit(1)


# ── Helpers ────────────────────────────────────────────────────────────────────

def flow_key(pkt):
    """Canonical (src_ip, src_port, dst_ip, dst_port) key for a TCP/UDP packet."""
    ip = pkt[IP]
    proto = pkt[TCP] if TCP in pkt else pkt[UDP]
    a = (ip.src, proto.sport)
    b = (ip.dst, proto.dport)
    return (a, b) if a < b else (b, a)


def flag_str(tcp_pkt):
    flags = tcp_pkt.sprintf("%TCP.flags%")
    return flags


# ── 1. General Statistics ──────────────────────────────────────────────────────

def general_stats(packets):
    print("\n" + "═" * 60)
    print("  GENERAL STATISTICS")
    print("═" * 60)

    total = len(packets)
    ip_pkts = [p for p in packets if IP in p]
    tcp_pkts = [p for p in ip_pkts if TCP in p]
    udp_pkts = [p for p in ip_pkts if UDP in p]
    icmp_pkts = [p for p in ip_pkts if ICMP in p]
    other = total - len(tcp_pkts) - len(udp_pkts) - len(icmp_pkts)

    timestamps = [p.time for p in packets]
    start = datetime.fromtimestamp(float(min(timestamps)))
    end = datetime.fromtimestamp(float(max(timestamps)))
    duration = float(max(timestamps)) - float(min(timestamps))

    total_bytes = sum(len(p) for p in packets)

    print(f"  Total packets   : {total:,}")
    print(f"  Total bytes     : {total_bytes:,} ({total_bytes / 1024:.1f} KB)")
    print(f"  Capture start   : {start}")
    print(f"  Capture end     : {end}")
    print(f"  Duration        : {duration:.3f}s")
    if duration > 0:
        print(f"  Avg throughput  : {total_bytes * 8 / duration / 1000:.1f} kbps")

    print(f"\n  Protocol breakdown:")
    print(f"    TCP   : {len(tcp_pkts):,} pkts")
    print(f"    UDP   : {len(udp_pkts):,} pkts")
    print(f"    ICMP  : {len(icmp_pkts):,} pkts")
    print(f"    Other : {other:,} pkts")

    # Top talkers
    src_counter = Counter(p[IP].src for p in ip_pkts)
    dst_counter = Counter(p[IP].dst for p in ip_pkts)
    port_counter = Counter(p[TCP].dport for p in tcp_pkts)

    print(f"\n  Top 5 source IPs:")
    for ip, count in src_counter.most_common(5):
        print(f"    {ip:<20} {count:>6} pkts")

    print(f"\n  Top 5 destination IPs:")
    for ip, count in dst_counter.most_common(5):
        print(f"    {ip:<20} {count:>6} pkts")

    print(f"\n  Top 5 destination TCP ports:")
    for port, count in port_counter.most_common(5):
        print(f"    {port:<8} {count:>6} pkts")


# ── 2. Session Reconstruction ──────────────────────────────────────────────────

class TCPSession:
    def __init__(self):
        self.packets = []
        self.syn = False
        self.syn_ack = False
        self.fin = False
        self.rst = False
        self.payload_a_to_b = bytearray()
        self.payload_b_to_a = bytearray()

    def add(self, pkt, direction):
        self.packets.append(pkt)
        tcp = pkt[TCP]
        flags = flag_str(tcp)
        if "S" in flags and "A" not in flags:
            self.syn = True
        if "S" in flags and "A" in flags:
            self.syn_ack = True
        if "F" in flags:
            self.fin = True
        if "R" in flags:
            self.rst = True
        if Raw in pkt:
            if direction == "a_to_b":
                self.payload_a_to_b += bytes(pkt[Raw])
            else:
                self.payload_b_to_a += bytes(pkt[Raw])

    @property
    def complete(self):
        return self.syn and self.syn_ack and self.fin

    @property
    def total_bytes(self):
        return len(self.payload_a_to_b) + len(self.payload_b_to_a)


def reconstruct_sessions(packets):
    print("\n" + "═" * 60)
    print("  TCP SESSION RECONSTRUCTION")
    print("═" * 60)

    sessions = defaultdict(TCPSession)
    tcp_pkts = [p for p in packets if IP in p and TCP in p]

    for pkt in tcp_pkts:
        key = flow_key(pkt)
        ip = pkt[IP]
        tcp = pkt[TCP]
        canonical_a = key[0]
        direction = "a_to_b" if (ip.src, tcp.sport) == canonical_a else "b_to_a"
        sessions[key].add(pkt, direction)

    print(f"\n  Total TCP flows : {len(sessions)}\n")
    print(f"  {'Flow':<45} {'Pkts':>5} {'Bytes':>8} {'State'}")
    print(f"  {'-'*45} {'-'*5} {'-'*8} {'-'*12}")

    for key, sess in sorted(sessions.items(), key=lambda x: -x[1].total_bytes):
        (src_ip, src_port), (dst_ip, dst_port) = key
        flow_label = f"{src_ip}:{src_port} <-> {dst_ip}:{dst_port}"
        if sess.rst:
            state = "RST"
        elif sess.complete:
            state = "COMPLETE"
        elif sess.syn and sess.syn_ack:
            state = "ESTABLISHED"
        elif sess.syn:
            state = "SYN_ONLY"
        else:
            state = "PARTIAL"

        print(f"  {flow_label:<45} {len(sess.packets):>5} {sess.total_bytes:>8} {state}")

    # Optionally dump payloads
    return sessions


def dump_payloads(sessions, output_dir=None, max_bytes=512):
    print(f"\n  Sample payloads (first {max_bytes} bytes per direction):")
    for key, sess in sessions.items():
        if not sess.payload_a_to_b and not sess.payload_b_to_a:
            continue
        (src_ip, src_port), (dst_ip, dst_port) = key
        print(f"\n  ── {src_ip}:{src_port} <-> {dst_ip}:{dst_port} ──")
        for label, data in [("→", sess.payload_a_to_b), ("←", sess.payload_b_to_a)]:
            if data:
                try:
                    text = data[:max_bytes].decode("utf-8", errors="replace")
                except Exception:
                    text = repr(data[:max_bytes])
                print(f"  {label} {text[:200]}")


# ── 3. Anomaly Detection ───────────────────────────────────────────────────────

def detect_anomalies(packets, sessions):
    print("\n" + "═" * 60)
    print("  ANOMALY DETECTION")
    print("═" * 60)

    tcp_pkts = [p for p in packets if IP in p and TCP in p]
    anomalies = []

    # 3a. Retransmissions (duplicate seq numbers in same flow)
    seq_seen = defaultdict(set)
    retransmissions = 0
    for pkt in tcp_pkts:
        key = flow_key(pkt)
        seq = pkt[TCP].seq
        if seq in seq_seen[key] and Raw in pkt:
            retransmissions += 1
        seq_seen[key].add(seq)

    # 3b. RST connections
    rst_sessions = [(k, s) for k, s in sessions.items() if s.rst]

    # 3c. Half-open connections (SYN without SYN-ACK)
    half_open = [(k, s) for k, s in sessions.items()
                 if s.syn and not s.syn_ack and not s.rst]

    # 3d. Large data transfers (> 1 MB)
    large_flows = [(k, s) for k, s in sessions.items()
                   if s.total_bytes > 1_000_000]

    # 3e. Port scan detection (single IP hitting many ports)
    ip_ports = defaultdict(set)
    for pkt in tcp_pkts:
        ip_ports[pkt[IP].src].add(pkt[TCP].dport)
    scanners = {ip: ports for ip, ports in ip_ports.items() if len(ports) > 20}

    print(f"\n  Retransmissions        : {retransmissions}")
    print(f"  RST sessions           : {len(rst_sessions)}")
    print(f"  Half-open (SYN only)   : {len(half_open)}")
    print(f"  Large flows (>1MB)     : {len(large_flows)}")
    print(f"  Potential port scans   : {len(scanners)}")

    if rst_sessions:
        print(f"\n  RST sessions detail:")
        for key, _ in rst_sessions[:10]:
            (a, ap), (b, bp) = key
            print(f"    {a}:{ap} <-> {b}:{bp}")

    if half_open:
        print(f"\n  Half-open connections:")
        for key, _ in half_open[:10]:
            (a, ap), (b, bp) = key
            print(f"    {a}:{ap} → {b}:{bp}")

    if large_flows:
        print(f"\n  Large data flows:")
        for key, sess in sorted(large_flows, key=lambda x: -x[1].total_bytes):
            (a, ap), (b, bp) = key
            print(f"    {a}:{ap} <-> {b}:{bp}  {sess.total_bytes / 1024:.0f} KB")

    if scanners:
        print(f"\n  Potential port scanners:")
        for ip, ports in sorted(scanners.items(), key=lambda x: -len(x[1])):
            print(f"    {ip:<20} → {len(ports)} distinct ports")

    return {
        "retransmissions": retransmissions,
        "rst_sessions": len(rst_sessions),
        "half_open": len(half_open),
        "large_flows": len(large_flows),
        "port_scanners": list(scanners.keys()),
    }


# ── Main ───────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze a TCP dump (.pcap/.pcapng) file.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("pcap", help="Path to the .pcap or .pcapng file")
    parser.add_argument(
        "--payloads", action="store_true",
        help="Print sample payload content for each TCP session"
    )
    parser.add_argument(
        "--json", metavar="FILE",
        help="Export summary to a JSON file"
    )
    parser.add_argument(
        "--filter-ip", metavar="IP",
        help="Only analyze traffic involving this IP address"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print(f"\nLoading {args.pcap} ...")
    try:
        packets = rdpcap(args.pcap)
    except FileNotFoundError:
        print(f"Error: file not found: {args.pcap}")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading pcap: {e}")
        sys.exit(1)

    if args.filter_ip:
        packets = [p for p in packets
                   if IP in p and (p[IP].src == args.filter_ip or
                                   p[IP].dst == args.filter_ip)]
        print(f"Filtered to {len(packets)} packets involving {args.filter_ip}")

    if not packets:
        print("No packets to analyze.")
        sys.exit(0)

    general_stats(packets)
    sessions = reconstruct_sessions(packets)

    if args.payloads:
        dump_payloads(sessions)

    anomaly_summary = detect_anomalies(packets, sessions)

    if args.json:
        summary = {
            "file": args.pcap,
            "total_packets": len(packets),
            "total_sessions": len(sessions),
            "anomalies": anomaly_summary,
        }
        with open(args.json, "w") as f:
            json.dump(summary, f, indent=2)
        print(f"\n  Summary exported to {args.json}")

    print("\n" + "═" * 60 + "\n")


if __name__ == "__main__":
    main()
