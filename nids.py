import json
import time
import argparse
from datetime import datetime
from collections import defaultdict
from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP, Raw

with open("rules.json") as f:
    RULES = json.load(f)

THRESHOLDS = RULES["thresholds"]
SIGNATURES = [s.lower() for s in RULES["payload_signatures"]]
WHITELIST = set(RULES["whitelist"])

LOG_FILE = "nids_log.txt"

# per-IP tracking
port_tracker = defaultdict(lambda: {"ports": set(), "first_seen": 0})
syn_tracker = defaultdict(lambda: {"count": 0, "first_seen": 0})
icmp_tracker = defaultdict(lambda: {"count": 0, "first_seen": 0})
flow_tracker = defaultdict(lambda: {"count": 0, "first_seen": 0})

# summary counters
alert_counts = defaultdict(int)
offender_counts = defaultdict(int)
total_packets = 0


def log_alert(rule, src_ip, detail=""):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] [{rule}] {src_ip}"
    if detail:
        entry += f" — {detail}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")
    alert_counts[rule] += 1
    offender_counts[src_ip] += 1


def reset_tracker(tracker, ip):
    now = time.time()
    tracker[ip]["first_seen"] = now
    if "ports" in tracker[ip]:
        tracker[ip]["ports"] = set()
    else:
        tracker[ip]["count"] = 0


def check_port_scan(ip, dport):
    t = port_tracker[ip]
    now = time.time()
    window = THRESHOLDS["port_scan"]["window_seconds"]
    limit = THRESHOLDS["port_scan"]["unique_ports"]

    if now - t["first_seen"] > window:
        reset_tracker(port_tracker, ip)

    t["ports"].add(dport)

    if len(t["ports"]) >= limit:
        log_alert("PORT_SCAN", ip, f"{len(t['ports'])} ports in {window}s")
        reset_tracker(port_tracker, ip)


def check_syn_flood(ip, flags):
    if flags != 0x02:
        return
    t = syn_tracker[ip]
    now = time.time()
    window = THRESHOLDS["syn_flood"]["window_seconds"]
    limit = THRESHOLDS["syn_flood"]["packet_count"]

    if now - t["first_seen"] > window:
        reset_tracker(syn_tracker, ip)

    t["count"] += 1

    if t["count"] >= limit:
        log_alert("SYN_FLOOD", ip, f"{t['count']} SYN packets in {window}s")
        reset_tracker(syn_tracker, ip)


def check_icmp_flood(ip):
    t = icmp_tracker[ip]
    now = time.time()
    window = THRESHOLDS["icmp_flood"]["window_seconds"]
    limit = THRESHOLDS["icmp_flood"]["packet_count"]

    if now - t["first_seen"] > window:
        reset_tracker(icmp_tracker, ip)

    t["count"] += 1

    if t["count"] >= limit:
        log_alert("ICMP_FLOOD", ip, f"{t['count']} ICMP packets in {window}s")
        reset_tracker(icmp_tracker, ip)


def check_payload(ip, payload):
    payload_lower = payload.lower()
    for sig in SIGNATURES:
        if sig in payload_lower:
            log_alert("SUSPICIOUS_PAYLOAD", ip, f"signature matched: '{sig}'")
            break


def check_flow(ip):
    flow_key = ip
    t = flow_tracker[flow_key]
    now = time.time()
    window = THRESHOLDS["flow_anomaly"]["window_seconds"]
    limit = THRESHOLDS["flow_anomaly"]["packet_count"]

    if now - t["first_seen"] > window:
        reset_tracker(flow_tracker, flow_key)

    t["count"] += 1

    if t["count"] >= limit:
        log_alert("FLOW_ANOMALY", ip, f"{t['count']} packets in {window}s")
        reset_tracker(flow_tracker, flow_key)


def analyse_packet(packet):
    global total_packets
    total_packets += 1

    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src

    if src_ip in WHITELIST:
        return

    check_flow(src_ip)

    if packet.haslayer(TCP):
        dport = packet[TCP].dport
        flags = packet[TCP].flags
        check_port_scan(src_ip, dport)
        check_syn_flood(src_ip, flags)

    if packet.haslayer(ICMP):
        check_icmp_flood(src_ip)

    if packet.haslayer(Raw):
        try:
            payload = packet[Raw].load.decode("utf-8", errors="ignore")
            if payload.strip():
                check_payload(src_ip, payload)
        except Exception:
            pass


def print_summary():
    print("\n" + "=" * 50)
    print("SESSION SUMMARY")
    print("=" * 50)
    print(f"Total packets analysed : {total_packets}")
    print(f"Total alerts fired     : {sum(alert_counts.values())}")

    if alert_counts:
        print("\nAlerts by rule:")
        for rule, count in sorted(alert_counts.items(), key=lambda x: x[1], reverse=True):
            print(f"  {rule:<25} {count}")

    if offender_counts:
        print("\nTop offending IPs:")
        for ip, count in sorted(offender_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"  {ip:<20} {count} alerts")

    if alert_counts:
        print("\nImprovement suggestions:")
        if alert_counts.get("PORT_SCAN", 0) > 5:
            print("  — High port scan rate. Consider lowering window_seconds or adding known scanners to whitelist.")
        if alert_counts.get("SYN_FLOOD", 0) > 3:
            print("  — Frequent SYN floods detected. Review syn_flood threshold or check for misconfigured clients.")
        if alert_counts.get("SUSPICIOUS_PAYLOAD", 0) > 10:
            print("  — Many payload hits. Consider expanding signatures or investigating flagged IPs manually.")
        if alert_counts.get("FLOW_ANOMALY", 0) > 5:
            print("  — Flow anomalies suggest high-volume sources. Check if legitimate services need whitelisting.")
        if sum(alert_counts.values()) == 0:
            print("  — No alerts fired. If testing, try lowering thresholds in rules.json.")

    print("=" * 50 + "\n")

    with open(LOG_FILE, "a") as f:
        f.write("\n[SUMMARY]\n")
        f.write(f"Total packets: {total_packets}\n")
        f.write(f"Total alerts: {sum(alert_counts.values())}\n")
        for rule, count in alert_counts.items():
            f.write(f"  {rule}: {count}\n")


def main():
    parser = argparse.ArgumentParser(description="Mini NIDS — Network Intrusion Detection System")
    parser.add_argument("--interface", metavar="IFACE", help="Live capture on network interface (requires root)")
    parser.add_argument("--pcap", metavar="FILE", help="Analyse packets from a .pcap file")
    parser.add_argument("--count", metavar="N", type=int, default=0, help="Packet limit for live capture (0 = unlimited)")

    args = parser.parse_args()

    print("\n[*] Mini NIDS starting")
    print(f"[*] Whitelist: {', '.join(WHITELIST)}")
    print(f"[*] Signatures loaded: {len(SIGNATURES)}")
    print(f"[*] Alerts will be written to {LOG_FILE}\n")

    try:
        if args.pcap:
            print(f"[*] Reading: {args.pcap}\n")
            packets = rdpcap(args.pcap)
            for packet in packets:
                analyse_packet(packet)
        elif args.interface:
            print(f"[*] Live capture on: {args.interface}")
            print("[*] Ctrl+C to stop\n")
            sniff(iface=args.interface, prn=analyse_packet, count=args.count, store=False)
        else:
            parser.print_help()
            return
    except KeyboardInterrupt:
        print("\n[*] Capture stopped")
    except PermissionError:
        print("[!] Permission denied. Run with sudo for live capture.")
    finally:
        print_summary()


if __name__ == "__main__":
    main()
