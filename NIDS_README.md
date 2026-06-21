# Mini NIDS — Network Intrusion Detection System

A lightweight Python-based Network Intrusion Detection System that detects common network attacks in real time or from pcap files. Built as a practical alternative to understanding how enterprise IDS systems like Snort and Suricata work under the hood.

## Detection Capabilities

- **Port Scan Detection** — flags IPs hitting unusual numbers of unique ports within a time window
- **SYN Flood Detection** — identifies TCP SYN packet bursts from a single source
- **ICMP Flood Detection** — detects ICMP request floods by volume per source
- **Suspicious Payload Detection** — scans packet payloads against known attack signatures including SQL injection, path traversal, and command injection strings
- **Flow Anomaly Detection** — flags abnormal packet volume from individual sources
- **Session Summary** — generates per-session report with alert breakdown, top offending IPs, and improvement suggestions

## Installation

```bash
git clone https://github.com/jay-sharma-sec/mini-nids
cd mini-nids
pip install scapy --break-system-packages
```

libpcap is required for live capture:

```bash
sudo apt install libpcap-dev
```

## Usage

**Analyse a pcap file**
```bash
python3 nids.py --pcap capture.pcap
```

**Live capture on a network interface**
```bash
sudo python3 nids.py --interface eth0
```

**Live capture with packet limit**
```bash
sudo python3 nids.py --interface eth0 --count 1000
```

## Configuration

All detection thresholds, payload signatures, and whitelisted IPs are configured in `rules.json` — no code changes needed.

```json
{
    "thresholds": {
        "port_scan": {
            "unique_ports": 15,
            "window_seconds": 10
        },
        "syn_flood": {
            "packet_count": 100,
            "window_seconds": 5
        }
    },
    "payload_signatures": [
        "SELECT", "UNION", "../", "/etc/passwd"
    ],
    "whitelist": [
        "127.0.0.1",
        "192.168.1.1"
    ]
}
```

Whitelisted IPs bypass all detection rules — useful for known monitoring tools or trusted internal hosts.

## Output

```
[*] Mini NIDS starting
[*] Whitelist: 192.168.1.1, 127.0.0.1
[*] Signatures loaded: 13
[*] Alerts will be written to nids_log.txt

[2026-05-30 15:51:04] [PORT_SCAN] 10.0.0.1 — 15 ports in 10s
[2026-05-30 15:51:04] [SYN_FLOOD] 10.0.0.2 — 100 SYN packets in 5s
[2026-05-30 15:51:04] [ICMP_FLOOD] 10.0.0.3 — 50 ICMP packets in 5s
[2026-05-30 15:51:04] [SUSPICIOUS_PAYLOAD] 10.0.0.4 — signature matched: 'select'

==================================================
SESSION SUMMARY
==================================================
Total packets analysed : 240
Total alerts fired     : 4

Alerts by rule:
  PORT_SCAN                 1
  SYN_FLOOD                 1
  ICMP_FLOOD                1
  SUSPICIOUS_PAYLOAD        1

Top offending IPs:
  10.0.0.1             1 alerts
  10.0.0.2             1 alerts
  10.0.0.3             1 alerts
  10.0.0.4             1 alerts
==================================================
```

All alerts are written to `nids_log.txt` for forensic review.

## Generating Test Traffic

A test pcap with simulated attacks can be generated using Scapy:

```python
from scapy.all import *
packets = []

# port scan simulation
for port in range(1, 30):
    packets.append(IP(src='10.0.0.1', dst='192.168.1.100')/TCP(dport=port, flags='S'))

# SYN flood simulation
for i in range(150):
    packets.append(IP(src='10.0.0.2', dst='192.168.1.100')/TCP(dport=80, flags='S'))

# ICMP flood simulation
for i in range(60):
    packets.append(IP(src='10.0.0.3', dst='192.168.1.100')/ICMP())

# suspicious payload
packets.append(IP(src='10.0.0.4', dst='192.168.1.100')/TCP(dport=80)/Raw(load='GET /index.php?id=1 UNION SELECT * FROM users'))

wrpcap('test.pcap', packets)
```

## Tech

- Python 3.x
- Scapy — packet capture and analysis
- libpcap — raw socket access for live capture
- collections.defaultdict — per-IP state tracking
- argparse — CLI interface
- json — configurable rules engine
