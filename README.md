# Wireshark Network Traffic Capture & Analysis

## Objective
Capture live network packets and identify basic protocols and traffic types using Wireshark/tshark.

## Tools
- **Wireshark** / **tshark** (CLI) — packet capture and analysis
- **tcpdump** — fallback packet capture
- **Scapy** — Python packet crafting and pcap generation
- **Python 3** — programmatic analysis

## Key Concepts
- **Packet capture** — intercepting network frames for analysis
- **Protocol analysis** — identifying and breaking down communication layers (L2–L7)
- **TCP/IP** — the internet protocol suite: IP addressing, TCP handshakes, UDP datagrams
- **Network troubleshooting** — using packet data to diagnose connectivity, latency, and security issues
- **Display filters** — Wireshark's powerful filter language for isolating specific traffic

## Project Structure
```
├── capture_traffic.sh       # One-command capture: tshark capture with auto-stop
├── analyze_capture.sh       # Protocol breakdown, top talkers, DNS/HTTP extraction
├── generate_traffic.sh      # Generate diverse traffic (HTTP, DNS, ICMP, ARP)
├── analysis_report.py       # Python-based pcap analysis with statistics
├── demo_capture.pcap        # Sample pcap with 39 packets (TCP, ICMP, DNS, ARP)
├── analysis_report.txt      # Pre-generated analysis of demo_capture.pcap
├── protocol_filters.md      # Reference: Wireshark display filters by protocol
├── README.md                # This file
└── .gitignore
```

## How to Run

### 1. Full Capture Session
```bash
# Start capture on default interface (auto-stops after 60s)
./capture_traffic.sh

# Or specify interface and duration
INTERFACE=eth0 DURATION=120 ./capture_traffic.sh
```

### 2. Generate Traffic Then Capture
```bash
# In one terminal: start capture
./capture_traffic.sh &

# In another: generate diverse traffic
./generate_traffic.sh
```

### 3. Analyze a Capture
```bash
# Full analysis of a pcap file
./analyze_capture.sh capture.pcap

# Or use the Python analyzer
python3 analysis_report.py demo_capture.pcap
```

### 4. Quick Demo (no live capture needed)
```bash
# Analyze the included demo pcap
tshark -r demo_capture.pcap -q -z io,phs
```

## Protocols Identified in Demo Capture

| Protocol | Packets | Description |
|----------|---------|-------------|
| TCP | 23 | HTTP/HTTPS connection handshakes + SSH |
| ICMP | 6 | Ping echo requests/replies |
| DNS | 5 | Domain name resolution queries |
| ARP | 5 | Address resolution broadcast requests |

## Methodology
1. Identify active network interface (`ip route` → default dev)
2. Start packet capture with tshark on that interface
3. Generate diverse traffic: HTTP requests, DNS lookups, ICMP pings
4. Stop capture after target duration
5. Apply protocol filters: `dns`, `icmp`, `tcp.port == 80`, `arp`
6. Export statistics: protocol hierarchy, IP conversations, DNS queries
7. Generate written summary with protocol breakdown and top talkers
