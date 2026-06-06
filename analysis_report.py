#!/usr/bin/env python3
"""
analysis_report.py — Detailed PCAP analysis report generator

Reads a .pcap file using scapy and generates a comprehensive report including:
  - Protocol breakdown
  - Top talkers (source/destination IPs)
  - HTTP requests and responses
  - DNS queries and responses
  - TCP connection tracking
  - ICMP statistics
  - ARP table
  - Port usage analysis

Usage:
    python3 analysis_report.py <capture.pcap> [--output report.txt] [--json]

Requirements:
    pip install scapy
"""

import sys
import os
import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw, Ether
    from scapy.all import DNSQR, DNSRR, wrpcap
except ImportError:
    print("[ERROR] scapy not installed. Run: pip install scapy", file=sys.stderr)
    sys.exit(1)


class PcapAnalyzer:
    """Analyzes a pcap file and generates reports."""

    def __init__(self, pcap_path):
        self.pcap_path = pcap_path
        self.packets = []
        self.stats = {
            'total_packets': 0,
            'protocols': Counter(),
            'layer_protocols': Counter(),
            'src_ips': Counter(),
            'dst_ips': Counter(),
            'src_dst_pairs': Counter(),
            'tcp_src_ports': Counter(),
            'tcp_dst_ports': Counter(),
            'udp_src_ports': Counter(),
            'udp_dst_ports': Counter(),
            'http_requests': [],
            'http_responses': [],
            'dns_queries': [],
            'dns_responses': [],
            'icmp_types': Counter(),
            'icmp_packets': [],
            'arp_packets': [],
            'tcp_connections': [],
            'tls_sni': [],
            'packet_sizes': [],
            'timestamps': [],
        }

    def load(self):
        """Load the pcap file."""
        print(f"[INFO] Loading {self.pcap_path}...")
        try:
            self.packets = rdpcap(self.pcap_path)
            self.stats['total_packets'] = len(self.packets)
            print(f"[OK]   Loaded {self.stats['total_packets']} packets")
        except Exception as e:
            print(f"[ERROR] Failed to load pcap: {e}", file=sys.stderr)
            sys.exit(1)

    def analyze(self):
        """Run full analysis on loaded packets."""
        print("[INFO] Analyzing packets...")

        for i, pkt in enumerate(self.packets):
            # Timestamps
            if hasattr(pkt, 'time') and pkt.time:
                self.stats['timestamps'].append(float(pkt.time))

            # Packet size
            self.stats['packet_sizes'].append(len(pkt))

            # Protocol stack
            proto_stack = self._get_protocol_stack(pkt)
            self.stats['protocols'][' -> '.join(proto_stack)] += 1

            # Layer-level protocols
            for proto in proto_stack:
                self.stats['layer_protocols'][proto] += 1

            # Ethernet
            if Ether in pkt:
                pass  # Could extract MAC addresses

            # ARP
            if ARP in pkt:
                self._analyze_arp(pkt)

            # IP
            if IP in pkt:
                self._analyze_ip(pkt)

            # IPv6
            if IPv6 in pkt:
                self._analyze_ipv6(pkt)

            # TCP
            if TCP in pkt:
                self._analyze_tcp(pkt, i)

            # UDP
            if UDP in pkt:
                self._analyze_udp(pkt)

            # ICMP
            if ICMP in pkt:
                self._analyze_icmp(pkt, i)

            # DNS
            if DNS in pkt:
                self._analyze_dns(pkt, i)

        print("[OK]   Analysis complete")

    def _get_protocol_stack(self, pkt):
        """Get the protocol stack for a packet."""
        layers = []
        layer = pkt
        while layer is not None:
            name = layer.__class__.__name__
            if name != 'Padding' and name != 'Raw':
                layers.append(name)
            layer = layer.payload if hasattr(layer, 'payload') else None
            if layer and layer.__class__.__name__ == 'Raw':
                # Try to detect HTTP in raw payload
                try:
                    raw_data = bytes(layer.load)
                    if raw_data:
                        text = raw_data.decode('utf-8', errors='ignore')
                        if text.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ', 'HTTP/')):
                            layers.append('HTTP')
                        elif text.startswith('\x16'):
                            layers.append('TLS')
                except:
                    pass
                break
            if layer is None or layer.__class__.__name__ == '':
                break
        return layers

    def _analyze_ip(self, pkt):
        """Analyze IP layer."""
        src = pkt[IP].src
        dst = pkt[IP].dst
        self.stats['src_ips'][src] += 1
        self.stats['dst_ips'][dst] += 1
        self.stats['src_dst_pairs'][(src, dst)] += 1

    def _analyze_ipv6(self, pkt):
        """Analyze IPv6 layer."""
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst
        self.stats['src_ips'][src] += 1
        self.stats['dst_ips'][dst] += 1
        self.stats['src_dst_pairs'][(src, dst)] += 1

    def _analyze_tcp(self, pkt, idx):
        """Analyze TCP layer."""
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        flags = pkt[TCP].flags

        self.stats['tcp_src_ports'][sport] += 1
        self.stats['tcp_dst_ports'][dport] += 1

        # Detect new connections (SYN only)
        if flags == 'S':
            src = pkt[IP].src if IP in pkt else '?'
            dst = pkt[IP].dst if IP in pkt else '?'
            self.stats['tcp_connections'].append({
                'frame': idx + 1,
                'src': src,
                'dst': dst,
                'src_port': sport,
                'dst_port': dport,
            })

        # Detect HTTP in payload
        if Raw in pkt:
            try:
                payload = bytes(pkt[Raw].load)
                text = payload.decode('utf-8', errors='ignore')
                # HTTP request
                for method in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH']:
                    if text.startswith(f'{method} '):
                        parts = text.split('\r\n')[0] if '\r\n' in text else text.split('\n')[0]
                        host = ''
                        for line in text.split('\r\n'):
                            if line.lower().startswith('host:'):
                                host = line.split(':', 1)[1].strip()
                                break
                        src = pkt[IP].src if IP in pkt else '?'
                        dst = pkt[IP].dst if IP in pkt else '?'
                        self.stats['http_requests'].append({
                            'frame': idx + 1,
                            'src': src,
                            'dst': dst,
                            'method': method,
                            'uri': parts,
                            'host': host,
                        })
                        break
                # HTTP response
                if text.startswith('HTTP/'):
                    status_line = text.split('\r\n')[0] if '\r\n' in text else text.split('\n')[0]
                    src = pkt[IP].src if IP in pkt else '?'
                    dst = pkt[IP].dst if IP in pkt else '?'
                    self.stats['http_responses'].append({
                        'frame': idx + 1,
                        'src': src,
                        'dst': dst,
                        'status': status_line,
                    })
                # TLS Client Hello (SNI)
                if payload[0:1] == b'\x16':
                    try:
                        # Simple SNI extraction
                        sni = self._extract_sni(payload)
                        if sni:
                            src = pkt[IP].src if IP in pkt else '?'
                            dst = pkt[IP].dst if IP in pkt else '?'
                            self.stats['tls_sni'].append({
                                'frame': idx + 1,
                                'src': src,
                                'dst': dst,
                                'sni': sni,
                            })
                    except:
                        pass
            except:
                pass

    def _extract_sni(self, payload):
        """Attempt to extract SNI from TLS Client Hello."""
        try:
            # Very basic SNI extraction from TLS ClientHello
            if len(payload) < 44:
                return None
            # Check TLS record
            if payload[0] != 0x16:  # Handshake
                return None
            # Find extensions
            # This is a simplified parser; may not work for all cases
            handshake_start = 5
            if len(payload) < handshake_start + 4:
                return None
            if payload[handshake_start] != 0x01:  # Client Hello
                return None
            # Skip forward to find SNI extension (type 0x0000)
            data = payload[handshake_start + 4:]
            # Search for "server_name" in the data
            marker = b'\x00\x00'  # SNI extension type
            idx = data.find(marker)
            if idx >= 0 and idx + 7 < len(data):
                sni_len = int.from_bytes(data[idx+5:idx+7], 'big')
                if sni_len > 0 and idx + 7 + sni_len <= len(data):
                    return data[idx+7:idx+7+sni_len].decode('utf-8', errors='ignore')
            return None
        except:
            return None

    def _analyze_udp(self, pkt):
        """Analyze UDP layer."""
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
        self.stats['udp_src_ports'][sport] += 1
        self.stats['udp_dst_ports'][dport] += 1

    def _analyze_icmp(self, pkt, idx):
        """Analyze ICMP layer."""
        icmp_type = pkt[ICMP].type
        self.stats['icmp_types'][icmp_type] += 1

        src = pkt[IP].src if IP in pkt else '?'
        dst = pkt[IP].dst if IP in pkt else '?'
        type_names = {0: 'Echo Reply', 8: 'Echo Request', 3: 'Dest Unreachable', 11: 'Time Exceeded', 5: 'Redirect'}
        self.stats['icmp_packets'].append({
            'frame': idx + 1,
            'src': src,
            'dst': dst,
            'type': icmp_type,
            'type_name': type_names.get(icmp_type, f'Type {icmp_type}'),
        })

    def _analyze_arp(self, pkt):
        """Analyze ARP layer."""
        self.stats['arp_packets'].append({
            'opcode': pkt[ARP].op,
            'op_name': 'Request' if pkt[ARP].op == 1 else 'Reply' if pkt[ARP].op == 2 else f'Op {pkt[ARP].op}',
            'src_mac': pkt[ARP].hwsrc,
            'src_ip': pkt[ARP].psrc,
            'dst_mac': pkt[ARP].hwdst,
            'dst_ip': pkt[ARP].pdst,
        })

    def _analyze_dns(self, pkt, idx):
        """Analyze DNS layer."""
        dns = pkt[DNS]
        src = pkt[IP].src if IP in pkt else '?'
        dst = pkt[IP].dst if IP in pkt else '?'

        # DNS query
        if dns.qr == 0 and dns.qdcount > 0:
            for i in range(dns.qdcount):
                try:
                    qname = dns.qd[i].qname.decode('utf-8', errors='ignore') if hasattr(dns.qd[i], 'qname') else ''
                    qtype = dns.qd[i].qtype if hasattr(dns.qd[i], 'qtype') else 0
                    self.stats['dns_queries'].append({
                        'frame': idx + 1,
                        'src': src,
                        'dst': dst,
                        'query': qname,
                        'qtype': qtype,
                    })
                except:
                    pass

        # DNS response
        if dns.qr == 1 and dns.ancount > 0:
            for i in range(min(dns.ancount, 10)):  # Cap at 10 answers
                try:
                    rr = dns.an[i]
                    qname = rr.rrname.decode('utf-8', errors='ignore') if hasattr(rr, 'rrname') else ''
                    rdata = str(rr.rdata) if hasattr(rr, 'rdata') else ''
                    rtype = rr.type if hasattr(rr, 'type') else 0
                    self.stats['dns_responses'].append({
                        'frame': idx + 1,
                        'src': src,
                        'dst': dst,
                        'name': qname,
                        'type': rtype,
                        'data': rdata,
                    })
                except:
                    pass

    def generate_report(self, output_path=None):
        """Generate a text report."""
        lines = []
        w = lines.append

        w("=" * 70)
        w("  NETWORK TRAFFIC ANALYSIS REPORT")
        w("=" * 70)
        w(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        w(f"  Source: {self.pcap_path}")
        w("=" * 70)
        w("")

        # Overview
        w("── CAPTURE OVERVIEW ──")
        w(f"  Total packets: {self.stats['total_packets']}")
        if self.stats['timestamps']:
            start = datetime.fromtimestamp(min(self.stats['timestamps']))
            end = datetime.fromtimestamp(max(self.stats['timestamps']))
            duration = max(self.stats['timestamps']) - min(self.stats['timestamps'])
            w(f"  Start time:    {start.strftime('%Y-%m-%d %H:%M:%S.%f')[:23]}")
            w(f"  End time:      {end.strftime('%Y-%m-%d %H:%M:%S.%f')[:23]}")
            w(f"  Duration:      {duration:.2f}s")
        if self.stats['packet_sizes']:
            avg_size = sum(self.stats['packet_sizes']) / len(self.stats['packet_sizes'])
            total_bytes = sum(self.stats['packet_sizes'])
            w(f"  Avg pkt size:  {avg_size:.0f} bytes")
            w(f"  Total bytes:   {total_bytes:,}")
        w("")

        # Protocol Breakdown
        w("── PROTOCOL BREAKDOWN ──")
        w(f"  {'Protocol Stack':<50} {'Packets':>8}")
        w(f"  {'─' * 50} {'─' * 8}")
        for proto, count in self.stats['protocols'].most_common(25):
            w(f"  {proto:<50} {count:>8}")
        w("")

        w("── LAYER-LEVEL PROTOCOLS ──")
        for proto, count in self.stats['layer_protocols'].most_common():
            w(f"  {proto:<20} {count:>8} packets")
        w("")

        # Top Talkers
        w("── TOP TALKERS ──")
        w("  Source IPs:")
        for ip, count in self.stats['src_ips'].most_common(10):
            w(f"    {ip:<45} {count:>6} packets")
        w("")
        w("  Destination IPs:")
        for ip, count in self.stats['dst_ips'].most_common(10):
            w(f"    {ip:<45} {count:>6} packets")
        w("")

        w("  Top Conversations:")
        for (src, dst), count in self.stats['src_dst_pairs'].most_common(10):
            w(f"    {src:<20} → {dst:<20} {count:>6} packets")
        w("")

        # TCP
        w("── TCP ANALYSIS ──")
        w(f"  New connections (SYN): {len(self.stats['tcp_connections'])}")
        if self.stats['tcp_connections']:
            w("  Connection attempts:")
            for conn in self.stats['tcp_connections'][:15]:
                w(f"    Frame {conn['frame']:>5}: {conn['src']}:{conn['src_port']} → {conn['dst']}:{conn['dst_port']}")
        w("")
        w("  Top destination ports:")
        for port, count in self.stats['tcp_dst_ports'].most_common(15):
            service = self._port_service(port, 'tcp')
            w(f"    Port {port:<6} ({service:<12}) {count:>6} packets")
        w("")

        # UDP
        w("── UDP ANALYSIS ──")
        w("  Top destination ports:")
        for port, count in self.stats['udp_dst_ports'].most_common(15):
            service = self._port_service(port, 'udp')
            w(f"    Port {port:<6} ({service:<12}) {count:>6} packets")
        w("")

        # ICMP
        w("── ICMP ANALYSIS ──")
        if self.stats['icmp_packets']:
            type_names = {8: 'Echo Request', 0: 'Echo Reply', 3: 'Dest Unreachable', 11: 'Time Exceeded'}
            for icmp_type, count in self.stats['icmp_types'].most_common():
                w(f"  {type_names.get(icmp_type, f'Type {icmp_type}')}: {count} packets")
            w("")
            w("  ICMP details (first 20):")
            for pkt_info in self.stats['icmp_packets'][:20]:
                w(f"    Frame {pkt_info['frame']:>5}: {pkt_info['src']} → {pkt_info['dst']} ({pkt_info['type_name']})")
        else:
            w("  No ICMP packets found.")
        w("")

        # ARP
        w("── ARP ANALYSIS ──")
        if self.stats['arp_packets']:
            for arp in self.stats['arp_packets'][:20]:
                w(f"  [{arp['op_name']}] {arp['src_mac']} ({arp['src_ip']}) → {arp['dst_mac']} ({arp['dst_ip']})")
        else:
            w("  No ARP packets found.")
        w("")

        # DNS
        w("── DNS QUERIES ──")
        if self.stats['dns_queries']:
            w(f"  Total queries: {len(self.stats['dns_queries'])}")
            query_names = Counter(q['query'] for q in self.stats['dns_queries'])
            w("  Top queried domains:")
            for name, count in query_names.most_common(15):
                w(f"    {name:<50} {count:>3}x")
            w("")
            w("  Query details (first 20):")
            for q in self.stats['dns_queries'][:20]:
                qtype_map = {1: 'A', 28: 'AAAA', 15: 'MX', 16: 'TXT', 6: 'SOA', 2: 'NS'}
                qt = qtype_map.get(q['qtype'], str(q['qtype']))
                w(f"    Frame {q['frame']:>5}: {q['src']} → {q['dst']} | {q['query']} ({qt})")
        else:
            w("  No DNS queries found.")
        w("")

        w("── DNS RESPONSES ──")
        if self.stats['dns_responses']:
            w(f"  Total responses: {len(self.stats['dns_responses'])}")
            for r in self.stats['dns_responses'][:20]:
                w(f"    Frame {r['frame']:>5}: {r['name']} → {r['data']}")
        else:
            w("  No DNS responses found.")
        w("")

        # HTTP
        w("── HTTP REQUESTS ──")
        if self.stats['http_requests']:
            w(f"  Total requests: {len(self.stats['http_requests'])}")
            for req in self.stats['http_requests'][:20]:
                w(f"    Frame {req['frame']:>5}: {req['src']} → {req['host'] or req['dst']} | {req['method']} {req['uri']}")
        else:
            w("  No HTTP requests found.")
        w("")

        w("── HTTP RESPONSES ──")
        if self.stats['http_responses']:
            w(f"  Total responses: {len(self.stats['http_responses'])}")
            for resp in self.stats['http_responses'][:20]:
                w(f"    Frame {resp['frame']:>5}: {resp['src']} → {resp['dst']} | {resp['status']}")
        else:
            w("  No HTTP responses found.")
        w("")

        # TLS SNI
        w("── TLS/SSL (SNI) ──")
        if self.stats['tls_sni']:
            for entry in self.stats['tls_sni'][:20]:
                w(f"    Frame {entry['frame']:>5}: {entry['src']} → {entry['dst']} | SNI: {entry['sni']}")
        else:
            w("  No TLS SNI found.")
        w("")

        # Protocols Summary
        w("── PROTOCOLS IDENTIFIED ──")
        identified = []
        for proto in ['ARP', 'ICMP', 'TCP', 'UDP', 'DNS', 'HTTP', 'TLS', 'SSH', 'FTP', 'SMTP', 'DHCP', 'NTP', 'mDNS', 'SMB']:
            count = self.stats['layer_protocols'].get(proto, 0)
            if count > 0:
                w(f"  ✓ {proto} ({count} packets)")
                identified.append(proto)
        w("")
        w(f"  Total distinct protocols identified: {len(identified)}")
        if len(identified) < 3:
            w("  ⚠ Fewer than 3 protocols identified. Consider generating more diverse traffic.")
        else:
            w(f"  ✓ At least 3 protocols identified ({', '.join(identified)})")
        w("")

        # Summary
        w("── SUMMARY ──")
        w(f"  File:          {self.pcap_path}")
        w(f"  Total packets: {self.stats['total_packets']}")
        w(f"  Protocols:     {', '.join(identified)}")
        if self.stats['timestamps']:
            w(f"  Duration:      {duration:.2f}s")
        w(f"  Report:        {output_path or 'stdout'}")
        w("")
        w("  Filtering examples:")
        w(f"    tshark -r {self.pcap_path} -Y http")
        w(f"    tshark -r {self.pcap_path} -Y dns")
        w(f"    tshark -r {self.pcap_path} -Y icmp")
        w(f"    tshark -r {self.pcap_path} -Y 'tcp.port==80'")
        w("=" * 70)

        report_text = '\n'.join(lines)

        if output_path:
            with open(output_path, 'w') as f:
                f.write(report_text)
            print(f"[OK]   Report saved to {output_path}")

        return report_text

    def generate_json(self, output_path):
        """Generate a JSON report."""
        # Convert Counter objects and tuples for JSON serialization
        json_stats = {}
        for key, value in self.stats.items():
            if isinstance(value, Counter):
                json_stats[key] = dict(value.most_common(50))
            elif isinstance(value, list):
                json_stats[key] = value[:100]
            else:
                json_stats[key] = value

        # Convert tuple keys in src_dst_pairs
        if 'src_dst_pairs' in json_stats:
            pairs = {}
            for k, v in self.stats['src_dst_pairs'].most_common(50):
                pairs[f"{k[0]} -> {k[1]}"] = v
            json_stats['src_dst_pairs'] = pairs

        with open(output_path, 'w') as f:
            json.dump(json_stats, f, indent=2, default=str)
        print(f"[OK]   JSON report saved to {output_path}")

    @staticmethod
    def _port_service(port, proto='tcp'):
        """Map common port numbers to service names."""
        services = {
            20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet',
            25: 'smtp', 53: 'dns', 67: 'dhcp-s', 68: 'dhcp-c',
            80: 'http', 110: 'pop3', 123: 'ntp', 143: 'imap',
            161: 'snmp', 194: 'irc', 443: 'https', 445: 'smb',
            465: 'smtps', 514: 'syslog', 587: 'smtp-sub',
            636: 'ldaps', 993: 'imaps', 995: 'pop3s',
            1433: 'mssql', 1521: 'oracle', 3306: 'mysql',
            3389: 'rdp', 5060: 'sip', 5353: 'mdns',
            5900: 'vnc', 6379: 'redis', 8080: 'http-alt',
            8443: 'https-alt', 9090: 'prometheus',
            27017: 'mongodb',
        }
        return services.get(port, 'unknown')


def main():
    parser = argparse.ArgumentParser(
        description='PCAP Analysis Report Generator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 analysis_report.py capture.pcap
  python3 analysis_report.py capture.pcap --output report.txt
  python3 analysis_report.py capture.pcap --json --output report.json
        """
    )
    parser.add_argument('pcap', help='Path to .pcap file')
    parser.add_argument('-o', '--output', help='Output report file path')
    parser.add_argument('--json', action='store_true', help='Output JSON format')

    args = parser.parse_args()

    if not os.path.isfile(args.pcap):
        print(f"[ERROR] File not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    analyzer = PcapAnalyzer(args.pcap)
    analyzer.load()
    analyzer.analyze()

    if args.json:
        output = args.output or args.pcap.replace('.pcap', '_report.json')
        analyzer.generate_json(output)
    else:
        output = args.output or args.pcap.replace('.pcap', '_report.txt')
        report = analyzer.generate_report(output)
        print()
        print(report)


if __name__ == '__main__':
    main()
