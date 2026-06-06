# Wireshark / tshark Display Filters — Quick Reference

A comprehensive reference of useful display filters organized by protocol layer and type.

---

## Frame & Capture Filters

| Filter | Description |
|--------|-------------|
| `frame.number == 1` | Specific frame number |
| `frame.len > 1500` | Frames larger than 1500 bytes |
| `frame.time_delta > 1` | Time gap > 1s between frames |
| `frame.protocols contains "dns"` | Protocol stack contains DNS |
| `frame.cap_len != frame.len` | Truncated frames |

---

## Ethernet / Data Link Layer

| Filter | Description |
|--------|-------------|
| `eth.src == aa:bb:cc:dd:ee:ff` | Source MAC address |
| `eth.dst == ff:ff:ff:ff:ff:ff` | Destination MAC (broadcast) |
| `eth.type == 0x0800` | IPv4 frames |
| `eth.type == 0x0806` | ARP frames |
| `eth.type == 0x86dd` | IPv6 frames |

---

## ARP

| Filter | Description |
|--------|-------------|
| `arp.opcode == 1` | ARP Requests |
| `arp.opcode == 2` | ARP Replies |
| `arp.src.proto_ipv4 == 192.168.1.1` | ARP sender IP |
| `arp.dst.proto_ipv4 == 192.168.1.100` | ARP target IP |
| `arp.duplicate-address-detected` | Duplicate IP detection |

---

## IPv4 / IPv6

| Filter | Description |
|--------|-------------|
| `ip.src == 10.0.0.1` | Source IP |
| `ip.dst == 10.0.0.1` | Destination IP |
| `ip.addr == 10.0.0.1` | Either source or destination |
| `ip.src == 10.0.0.0/24` | Source in subnet |
| `ip.ttl < 10` | Low TTL (possible traceroute) |
| `ip.flags.df == 1` | Don't Fragment set |
| `ip.len > 1000` | Large IP packets |
| `ipv6.src == fe80::1` | IPv6 source |

---

## ICMP

| Filter | Description |
|--------|-------------|
| `icmp` | All ICMP packets |
| `icmp.type == 8` | Echo Request (ping) |
| `icmp.type == 0` | Echo Reply |
| `icmp.type == 3` | Destination Unreachable |
| `icmp.type == 11` | Time Exceeded (traceroute) |
| `icmp.type == 5` | Redirect |
| `icmp.code == 1` | Host Unreachable |

---

## TCP

| Filter | Description |
|--------|-------------|
| `tcp.port == 80` | Source or destination port 80 |
| `tcp.srcport == 12345` | Source port |
| `tcp.dstport == 443` | Destination port |
| `tcp.flags.syn == 1` | SYN flag set |
| `tcp.flags.ack == 0 && tcp.flags.syn == 1` | SYN only (new connections) |
| `tcp.flags.fin == 1` | FIN flag set |
| `tcp.flags.rst == 1` | RST (connection reset) |
| `tcp.flags.push == 1` | PSH flag set |
| `tcp.flags == 0x002` | SYN flag (hex) |
| `tcp.analysis.retransmission` | Retransmitted packets |
| `tcp.analysis.duplicate_ack` | Duplicate ACKs |
| `tcp.analysis.zero_window` | Zero window advertisements |
| `tcp.stream == 0` | TCP stream index 0 |
| `tcp.len > 0` | TCP segments with data |
| `tcp.window_size < 100` | Small window size |

---

## UDP

| Filter | Description |
|--------|-------------|
| `udp.port == 53` | DNS (port 53) |
| `udp.port == 123` | NTP (port 123) |
| `udp.port == 5353` | mDNS |
| `udp.port == 1900` | SSDP (UPnP) |
| `udp.port == 5060` | SIP (VoIP) |
| `udp.srcport == 53` | DNS responses from servers |
| `udp.length > 512` | Large UDP packets |

---

## DNS

| Filter | Description |
|--------|-------------|
| `dns` | All DNS packets |
| `dns.qry.name` | DNS query names present |
| `dns.qry.name contains "example"` | Query contains string |
| `dns.qry.name == "google.com"` | Exact query match |
| `dns.qry.type == 1` | A record queries |
| `dns.qry.type == 28` | AAAA record queries |
| `dns.qry.type == 15` | MX record queries |
| `dns.qry.type == 16` | TXT record queries |
| `dns.qry.type == 6` | SOA queries |
| `dns.flags.response == 1` | DNS responses |
| `dns.flags.response == 0` | DNS queries |
| `dns.flags.rcode == 3` | NXDOMAIN (name error) |
| `dns.a` | A record responses |
| `dns.aaaa` | AAAA record responses |
| `dns.cname` | CNAME responses |
| `dns.count.answers > 0` | Responses with answers |

---

## HTTP

| Filter | Description |
|--------|-------------|
| `http` | All HTTP packets |
| `http.request` | HTTP requests only |
| `http.response` | HTTP responses only |
| `http.request.method == "GET"` | GET requests |
| `http.request.method == "POST"` | POST requests |
| `http.request.uri contains "login"` | URI contains login |
| `http.host == "example.com"` | Specific host |
| `http.response.code == 200` | 200 OK responses |
| `http.response.code == 404` | 404 Not Found |
| `http.response.code == 301` | 301 Redirect |
| `http.response.code >= 400` | Error responses |
| `http.content_type contains "json"` | JSON responses |
| `http.content_type contains "html"` | HTML responses |
| `http.authorization` | Authorization headers present |
| `http.cookie` | Cookie headers present |
| `http.user_agent` | User-Agent strings |
| `http.request.full_uri` | Full request URI |

---

## TLS / SSL

| Filter | Description |
|--------|-------------|
| `tls` or `ssl` | All TLS packets |
| `tls.handshake.type == 1` | Client Hello |
| `tls.handshake.type == 2` | Server Hello |
| `tls.handshake.type == 11` | Certificate |
| `tls.handshake.type == 12` | Server Key Exchange |
| `tls.handshake.type == 14` | Client Finished |
| `tls.handshake.extensions_server_name` | SNI (Server Name Indication) |
| `tls.handshake.extensions_server_name contains "google"` | SNI contains string |
| `tls.record.version == 0x0303` | TLS 1.2 |
| `tls.record.version == 0x0301` | TLS 1.0 |
| `tls.alert` | TLS alert messages |

---

## SSH

| Filter | Description |
|--------|-------------|
| `ssh` | All SSH packets |
| `ssh.protocol == "SSH"` | SSH protocol identification |
| `ssh.message_code == 20` | Key exchange init |
| `ssh.message_code == 21` | New keys |

---

## FTP

| Filter | Description |
|--------|-------------|
| `ftp` | FTP command channel |
| `ftp-data` | FTP data channel |
| `ftp.request.command == "USER"` | LOGIN user command |
| `ftp.request.command == "PASS"` | LOGIN password command |
| `ftp.request.command == "RETR"` | File download |
| `ftp.request.command == "STOR"` | File upload |

---

## DHCP

| Filter | Description |
|--------|-------------|
| `dhcp` | All DHCP packets |
| `dhcp.option.dhcp == 1` | DHCP Discover |
| `dhcp.option.dhcp == 2` | DHCP Offer |
| `dhcp.option.dhcp == 3` | DHCP Request |
| `dhcp.option.dhcp == 5` | DHCP ACK |
| `dhcp.option.hostname` | Hostname option |
| `dhcp.option.requested_ip_address` | Requested IP |

---

## NTP

| Filter | Description |
|--------|-------------|
| `ntp` | All NTP packets |
| `ntp.refid` | NTP reference ID |

---

## mDNS / LLMNR / NetBIOS

| Filter | Description |
|--------|-------------|
| `mdns` | Multicast DNS |
| `llmnr` | Link-Local Multicast Name Resolution |
| `nbns` | NetBIOS Name Service |
| `nbds` | NetBIOS Datagram Service |
| `nbs` | NetBIOS Session Service |

---

## SMB / CIFS

| Filter | Description |
|--------|-------------|
| `smb` | SMB v1 |
| `smb2` | SMB v2/v3 |
| `smb2.cmd == 0` | SMB2 Negotiate |
| `smb2.cmd == 1` | SMB2 Session Setup |

---

## Combined / Advanced Filters

### Traffic from/to specific host
```
ip.addr == 192.168.1.100
```

### HTTP to specific host
```
http && ip.addr == 192.168.1.100
```

### DNS queries for a domain
```
dns.qry.name contains "example" && dns.flags.response == 0
```

### TCP SYN flood detection
```
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

### Connection resets
```
tcp.flags.rst == 1
```

### Retransmissions (potential issues)
```
tcp.analysis.retransmission || tcp.analysis.duplicate_ack
```

### Suspicious DNS (non-standard ports)
```
dns && !udp.port == 53 && !tcp.port == 53
```

### HTTP POST with credentials
```
http.request.method == "POST" && http.request.uri contains "login"
```

### Unusual TLS versions
```
tls.record.version != 0x0303 && tls.record.version != 0x0301
```

### Broadcast traffic
```
eth.dst == ff:ff:ff:ff:ff:ff
```

### Multicast traffic
```
eth.dst[0:1] & 01
```

### Fragmented packets
```
ip.flags.mf == 1 || ip.frag_offset > 0
```

---

## Capture Filters (BPF syntax — applied during capture)

These use different syntax than display filters and are set with `-f` in tshark:

```
host 192.168.1.1              # Traffic to/from IP
net 192.168.1.0/24            # Traffic in subnet
port 80                       # Traffic on port 80
portrange 1-1024              # Traffic on well-known ports
tcp                           # TCP traffic only
udp                           # UDP traffic only
icmp                          # ICMP traffic only
arp                           # ARP traffic only
not port 22                   # Exclude SSH
host 10.0.0.1 and port 80     # Combined filter
tcp[tcpflags] & tcp-syn != 0  # TCP SYN packets
```

---

## tshark Useful Statistics Commands

```bash
# Protocol hierarchy
tshark -r capture.pcap -q -z io,phs

# IP conversations
tshark -r capture.pcap -q -z conv,ip

# TCP conversations
tshark -r capture.pcap -q -z conv,tcp

# UDP conversations
tshark -r capture.pcap -q -z conv,udp

# Packet length distribution
tshark -r capture.pcap -q -z plen,tree

# Round trip time statistics
tshark -r capture.pcap -q -z rtt,tree

# HTTP request statistics
tshark -r capture.pcap -q -z http,tree

# DNS statistics
tshark -r capture.pcap -q -z dns,tree

# Expert info (warnings, errors)
tshark -r capture.pcap -q -z expert

# Follow TCP stream
tshark -r capture.pcap -q -z follow,tcp,ascii,0

# Endpoint statistics
tshark -r capture.pcap -q -z endpoints,ip
```
