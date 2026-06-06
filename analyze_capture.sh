#!/usr/bin/env bash
#
# analyze_capture.sh — Analyze a .pcap file: protocol counts, HTTP requests,
#                       DNS queries, TCP streams, and more
#
# Usage:
#   ./analyze_capture.sh <capture.pcap> [output_dir]
#
set -euo pipefail

# ── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; NC='\033[0m'

info()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
err()   { echo -e "${RED}[ERR]${NC}   $*"; }
header(){ echo -e "${CYAN}━━━ $* ━━━${NC}"; }

# ── Validate input ──────────────────────────────────────────────────────────
PCAP="${1:-}"
if [[ -z "$PCAP" ]]; then
    err "Usage: $0 <capture.pcap> [output_dir]"
    exit 1
fi

if [[ ! -f "$PCAP" ]]; then
    err "File not found: $PCAP"
    exit 1
fi

if ! command -v tshark &>/dev/null; then
    err "tshark not found. Install: sudo apt install -y tshark"
    exit 1
fi

OUTDIR="${2:-$(dirname "$PCAP")/analysis_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUTDIR"

info "Analyzing: $PCAP"
info "Output dir: $OUTDIR"

REPORT="$OUTDIR/analysis_report.txt"
> "$REPORT"

# ── Helper: write to both stdout and report ─────────────────────────────────
log_report() {
    echo "$@" | tee -a "$REPORT"
}

# ── Basic capture info ──────────────────────────────────────────────────────
header "CAPTURE OVERVIEW"
log_report "File: $PCAP"
FILESIZE=$(du -h "$PCAP" | awk '{print $1}')
log_report "File size: $FILESIZE"

# Packet count
PKT_COUNT=$(tshark -r "$PCAP" -T fields -e frame.number 2>/dev/null | wc -l)
log_report "Total packets: $PKT_COUNT"

# Time range
FIRST_TIME=$(tshark -r "$PCAP" -T fields -e frame.time_epoch 2>/dev/null | head -1)
LAST_TIME=$(tshark -r "$PCAP" -T fields -e frame.time_epoch 2>/dev/null | tail -1)
if [[ -n "$FIRST_TIME" && -n "$LAST_TIME" ]]; then
    DURATION=$(awk "BEGIN {printf \"%.2f\", $LAST_TIME - $FIRST_TIME}")
    log_report "Capture duration: ${DURATION}s"
fi
log_report ""

# ── Protocol Hierarchy ──────────────────────────────────────────────────────
header "PROTOCOL HIERARCHY"
log_report "Protocol                              Packets     Bytes"
log_report "─────────────────────────────────────  ─────────  ─────────"

# Use tshark's io,phs (protocol hierarchy statistics)
PROT_FILE="$OUTDIR/protocol_hierarchy.txt"
tshark -r "$PCAP" -q -z io,phs 2>/dev/null > "$PROT_FILE" || true

if [[ -s "$PROT_FILE" ]]; then
    cat "$PROT_FILE" | tee -a "$REPORT"
else
    # Fallback: count by frame.protocols
    tshark -r "$PCAP" -T fields -e frame.protocols 2>/dev/null \
        | sort | uniq -c | sort -rn | head -20 | tee -a "$REPORT"
fi
log_report ""

# ── Protocol Breakdown (layer-based) ────────────────────────────────────────
header "PROTOCOL BREAKDOWN (by layer)"

for proto in eth arp ip ipv6 icmp icmpv6 tcp udp dns http tls ssl quic http2 ssh ftp smtp ntp dhcpv4 mdns llmnr nbns ssdp; do
    COUNT=$(tshark -r "$PCAP" -Y "$proto" -T fields -e frame.number 2>/dev/null | wc -l)
    if [[ "$COUNT" -gt 0 ]]; then
        log_report "$(printf '  %-10s %6d packets' "$proto" "$COUNT")"
    fi
done
log_report ""

# ── IP Statistics ───────────────────────────────────────────────────────────
header "TOP TALKERS (by packet count)"
log_report "Source IP           Packets"
log_report "──────────────────  ─────────"
tshark -r "$PCAP" -T fields -e ip.src 2>/dev/null \
    | sort | uniq -c | sort -rn | head -10 | tee -a "$REPORT"
log_report ""

log_report "Destination IP      Packets"
log_report "──────────────────  ─────────"
tshark -r "$PCAP" -T fields -e ip.dst 2>/dev/null \
    | sort | uniq -c | sort -rn | head -10 | tee -a "$REPORT"
log_report ""

# ── Conversations ───────────────────────────────────────────────────────────
header "IP CONVERSATIONS (top 15)"
CONV_FILE="$OUTDIR/ip_conversations.txt"
tshark -r "$PCAP" -q -z conv,ip 2>/dev/null > "$CONV_FILE" || true
if [[ -s "$CONV_FILE" ]]; then
    head -20 "$CONV_FILE" | tee -a "$REPORT"
fi
log_report ""

# ── HTTP Requests ───────────────────────────────────────────────────────────
header "HTTP REQUESTS"
HTTP_FILE="$OUTDIR/http_requests.txt"
tshark -r "$PCAP" -Y "http.request" -T fields \
    -e frame.number -e ip.src -e ip.dst -e http.request.method \
    -e http.host -e http.request.uri 2>/dev/null > "$HTTP_FILE" || true

HTTP_COUNT=$(wc -l < "$HTTP_FILE" 2>/dev/null || echo 0)
# Filter empty lines for real count
HTTP_COUNT=$(grep -c '.' "$HTTP_FILE" 2>/dev/null || echo 0)

if [[ "$HTTP_COUNT" -gt 0 ]]; then
    log_report "Found $HTTP_COUNT HTTP requests:"
    log_report "  Frame   Source             Host                Method  URI"
    log_report "  ─────   ──────             ────                ──────  ───"
    while IFS=$'\t' read -r frame src dst method host uri; do
        log_report "$(printf '  %-6s  %-17s  %-18s  %-6s  %s' "$frame" "$src" "$host" "$method" "$uri")"
    done < "$HTTP_FILE"
else
    log_report "No HTTP requests found in capture."
fi
log_report ""

# ── HTTP Responses ──────────────────────────────────────────────────────────
header "HTTP RESPONSES"
HTTP_RESP_COUNT=$(tshark -r "$PCAP" -Y "http.response" -T fields -e frame.number 2>/dev/null | wc -l)
if [[ "$HTTP_RESP_COUNT" -gt 0 ]]; then
    log_report "Found $HTTP_RESP_COUNT HTTP responses:"
    tshark -r "$PCAP" -Y "http.response" -T fields \
        -e frame.number -e ip.src -e http.response.code -e http.content_type 2>/dev/null \
        | while IFS=$'\t' read -r frame src code ctype; do
            log_report "  Frame $frame: $src → $code ($ctype)"
        done
else
    log_report "No HTTP responses found."
fi
log_report ""

# ── DNS Queries ─────────────────────────────────────────────────────────────
header "DNS QUERIES"
DNS_FILE="$OUTDIR/dns_queries.txt"
tshark -r "$PCAP" -Y "dns.qry.name" -T fields \
    -e frame.number -e ip.src -e ip.dst -e dns.qry.name -e dns.qry.type 2>/dev/null > "$DNS_FILE" || true

DNS_COUNT=$(grep -c '.' "$DNS_FILE" 2>/dev/null || echo 0)

if [[ "$DNS_COUNT" -gt 0 ]]; then
    log_report "Found $DNS_COUNT DNS queries:"
    while IFS=$'\t' read -r frame src dst qname qtype; do
        log_report "  Frame $frame: $src → $dst | Query: $qname ($qtype)"
    done < "$DNS_FILE"
else
    log_report "No DNS queries found."
fi
log_report ""

# ── DNS Responses ───────────────────────────────────────────────────────────
header "DNS RESPONSES (A records)"
DNS_RESP=$(tshark -r "$PCAP" -Y "dns.a" -T fields \
    -e frame.number -e dns.qry.name -e dns.a 2>/dev/null || true)
if [[ -n "$DNS_RESP" ]]; then
    DNS_RESP_COUNT=$(echo "$DNS_RESP" | grep -c '.' || echo 0)
    log_report "Found $DNS_RESP_COUNT DNS A-record responses:"
    echo "$DNS_RESP" | while IFS=$'\t' read -r frame qname addr; do
        log_report "  Frame $frame: $qname → $addr"
    done
else
    log_report "No DNS A-record responses found."
fi
log_report ""

# ── TCP Streams ─────────────────────────────────────────────────────────────
header "TCP CONNECTIONS"
TCP_FILE="$OUTDIR/tcp_connections.txt"
tshark -r "$PCAP" -q -z conv,tcp 2>/dev/null > "$TCP_FILE" || true
if [[ -s "$TCP_FILE" ]]; then
    TCP_COUNT=$(tshark -r "$PCAP" -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e frame.number 2>/dev/null | wc -l)
    log_report "TCP SYN packets (new connections): $TCP_COUNT"
    log_report "Top TCP conversations:"
    head -20 "$TCP_FILE" | tee -a "$REPORT"
else
    log_report "No TCP conversations found."
fi
log_report ""

# ── UDP Flows ───────────────────────────────────────────────────────────────
header "UDP CONVERSATIONS"
UDP_FILE="$OUTDIR/udp_conversations.txt"
tshark -r "$PCAP" -q -z conv,udp 2>/dev/null > "$UDP_FILE" || true
if [[ -s "$UDP_FILE" ]]; then
    log_report "Top UDP conversations:"
    head -20 "$UDP_FILE" | tee -a "$REPORT"
else
    log_report "No UDP conversations found."
fi
log_report ""

# ── ICMP (Ping) ─────────────────────────────────────────────────────────────
header "ICMP PACKETS"
ICMP_COUNT=$(tshark -r "$PCAP" -Y "icmp" -T fields -e frame.number 2>/dev/null | wc -l)
if [[ "$ICMP_COUNT" -gt 0 ]]; then
    log_report "Found $ICMP_COUNT ICMP packets:"
    tshark -r "$PCAP" -Y "icmp" -T fields \
        -e frame.number -e ip.src -e ip.dst -e icmp.type 2>/dev/null \
        | while IFS=$'\t' read -r frame src dst icmptype; do
            TYPE_STR=""
            case "$icmptype" in
                0)  TYPE_STR="Echo Reply" ;;
                8)  TYPE_STR="Echo Request" ;;
                3)  TYPE_STR="Dest Unreachable" ;;
                11) TYPE_STR="Time Exceeded" ;;
                *)  TYPE_STR="Type $icmptype" ;;
            esac
            log_report "  Frame $frame: $src → $dst ($TYPE_STR)"
        done
else
    log_report "No ICMP packets found."
fi
log_report ""

# ── ARP Packets ─────────────────────────────────────────────────────────────
header "ARP PACKETS"
ARP_COUNT=$(tshark -r "$PCAP" -Y "arp" -T fields -e frame.number 2>/dev/null | wc -l)
if [[ "$ARP_COUNT" -gt 0 ]]; then
    log_report "Found $ARP_COUNT ARP packets:"
    tshark -r "$PCAP" -Y "arp" -T fields \
        -e frame.number -e arp.src.hw_mac -e arp.src.proto_ipv4 \
        -e arp.dst.hw_mac -e arp.dst.proto_ipv4 -e arp.opcode 2>/dev/null \
        | while IFS=$'\t' read -r frame smac sip dmac dip opcode; do
            OP_STR="Unknown"
            case "$opcode" in
                1) OP_STR="Request" ;;
                2) OP_STR="Reply" ;;
            esac
            log_report "  Frame $frame: $smac ($sip) → $dmac ($dip) [$OP_STR]"
        done
else
    log_report "No ARP packets found."
fi
log_report ""

# ── TLS/SSL Handshakes ─────────────────────────────────────────────────────
header "TLS/SSL HANDSHAKES"
TLS_COUNT=$(tshark -r "$PCAP" -Y "tls.handshake.type" -T fields -e frame.number 2>/dev/null | wc -l)
if [[ "$TLS_COUNT" -gt 0 ]]; then
    log_report "Found $TLS_COUNT TLS handshake packets:"
    tshark -r "$PCAP" -Y "tls.handshake.extensions_server_name" -T fields \
        -e frame.number -e ip.src -e ip.dst -e tls.handshake.extensions_server_name 2>/dev/null \
        | while IFS=$'\t' read -r frame src dst sname; do
            log_report "  Frame $frame: $src → $dst (SNI: $sname)"
        done
else
    log_report "No TLS handshakes found."
fi
log_report ""

# ── Ports Summary ───────────────────────────────────────────────────────────
header "TOP DESTINATION PORTS (TCP)"
tshark -r "$PCAP" -Y "tcp" -T fields -e tcp.dstport 2>/dev/null \
    | sort -n | uniq -c | sort -rn | head -15 | tee -a "$REPORT"
log_report ""

header "TOP DESTINATION PORTS (UDP)"
tshark -r "$PCAP" -Y "udp" -T fields -e udp.dstport 2>/dev/null \
    | sort -n | uniq -c | sort -rn | head -15 | tee -a "$REPORT"
log_report ""

# ── Protocols Identified ────────────────────────────────────────────────────
header "PROTOCOLS IDENTIFIED"
PROTO_LIST=""
for proto in arp icmp icmpv6 tcp udp dns http http2 tls ssh ftp smtp pop3 imap ntp dhcpv4 mdns llmnr nbns ssdp quic rdp vnc smb; do
    COUNT=$(tshark -r "$PCAP" -Y "$proto" -T fields -e frame.number 2>/dev/null | wc -l)
    if [[ "$COUNT" -gt 0 ]]; then
        log_report "  ✓ $proto ($COUNT packets)"
        PROTO_LIST="$PROTO_LIST $proto"
    fi
done

PROTO_COUNT=$(echo "$PROTO_LIST" | wc -w)
log_report ""
log_report "Total distinct protocols identified: $PROTO_COUNT"
if [[ "$PROTO_COUNT" -lt 3 ]]; then
    warn "Fewer than 3 protocols identified. Consider generating more diverse traffic."
fi
log_report ""

# ── Summary ─────────────────────────────────────────────────────────────────
header "SUMMARY"
log_report "  Capture file  : $PCAP"
log_report "  Total packets : $PKT_COUNT"
log_report "  Protocols     :$PROTO_LIST"
log_report "  Report saved  : $REPORT"
log_report "  Output dir    : $OUTDIR"
log_report ""
log_report "Filtering examples:"
log_report "  tshark -r $PCAP -Y http          # Show HTTP packets"
log_report "  tshark -r $PCAP -Y dns           # Show DNS packets"
log_report "  tshark -r $PCAP -Y icmp          # Show ICMP packets"
log_report "  tshark -r $PCAP -Y tcp.port==443  # Show TCP port 443"

ok "Analysis complete. Report: $REPORT"
