#!/usr/bin/env bash
#
# capture_traffic.sh — Capture network traffic using tshark (Wireshark CLI)
#
# Usage:
#   ./capture_traffic.sh [options]
#   ./capture_traffic.sh -i eth0 -d 60 -o capture.pcap
#
# Options:
#   -i  Network interface (default: auto-detect)
#   -d  Duration in seconds (default: 60)
#   -o  Output .pcap file (default: capture_YYYYMMDD_HHMMSS.pcap)
#   -f  BPF capture filter (default: none)
#   -g  Generate traffic during capture (default: yes)
#   -h  Show help
#
set -euo pipefail

# ── Defaults ────────────────────────────────────────────────────────────────
DURATION=60
OUTPUT=""
INTERFACE=""
CAPTURE_FILTER=""
GENERATE_TRAFFIC="yes"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; NC='\033[0m'

info()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
err()   { echo -e "${RED}[ERR]${NC}   $*"; }

# ── Help ────────────────────────────────────────────────────────────────────
usage() {
    head -10 "$0" | grep '^#' | sed 's/^# \?//'
    echo ""
    echo "Options:"
    echo "  -i  Network interface (default: auto-detect)"
    echo "  -d  Duration in seconds (default: 60)"
    echo "  -o  Output .pcap file (default: capture_YYYYMMDD_HHMMSS.pcap)"
    echo "  -f  BPF capture filter (default: none)"
    echo "  -g  Generate traffic during capture: yes|no (default: yes)"
    echo "  -h  Show help"
    exit 0
}

while getopts "i:d:o:f:g:h" opt; do
    case $opt in
        i) INTERFACE="$OPTARG" ;;
        d) DURATION="$OPTARG" ;;
        o) OUTPUT="$OPTARG" ;;
        f) CAPTURE_FILTER="$OPTARG" ;;
        g) GENERATE_TRAFFIC="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done

# ── Prerequisite check ──────────────────────────────────────────────────────
if ! command -v tshark &>/dev/null; then
    err "tshark not found. Install Wireshark first:"
    echo "  sudo apt update && sudo apt install -y wireshark tshark"
    exit 1
fi

# ── Auto-detect interface ───────────────────────────────────────────────────
if [[ -z "$INTERFACE" ]]; then
    INTERFACE=$(ip -4 route show default | awk '{print $5}' | head -1)
    if [[ -z "$INTERFACE" ]]; then
        err "Could not auto-detect default interface."
        echo "Available interfaces:"
        ip -4 link show | grep -oP '(?<=: )[^:]+' | grep -v lo
        exit 1
    fi
    info "Auto-detected interface: $INTERFACE"
fi

# ── Verify interface exists ─────────────────────────────────────────────────
if ! ip link show "$INTERFACE" &>/dev/null; then
    err "Interface '$INTERFACE' does not exist."
    echo "Available interfaces:"
    ip -4 link show | grep -oP '(?<=: )[^:]+' | grep -v lo
    exit 1
fi

# ── Default output filename ─────────────────────────────────────────────────
if [[ -z "$OUTPUT" ]]; then
    OUTPUT="capture_$(date +%Y%m%d_%H%M%S).pcap"
fi

info "╔══════════════════════════════════════════╗"
info "║   Network Traffic Capture (tshark)        ║"
info "╚══════════════════════════════════════════╝"
info "Interface : $INTERFACE"
info "Duration  : ${DURATION}s"
info "Output    : $OUTPUT"
[[ -n "$CAPTURE_FILTER" ]] && info "Filter    : $CAPTURE_FILTER"
info "Gen traffic: $GENERATE_TRAFFIC"

# ── Check root / capabilities ───────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    # Check if dumpcap has capabilities
    if ! getcap "$(which dumpcap 2>/dev/null || echo /usr/bin/dumpcap)" 2>/dev/null | grep -q cap_net_raw; then
        warn "Not running as root and dumpcap lacks capabilities."
        warn "You may need: sudo setcap cap_net_raw+ep /usr/bin/dumpcap"
        warn "Continuing anyway — capture may fail."
    fi
fi

# ── Generate background traffic ─────────────────────────────────────────────
TRAFFIC_PID=""
if [[ "$GENERATE_TRAFFIC" == "yes" ]]; then
    if [[ -x "$SCRIPT_DIR/generate_traffic.sh" ]]; then
        info "Starting background traffic generation..."
        bash "$SCRIPT_DIR/generate_traffic.sh" &
        TRAFFIC_PID=$!
    else
        info "Generating traffic inline (generate_traffic.sh not found)..."
        # Minimal inline traffic generation
        (
            sleep 2
            ping -c 3 -W 2 8.8.8.8 &>/dev/null || true
            ping -c 3 -W 2 1.1.1.1 &>/dev/null || true
            curl -sS --connect-timeout 5 -o /dev/null http://example.com 2>/dev/null || true
            curl -sS --connect-timeout 5 -o /dev/null http://neverssl.com 2>/dev/null || true
            nslookup google.com &>/dev/null || true
            nslookup github.com &>/dev/null || true
        ) &
        TRAFFIC_PID=$!
    fi
fi

# ── Start capture ───────────────────────────────────────────────────────────
info "Starting packet capture on $INTERFACE for ${DURATION}s..."

TSHARK_ARGS=(-i "$INTERFACE" -a "duration=$DURATION" -w "$OUTPUT")

if [[ -n "$CAPTURE_FILTER" ]]; then
    TSHARK_ARGS+=(-f "$CAPTURE_FILTER")
fi

info "Running: tshark ${TSHARK_ARGS[*]}"

CAPTURE_START=$(date +%s)

if tshark "${TSHARK_ARGS[@]}"; then
    CAPTURE_END=$(date +%s)
    ELAPSED=$((CAPTURE_END - CAPTURE_START))
    ok "Capture complete (elapsed: ${ELAPSED}s)"
else
    CAPTURE_END=$(date +%s)
    ELAPSED=$((CAPTURE_END - CAPTURE_START))
    # tshark may return non-zero on timeout; check if file was created
    if [[ -f "$OUTPUT" && -s "$OUTPUT" ]]; then
        ok "Capture file created despite exit code (elapsed: ${ELAPSED}s)"
    else
        err "Capture failed after ${ELAPSED}s."
        # Kill traffic generator if running
        [[ -n "$TRAFFIC_PID" ]] && kill "$TRAFFIC_PID" 2>/dev/null || true
        exit 1
    fi
fi

# ── Cleanup traffic generator ───────────────────────────────────────────────
if [[ -n "$TRAFFIC_PID" ]]; then
    info "Stopping traffic generator (PID: $TRAFFIC_PID)..."
    kill "$TRAFFIC_PID" 2>/dev/null || true
    wait "$TRAFFIC_PID" 2>/dev/null || true
fi

# ── Verify output ───────────────────────────────────────────────────────────
if [[ -f "$OUTPUT" && -s "$OUTPUT" ]]; then
    FILESIZE=$(du -h "$OUTPUT" | awk '{print $1}')
    ok "Capture saved: $OUTPUT ($FILESIZE)"

    # Quick summary
    echo ""
    info "── Quick Summary ──"
    PACKET_COUNT=$(tshark -r "$OUTPUT" -T fields -e frame.number 2>/dev/null | wc -l)
    ok "Total packets: $PACKET_COUNT"

    echo ""
    info "Protocol breakdown:"
    tshark -r "$OUTPUT" -T fields -e frame.protocols 2>/dev/null \
        | sort | uniq -c | sort -rn | head -10 \
        | while read count proto; do
            printf "  %-45s %s\n" "$proto" "$count"
        done

    echo ""
    ok "Done! Analyze with:"
    echo "  tshark -r $OUTPUT -Y http"
    echo "  tshark -r $OUTPUT -Y dns"
    echo "  tshark -r $OUTPUT -Y icmp"
    echo ""
    if [[ -x "$SCRIPT_DIR/analyze_capture.sh" ]]; then
        ok "Or run: $SCRIPT_DIR/analyze_capture.sh $OUTPUT"
    fi
else
    err "Capture file not created or is empty."
    exit 1
fi
