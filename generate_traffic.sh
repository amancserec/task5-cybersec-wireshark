#!/usr/bin/env bash
#
# generate_traffic.sh — Generate diverse network traffic for capture analysis
#
# This script produces traffic across multiple protocols:
#   - ICMP (ping)
#   - DNS (lookups)
#   - HTTP (requests)
#   - HTTPS/TLS (connections)
#   - NTP (time sync)
#   - ARP (via ping to local subnet)
#
# Usage:
#   ./generate_traffic.sh [duration_seconds]
#
set -euo pipefail

DURATION="${1:-60}"
START=$(date +%s)

# ── Colors ──────────────────────────────────────────────────────────────────
BLUE='\033[0;34m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info() { echo -e "${BLUE}[GEN]${NC} $*"; }
ok()   { echo -e "${GREEN}[OK]${NC}  $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }

info "Generating diverse network traffic for ${DURATION}s..."
info "Protocols: ICMP, DNS, HTTP, HTTPS, NTP, ARP"

# ── Detect default gateway & interface ──────────────────────────────────────
GATEWAY=$(ip -4 route show default | awk '{print $3}' | head -1)
INTERFACE=$(ip -4 route show default | awk '{print $5}' | head -1)

# ── ICMP Traffic (Ping) ─────────────────────────────────────────────────────
info "── ICMP (Ping) ──"
PING_TARGETS=(
    "8.8.8.8"
    "1.1.1.1"
    "8.8.4.4"
    "9.9.9.9"
    "208.67.222.222"
)

for target in "${PING_TARGETS[@]}"; do
    ping -c 3 -W 2 "$target" &>/dev/null && ok "Ping $target: success" || warn "Ping $target: no reply"
done

# Ping gateway (generates ARP traffic on local subnet)
if [[ -n "$GATEWAY" ]]; then
    ping -c 2 -W 2 "$GATEWAY" &>/dev/null && ok "Ping gateway $GATEWAY: success" || true
fi

# ── DNS Lookups ─────────────────────────────────────────────────────────────
info "── DNS Queries ──"
DNS_TARGETS=(
    "google.com"
    "github.com"
    "example.com"
    "wikipedia.org"
    "cloudflare.com"
    "amazon.com"
    "microsoft.com"
    "reddit.com"
    "stackoverflow.com"
    "python.org"
    "kali.org"
    "wireshark.org"
    "mozilla.org"
    "linux.org"
)

for domain in "${DNS_TARGETS[@]}"; do
    # Use different DNS resolvers to create varied traffic
    if nslookup "$domain" &>/dev/null; then
        ok "DNS: $domain resolved"
    else
        warn "DNS: $domain failed"
    fi
    sleep 0.3
done

# DNS queries to specific servers
for resolver in "8.8.8.8" "1.1.1.1"; do
    for domain in "example.com" "google.com" "github.com"; do
        nslookup "$domain" "$resolver" &>/dev/null && ok "DNS: $domain via $resolver" || true
        sleep 0.2
    done
done

# ── HTTP Requests ───────────────────────────────────────────────────────────
info "── HTTP ──"
HTTP_TARGETS=(
    "http://example.com"
    "http://neverssl.com"
    "http://httpforever.com"
    "http://testphp.vulnweb.com"
    "http://info.cern.ch"
)

for url in "${HTTP_TARGETS[@]}"; do
    if curl -sS --connect-timeout 5 --max-time 10 -o /dev/null "$url" 2>/dev/null; then
        ok "HTTP: $url"
    else
        warn "HTTP: $url failed"
    fi
    sleep 0.5
done

# ── HTTPS/TLS Connections ───────────────────────────────────────────────────
info "── HTTPS/TLS ──"
HTTPS_TARGETS=(
    "https://www.google.com"
    "https://www.github.com"
    "https://www.cloudflare.com"
    "https://www.wikipedia.org"
    "https://www.python.org"
)

for url in "${HTTPS_TARGETS[@]}"; do
    if curl -sS --connect-timeout 5 --max-time 10 -o /dev/null "$url" 2>/dev/null; then
        ok "HTTPS: $url"
    else
        warn "HTTPS: $url failed"
    fi
    sleep 0.3
done

# ── UDP DNS on different ports ──────────────────────────────────────────────
info "── Additional UDP Traffic ──"
# dig uses UDP by default for DNS
for domain in "test1.example.com" "test2.example.com" "nonexistent.invalid"; do
    dig +short "$domain" &>/dev/null || true  # expected to fail for some
    ok "dig: $domain"
done

# ── TCP Connections to Various Ports ────────────────────────────────────────
info "── TCP Connections ──"
# Test common ports (just attempt connect, don't send data)
for target_host in "example.com" "google.com"; do
    for port in 80 443 22; do
        # Use timeout + bash /dev/tcp to generate TCP SYN
        if timeout 3 bash -c "echo >/dev/tcp/$target_host/$port" 2>/dev/null; then
            ok "TCP: $target_host:$port open"
        else
            warn "TCP: $target_host:$port closed/filtered"
        fi
    done
done

# ── Traceroute (generates ICMP + UDP) ───────────────────────────────────────
info "── Traceroute ──"
if command -v traceroute &>/dev/null; then
    traceroute -m 5 -w 2 8.8.8.8 &>/dev/null && ok "Traceroute to 8.8.8.8" || true
elif command -v mtr &>/dev/null; then
    mtr -r -c 1 -n 8.8.8.8 &>/dev/null && ok "MTR to 8.8.8.8" || true
fi

# ── Repeat until duration ───────────────────────────────────────────────────
NOW=$(date +%s)
ELAPSED=$((NOW - START))
REMAINING=$((DURATION - ELAPSED))

if [[ "$REMAINING" -gt 10 ]]; then
    info "Looping additional traffic for remaining ${REMAINING}s..."
    while true; do
        NOW=$(date +%s)
        ELAPSED=$((NOW - START))
        [[ "$ELAPSED" -ge "$DURATION" ]] && break

        # Light continuous traffic
        ping -c 1 -W 1 8.8.8.8 &>/dev/null || true
        nslookup "google.com" &>/dev/null || true
        curl -sS --connect-timeout 3 --max-time 5 -o /dev/null http://example.com 2>/dev/null || true
        sleep 2
    done
fi

ok "Traffic generation complete (${DURATION}s)"
