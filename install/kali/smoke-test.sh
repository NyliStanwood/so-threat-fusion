#!/usr/bin/env bash
# Kali -> Security Onion smoke tests: send 5 kinds of crafted traffic on internal-net
# and print what SO should show for each (tcpdump, alerts, Hunt queries).
# Runs inside the Kali VM (kali-injector), as root:
#   sudo bash smoke-test.sh            # all 5 tests
#   sudo bash smoke-test.sh 3 4        # only tests 3 and 4
#   sudo T4_WAIT=0 bash smoke-test.sh 4      # test 4 without the pause between batches
# Before running: on SO, 'sudo tcpdump -nni enp0s8 not arp', and in SOC -> Detections,
# check that the rules listed below are enabled (2009582 is off by default).
# Guide: docs/data-sources/0.2.Kali-smoke-tests.md
set -euo pipefail

# --- Settings (must match the guide) -----------------------------------------
IFACE="${IFACE:-eth1}"               # Kali NIC on internal-net (no address)
ATTACKER_IP="203.0.113.10"           # tests 3-4: temporary "external" address on IFACE
VICTIM_IP="192.168.100.20"           # tests 3-4: fake internal victim
VICTIM_MAC="02:00:00:00:00:20"       # static neighbour entry, so the kernel never ARPs
T4_WAIT="${T4_WAIT:-60}"             # seconds between test 4's 3 and 10 SYNs
USER_HOME=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
WORKDIR="${WORKDIR:-$USER_HOME/smoke}"   # test 5's PCAP: the kali user's ~/smoke, not /root

# --- Helpers ------------------------------------------------------------------
die()  { echo "ERROR: $*" >&2; exit 1; }
step() { printf '\n=== %s  (%s UTC) ===\n' "$1" "$(date -u +%H:%M:%S)"; }
expect() { printf '  expect> %s\n' "$@"; }

# --- Checks -------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash $0 $*"

ip link show "$IFACE" >/dev/null 2>&1 || die "interface $IFACE not found"
if ! ip link show "$IFACE" | grep -q 'state \(UP\|UNKNOWN\)'; then
  echo "$IFACE is down, bringing it up"
  systemctl restart eth1-up 2>/dev/null || ip link set "$IFACE" up
  sleep 2
  ip link show "$IFACE" | grep -q 'state \(UP\|UNKNOWN\)' || die "$IFACE still down"
fi

missing=()
command -v nmap      >/dev/null || missing+=(nmap)
command -v hping3    >/dev/null || missing+=(hping3)
command -v tcpreplay >/dev/null || missing+=(tcpreplay)
command -v tcpdump   >/dev/null || missing+=(tcpdump)
python3 -c 'import scapy' 2>/dev/null || missing+=(python3-scapy)
if [ ${#missing[@]} -gt 0 ]; then
  echo "Installing: ${missing[*]}"
  apt-get update -qq && apt-get install -y -qq "${missing[@]}"
fi

TESTS=("$@")
[ ${#TESTS[@]} -gt 0 ] || TESTS=(1 2 3 4 5)
for t in "${TESTS[@]}"; do
  case "$t" in 1|2|3|4|5) ;; *) die "unknown test '$t' (use 1-5)";; esac
done
want() { local t; for t in "${TESTS[@]}"; do [ "$t" = "$1" ] && return 0; done; return 1; }

# --- Temporary address for tests 3-4, always removed on exit -----------------
ADDED_ADDR=0
cleanup() {
  [ "$ADDED_ADDR" -eq 1 ] || return 0
  ip neigh del "$VICTIM_IP" dev "$IFACE" 2>/dev/null || true
  ip route del "$VICTIM_IP/32" dev "$IFACE" 2>/dev/null || true
  ip addr del "$ATTACKER_IP/32" dev "$IFACE" 2>/dev/null || true
  echo; echo "Removed the temporary address from $IFACE:"; ip -br a show "$IFACE"
}
trap cleanup EXIT

add_temp_addr() {
  [ "$ADDED_ADDR" -eq 1 ] && return 0
  ip addr replace "$ATTACKER_IP/32" dev "$IFACE"
  ip route replace "$VICTIM_IP/32" dev "$IFACE" src "$ATTACKER_IP"
  ip neigh replace "$VICTIM_IP" lladdr "$VICTIM_MAC" dev "$IFACE" nud permanent
  ADDED_ADDR=1
  ip route get "$VICTIM_IP" | grep -q "dev $IFACE" || die "route to $VICTIM_IP doesn't use $IFACE"
}

echo "Smoke tests ${TESTS[*]} on $IFACE, started $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
echo "Alerts take 1-2 minutes to show up in SOC. Refresh the Alerts page."

# --- Test 1: one UDP packet with uid=0(root) ----------------------------------
if want 1; then
  step "Test 1: uid=0(root) in one UDP packet (Scapy)"
  IFACE="$IFACE" python3 - <<'EOF'
import os
from scapy.all import Ether, IP, UDP, Raw, sendp
sendp(Ether(dst="ff:ff:ff:ff:ff:ff")
      / IP(src="198.51.100.20", dst="192.168.100.10")
      / UDP(sport=4444, dport=50000)
      / Raw(b"uid=0(root) gid=0(root) groups=0(root)\n"),
      iface=os.environ["IFACE"], verbose=False)
print("sent 1 packet")
EOF
  expect "tcpdump: 198.51.100.20.4444 > 192.168.100.10.50000: UDP, length 39" \
         "alert:   GPL ATTACK_RESPONSE id check returned root (2100498)" \
         "hunt:    event.dataset:suricata.alert AND source.ip:198.51.100.20 | groupby rule.name"
fi

# --- Test 2: DNS query for a .su domain ----------------------------------------
if want 2; then
  step "Test 2: DNS query for update.example.su (Scapy)"
  IFACE="$IFACE" python3 - <<'EOF'
import os
from scapy.all import Ether, IP, UDP, DNS, DNSQR, sendp
sendp(Ether(dst="ff:ff:ff:ff:ff:ff")
      / IP(src="192.168.100.10", dst="8.8.8.8")
      / UDP(sport=53530, dport=53)
      / DNS(rd=1, qd=DNSQR(qname="update.example.su")),
      iface=os.environ["IFACE"], verbose=False)
print("sent 1 packet")
EOF
  expect "tcpdump: 192.168.100.10.53530 > 8.8.8.8.53: 0+ A? update.example.su. (35)" \
         "alert:   ET DNS Query for .su TLD (Soviet Union) Often Malware Related (2014169)" \
         "hunt:    event.dataset:zeek.dns AND source.ip:192.168.100.10"
fi

# --- Test 3: nmap SYN scan -------------------------------------------------------
if want 3; then
  step "Test 3: nmap SYN scan of $VICTIM_IP"
  add_temp_addr
  nmap -sS -Pn -n -e "$IFACE" --send-ip --max-retries 0 \
       -p 21,22,23,80,443,445,1433,1521,3306,3389,5432 "$VICTIM_IP" | grep -E '^[0-9]+/tcp|scanned' || true
  expect "nmap:    all 11 ports filtered (nothing replies)" \
         "tcpdump: 11 SYNs from $ATTACKER_IP, win 1024" \
         "alerts:  ET SCAN NMAP -sS window 1024 (2009582, off by default: enable it in Detections)" \
         "         ET SCAN Suspicious inbound to MSSQL 1433 / Oracle SQL 1521 / mySQL 3306 / PostgreSQL 5432" \
         "hunt:    event.dataset:suricata.alert AND source.ip:$ATTACKER_IP | groupby rule.name destination.port" \
         "hunt:    event.dataset:zeek.conn AND source.ip:$ATTACKER_IP | groupby destination.port connection.state   (S0)"
fi

# --- Test 4: hping3 below and above the SSH scan threshold --------------------
if want 4; then
  step "Test 4: hping3, 3 SYNs to port 22 (below the threshold)"
  add_temp_addr
  hping3 -S -p 22 -c 3 -i u300000 "$VICTIM_IP" 2>&1 | grep -E '^HPING|transmitted' || true
  if [ "$T4_WAIT" -gt 0 ]; then
    echo "Waiting ${T4_WAIT}s. Check SOC now: there must be NO 'ET SCAN Potential SSH Scan' alert yet."
    sleep "$T4_WAIT"
  fi
  step "Test 4: hping3, 10 SYNs to port 22 (above the threshold)"
  hping3 -S -p 22 -c 10 -i u300000 "$VICTIM_IP" 2>&1 | grep -E '^HPING|transmitted' || true
  expect "hping3:  first line says (eth1 $VICTIM_IP); 100% packet loss is normal" \
         "tcpdump: 3 then 10 SYNs to $VICTIM_IP.22, win 512" \
         "alert:   ET SCAN Potential SSH Scan (2001219) x 1, only after the 10" \
         "hunt:    event.dataset:suricata.alert AND destination.port:22 | groupby rule.name source.ip"
fi

# --- Test 5: full HTTP .exe download, crafted and replayed --------------------
if want 5; then
  step "Test 5: HTTP download of invoice.exe (Scapy PCAP + tcpreplay)"
  mkdir -p "$WORKDIR"
  PCAP="$WORKDIR/exe-download.pcap"
  PCAP="$PCAP" python3 - <<'EOF'
"""Write a complete HTTP session (client downloads a fake .exe) to $PCAP."""
import os, struct, time
from scapy.all import Ether, IP, TCP, Raw, wrpcap

C_MAC, S_MAC = "02:00:00:00:00:10", "02:00:00:00:00:80"
C_IP, S_IP = "192.168.100.10", "198.51.100.80"
CP, SP = 49812, 80

# Fake PE: "MZ", e_lfanew at 0x3c pointing to 0x40, "PE\0\0" at 0x40
body = b"MZ" + b"\x90" * 0x3a + struct.pack("<I", 0x40)
body += b"PE\x00\x00" + b"\x4c\x01" + b"\x00" * 58
body += b"This program cannot be run in DOS mode.\r\n" + b"\x00" * 128

req = (f"GET /invoice.exe HTTP/1.1\r\nHost: {S_IP}\r\n"
       "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
       "Accept: */*\r\n\r\n").encode()
resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\n"
        b"Content-Length: " + str(len(body)).encode() +
        b"\r\nConnection: close\r\n\r\n" + body)

c = Ether(src=C_MAC, dst=S_MAC) / IP(src=C_IP, dst=S_IP)   # client -> server
s = Ether(src=S_MAC, dst=C_MAC) / IP(src=S_IP, dst=C_IP)   # server -> client
cs, ss = 1000, 5000                                        # initial sequence numbers
rq, rs = len(req), len(resp)

pkts = [
    c / TCP(sport=CP, dport=SP, flags="S",  seq=cs),
    s / TCP(sport=SP, dport=CP, flags="SA", seq=ss,          ack=cs + 1),
    c / TCP(sport=CP, dport=SP, flags="A",  seq=cs + 1,      ack=ss + 1),
    c / TCP(sport=CP, dport=SP, flags="PA", seq=cs + 1,      ack=ss + 1) / Raw(req),
    s / TCP(sport=SP, dport=CP, flags="A",  seq=ss + 1,      ack=cs + 1 + rq),
    s / TCP(sport=SP, dport=CP, flags="PA", seq=ss + 1,      ack=cs + 1 + rq) / Raw(resp),
    c / TCP(sport=CP, dport=SP, flags="A",  seq=cs + 1 + rq, ack=ss + 1 + rs),
    s / TCP(sport=SP, dport=CP, flags="FA", seq=ss + 1 + rs, ack=cs + 1 + rq),
    c / TCP(sport=CP, dport=SP, flags="FA", seq=cs + 1 + rq, ack=ss + 2 + rs),
    s / TCP(sport=SP, dport=CP, flags="A",  seq=ss + 2 + rs, ack=cs + 2 + rq),
]
t0 = time.time()
for i, p in enumerate(pkts):
    p.time = t0 + i * 0.05          # 50 ms apart, so tcpreplay keeps the order and pace
wrpcap(os.environ["PCAP"], pkts)
print(f"wrote {os.environ['PCAP']}: {len(pkts)} packets, body {len(body)} bytes")
EOF
  [ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:" "$WORKDIR"
  n=$(tcpdump -nr "$PCAP" 2>/dev/null | wc -l)
  [ "$n" -eq 10 ] || die "$PCAP has $n packets, expected 10"
  tcpreplay -q -i "$IFACE" "$PCAP" 2>&1 | grep -E 'Actual|Failed' || true
  expect "tcpdump: the 10 packets of 192.168.100.10.49812 <-> 198.51.100.80.80" \
         "alerts:  ET INFO PE EXE or DLL Windows file download HTTP (2018959)" \
         "         ET MALWARE Possible Malicious Invoice EXE" \
         "         ET HUNTING Suspicious Fake Windows User-Agent in HTTP Header (2063592)" \
         "         ET INFO Executable Download from dotted-quad Host (2016141)" \
         "         ET HUNTING SUSPICIOUS Dotted Quad Host MZ Response (2021076)" \
         "hunt:    network.community_id:\"<value from the alert>\" | groupby event.dataset" \
         "         -> suricata.alert, zeek.conn (SF), zeek.http, zeek.file"
fi

echo
echo "Done at $(date -u +%H:%M:%S) UTC. Fill in the Results table in docs/data-sources/0.2.Kali-smoke-tests.md."
