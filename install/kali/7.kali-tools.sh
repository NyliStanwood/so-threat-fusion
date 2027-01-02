#!/usr/bin/env bash
# Installs the tools the data-source scripts and smoke tests need and Kali's VirtualBox image may lack.
# Runs INSIDE the Kali VM as root (sudo bash 7.kali-tools.sh). Safe to run again. Needs internet (eth0).
# HOME_get-SO_env.sh calls it over SSH before Kali's clean-install snapshot.
# The tools and what uses them: docs/data-sources/0.1.Kali-injection-tools.md.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash $0" >&2; exit 1; }

# In a function with no stdin: the script may arrive on stdin (ssh ... | sudo bash), and apt would eat it
main() {
  export DEBIAN_FRONTEND=noninteractive   # no questions (tshark asks about non-root capture)
  apt-get update -qq
  # tshark brings capinfos and editcap
  apt-get install -y -qq tshark suricata 7zip tcpreplay python3-scapy nmap hping3 tcpdump
  suricata-update                              # ET rules -> /var/lib/suricata/rules/suricata.rules
  systemctl disable --now suricata             # only run offline on PCAPs, never as a live sensor

  missing=()
  for t in tshark capinfos editcap suricata 7z tcpreplay tcpreplay-edit nmap hping3 tcpdump; do
    command -v "$t" >/dev/null || missing+=("$t")
  done
  [ "${#missing[@]}" -eq 0 ] || { echo "Still missing: ${missing[*]}" >&2; exit 1; }
  suricata -V
  echo "Kali tools: all installed."
}
main </dev/null
