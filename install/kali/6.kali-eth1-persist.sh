#!/usr/bin/env bash
# Makes Kali's eth1 (injection NIC on internal-net) keep its "up, no IP" state across reboots.
# Runs INSIDE the Kali VM as root (sudo bash 6.kali-eth1-persist.sh). Safe to run again.
# It is the scripted version of the manual steps in docs/install/kali-install-[upm-server-virtualbox].md, section 7.1,
# and HOME_get-SO_env.sh calls it over SSH before Kali's clean-install snapshot.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash $0" >&2; exit 1; }

# 1. NetworkManager never manages eth1, so it never gets an address
printf '[keyfile]\nunmanaged-devices=interface-name:eth1\n' > /etc/NetworkManager/conf.d/99-unmanaged-eth1.conf
systemctl reload NetworkManager

# 2. eth1 up at boot, IPv6 off on it (no neighbour-discovery noise into internal-net)
printf '%s\n' '[Unit]' 'Description=eth1 up, no IP (injection NIC, see kali guide 7.1)' \
  'After=network-pre.target' 'Wants=network-pre.target' '' \
  '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' \
  'ExecStartPre=/usr/sbin/sysctl -w net.ipv6.conf.eth1.disable_ipv6=1' \
  'ExecStart=/usr/sbin/ip link set eth1 up' '' \
  '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/eth1-up.service
systemctl daemon-reload
systemctl enable --now eth1-up.service

echo "eth1: $(nmcli -t -f DEVICE,STATE device status | grep '^eth1:') ; eth1-up: $(systemctl is-active eth1-up)"
ip -br a show eth1
