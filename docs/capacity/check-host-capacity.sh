#!/usr/bin/env bash
# Measure a Debian/Ubuntu host's real CPU, RAM, disk and virtualization support,
# to decide how many Security Onion student environments it can run.
# No root needed. If passwordless sudo is available, it also lists the RAM modules.
#
# Run:   bash check-host-capacity.sh
# Saves: ./capacity-<hostname>-<date>.txt  (copy it to docs/capacity/results/ in the repo)
# Guide: docs/capacity/host-capacity-check.md
set -u

# --- Per-student environment (see to-do/to-do-fase-0.md § 0E) ---------------
SO_RAM_GB=24        # SO Standalone minimum (docs.securityonion.net/en/2.4/hardware.html)
KALI_RAM_GB=4
SO_CPUS=4
KALI_CPUS=2
SO_DISK_GB=200
KALI_DISK_GB=40
WIN_RAM_GB=4         # Windows victim (Sysmon + Elastic Agent); set to 0 to leave it out
WIN_CPUS=2
WIN_DISK_GB=60
HOST_RESERVE_RAM_GB=4   # left for the host OS
VM_DIR="${VM_DIR:-$HOME}" # filesystem where the VMs would be stored

OUT="capacity-$(hostname)-$(date +%F).txt"

section() { printf '\n===== %s =====\n' "$1"; }
run()     { printf '\n$ %s\n' "$*"; bash -c "$*" 2>&1 || true; }

{
section "Host"
run "date -Is"
run "hostname -f"
run "grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release"
run "uname -r"
run "systemd-detect-virt || echo 'none (physical machine)'"   # is this host itself a VM?
run "uptime"

section "CPU"
run "lscpu | grep -E '^(Model name|Socket|Core|Thread|CPU\(s\)|Virtualization|L3)'"
run "nproc"
run "echo \"VT-x/AMD-V flags: \$(grep -Ec '(vmx|svm)' /proc/cpuinfo) (0 = disabled in BIOS or not supported)\""

section "Memory"
run "free -h"
run "grep -E '^(MemTotal|MemAvailable|SwapTotal)' /proc/meminfo"
if sudo -n true 2>/dev/null; then
  run "sudo dmidecode -t memory | grep -E '^\s+(Size|Type|Speed|Locator):' | grep -v 'No Module'"
  run "sudo dmidecode -t 16 | grep -E 'Maximum Capacity|Number Of Devices'"   # max RAM the board accepts
else
  echo; echo "(no passwordless sudo: skipping RAM module details from dmidecode)"
fi

section "Disk"
run "df -h -x tmpfs -x devtmpfs"
run "df -h \"$VM_DIR\""
run "lsblk -d -o NAME,SIZE,ROTA,TYPE,MODEL"   # ROTA=1 → spinning HDD (slow for Elasticsearch)

section "Hypervisor"
run "command -v VBoxManage && VBoxManage --version || echo 'VirtualBox not installed'"
run "VBoxManage list extpacks 2>/dev/null | grep -E 'Pack no|Version|Usable' || true"
run "VBoxManage list vms 2>/dev/null || true"
run "lsmod | grep -E '^(vboxdrv|kvm|kvm_intel|kvm_amd)' || echo 'no vboxdrv/kvm module loaded'"
run "ls -l /dev/kvm 2>/dev/null || echo 'no /dev/kvm'"
run "id"   # is the user in vboxusers / kvm?

section "Current load (what is already using the machine)"
run "ps -eo pid,user,%mem,%cpu,rss,comm --sort=-rss | head -n 11"

section "Summary"
ram_gb=$(awk '/^MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
avail_gb=$(awk '/^MemAvailable/ {printf "%d", $2/1024/1024}' /proc/meminfo)
cpus=$(nproc)
disk_gb=$(df -BG --output=avail "$VM_DIR" | tail -1 | tr -dc '0-9')
vtx=$(grep -Ec '(vmx|svm)' /proc/cpuinfo)

env_ram=$((SO_RAM_GB + KALI_RAM_GB + WIN_RAM_GB))
env_cpu=$((SO_CPUS + KALI_CPUS + WIN_CPUS))
env_disk=$((SO_DISK_GB + KALI_DISK_GB + WIN_DISK_GB))

fit_ram=$(( (ram_gb - HOST_RESERVE_RAM_GB) / env_ram )); [ "$fit_ram" -lt 0 ] && fit_ram=0
fit_cpu=$(( cpus / env_cpu ))
fit_disk=$(( disk_gb / env_disk ))
fit=$fit_ram; [ "$fit_cpu" -lt "$fit" ] && fit=$fit_cpu; [ "$fit_disk" -lt "$fit" ] && fit=$fit_disk

printf 'Total RAM: %s GB (available now: %s GB) | CPU threads: %s | Free disk in %s: %s GB | VT-x/AMD-V: %s\n' \
  "$ram_gb" "$avail_gb" "$cpus" "$VM_DIR" "$disk_gb" "$([ "$vtx" -gt 0 ] && echo yes || echo NO)"
printf 'One student environment (SO + Kali + Windows): %s GB RAM, %s CPUs, %s GB disk (full size, before linked clones)\n' \
  "$env_ram" "$env_cpu" "$env_disk"
printf 'Environments that fit by RAM: %s | by CPU (no overcommit): %s | by disk (full copies): %s\n' \
  "$fit_ram" "$fit_cpu" "$fit_disk"
printf '→ Estimated student environments on this host: %s\n' "$fit"
echo "Notes: RAM is the hard limit. CPUs can be overcommitted a bit. Linked clones and dynamic disks need much less disk than full copies."
} | tee "$OUT"

echo
echo "Saved to $OUT"
