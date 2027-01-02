#!/usr/bin/env bash
# Create the Security Onion Standalone VM with VBoxManage: on bigtwin02 (headless, the defaults
# below) or on a Windows PC from Git Bash (HOME_get-SO_env.sh passes that machine's settings).
# Creates the NAT Network, the VM, its disk, both NICs, SO's DHCP reservation and the console
# (VRDE); it does NOT start the VM. Run:  bash 1.so-vbox-create.sh
# Any setting marked "env" can be overridden:  MEMORY_MB=16384 CPUS=4 bash 1.so-vbox-create.sh
# (the VNC console password is asked for, or pass it as VNC_PASSWORD=... bash 1.so-vbox-create.sh)
# Guide: docs/install/SO-plan-for-upm-server-VirtualBox.md
set -euo pipefail

# --- Settings ---------------------------------------------------------------
VM_NAME="so-standalone"
OS_TYPE="Oracle_64"            # list options: VBoxManage list ostypes | grep -i oracle
CPUS="${CPUS:-8}"              # env. Was 16: soft lockups and load ~150 under VBox 6.1 (2026-12-07)
MEMORY_MB="${MEMORY_MB:-65536}"   # env. 64 GB on the server; 16384 on the local PC
DISK_GB="${DISK_GB:-400}"      # env
BASE_FOLDER="${BASE_FOLDER:-$HOME/VirtualBox VMs}"                    # env
ISO="${ISO:-$HOME/isos/securityonion-2.4.211-20260407.iso}"          # env. No sudo for /mnt/hdd-group1

NATNET="so-net"                # management + internet (same as the laptop setup)
NATNET_CIDR="10.0.2.0/24"
# env. DHCP lease length of so-net in seconds (VirtualBox's default is 600). Long leases avoid renewals during SO's
# long setup, where a missed renewal cost the VM its address. Empty = leave VirtualBox's default.
DHCP_LEASE_SECONDS="${DHCP_LEASE_SECONDS-86400}"
INTNET="internal-net"          # monitor / sniffing, isolated
# env. SO's management address, reserved in so-net's DHCP before SO's setup (SO keeps the IP it
# gets during setup; the repo expects 10.0.2.6, and 10.0.2.15-.19 appear inside the EVTX samples).
# Empty = no reservation (then 3.so-vbox-afterinstall.sh reserves whatever SO got).
SO_IP="${SO_IP-10.0.2.6}"

USE_VRDE="${USE_VRDE:-yes}"    # env. "no" on a PC where the VM runs in a VirtualBox window
VRDE_PORT=5901                 # installer console (VNC), bound to 127.0.0.1 only
VNC_PASSWORD="${VNC_PASSWORD:-}"   # console password; asked for below if not set

# --- Checks -----------------------------------------------------------------
command -v VBoxManage >/dev/null || { echo "VBoxManage not found: is VirtualBox installed?"; exit 1; }
[ -f "$ISO" ] || { echo "ISO not found: $ISO"; exit 1; }
if VBoxManage showvminfo "$VM_NAME" >/dev/null 2>&1; then
  echo "VM '$VM_NAME' already exists. Nothing was changed."
  echo "To start over (shuts it down cleanly, then deletes the VM, its snapshots and its disk):"
  echo "  bash \"$(dirname "$0")/so-vbox-delete.sh\""
  exit 1
fi
echo "VirtualBox $(VBoxManage --version)"

# --- 1. NAT Network (management) --------------------------------------------
# The NAT engine is its own process (VBoxNetNAT). "natnetwork start" fails without a word while the DHCP server
# runs on its own (for example after "dhcpserver restart"), and then no VM can use the network: check, and repair.
natnet_running() {
  if command -v tasklist >/dev/null 2>&1; then tasklist 2>/dev/null | grep -qi "VBoxNetNAT"   # Git Bash
  else pgrep -f VBoxNetNAT >/dev/null 2>&1; fi
}
start_natnet() {
  VBoxManage natnetwork start --netname "$NATNET" 2>/dev/null || true   # fails harmlessly if running
  sleep 3
  if ! natnet_running; then
    VBoxManage dhcpserver stop --network="$NATNET" 2>/dev/null || true
    VBoxManage natnetwork start --netname "$NATNET" 2>/dev/null || true
    sleep 3
    natnet_running || echo "WARNING: the NAT engine (VBoxNetNAT) is not running: VMs on $NATNET won't get an address. Try: VBoxManage natnetwork start --netname $NATNET"
  fi
}
if VBoxManage natnetwork list | grep -qw "$NATNET"; then
  echo "NAT Network '$NATNET' already exists, reusing it"
else
  VBoxManage natnetwork add --netname "$NATNET" --network "$NATNET_CIDR" --enable --dhcp on
fi
start_natnet
# Long leases. The DHCP server only exists once the network has started, and takes the change after a restart
# (the NAT engine is already up by now, so the restart is safe).
if [ -n "$DHCP_LEASE_SECONDS" ]; then
  if VBoxManage dhcpserver modify --network="$NATNET" --default-lease-time="$DHCP_LEASE_SECONDS" --max-lease-time="$DHCP_LEASE_SECONDS"; then
    VBoxManage dhcpserver restart --network="$NATNET"
  else
    echo "WARNING: could not set the DHCP lease time on $NATNET"
  fi
fi

# --- 2. VM ------------------------------------------------------------------
VBoxManage createvm --name "$VM_NAME" --ostype "$OS_TYPE" --basefolder "$BASE_FOLDER" --register

VBoxManage modifyvm "$VM_NAME" \
  --cpus "$CPUS" --memory "$MEMORY_MB" \
  --ioapic on --pae on --rtcuseutc on \
  --paravirtprovider kvm \
  --nestedpaging on --largepages on \
  --graphicscontroller vmsvga --vram 16 \
  --boot1 dvd --boot2 disk --boot3 none --boot4 none

# --- 3. Network adapters ----------------------------------------------------
# NIC 1: management (SO setup → management interface, DHCP)
# NIC 2: monitor (SO setup → monitor interface; promiscuous so Zeek/Suricata see all traffic)
VBoxManage modifyvm "$VM_NAME" \
  --nic1 natnetwork --nat-network1 "$NATNET" --nictype1 virtio --nicpromisc1 deny     --cableconnected1 on \
  --nic2 intnet     --intnet2 "$INTNET"      --nictype2 virtio --nicpromisc2 allow-all --cableconnected2 on

# --- 3b. Reserve SO's management address (before SO's setup) -------------------
if [ -n "$SO_IP" ]; then
  if VBoxManage dhcpserver modify --network="$NATNET" --vm="$VM_NAME" --nic=1 --fixed-address="$SO_IP"; then
    echo "Reserved $SO_IP for $VM_NAME (NIC 1) in the $NATNET DHCP server"
    VBoxManage dhcpserver restart --network="$NATNET" || echo "WARNING: could not restart the DHCP server: the reservation may not apply"
  else
    echo "WARNING: could not reserve $SO_IP. Check the address in SO's setup summary before confirming it."
  fi
fi

# --- 4. Disk (SATA) + ISO (IDE) ---------------------------------------------
# Disk on SATA port 0 (guest: sda). DVD on IDE, as on the laptop: this layout
# is the one that installed successfully on bigtwin02 (2026-11-07).
DISK="$BASE_FOLDER/$VM_NAME/$VM_NAME.vdi"
VBoxManage createmedium disk --filename "$DISK" --size $((DISK_GB * 1024)) --format VDI   # dynamically allocated
# Host I/O cache on: Elasticsearch writes constantly, and without it the guest stalled on disk (2026-12-07)
VBoxManage storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci --portcount 1 --hostiocache on
VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 --type hdd      --medium "$DISK" --nonrotational on
VBoxManage storagectl "$VM_NAME" --name IDE --add ide --controller PIIX4
VBoxManage storageattach "$VM_NAME" --storagectl IDE  --port 1 --device 0 --type dvddrive --medium "$ISO"

# --- 4b. Serial port → log file (kernel/installer messages for debugging) -----
# Only filled when the kernel is booted with console=ttyS0 (see 2.so-vbox-boot-installer.sh).
VBoxManage modifyvm "$VM_NAME" --uart1 0x3F8 4 --uartmode1 file "$HOME/so-serial.log"

# --- 5. Console (VRDE via the VNC Extension Pack) ---------------------------
# bigtwin02 has the open-source "VNC" pack (not Oracle's RDP pack): use a VNC viewer.
# RDP variant of this script: so-vbox-create(USES ORACLE RDP EXTTENSION PACK).sh
if [ "$USE_VRDE" != "yes" ]; then
  echo "No remote console (USE_VRDE=$USE_VRDE): the VM runs in a VirtualBox window."
elif VBoxManage list extpacks | grep -q "^Pack no.*VNC"; then
  if [ -z "$VNC_PASSWORD" ]; then
    read -rsp "create a VNC console password (8 characters): " VNC_PASSWORD; echo
  fi
  VBoxManage modifyvm "$VM_NAME" --vrde on --vrdeextpack VNC \
    --vrdeaddress 127.0.0.1 --vrdeport "$VRDE_PORT" \
    --vrdeproperty VNCPassword="$VNC_PASSWORD"
  echo "Console: VNC on 127.0.0.1:$VRDE_PORT (reach it through an SSH tunnel)"
else
  echo "WARNING: no VNC Extension Pack, so no console."
  echo "         Use the screenshot/keyboard fallback in the guide (section 7)."
fi

# --- Summary ----------------------------------------------------------------
echo
echo "Created '$VM_NAME':"
VBoxManage showvminfo "$VM_NAME" --machinereadable \
  | grep -E '^(cpus|memory|nestedpaging|largepages|nic[12]|nat-network1|intnet2|nicpromisc[12]|vrde|vrdeport|vrdeaddress|uartmode1|"SATA-0-0"|"IDE-1-0")='

# VBox 6.1 doesn't show the host I/O cache in showvminfo: read it from the .vbox file
grep -o 'name="SATA"[^>]*useHostIOCache="[a-z]*"' "$BASE_FOLDER/$VM_NAME/$VM_NAME.vbox" \
  || echo "WARNING: host I/O cache is not on for the SATA controller"

# Without a disk the SO installer stops with "/tmp/part-include: No such file" (hidden behind the boot splash).
# Compare the file name only: on Windows VBoxManage prints C:\...\so-standalone.vdi, not the Git Bash path.
SATA0=$(VBoxManage showvminfo "$VM_NAME" --machinereadable | sed -n 's/^"SATA-0-0"="\(.*\)"/\1/p')
case "$SATA0" in
  *"$VM_NAME.vdi") ;;
  *) echo "ERROR: the disk is not attached to SATA port 0 (found: '$SATA0'). Fix this before booting."; exit 1 ;;
esac
echo
echo "Boot the installer with:  bash 2.so-vbox-boot-installer.sh"
