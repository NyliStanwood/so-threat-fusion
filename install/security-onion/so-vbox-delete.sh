#!/usr/bin/env bash
# Delete the Security Onion VM on bigtwin02, so 1.so-vbox-create.sh can build it again.
#   bash so-vbox-delete.sh             → clean shutdown, then delete the VM, its snapshots and its disk
#   bash so-vbox-delete.sh forwards    → the same, and also remove the SO port-forwards (so-web, so-ssh)
# Kept on purpose: the NAT Network so-net (Kali uses it too), the ISO in ~/isos, other VMs.
# Asks you to type the VM name before deleting. Run as marylin, without sudo.
# Guide: docs/install/SO-install-[upm-server-virtualbox].md (§3.3 "To start over")
set -euo pipefail

# --- Settings (keep in sync with 1.so-vbox-create.sh) ------------------------
VM_NAME="so-standalone"
BASE_FOLDER="$HOME/VirtualBox VMs"
NATNET="so-net"
VRDE_PORT=5901
SHUTDOWN_TIMEOUT=600           # seconds to wait for a clean shutdown (SO is slow to stop)

VM_DIR="$BASE_FOLDER/$VM_NAME"
DISK="$VM_DIR/$VM_NAME.vdi"

is_running() { VBoxManage list runningvms | grep -q "^\"$VM_NAME\" "; }

# --- Checks -----------------------------------------------------------------
command -v VBoxManage >/dev/null || { echo "VBoxManage not found: is VirtualBox installed?"; exit 1; }
case "${1:-}" in
  ""|forwards) ;;
  *) echo "Usage: bash $0 [forwards]"; exit 1 ;;
esac

if ! VBoxManage showvminfo "$VM_NAME" >/dev/null 2>&1; then
  echo "VM '$VM_NAME' is not registered, nothing to delete."
  [ -d "$VM_DIR" ] && echo "NOTE: the folder '$VM_DIR' still exists. Check it, then remove it by hand if it's a leftover."
  exit 0
fi

# --- What will be deleted ----------------------------------------------------
echo "This deletes:"
echo "  VM:        $VM_NAME ($(VBoxManage showvminfo "$VM_NAME" --machinereadable | sed -n 's/^VMState="\(.*\)"/\1/p'))"
echo "  Snapshots:"
VBoxManage snapshot "$VM_NAME" list 2>/dev/null | sed 's/^/             /' || echo "             (none)"
if [ -f "$DISK" ]; then
  echo "  Disk:      $DISK ($(du -h "$DISK" | cut -f1) used on the host)"
fi
[ "${1:-}" = "forwards" ] && echo "  Forwards:  so-web, so-ssh in $NATNET"
echo "Kept:        NAT Network $NATNET (forwards of other VMs, the DHCP reservation for $VM_NAME), the ISO, all other VMs"
echo
read -rp "Type the VM name ($VM_NAME) to confirm: " answer
[ "$answer" = "$VM_NAME" ] || { echo "Cancelled. Nothing was changed."; exit 1; }

# --- 1. Clean shutdown -------------------------------------------------------
if is_running; then
  echo "Shutting down cleanly (up to $SHUTDOWN_TIMEOUT s)..."
  VBoxManage controlvm "$VM_NAME" acpipowerbutton
  waited=0
  while is_running; do
    if [ "$waited" -ge "$SHUTDOWN_TIMEOUT" ]; then
      read -rp "Still running after $SHUTDOWN_TIMEOUT s. Power it off (like pulling the plug)? [y/N] " answer
      [ "$answer" = "y" ] || { echo "Cancelled. The VM is still running; nothing was deleted."; exit 1; }
      VBoxManage controlvm "$VM_NAME" poweroff
      sleep 5
      break
    fi
    sleep 5; waited=$((waited + 5))
  done
  echo "VM is off."
  # It leaves 'list runningvms' a moment before VirtualBox unlocks it (NS_ERROR_ABORT if too early)
  for _ in $(seq 1 30); do
    VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q '^SessionState="Unlocked"' && break
    sleep 2
  done
  sleep 3
fi

# --- 2. Delete the VM, its snapshots and the attached disk -------------------
VBoxManage unregistervm "$VM_NAME" --delete

# A disk that was never attached isn't removed by --delete
if VBoxManage list hdds | grep -qF "$DISK"; then
  VBoxManage closemedium disk "$DISK" --delete
fi

# --- 3. Optional: remove the SO port-forwards --------------------------------
if [ "${1:-}" = "forwards" ]; then
  for name in so-web so-ssh; do
    VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 delete "$name" 2>/dev/null \
      && echo "Removed forward $name" || echo "Forward $name not found"
  done
fi

# --- Checks -----------------------------------------------------------------
echo
echo "Result:"
VBoxManage list vms | grep -q "\"$VM_NAME\"" && echo "  ERROR: $VM_NAME is still registered" || echo "  OK: $VM_NAME is no longer registered"
VBoxManage list hdds | grep -qF "$VM_DIR/" && echo "  WARNING: a disk in $VM_DIR is still registered (VBoxManage list hdds)" || echo "  OK: no disk left registered"
if [ -d "$VM_DIR" ]; then
  echo "  WARNING: the folder '$VM_DIR' is still there:"
  ls -la "$VM_DIR" | sed 's/^/    /'
  echo "  Check it, then remove it by hand:  rm -rf \"$VM_DIR\""
else
  echo "  OK: folder $VM_DIR removed"
fi
ss -tln | grep -q "127.0.0.1:$VRDE_PORT " && echo "  WARNING: port $VRDE_PORT is still listening" || echo "  OK: VNC port $VRDE_PORT is free"

cat <<EOF

Next: build the VM again with
  bash ~/so-threat-fusion/install/security-onion/1.so-vbox-create.sh
EOF
