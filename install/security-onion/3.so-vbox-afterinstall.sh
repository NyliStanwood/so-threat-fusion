#!/usr/bin/env bash
# After the Security Onion install and setup wizard: IP reservation, port-forwards, then clean snapshot.
#   bash 3.so-vbox-afterinstall.sh             → Step 5: reserve the VM's IP in DHCP + web UI/SSH port-forwards (safe to re-run)
#   bash 3.so-vbox-afterinstall.sh snapshot    → Step 6: power off, eject ISO, snapshot, start again
# Run the snapshot stage only once 'sudo so-status' inside the VM is healthy: it is the lab's reset point.
# The IP is read from VirtualBox's DHCP lease (the VM must be running). To skip detection:
#   SO_IP=10.0.2.x bash 3.so-vbox-afterinstall.sh
# Run on bigtwin02. Guide: docs/install/SO-install-[upm-server-virtualbox].md (§5-6)
set -euo pipefail

# --- Settings ---------------------------------------------------------------
VM_NAME="so-standalone"
NATNET="so-net"
SNAPSHOT="clean-install"
SHUTDOWN_TIMEOUT=600           # seconds to wait for a clean shutdown
START_TYPE="${START_TYPE:-headless}"   # env: how to start the VM again after the snapshot (gui on a PC)
LEASES="$HOME/.config/VirtualBox/$NATNET-Dhcpd.leases"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ON_WINDOWS=yes
                        # VirtualBox on Windows keeps its files in %USERPROFILE%\.VirtualBox
                        if [ -n "${USERPROFILE:-}" ]; then
                          LEASES="$(cygpath -u "$USERPROFILE")/.VirtualBox/$NATNET-Dhcpd.leases"
                        fi ;;
  *)                    ON_WINDOWS=no ;;
esac

is_running() { VBoxManage list runningvms | grep -q "^\"$VM_NAME\" "; }
vminfo()     { VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q "$1"; }

# Management IP from the DHCP lease of NIC 1 (same method as 4.so-vbox-fix-forwards.sh).
# SO keeps the address it was set up with, so this must match the IP shown at the end of the wizard.
detect_ip() {
  local mac ip
  mac=$(VBoxManage showvminfo "$VM_NAME" --machinereadable | sed -n 's/^macaddress1="\(.*\)"/\1/p' \
    | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
  ip=$(VBoxManage dhcpserver findlease --network="$NATNET" --mac-address="$mac" 2>/dev/null \
    | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
  if [ -z "$ip" ] && [ -f "$LEASES" ]; then
    ip=$(tr '\n' ' ' < "$LEASES" | grep -oiE "mac=\"$mac\"[^>]*>[[:space:]]*<Address value=\"[0-9.]+" \
      | tail -1 | grep -oE '[0-9.]+$' || true)
  fi
  echo "$ip"
}

# (Re)create a port-forward. Always delete first: 'natnetwork list' on VirtualBox 6.1
# doesn't show the rules, so an existing one (e.g. old IP) can't be detected
forward() {
  local name="$1" host_port="$2" guest_port="$3"
  VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 delete "$name" 2>/dev/null || true
  VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 "$name:tcp:[127.0.0.1]:$host_port:[$SO_IP]:$guest_port"
}

# --- Step 5: IP reservation + port-forwards ------------------------------------
setup_forwards() {
  if [ -z "${SO_IP:-}" ]; then
    is_running || { echo "ERROR: VM '$VM_NAME' is not running, so its IP can't be detected. Start it with:"
                    echo "  VBoxManage startvm $VM_NAME --type headless"; exit 1; }
    SO_IP=$(detect_ip)
    [ -n "$SO_IP" ] || { echo "ERROR: no DHCP lease found for '$VM_NAME' on '$NATNET'."
                         echo "Run 'ip -br a' in the VM console, then:  SO_IP=<ip> bash $0"; exit 1; }
  fi
  echo "SO management IP: $SO_IP"

  # Reserve the IP for this VM (by VM name + NIC 1), so DHCP never hands it another one:
  # SO stops working if its management IP changes. Survives deleting and recreating the VM
  # with the same name. Takes effect the next time the NAT Network's DHCP starts; the
  # current lease already matches, so nothing needs restarting now.
  if VBoxManage dhcpserver modify --network="$NATNET" --vm="$VM_NAME" --nic=1 --fixed-address="$SO_IP"; then
    echo "Reserved $SO_IP for $VM_NAME (NIC 1) in the $NATNET DHCP server"
  else
    echo "WARNING: could not reserve $SO_IP in DHCP. If the IP ever changes, run 4.so-vbox-fix-forwards.sh"
  fi

  forward so-web 8443 443
  forward so-ssh 2222 22
  sleep 1
  if command -v ss >/dev/null 2>&1; then
    ss -tln | grep -E ':(8443|2222) ' || echo "WARNING: ports 8443/2222 are not listening yet"
  else    # Git Bash: Windows' netstat
    netstat -an 2>/dev/null | grep -E '127\.0\.0\.1:(8443|2222) .*LISTEN' || echo "WARNING: ports 8443/2222 are not listening yet"
  fi

  if [ "$ON_WINDOWS" = yes ]; then
    cat <<EOM

Port-forwards point to $SO_IP. On this PC:
  SSH to SO:  ssh -p 2222 onionsec@127.0.0.1      (Git Bash; use the user you created in the installer)
              (after a reinstall, first clear the old host key:  ssh-keygen -R "[127.0.0.1]:2222")
  Web UI:     from the Kali VM's browser: https://$SO_IP
              (Windows can't reach so-net, and SO redirects https://127.0.0.1:8443 to https://$SO_IP)

Inside SO, check the services:  sudo so-status
When they are healthy, run:     bash $0 snapshot
EOM
    return
  fi

  cat <<EOM

Port-forwards point to $SO_IP. From the laptop (UPM VPN on):
  Web UI:     ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 -D 1080 onionsec@127.0.0.1
              Firefox: manual proxy, SOCKS v5 localhost:1080, Proxy DNS on
              then browse to https://$SO_IP
  SSH to SO:  ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 onionsec@127.0.0.1
  (after a reinstall, first clear the old host key on the laptop:  ssh-keygen -R "[127.0.0.1]:2222")

Inside SO, check the services:  sudo so-status
When they are healthy, run:     bash $0 snapshot
EOM
}

# --- Step 6: eject ISO + snapshot of the powered-off VM -----------------------
take_snapshot() {
  if VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q "^SnapshotName[-0-9]*=\"$SNAPSHOT\"$"; then
    echo "Snapshot '$SNAPSHOT' already exists, nothing to do:"
    VBoxManage snapshot "$VM_NAME" list
    exit 0
  fi

  read -rp "Did 'sudo so-status' show all services OK? This powers off the VM. [y/N] " answer
  [ "$answer" = "y" ] || { echo "Cancelled."; exit 1; }

  if is_running; then
    echo "Shutting down cleanly (up to $SHUTDOWN_TIMEOUT s)..."
    VBoxManage controlvm "$VM_NAME" acpipowerbutton
    waited=0
    while is_running; do
      if [ "$waited" -ge "$SHUTDOWN_TIMEOUT" ]; then
        echo "ERROR: VM still running after $SHUTDOWN_TIMEOUT s. No snapshot taken; check the console."
        exit 1
      fi
      sleep 5; waited=$((waited + 5))
    done
  fi

  # The VM leaves 'list runningvms' a moment before VirtualBox unlocks it; changing it
  # too early fails with "Failed to get a console object ... (NS_ERROR_ABORT)" (2026-12-07)
  echo "Waiting for VirtualBox to release the VM..."
  for _ in $(seq 1 30); do
    vminfo "^VMState=\"poweroff\"" && vminfo "^SessionState=\"Unlocked\"" && break
    sleep 2
  done
  sleep 3

  # Eject the ISO if it's still there (usually done in Step 4)
  if ! vminfo '^"IDE-1-0"="emptydrive"'; then
    VBoxManage storageattach "$VM_NAME" --storagectl IDE --port 1 --device 0 --type dvddrive --medium emptydrive
  fi
  VBoxManage snapshot "$VM_NAME" take "$SNAPSHOT" --description "SO 2.4.211 standalone, fresh setup"
  VBoxManage snapshot "$VM_NAME" list
  VBoxManage startvm "$VM_NAME" --type "$START_TYPE"
}

case "${1:-}" in
  "")       setup_forwards ;;
  snapshot) take_snapshot ;;
  *)        echo "Usage: bash $0 [snapshot]"; exit 1 ;;
esac
