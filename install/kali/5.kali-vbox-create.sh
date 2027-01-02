#!/usr/bin/env bash
# Create the Kali attacker/injector VM next to so-standalone on bigtwin02 (VBoxManage, headless).
#   bash 5.kali-vbox-create.sh             → get a verified Kali VirtualBox image, create the VM
#                                            (disk, NICs on so-net + internal-net, VNC console). Does NOT start it.
#                                            The image in ~/isos/kali is checked first (GPG-signed SHA256SUMS + SHA256);
#                                            only if it's missing or invalid is 0.download-kali-bash.sh called.
#   bash 5.kali-vbox-create.sh forwards    → after first boot + 'sudo systemctl enable --now ssh' in Kali:
#                                            find Kali's IP, add the SSH port-forward and test it (safe to re-run)
#   bash 5.kali-vbox-create.sh snapshot    → power off cleanly, take the 'clean-install' snapshot, start again
# Only the image's .vdi is used: Kali's .vbox file is written by VirtualBox 7, the server runs 6.1.
# Pin a version:  KALI_VERSION=2026.4 bash 5.kali-vbox-create.sh   (default: newest image already in
#                 ~/isos/kali, otherwise the latest release; passed on to 0.download-kali-bash.sh)
# Needs 0.download-kali-bash.sh in the same folder as this script (both are in install/kali/ of the repository clone).
# VNC password:   VNC_PASSWORD=... bash 5.kali-vbox-create.sh       (asked for if not set)
# Run on bigtwin02 as marylin, no sudo. Guide: docs/install/kali-install-[upm-server-virtualbox].md
# On a Windows PC (Git Bash), HOME_get-SO_env.sh runs it with that machine's settings: every
# setting marked "env" can be overridden, e.g.  USE_VRDE=no START_TYPE=gui bash 5.kali-vbox-create.sh
set -euo pipefail

# --- Settings (NATNET, INTNET, BASE_FOLDER must match 1.so-vbox-create.sh) ---
VM_NAME="kali-injector"        # same name as in LAB_get-SO_env.sh
OS_TYPE="Debian_64"
CPUS="${CPUS:-2}"                                  # env
MEMORY_MB="${MEMORY_MB:-4096}"                     # env
BASE_FOLDER="${BASE_FOLDER:-$HOME/VirtualBox VMs}" # env
DL_DIR="${DL_DIR:-$HOME/isos/kali}"                # env. Download + extraction folder (no sudo for /mnt/hdd-group1)

NATNET="so-net"                # management + internet: SOC web UI at https://10.0.2.6
INTNET="internal-net"          # injection: seen by SO's monitoring NIC
# env. Kali's so-net address, reserved in DHCP before its first boot (10.0.2.5, as on the server;
# 10.0.2.15-.19 appear inside the EVTX samples). Empty = no reservation.
KALI_IP_RESERVE="${KALI_IP_RESERVE-10.0.2.5}"

USE_VRDE="${USE_VRDE:-yes}"    # env. "no" on a PC where Kali runs in a VirtualBox window
START_TYPE="${START_TYPE:-headless}"   # env. How the snapshot stage starts Kali again (gui on a PC)
VRDE_PORT=5902                 # Kali console (VNC), bound to 127.0.0.1 only (SO uses 5901)
SSH_HOST_PORT=2223             # server port → Kali SSH (SO uses 2222)
VNC_PASSWORD="${VNC_PASSWORD:-}"
SNAPSHOT="clean-install"
SHUTDOWN_TIMEOUT=300           # seconds to wait for a clean shutdown

KALI_VERSION="${KALI_VERSION:-}"   # empty = newest image already downloaded, else the latest release
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOWNLOAD_SCRIPT="${DOWNLOAD_SCRIPT:-$SCRIPT_DIR/0.download-kali-bash.sh}"

LEASES="$HOME/.config/VirtualBox/$NATNET-Dhcpd.leases"
SERVER="marylin@b5g-bigtwin02.dit.upm.es"
KALI_7Z=""                     # set by get_image
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ON_WINDOWS=yes
                        # VirtualBox on Windows keeps its files in %USERPROFILE%\.VirtualBox
                        if [ -n "${USERPROFILE:-}" ]; then
                          LEASES="$(cygpath -u "$USERPROFILE")/.VirtualBox/$NATNET-Dhcpd.leases"
                        fi ;;
  *)                    ON_WINDOWS=no ;;
esac

# --- Helpers ----------------------------------------------------------------
die() { echo "ERROR: $*" >&2; exit 1; }
vm_exists() { VBoxManage showvminfo "$VM_NAME" >/dev/null 2>&1; }
is_running() { VBoxManage list runningvms | grep -q "^\"$VM_NAME\" "; }

# ============================================================================
# Stage 1: get a verified image, create the VM
# ============================================================================

# Name of the image to look for in $DL_DIR: the pinned version, or the newest one there
local_image() {
  if [ -n "$KALI_VERSION" ]; then
    echo "kali-linux-$KALI_VERSION-virtualbox-amd64.7z"
  else
    find "$DL_DIR" -maxdepth 1 -name 'kali-linux-*-virtualbox-amd64.7z' -printf '%f\n' 2>/dev/null \
      | sort -V | tail -1 || true
  fi
}

# Offline check of an image already in $DL_DIR, with the files 0.download-kali-bash.sh left there:
# SHA256SUMS must carry a good GPG signature and list the image with a matching SHA256
image_is_valid() {
  local name="$1" status
  [ -n "$name" ] && [ -f "$DL_DIR/$name" ] || return 1
  [ -f "$DL_DIR/SHA256SUMS" ] && [ -f "$DL_DIR/SHA256SUMS.gpg" ] || { echo "    no SHA256SUMS/SHA256SUMS.gpg next to it"; return 1; }
  status=$(cd "$DL_DIR" && gpg --status-fd 1 --verify SHA256SUMS.gpg SHA256SUMS 2>/dev/null || true)
  echo "$status" | grep -q '^\[GNUPG:\] GOODSIG' || { echo "    SHA256SUMS has no good signature (key not imported?)"; return 1; }
  grep -q " \*\?$name\$" "$DL_DIR/SHA256SUMS" || { echo "    $name is not listed in SHA256SUMS"; return 1; }
  echo "    checking SHA256 of $name (a few GB, takes a moment)..."
  (cd "$DL_DIR" && grep " \*\?$name\$" SHA256SUMS | sha256sum -c --quiet -) || { echo "    SHA256 mismatch"; return 1; }
}

get_image() {
  KALI_7Z=$(local_image)
  echo "==> Checking for a verified image in $DL_DIR ..."
  if image_is_valid "$KALI_7Z"; then
    echo "  [OK] $KALI_7Z is already there and valid, no download needed."
    return
  fi

  echo "==> No valid image found: running $(basename "$DOWNLOAD_SCRIPT")"
  [ -f "$DOWNLOAD_SCRIPT" ] \
    || die "$DOWNLOAD_SCRIPT not found. Run this script from the repository clone (update it: cd ~/so-threat-fusion && git fetch origin && git reset --hard origin/main)"
  (cd "$DL_DIR" && KALI_VERSION="$KALI_VERSION" bash "$DOWNLOAD_SCRIPT") \
    || die "download or verification failed (see above). Do not use the image."

  KALI_7Z=$(local_image)
  [ -n "$KALI_7Z" ] && [ -f "$DL_DIR/$KALI_7Z" ] || die "no Kali VirtualBox image in $DL_DIR after the download"
  echo "==> Using $KALI_7Z"
}

extract_vdi() {
  cd "$DL_DIR"
  echo "==> Extracting the disk..."
  local z
  for z in 7z 7za 7zr "/c/Program Files/7-Zip/7z.exe" "/c/Program Files (x86)/7-Zip/7z.exe"; do   # the last two: 7-Zip on Windows
    if command -v "$z" >/dev/null; then
      "$z" x -y "$KALI_7Z" '*.vdi' -r >/dev/null
      return
    fi
  done
  # No 7-Zip and no sudo: the pure-Python extractor, installed for this user only
  if ! python3 -c 'import py7zr' 2>/dev/null; then
    echo "    7-Zip not found, installing py7zr for $(id -un)..."
    python3 -m pip install --user --quiet py7zr \
      || die "no 7z and no pip. Extract on the laptop and scp the .vdi to $DL_DIR/ (guide §4.3), then run again"
  fi
  python3 -m py7zr x "$KALI_7Z" .
}

create_vm() {
  command -v VBoxManage >/dev/null || die "VBoxManage not found: is VirtualBox installed?"
  if vm_exists; then
    echo "VM '$VM_NAME' already exists. Remove it first with:"
    echo "  VBoxManage unregistervm $VM_NAME --delete"
    echo "(this deletes its disk too; the .7z in $DL_DIR is kept, so a re-run only checks it and extracts again)"
    exit 1
  fi
  VBoxManage natnetwork list | grep -qw "$NATNET" \
    || die "NAT Network '$NATNET' not found: create it first (1.so-vbox-create.sh, or HOME_get-SO_env.sh)"
  if [ "$USE_VRDE" = "yes" ] && command -v ss >/dev/null 2>&1 && ss -tln | grep -q "127.0.0.1:$VRDE_PORT "; then
    die "port $VRDE_PORT is already in use on the server: change VRDE_PORT"
  fi
  local avail_mb
  avail_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || true)
  if [ -n "$avail_mb" ] && [ "$avail_mb" -lt $((MEMORY_MB + 2048)) ]; then
    echo "WARNING: only ${avail_mb} MB RAM available; Kali needs $MEMORY_MB MB + headroom"
  fi
  echo "VirtualBox $(VBoxManage --version)"

  mkdir -p "$DL_DIR"
  local vdi
  vdi=$(find "$DL_DIR" -name '*.vdi' | head -1)
  if [ -n "$vdi" ]; then
    echo "==> Reusing extracted disk: $vdi"
  else
    get_image
    extract_vdi
    vdi=$(find "$DL_DIR" -name '*.vdi' | head -1)
    [ -n "$vdi" ] || die "no .vdi found after extraction in $DL_DIR"
  fi

  # --- VM ---
  echo "==> Creating VM '$VM_NAME'..."
  VBoxManage createvm --name "$VM_NAME" --ostype "$OS_TYPE" --basefolder "$BASE_FOLDER" --register
  VBoxManage modifyvm "$VM_NAME" \
    --cpus "$CPUS" --memory "$MEMORY_MB" \
    --ioapic on --rtcuseutc on \
    --paravirtprovider kvm \
    --graphicscontroller vmsvga --vram 128 \
    --mouse usbtablet \
    --boot1 disk --boot2 none --boot3 none --boot4 none

  # --- Disk: moved into the VM folder, so 'unregistervm --delete' cleans everything ---
  local disk="$BASE_FOLDER/$VM_NAME/$VM_NAME.vdi"
  mv "$vdi" "$disk"
  VBoxManage storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci --portcount 1
  VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 --type hdd --medium "$disk" --nonrotational on

  # --- NICs: 1 = so-net (eth0), 2 = internal-net (eth1, Allow All so Wireshark sees what SO sees) ---
  VBoxManage modifyvm "$VM_NAME" \
    --nic1 natnetwork --nat-network1 "$NATNET" --nictype1 virtio --nicpromisc1 deny      --cableconnected1 on \
    --nic2 intnet     --intnet2 "$INTNET"      --nictype2 virtio --nicpromisc2 allow-all --cableconnected2 on

  # --- Reserve Kali's so-net address (before its first boot) ---
  if [ -n "$KALI_IP_RESERVE" ]; then
    VBoxManage dhcpserver modify --network="$NATNET" --vm="$VM_NAME" --nic=1 --fixed-address="$KALI_IP_RESERVE" \
      && echo "Reserved $KALI_IP_RESERVE for $VM_NAME (NIC 1) in the $NATNET DHCP server" \
      || echo "WARNING: could not reserve $KALI_IP_RESERVE for $VM_NAME"
    # a running DHCP server only loads the reservation after a restart
    VBoxManage dhcpserver restart --network="$NATNET" 2>/dev/null || true
  fi

  # --- Console (VNC Extension Pack, as for SO) ---
  if [ "$USE_VRDE" != "yes" ]; then
    echo "No remote console (USE_VRDE=$USE_VRDE): Kali runs in a VirtualBox window."
  elif VBoxManage list extpacks | grep -q "^Pack no.*VNC"; then
    if [ -z "$VNC_PASSWORD" ]; then
      read -rsp "create a VNC console password for Kali (8 characters): " VNC_PASSWORD; echo
    fi
    [ -n "$VNC_PASSWORD" ] || die "empty VNC password"
    VBoxManage modifyvm "$VM_NAME" --vrde on --vrdeextpack VNC \
      --vrdeaddress 127.0.0.1 --vrdeport "$VRDE_PORT" \
      --vrdeproperty VNCPassword="$VNC_PASSWORD"
  else
    echo "WARNING: no VNC Extension Pack, so no console."
  fi

  # --- Summary ---
  echo
  echo "Created '$VM_NAME':"
  VBoxManage showvminfo "$VM_NAME" --machinereadable \
    | grep -E '^(cpus|memory|vram|nic[12]|nat-network1|intnet2|nicpromisc[12]|vrde|vrdeport|vrdeaddress|"SATA-0-0")='
  # Match the file name: on Windows VBoxManage prints C:\...\kali-injector.vdi, not the Git Bash path
  VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q "^\"SATA-0-0\"=\".*$VM_NAME\.vdi\"" \
    || die "the disk is not attached to SATA port 0"

  if [ "$ON_WINDOWS" = yes ]; then
    cat <<EOF

Next steps (this PC):
  1. Start Kali in a window:  VBoxManage startvm $VM_NAME --type gui   (HOME_get-SO_env.sh does it for you)
  2. Log in as kali / kali, open a terminal:
              passwd                                   # change the default password
              sudo systemctl enable --now ssh
              sudo nmcli device set eth1 managed no     # no DHCP noise (until reboot; lasting fix: guide 7.1)
              sudo ip link set eth1 up
              ip -br a                                  # eth0 must show $KALI_IP_RESERVE
  3. Git Bash:  bash $0 forwards     (or run HOME_get-SO_env.sh again)
EOF
    [ -z "$KALI_7Z" ] || echo "The archive $DL_DIR/$KALI_7Z can be deleted once the VM works (keep it to re-create the VM without downloading)."
    return
  fi

  cat <<EOF

Next steps:
  1. Server:  VBoxManage startvm $VM_NAME --type headless
  2. Laptop:  ssh -L $VRDE_PORT:127.0.0.1:$VRDE_PORT $SERVER
              TigerVNC → localhost:$VRDE_PORT (the VNC console password above),
              then log in to Kali as kali / kali
  3. In Kali (console terminal):
              passwd                                   # change the default password
              sudo systemctl enable --now ssh
              sudo nmcli device set eth1 managed no     # no DHCP noise (until reboot; lasting fix: guide 7.1)
              sudo ip link set eth1 up
  4. Server:  bash $0 forwards
EOF
  [ -z "$KALI_7Z" ] || echo "The archive $DL_DIR/$KALI_7Z can be deleted once the VM works (keep it to re-create the VM without downloading)."
}

# ============================================================================
# Stage 2: SSH port-forward (Kali IP from the DHCP lease, like 4.so-vbox-fix-forwards.sh)
# ============================================================================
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

ssh_answers() {
  timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$SSH_HOST_PORT; head -1 <&3" 2>/dev/null | grep -q '^SSH-'
}

setup_forwards() {
  is_running || die "VM '$VM_NAME' is not running. Start it with:  VBoxManage startvm $VM_NAME --type headless"
  local kali_ip="${KALI_IP:-$(detect_ip)}"
  [ -n "$kali_ip" ] || die "no DHCP lease found on '$NATNET'. Run 'ip -br a' in Kali, then:  KALI_IP=<ip> bash $0 forwards"
  echo "Kali IP: $kali_ip"

  # Always delete first: 'natnetwork list' on VirtualBox 6.1 doesn't show the rules
  VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 delete kali-ssh 2>/dev/null || true
  VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 "kali-ssh:tcp:[127.0.0.1]:$SSH_HOST_PORT:[$kali_ip]:22"

  local i ok=0
  for i in 1 2 3; do
    if ssh_answers; then ok=1; break; fi
    sleep 2
  done
  if [ "$ok" -ne 1 ]; then
    echo "WARNING: port $SSH_HOST_PORT doesn't answer with an SSH banner."
    echo "         In Kali run 'sudo systemctl enable --now ssh' and check 'ip -br a', then run this again."
    exit 1
  fi

  if [ "$ON_WINDOWS" = yes ]; then
    cat <<EOF
  [OK] 127.0.0.1:$SSH_HOST_PORT → $kali_ip:22

On this PC:
  SSH:        ssh -p $SSH_HOST_PORT kali@127.0.0.1        (also VS Code Remote-SSH: host 127.0.0.1, port $SSH_HOST_PORT)
  Copy in:    scp -P $SSH_HOST_PORT <file> kali@127.0.0.1:~/

Then check section 8 of the Kali guide (SOC from Kali's browser, scapy frames on eth1 seen by SO), and run:
  bash $0 snapshot      (or HOME_get-SO_env.sh again)
EOF
    return
  fi

  cat <<EOF
  [OK] 127.0.0.1:$SSH_HOST_PORT → $kali_ip:22

From the laptop (UPM VPN on):
  SSH:      ssh -J $SERVER -p $SSH_HOST_PORT kali@127.0.0.1
  Copy in:  scp -J $SERVER -P $SSH_HOST_PORT <file> kali@127.0.0.1:~/
  Console:  ssh -L $VRDE_PORT:127.0.0.1:$VRDE_PORT $SERVER, then VNC to localhost:$VRDE_PORT

Then check §8 of the guide (SOC from Kali's browser, scapy frames on eth1 seen by SO), and run:
  bash $0 snapshot
EOF
}

# ============================================================================
# Stage 3: clean snapshot
# ============================================================================
take_snapshot() {
  vm_exists || die "VM '$VM_NAME' doesn't exist"
  if VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q "^SnapshotName[-0-9]*=\"$SNAPSHOT\"$"; then
    echo "Snapshot '$SNAPSHOT' already exists, nothing to do:"
    VBoxManage snapshot "$VM_NAME" list
    exit 0
  fi

  read -rp "Password changed, SSH on, eth1 set up (guide 7.1), This powers off Kali. [y/N] " answer
  [ "$answer" = "y" ] || { echo "Cancelled."; exit 1; }

  if is_running; then
    echo "Shutting down cleanly (up to $SHUTDOWN_TIMEOUT s)..."
    VBoxManage controlvm "$VM_NAME" acpipowerbutton
    local waited=0
    while is_running; do
      [ "$waited" -lt "$SHUTDOWN_TIMEOUT" ] || die "VM still running after $SHUTDOWN_TIMEOUT s. No snapshot taken; check the console."
      sleep 5; waited=$((waited + 5))
    done
  fi

  # The VM leaves 'list runningvms' a moment before VirtualBox unlocks it; acting
  # too early fails with "Failed to get a console object ... (NS_ERROR_ABORT)" (2026-12-07)
  echo "Waiting for VirtualBox to release the VM..."
  local _
  for _ in $(seq 1 30); do
    VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q '^SessionState="Unlocked"' && break
    sleep 2
  done
  sleep 3

  VBoxManage snapshot "$VM_NAME" take "$SNAPSHOT" --description "Kali: password changed, SSH on, eth1 unmanaged + eth1-up unit"
  VBoxManage snapshot "$VM_NAME" list
  VBoxManage startvm "$VM_NAME" --type "$START_TYPE"
}

case "${1:-}" in
  "")       create_vm ;;
  forwards) setup_forwards ;;
  snapshot) take_snapshot ;;
  *)        echo "Usage: bash $0 [forwards|snapshot]"; exit 1 ;;
esac
