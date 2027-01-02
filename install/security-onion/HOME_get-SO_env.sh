#!/usr/bin/env bash
# Install the lab on this PC from scratch (Kali + Security Onion): Git Bash on Windows (also works on Linux).
# Runs the install scripts in order, with this machine's settings:
#   so-net                       the NAT Network, first (both VMs use it)
#   ../kali/5.kali-vbox-create.sh  Kali: verified image (0.download-kali-bash.sh), VM kali-injector
#                                (4 GB, 2 CPUs), address 10.0.2.5 reserved, started in a window; later runs:
#                                its SSH port-forward (127.0.0.1:2223) and its clean-install snapshot
#   0.download-so-bash.sh        SO ISO download + SHA256/GPG check (skips the download if a verified ISO is there)
#   1.so-vbox-create.sh          the SO VM (16 GB, 4 CPUs, 200 GB, 2 NICs), SO's address reserved (10.0.2.6)
#   2.so-vbox-boot-installer.sh  boots SO's installer in a VirtualBox window
#   --- you: Kali's first-boot steps, SO's OS install and setup wizard (docs/install/SO-install-[local-virtualbox].md) ---
#   3.so-vbox-afterinstall.sh    SO's port-forwards, then its clean-install snapshot
# Kali comes before SO's install: it needs only so-net, its first-boot steps fit while SO installs,
# and its browser is ready for SOC when SO's setup ends. The install has manual parts, so run this
# script again after each one: it looks at both VMs and continues where it left off.
# Skip Kali:  WITH_KALI=no bash install/security-onion/HOME_get-SO_env.sh
#   bash install/security-onion/HOME_get-SO_env.sh
# Settings can be overridden:  MEMORY_MB=20480 CPUS=6 bash install/security-onion/HOME_get-SO_env.sh
# If a pre-built lab OVA ($OVAFILE) is found, importing it is offered instead (the OVA isn't built
# yet: to-do fase 0, 0E; that path is untested).
# Checklist and decisions: to-do/to-do-fase-0.md, section 0F.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

# --- Settings for this machine (passed on to the numbered scripts) -----------------
VM_NAME="so-standalone"                        # the same name in every script of this folder
export CPUS="${CPUS:-4}"
export MEMORY_MB="${MEMORY_MB:-16384}"         # below SO's current 24 GB minimum: see the local guide, section 1
export DISK_GB="${DISK_GB:-200}"
export BASE_FOLDER="${BASE_FOLDER:-$HOME/VirtualBox VMs}"
ISO_DIR="${ISO_DIR:-$HOME/isos}"
export ISO="$ISO_DIR/securityonion-2.4.211-20260407.iso"
export USE_VRDE="${USE_VRDE:-no}"              # no remote console: the VM runs in a VirtualBox window
# Installed VMs (with the clean snapshot) start headless; during an install they need a window.
# START_TYPE=gui or START_TYPE=headless forces one for both.
USER_START_TYPE="${START_TYPE:-}"
export START_TYPE="${START_TYPE:-gui}"
SO_IP="${SO_IP:-10.0.2.6}"                     # reserved before SO's setup (SO keeps the IP it gets then)
NATNET="so-net"
NATNET_CIDR="10.0.2.0/24"
# env. DHCP lease length of so-net in seconds (VirtualBox's default is 600). Long leases avoid renewals during SO's
# long setup, where a missed renewal cost the VM its address. Empty = leave VirtualBox's default.
DHCP_LEASE_SECONDS="${DHCP_LEASE_SECONDS-86400}"
SNAPSHOT="clean-install"

WITH_KALI="${WITH_KALI:-yes}"
KALI_VM="kali-injector"                        # the same name as in ../kali/5.kali-vbox-create.sh
KALI_CPUS="${KALI_CPUS:-2}"
KALI_MEMORY_MB="${KALI_MEMORY_MB:-4096}"       # 3072 is enough without Kali's desktop
KALI_IP="${KALI_IP:-10.0.2.5}"
KALI_DL_DIR="${KALI_DL_DIR:-$ISO_DIR/kali}"
KALI_SCRIPT="$HERE/../kali/5.kali-vbox-create.sh"
KALI_NEW=no                                    # set when this run creates Kali
WAIT_IP=300                                    # seconds to wait for SO's DHCP lease after starting it

# Pre-built lab appliance (SO installed + Kali). Not built yet; if it's there, it's offered first.
OVAFILE="SO-LAB2026-v1.ova"
OVA="${OVA:-$ISO_DIR/$OVAFILE}"
OVA_VMS=(  "so-standalone"  "kali-injector" )   # --vsys order inside the OVA (to confirm when it's built)
OVA_MEM=(  "$MEMORY_MB"     4096            )
OVA_CPUS=( "$CPUS"          2               )
OVA_IPS=(  "$SO_IP"         "10.0.2.5"      )

# Each message starts with the time and the minutes since this run began: [14:05:32 +12m]
T0=$SECONDS
stamp() { printf '[%s +%dm]' "$(date +%H:%M:%S)" $(( (SECONDS - T0) / 60 )); }
msg()  { echo; local first=1 l; for l in "$@"; do if [ $first = 1 ]; then echo "== $(stamp) $l"; first=0; else echo "== $l"; fi; done; }
fail() { echo; echo "ERROR $(stamp): $1"; shift; for l in "$@"; do echo "       $l"; done; exit 1; }
echo "== $(stamp) $(basename "$0") started, $(date '+%Y-%m-%d')"
ask()  { local a; read -rp "$1 [y/N] " a; [ "$a" = "y" ] || [ "$a" = "Y" ]; }

# --- Checks -----------------------------------------------------------------
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ON_WINDOWS=yes ;;
  *)                    ON_WINDOWS=no ;;
esac

# Git Bash doesn't have VirtualBox on its PATH by default
if ! command -v VBoxManage >/dev/null 2>&1; then
  for d in "${VBOX_MSI_INSTALL_PATH:-}" 'C:\Program Files\Oracle\VirtualBox'; do
    [ -n "$d" ] || continue
    u=$(cygpath -u "$d" 2>/dev/null || echo "$d")
    if [ -x "${u%/}/VBoxManage.exe" ]; then
      PATH="$PATH:${u%/}"; export PATH
      break
    fi
  done
fi
command -v VBoxManage >/dev/null 2>&1 || fail "VBoxManage not found: is VirtualBox installed?" \
  "In Git Bash: export PATH=\"\$PATH:/c/Program Files/Oracle/VirtualBox\""
echo "VirtualBox $(VBoxManage --version)"

# VirtualBox on top of Hyper-V is much slower (turtle icon in the VM's status bar)
if [ "$ON_WINDOWS" = yes ] && command -v powershell.exe >/dev/null 2>&1; then
  hv=$(powershell.exe -NoProfile -Command "(Get-CimInstance Win32_ComputerSystem).HypervisorPresent" 2>/dev/null | tr -d '\r' || true)
  if [ "$hv" = "True" ]; then
    echo "WARNING: a hypervisor (Hyper-V, WSL2 or Memory integrity) is active: VirtualBox will run on top of it,"
    echo "         much slower. Turn them off if you don't need them (to-do fase 0, section 0F)."
  fi
fi

total_mb=$(awk '/^MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || true)
if [ -n "$total_mb" ] && [ "$total_mb" -lt $((MEMORY_MB + 6144)) ]; then
  echo "WARNING: this PC has ${total_mb} MB of RAM; SO gets ${MEMORY_MB} MB and the host needs about 6 GB more."
fi

vm_exists()    { VBoxManage showvminfo "$1" >/dev/null 2>&1; }
running()      { VBoxManage list runningvms | grep -q "^\"$1\" "; }
snapshot_of()  { VBoxManage showvminfo "$1" --machinereadable | grep -q "^SnapshotName[-0-9]*=\"$SNAPSHOT\"$"; }
vminfo()       { VBoxManage showvminfo "$VM_NAME" --machinereadable; }
has_snapshot() { vminfo | grep -q "^SnapshotName[-0-9]*=\"$SNAPSHOT\"$"; }
is_running()   { VBoxManage list runningvms | grep -q "^\"$VM_NAME\" "; }
iso_attached() { vminfo | grep '^"IDE-1-0"=' | grep -qvE '"(emptydrive|none)"$'; }

# DHCP workaround (VirtualBox 7.2.8 on Windows, seen 2027-01-01): after a VM starts, its NIC 1 often never receives the
# DHCP reply although the server sent it (the server's lease list says "acked", so detect_ip below can't see the problem).
# Toggling the virtual cable makes the next request work. Cause unknown. Details: local guide, section 4.3.
KICK_DELAY="${KICK_DELAY:-60}"    # seconds the OS needs to boot before the toggle
kick_nic() {                      # $1 = VM
  VBoxManage controlvm "$1" setlinkstate1 off && sleep 3 && VBoxManage controlvm "$1" setlinkstate1 on
}
boot_and_kick() {                 # start a VM, wait for its OS to boot, then toggle NIC 1
  local type="$USER_START_TYPE"
  if [ -z "$type" ]; then
    if snapshot_of "$1"; then type=headless; else type=gui; fi
  fi
  VBoxManage startvm "$1" --type "$type" || return 1
  echo "Waiting ${KICK_DELAY}s for $1 to boot, then toggling its network cable (DHCP workaround)..."
  sleep "$KICK_DELAY"
  kick_nic "$1" || echo "WARNING: could not toggle $1's cable: run  VBoxManage controlvm $1 setlinkstate1 off; sleep 3; VBoxManage controlvm $1 setlinkstate1 on"
}

# Current DHCP lease of NIC 1 (same method as 3.so-vbox-afterinstall.sh)
detect_ip() {
  local mac
  mac=$(vminfo | sed -n 's/^macaddress1="\(.*\)"/\1/p' | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
  local ip log
  ip=$(VBoxManage dhcpserver findlease --network="$NATNET" --mac-address="$mac" 2>/dev/null \
    | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
  # findlease needs the server's .leases file, which may not be written while the server runs (seen 2027-01-02):
  # then take the last address the server's log shows for this MAC.
  if [ -z "$ip" ]; then
    for log in "$HOME/.VirtualBox/$NATNET-Dhcpd.log" "$HOME/.config/VirtualBox/$NATNET-Dhcpd.log"; do
      [ -f "$log" ] || continue
      ip=$(grep -F "($mac)" "$log" | grep allocateAddress | tail -1 \
        | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
      [ -n "$ip" ] && break
    done
  fi
  echo "$ip"
}

eject_cmd="VBoxManage storageattach $VM_NAME --storagectl IDE --port 1 --device 0 --type dvddrive --medium emptydrive --forceunmount"

# --- Optional: import the pre-built OVA ------------------------------------
import_ova() {
  for vm in "${OVA_VMS[@]}"; do
    vm_exists "$vm" && fail "'$vm' already exists in VirtualBox." "Delete or rename it, then run this script again."
  done
  local opts=() i
  for i in "${!OVA_VMS[@]}"; do
    opts+=(--vsys "$i" --vmname "${OVA_VMS[$i]}" --memory "${OVA_MEM[$i]}" --cpus "${OVA_CPUS[$i]}")
  done
  msg "Importing $OVA (several minutes)..."
  VBoxManage import "$OVA" --options keepallmacs "${opts[@]}" || fail "import failed."
  if ! VBoxManage natnetwork list | grep -qw "$NATNET"; then
    VBoxManage natnetwork add --netname "$NATNET" --network "10.0.2.0/24" --enable --dhcp on
  fi
  VBoxManage natnetwork start --netname "$NATNET" 2>/dev/null || true
  for i in "${!OVA_VMS[@]}"; do   # reservations live in VirtualBox's own config, not in the OVA
    VBoxManage dhcpserver modify --network="$NATNET" --vm="${OVA_VMS[$i]}" --nic=1 --fixed-address="${OVA_IPS[$i]}" \
      || echo "WARNING: could not reserve ${OVA_IPS[$i]} for ${OVA_VMS[$i]}"
    VBoxManage startvm "${OVA_VMS[$i]}" --type "$START_TYPE"
  done
  msg "Imported and started: ${OVA_VMS[*]}" \
      "SO needs 10-20 minutes to start its services; then open https://$SO_IP in Kali's browser."
}

# --- The network, then Kali (before SO's install) -------------------------------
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

ensure_natnet() {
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
}

kali() {   # the Kali script with this PC's settings (they override the exported SO sizes)
  env CPUS="$KALI_CPUS" MEMORY_MB="$KALI_MEMORY_MB" DL_DIR="$KALI_DL_DIR" KALI_IP_RESERVE="$KALI_IP" \
      KALI_IP="$KALI_IP" USE_VRDE=no START_TYPE="$START_TYPE" BASE_FOLDER="$BASE_FOLDER" bash "$KALI_SCRIPT" "$@"
}

kali_first_boot=(
  "Kali, in its VirtualBox window: log in as kali / kali, open a terminal and run"
  "    passwd; sudo systemctl enable --now ssh; sudo nmcli device set eth1 managed no; sudo ip link set eth1 up"
  "    ip -br a     (eth0 must show $KALI_IP)"
)

# Kali never stops SO's install: a problem is reported, and the next run tries again
kali_stage() {
  [ "$WITH_KALI" = yes ] || return 0
  if [ ! -f "$KALI_SCRIPT" ]; then
    echo "WARNING: $KALI_SCRIPT not found: Kali skipped."
    return 0
  fi
  if ! vm_exists "$KALI_VM"; then
    msg "Kali: create $KALI_VM (install/kali/5.kali-vbox-create.sh): verified image in $KALI_DL_DIR," \
        "${KALI_MEMORY_MB} MB RAM, ${KALI_CPUS} CPUs, address $KALI_IP"
    mkdir -p "$KALI_DL_DIR"
    if kali; then
      boot_and_kick "$KALI_VM"
      KALI_NEW=yes
    else
      echo "WARNING: creating Kali failed (output above). SO goes on; run this script again to retry Kali."
    fi
    return 0
  fi
  if snapshot_of "$KALI_VM"; then
    echo "Kali: $KALI_VM installed (snapshot '$SNAPSHOT' exists)."
    running "$KALI_VM" || boot_and_kick "$KALI_VM"
    return 0
  fi
  if ! running "$KALI_VM"; then
    boot_and_kick "$KALI_VM"
    msg "Kali started. If its first-boot steps aren't done yet:" "${kali_first_boot[@]}" \
        "Then run this script again (it sets up Kali's SSH port-forward and snapshot)."
    return 0
  fi
  msg "Kali: SSH port-forward (5.kali-vbox-create.sh forwards)"
  if ! kali forwards; then
    msg "Kali's SSH doesn't answer yet: do its first-boot steps, then run this script again." "${kali_first_boot[@]}"
    return 0
  fi
  # eth1 up/unmanaged for good, before the snapshot, so the snapshot has it. Two prompts: Kali's SSH password, then sudo's.
  if ! ssh -t -p 2223 -o StrictHostKeyChecking=accept-new kali@127.0.0.1 \
      "echo $(base64 -w0 "$HERE/../kali/6.kali-eth1-persist.sh") | base64 -d | sudo bash"; then
    echo "WARNING: could not make eth1 permanent in Kali. Run install/kali/6.kali-eth1-persist.sh inside Kali (sudo), then run this script again."
  fi
  # The tools the data scripts need, also before the snapshot. The same two prompts.
  if ! ssh -t -p 2223 -o StrictHostKeyChecking=accept-new kali@127.0.0.1 \
      "echo $(base64 -w0 "$HERE/../kali/7.kali-tools.sh") | base64 -d | sudo bash"; then
    echo "WARNING: could not install the tools in Kali. Run install/kali/7.kali-tools.sh inside Kali (sudo), then run this script again."
  fi
  if ! kali snapshot; then
    echo "Kali: no snapshot yet. Run this script again when Kali is ready."
  fi
  return 0
}

# A pre-built OVA (SO + Kali) replaces both installs
if ! vm_exists "$VM_NAME" && [ -f "$OVA" ] \
   && ask "Found the pre-built lab OVA $OVA. Import it instead of installing from scratch?"; then
  import_ova
  exit 0
fi

ensure_natnet
kali_stage

# --- Stage A: no SO VM yet → ISO, create, boot the installer ---------------------
if ! vm_exists "$VM_NAME"; then
  msg "Step 1/4: Security Onion ISO in $ISO_DIR (0.download-so-bash.sh)"
  mkdir -p "$ISO_DIR"
  ( cd "$ISO_DIR" && bash "$HERE/0.download-so-bash.sh" ) || fail "the ISO download or its verification failed (output above)."

  msg "Step 2/4: create $VM_NAME (1.so-vbox-create.sh): ${MEMORY_MB} MB RAM, ${CPUS} CPUs, ${DISK_GB} GB disk, address $SO_IP"
  SO_IP="$SO_IP" bash "$HERE/1.so-vbox-create.sh"

  msg "Step 3/4: boot the installer (2.so-vbox-boot-installer.sh)"
  bash "$HERE/2.so-vbox-boot-installer.sh"

  msg "Your turn, in the VirtualBox window of $VM_NAME:" \
      "  1. The OS install: docs/install/SO-install-[local-virtualbox].md, section 4.1." \
      "  2. BEFORE the reboot at its end, eject the ISO (in Git Bash):" \
      "       $eject_cmd" \
      "  3. SO's setup wizard after the reboot (section 4.2). The management IP must be $SO_IP." \
      "     No address in SO's console (ip -br a)? Toggle its cable from Git Bash:" \
      "       VBoxManage controlvm $VM_NAME setlinkstate1 off; sleep 3; VBoxManage controlvm $VM_NAME setlinkstate1 on"
  if [ "$KALI_NEW" = yes ]; then
    msg "Meanwhile (SO's install takes a while):" "${kali_first_boot[@]}"
  fi
  msg "Then run this script again:  bash $0"
  exit 0
fi

# --- Done: the clean snapshot exists -------------------------------------------
if has_snapshot; then
  is_running || boot_and_kick "$VM_NAME"
  msg "$VM_NAME is installed (snapshot '$SNAPSHOT' exists) and running." \
      "Web UI: https://$SO_IP from the Kali VM's browser. SSH: ssh -p 2222 onionsec@127.0.0.1 (your installer user)." \
      "Kali: see its lines above (with WITH_KALI=no: the local guide, section 6). Then the checks of to-do fase 0, section 0F."
  exit 0
fi

# --- Stage B: the installer stage isn't finished ------------------------------
if iso_attached; then
  msg "$VM_NAME exists, and the SO ISO is still attached: the install isn't finished." \
      "- Installer running: finish it (local guide, section 4.1). Before the reboot at its end, eject the ISO:" \
      "    $eject_cmd" \
      "- Installer finished and SO already booted from its disk: eject the ISO with the same command." \
      "- Installer never started, VM powered off:  bash $HERE/2.so-vbox-boot-installer.sh" \
      "Then SO's setup wizard (section 4.2), and run this script again."
  exit 0
fi

# --- Stage C: installed → check the address, port-forwards, snapshot --------------
if ! is_running; then
  echo "Starting $VM_NAME..."
  boot_and_kick "$VM_NAME"
fi
echo "Waiting for $VM_NAME's address (up to $WAIT_IP s)..."
ip=""; waited=0
while [ -z "$ip" ] && [ "$waited" -lt "$WAIT_IP" ]; do
  ip=$(detect_ip)
  [ -n "$ip" ] && break
  sleep 10; waited=$((waited + 10))
  # The DHCP restart above starts a new log, without SO's earlier lease: a cable toggle makes SO ask again
  if [ "$waited" -eq 30 ]; then kick_nic "$VM_NAME" || true; fi
done
[ -n "$ip" ] || fail "no DHCP lease for $VM_NAME on $NATNET yet." "Check 'ip -br a' in the VM, then run this script again."
[ "$ip" = "$SO_IP" ] || fail "$VM_NAME has $ip, not $SO_IP." \
  "SO keeps the address it got during its setup wizard, so it has to be redone with the reserved address:" \
  "the local guide, section 3.3 ('Reserve SO's address')."

msg "Step 4/4: port-forwards and the clean snapshot (3.so-vbox-afterinstall.sh)"
SO_IP="$ip" bash "$HERE/3.so-vbox-afterinstall.sh"
echo
echo "SO needs 10-20 minutes after a boot before 'sudo so-status' shows every service OK."
echo "The next question powers the VM off for the snapshot: answer 'N' if SO isn't ready yet, and run this script again later."
if bash "$HERE/3.so-vbox-afterinstall.sh" snapshot; then
  msg "Done: $VM_NAME installed, snapshot '$SNAPSHOT' taken." \
      "Kali: see its lines above (with WITH_KALI=no: the local guide, section 6). Then the checks of to-do fase 0, section 0F."
else
  msg "No snapshot yet. When 'sudo so-status' shows every service OK, run this script again."
fi
