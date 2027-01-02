#!/bin/bash
# Student command for the Debian lab machines: import and start the Security Onion
# lab environment (SO Standalone + Kali [+ Windows victim]) from one pre-built OVA.
# Installed on the lab machines as:   /lab/sec101/get-securityOnion-vm
# Students run it with no arguments:  $ /lab/sec101/get-securityOnion-vm
#
# Same pattern as the networking classes (example-LAB-get-environment):
# OVA in /mnt/tmp or $LABDIR, VMs stored in /mnt/tmp/cache/$USER, import, start.
#
# If the OVA isn't found, it offers to install Security Onion from scratch instead
# (HOME_get-SO_env.sh: ISO download with 0.download-so-bash.sh, then scripts 1-3), with the
# lab machine's folders. That path needs the numbered scripts next to this one.
#
# DRAFT: the OVA doesn't exist yet (built by build-student-env.sh, to-do fase 0, section 0E).
# Untested. VM names, sizes and network names must match the OVA when it's built.

# --- Settings ---------------------------------------------------------------
OVAFILE='SO-LAB2026-v1.ova'
LABDIR=/lab/sec101/repo
CACHEDIR=/mnt/tmp/cache/$USER/VirtualBox
DOWNLOAD_URL="http://<server>/<path>/$OVAFILE"   # TODO: where the OVA is published

# VMs inside the OVA, in --vsys order: name, RAM (MB), CPUs, start mode
VMS=(  "so-standalone"  "kali-injector"  "win-victim" )
MEM=(  24576            4096             4096         )
CPUS=( 4                2                2            )
MODE=( headless         gui              headless     )   # analysis is done from Kali's browser

NATNET="so-net"                # management: SO, Kali (browser → SOC) and the agents
NATNET_CIDR="10.0.2.0/24"
SOC_URL="https://10.0.2.6"     # SO management IP fixed in the image (as in every other script)
ISO_DIR=/mnt/tmp/isos          # from-scratch path: where the SO ISO is downloaded
HERE="$(cd "$(dirname "$0")" && pwd)"

START_TIME=$SECONDS

msg()  { echo "--"; for l in "$@"; do echo "-- $l"; done; echo "--"; }
fail() { msg "ERROR: $1" "${@:2}"; exit 1; }

# --- Checks -----------------------------------------------------------------
[ "$#" -eq 0 ] || fail "this command takes no arguments." "Usage:  $0"
command -v vboxmanage >/dev/null || fail "VirtualBox (vboxmanage) not found on this machine."

mkdir -p "$CACHEDIR"
vboxmanage setproperty machinefolder "$CACHEDIR"

# --- Find the OVA, or offer the from-scratch install -------------------------
if [ -f "/mnt/tmp/$OVAFILE" ]; then
    OVA="/mnt/tmp/$OVAFILE"
elif [ -f "$LABDIR/$OVAFILE" ]; then
    OVA="$LABDIR/$OVAFILE"
else
    msg "not found /mnt/tmp/$OVAFILE (nor $LABDIR/$OVAFILE)" \
        "" \
        "  Either get it:  wget $DOWNLOAD_URL -O /mnt/tmp/$OVAFILE   and execute this script again," \
        "  or install Security Onion from scratch now: the SO ISO is downloaded and checked, the VM" \
        "  is created, and you run the installer and SO's setup wizard (about 1 hour)."
    read -rp "Install Security Onion from scratch now? [y/N] " answer
    if [ "$answer" = "y" ] || [ "$answer" = "Y" ]; then
        [ -f "$HERE/HOME_get-SO_env.sh" ] || fail "HOME_get-SO_env.sh and the numbered scripts must be next to this script ($HERE)."
        # Only SO is installed this way (Kali: the local guide, section 6). Run the command again
        # after each manual step: it continues where it left off.
        exec env BASE_FOLDER="$CACHEDIR" ISO_DIR="$ISO_DIR" MEMORY_MB="${MEM[0]}" CPUS="${CPUS[0]}" \
             START_TYPE=gui bash "$HERE/HOME_get-SO_env.sh"
    fi
    exit 1
fi

# --- Checks for the import ----------------------------------------------------
for vm in "${VMS[@]}"; do
    if vboxmanage list vms | grep -q "\"$vm\""; then
        fail "'$vm' virtual machine already exists in VirtualBox." \
             "       Delete or rename it manually and execute this script again."
    fi
done

need_mb=0; for m in "${MEM[@]}"; do need_mb=$((need_mb + m)); done
avail_mb=$(awk '/^MemAvailable/ {printf "%d", $2/1024}' /proc/meminfo)
if [ "$avail_mb" -lt "$need_mb" ]; then
    fail "not enough free RAM: the lab needs ${need_mb} MB, this machine has ${avail_mb} MB available." \
         "       Close other VMs/programs, or ask the instructor."
fi

# --- Import -----------------------------------------------------------------

IMPORTOPTS=()
for i in "${!VMS[@]}"; do
    IMPORTOPTS+=(--vsys "$i" --vmname "${VMS[$i]}" --memory "${MEM[$i]}" --cpus "${CPUS[$i]}")
done

msg "Importing $OVA into VirtualBox (this can take several minutes)..."
echo vboxmanage import "$OVA" "${IMPORTOPTS[@]}"
vboxmanage import "$OVA" "${IMPORTOPTS[@]}" || fail "import failed."

# --- Networks (NAT Networks are per user, so create it if this user lacks it) --
if ! vboxmanage natnetwork list | grep -qw "$NATNET"; then
    vboxmanage natnetwork add --netname "$NATNET" --network "$NATNET_CIDR" --enable --dhcp on
fi
vboxmanage natnetwork start --netname "$NATNET" 2>/dev/null || true
# TODO: re-attach NICs here if the OVA doesn't keep the NAT Network attachment
#       (vboxmanage modifyvm <vm> --nic1 natnetwork --nat-network1 "$NATNET").
#       The internal network (internal-net) attachments are kept by the OVA.

# --- Shared folder (to take results/screenshots out of Kali) ------------------
mkdir -p ~/shared
vboxmanage sharedfolder add "${VMS[1]}" --name shared --hostpath ~/shared --automount

# --- Start ------------------------------------------------------------------
for i in "${!VMS[@]}"; do
    vboxmanage startvm "${VMS[$i]}" --type "${MODE[$i]}"
done

ELAPSED_TIME=$((SECONDS - START_TIME))
msg "Lab started: ${VMS[*]}" \
    "Security Onion takes 10-20 minutes to finish starting its services." \
    "Then, in the Kali window, open $SOC_URL" \
    "" \
    "Total command duration: $ELAPSED_TIME sec"
