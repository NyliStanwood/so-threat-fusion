# Kali Linux Attack VM on the UPM Server (VirtualBox, headless)

**Goal:** add the Kali attacker/injector VM next to the SO Standalone VM on `b5g-bigtwin02`, so that:
- traffic Kali sends on `internal-net` is captured by SO's monitoring NIC (Zeek, Suricata), and
- Kali's browser can open the SOC web UI directly on `so-net`, without the SOCKS proxy from the laptop.

**Assumes:** [SO-install-[upm-server-virtualbox].md](SO-install-[upm-server-virtualbox].md) is finished: `so-standalone` exists, the `so-net` NAT Network and `internal-net` are in use, and you can SSH to the server.  
**Laptop version:** [§6 of the local guide](SO-install-[local-virtualbox].md#6-kali-linux-vm-setup) (pre-built image, double-click the `.vbox`).  
**Tracks:** [to-do-fase-0.md § 0C](../../to-do/to-do-fase-0.md), *Provision the attack VM (Kali) on `internal-net` with a script*.

> **Status:** the steps below are automated by [5.kali-vbox-create.sh](../../install/kali/5.kali-vbox-create.sh) (not yet tested on the server). The manual steps are kept as the reference, with a check and an undo for each one.

## Quick way: run the script

The scripts are in the repository clone on the server (`~/so-threat-fusion/install/kali/`), made in [§3.1 of the SO guide](SO-install-[upm-server-virtualbox].md#31-clone-the-repository-on-the-server). If the clone isn't there yet, or is older than these scripts:

```bash
cd ~ && git clone https://github.com/NyliStanwood/so-threat-fusion.git              # first time
cd ~/so-threat-fusion && git fetch origin && git reset --hard origin/main          # already cloned: overwrite with GitHub's version
```

Then, on the server:

```bash
find ~/so-threat-fusion/install -type f -name '*.sh' -exec chmod +x {} +
bash ~/so-threat-fusion/install/kali/5.kali-vbox-create.sh              # §3–§5: checks, image (§4, via 0.download-kali-bash.sh), create the VM (doesn't start it)
VBoxManage startvm kali-injector --type headless
#   ... in the Kali console (§6): passwd, enable SSH, eth1 unmanaged
bash ~/so-threat-fusion/install/kali/5.kali-vbox-create.sh forwards     # §7: finds Kali's IP, adds the SSH forward on 2223, tests it
#   ... run the §8 checks
bash ~/so-threat-fusion/install/kali/5.kali-vbox-create.sh snapshot     # §9: clean shutdown, 'clean-install' snapshot, start again
```

Options: `KALI_VERSION=2026.4` pins the image version (default: the latest), `VNC_PASSWORD=...` skips the prompt, `KALI_IP=10.0.2.x` skips the IP detection in `forwards`. The steps inside the guest (§6) stay manual: Kali's SSH is off until they're done.

---

## 1. Design

| Resource | Value | Why |
|---|---|---|
| VM name | `kali-injector` | Same name as in the student script [LAB_get-SO_env.sh](../../install/security-onion/LAB_get-SO_env.sh) |
| Image | Kali pre-built **VirtualBox** image (`.7z`), only its `.vdi` disk is used | No OS install needed. The VM is created with `VBoxManage` instead of registering Kali's `.vbox` file (see the note below) |
| RAM / CPUs | 4 GB / 2 | Per-student estimate in [host-capacity-check.md](../capacity/host-capacity-check.md) |
| Disk | The image's VDI (dynamically allocated, ~80 GB maximum, ~15 GB used) | |

| Adapter | Mode | Name | Guest name | Promiscuous | Role |
|---|---|---|---|---|---|
| NIC 1 | NAT Network | `so-net` (`10.0.2.0/24`, DHCP) | `eth0` | Deny | Internet, SOC web UI (`https://10.0.2.6`), SSH from the laptop |
| NIC 2 | Internal Network | `internal-net` | `eth1` | Allow All | Injection (`tcpreplay`, live attacks), seen by SO's `enp0s8` |

Ports on the server, all bound to `127.0.0.1` like the SO ones:

| Server port | Goes to | Used for |
|---|---|---|
| 5901 | SO console | *(already used by SO)* |
| **5902** | Kali console (VNC) | Kali desktop: browser to SOC, Wireshark |
| 2222 | SO SSH | *(already used by SO)* |
| **2223** | `<KALI_IP>:22` | SSH into Kali, `scp` of datasets |

> **Why not register Kali's `.vbox` file:** Kali's images are built with VirtualBox 7.x. The server runs VirtualBox 6.1, which can refuse a `.vbox` written by a newer version (*settings file version not supported*). The `.vdi` disk format is the same in both, so creating the VM ourselves avoids the problem. It also gives the same NIC, console and port layout as `1.so-vbox-create.sh`, which the future script needs anyway.

---

## 2. Settings

Run on the server. Paste this block into the SSH session first: the following steps use these variables. Open a new session? Paste it again.

```bash
VM_NAME="kali-injector"
OS_TYPE="Debian_64"
CPUS=2
MEMORY_MB=4096
BASE_FOLDER="$HOME/VirtualBox VMs"
DL_DIR="$HOME/isos/kali"

NATNET="so-net"
INTNET="internal-net"

VRDE_PORT=5902                 # Kali console (VNC), 127.0.0.1 only
SSH_HOST_PORT=2223             # server port → Kali SSH
KALI_URL="https://cdimage.kali.org/current"
```

---

## 3. Pre-checks

| Check | Command | Expected |
|---|---|---|
| SO VM exists | `VBoxManage list vms \| grep so-standalone` | One line |
| No Kali VM yet | `VBoxManage showvminfo "$VM_NAME" >/dev/null 2>&1 && echo EXISTS` | No output |
| NAT Network running | `VBoxManage natnetwork list` | `so-net`, `10.0.2.0/24`, enabled |
| Free RAM for 4 GB more | `free -g` | `available` ≥ 6 |
| Free disk | `df -h ~` | ≥ 25 GB free (download + extracted disk) |
| VNC port free | `ss -tln \| grep -E ':(5902\|2223) '` | No output |
| 7-Zip available | `command -v 7z 7za 7zr` | A path. If none: `sudo apt update && sudo apt install p7zip-full` (see §4.3) |

---

## 4. Get the image into `$DL_DIR`

Every later step works in `$DL_DIR` (`~/isos/kali`). By the end of this section that folder must hold the image (`.7z`), `SHA256SUMS` and `SHA256SUMS.gpg`. Use **one** of the two options in §4.1, then continue with §4.2.

> **The download script saves into the folder you run it from.** Always `cd "$DL_DIR"` first. If you already ran it from another folder (e.g. `~`), move the files instead of downloading again:
> ```bash
> mkdir -p "$DL_DIR"
> mv ~/kali-linux-*-virtualbox-amd64.7z ~/SHA256SUMS ~/SHA256SUMS.gpg "$DL_DIR"/
> ```

### 4.1 Download and verify

**Option A: the script (recommended).** [0.download-kali-bash.sh](../../install/kali/0.download-kali-bash.sh) finds the latest image, imports Kali's key, checks the signature of `SHA256SUMS` and the image's SHA256. It stops on a bad signature or a SHA256 mismatch, and only warns if the key fingerprint differs from the expected one (as `0.download-so-bash.sh` does).

```bash
mkdir -p "$DL_DIR" && cd "$DL_DIR"
bash ~/so-threat-fusion/install/kali/0.download-kali-bash.sh   # or: KALI_VERSION=2026.2 bash ...
```

It must end with `All checks passed. Image is ready: /home/marylin/isos/kali/kali-linux-...7z`.

**Option B: by hand**, the same checks one command at a time:

```bash
mkdir -p "$DL_DIR" && cd "$DL_DIR"

# 1. Current file name
KALI_7Z=$(curl -s "$KALI_URL/" | grep -oE 'kali-linux-[0-9.]+-virtualbox-amd64\.7z' | head -1)
echo "$KALI_7Z"          # e.g. kali-linux-2026.3-virtualbox-amd64.7z
#    empty? open https://www.kali.org/get-kali/#kali-virtual-machines and set KALI_7Z by hand

# 2. Download the image and the checksum list
wget -c "$KALI_URL/$KALI_7Z"
wget -q "$KALI_URL/SHA256SUMS" "$KALI_URL/SHA256SUMS.gpg"

# 3. Signature of the checksum list (Kali archive key)
wget -q -O - https://archive.kali.org/archive-key.asc | gpg --import
#    or: gpg --keyserver hkps://keys.openpgp.org --recv-key 827C8569F2518CC677FECA1AED65462EC8D5E4C5
gpg --fingerprint 827C8569F2518CC677FECA1AED65462EC8D5E4C5
#    must show: 827C 8569 F251 8CC6 77FE  CA1A ED65 462E C8D5 E4C5
#               "Kali Linux Archive Automatic Signing Key (2025) <devel@kali.org>"
gpg --verify SHA256SUMS.gpg SHA256SUMS       # must say "Good signature" and "using RSA key 827C8569..."

# 4. Hash of the downloaded image
grep " $KALI_7Z\$" SHA256SUMS | sha256sum -c -  # must print "<file>: OK"
```

> The fingerprint is the one on Kali's [download verification page](https://www.kali.org/docs/introduction/download-official-kali-linux-images/) (checked 2026-12-06). The key was created 2025-04-17 and expires 2028-04-17. When Kali rotates it, update this guide and `EXPECTED_FINGERPRINT` in both Kali scripts.

`5.kali-vbox-create.sh` runs this section by itself: it checks `$DL_DIR` offline (signed `SHA256SUMS` + SHA256) and calls `0.download-kali-bash.sh` only if no valid image is there.

### 4.2 Check the folder and set `KALI_7Z`

Option A doesn't set `KALI_7Z` in your shell, and a new SSH session loses it, so set it from the file that's there:

```bash
cd "$DL_DIR"
ls -lh                   # the .7z (~3.5 GB), SHA256SUMS, SHA256SUMS.gpg
KALI_7Z=$(ls kali-linux-*-virtualbox-amd64.7z | sort -V | tail -1)
echo "$KALI_7Z"
grep " $KALI_7Z\$" SHA256SUMS | sha256sum -c -  # "<file>: OK" (takes a moment)
```

- **Check:** `echo "$KALI_7Z"` prints the file name and `sha256sum` prints `OK`
- **Not there?** Use the `mv` above, or run §4.1 again from `$DL_DIR`

### 4.3 Extract the disk

Only the `.vdi` disk is needed (§1). Check 7-Zip first: `command -v 7z 7za 7zr`.

```bash
cd "$DL_DIR"
7z x "$KALI_7Z" '*.vdi' -r          # only the disk, ~15 GB; a few minutes
KALI_VDI=$(find "$DL_DIR" -name '*.vdi' | head -1)
echo "$KALI_VDI"                    # e.g. /home/marylin/isos/kali/kali-linux-2026.3-virtualbox-amd64/kali-linux-2026.3-virtualbox-amd64.vdi
ls -lh "$KALI_VDI"
```

- **Check:** `echo "$KALI_VDI"` prints a path to a `.vdi`. §5.2 needs this variable: if you open a new session, run the `KALI_VDI=...` line again
- **Undo:** `rm -r "$(dirname "$KALI_VDI")"` (the `.7z` stays, so you can extract again)

**No 7-Zip on the server:** the account's `sudo` allows `apt`, so install the package (it affects the whole host: let the tutor know):

```bash
sudo apt update && sudo apt install p7zip-full     # provides 7z and 7za
```

**If `apt` isn't allowed** (another server or account): install the Python extractor for your user only:

```bash
python3 -m pip install --user py7zr
python3 -m py7zr x "$KALI_7Z" .
```

Or, as a last resort, extract on the laptop with 7-Zip and copy only the `.vdi` (≈ 15 GB, slower):

```powershell
scp .\kali-linux-*-virtualbox-amd64\*.vdi marylin@b5g-bigtwin02.dit.upm.es:~/isos/kali/
```

Keep the `.7z` until the VM works: §5.2 *moves* the `.vdi` into the VM folder, so re-creating the VM means extracting again. Afterwards it can be deleted to free ~3.5 GB. Keep `SHA256SUMS` as a record of the version used.

---

## 5. Create the VM

Each block has its check and its undo, like [so-vbox-create-step-by-step.md](so-vbox-create-step-by-step.md).

### 5.1 Create and register the VM

```bash
VBoxManage createvm --name "$VM_NAME" --ostype "$OS_TYPE" --basefolder "$BASE_FOLDER" --register

VBoxManage modifyvm "$VM_NAME" \
  --cpus "$CPUS" --memory "$MEMORY_MB" \
  --ioapic on --rtcuseutc on \
  --paravirtprovider kvm \
  --graphicscontroller vmsvga --vram 128 \
  --mouse usbtablet \
  --boot1 disk --boot2 none --boot3 none --boot4 none
```

- **Check:** `VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -E '^(cpus|memory|vram)='`
- **Undo:** `VBoxManage unregistervm "$VM_NAME" --delete`

`--mouse usbtablet` keeps the VNC pointer aligned with the guest pointer.

### 5.2 Move the disk into the VM folder and attach it

```bash
DISK="$BASE_FOLDER/$VM_NAME/$VM_NAME.vdi"
mv "$KALI_VDI" "$DISK"
VBoxManage storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci --portcount 1
VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 --type hdd --medium "$DISK" --nonrotational on
```

- **Check:** `VBoxManage showvminfo "$VM_NAME" --machinereadable | grep '"SATA-0-0"'` shows the `.vdi` path
- **Undo:** `VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 --medium none`, then `VBoxManage closemedium disk "$DISK"` (add `--delete` only if you want the file gone)

### 5.3 Network adapters

```bash
VBoxManage modifyvm "$VM_NAME" \
  --nic1 natnetwork --nat-network1 "$NATNET" --nictype1 virtio --nicpromisc1 deny      --cableconnected1 on \
  --nic2 intnet     --intnet2 "$INTNET"      --nictype2 virtio --nicpromisc2 allow-all --cableconnected2 on
```

- **Check:** `VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -E '^(nic[12]|nat-network1|intnet2|nicpromisc[12])='`
- **Undo:** `VBoxManage modifyvm "$VM_NAME" --nic1 none --nic2 none`

NIC 2 doesn't need promiscuous mode to *send* traffic. Allow All lets Wireshark on `eth1` show what SO is receiving.

### 5.4 Console (VNC on port 5902)

```bash
VBoxManage list extpacks | grep -q "^Pack no.*VNC" && echo "VNC pack OK"
read -rsp "Kali VNC console password (8 characters): " VNC_PASSWORD; echo
VBoxManage modifyvm "$VM_NAME" --vrde on --vrdeextpack VNC \
  --vrdeaddress 127.0.0.1 --vrdeport "$VRDE_PORT" \
  --vrdeproperty VNCPassword="$VNC_PASSWORD"
```

- **Check:** `VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -E '^vrde(port|address)?='` shows `on`, `5902`, `127.0.0.1`
- **Undo:** `VBoxManage modifyvm "$VM_NAME" --vrde off`

> ⚠️ **Security:** the VNC console is only reachable through an SSH tunnel because it listens on `127.0.0.1`. If you use the same lab password as the SO console, record it in the same place as the SO one.

---

## 6. First boot

1. On the server:
   ```bash
   VBoxManage startvm "$VM_NAME" --type headless
   ss -tln | grep 5902          # must show 127.0.0.1:5902
   ```
2. On the laptop, open the console tunnel (it can share one SSH session with the SO console):
   ```powershell
   ssh -L 5902:127.0.0.1:5902 marylin@b5g-bigtwin02.dit.upm.es
   ```
3. Connect **TigerVNC Viewer** to `localhost:5902`. There are two different passwords:
   - TigerVNC asks only for a **password, with no username**. This is the **VNC console password** you chose in §5.4 (or when `5.kali-vbox-create.sh` asked for it), **not** `kali`.
   - Then, at the Kali login screen inside the VNC window, log in as `kali` / `kali`.

   > **Forgot the console password?** It's stored in plain text in the VM's settings file. On the server:
   > ```bash
   > grep -o 'VNCPassword" value="[^"]*' ~/"VirtualBox VMs/$VM_NAME/$VM_NAME.vbox"
   > ```
   > To set a new one while the VM is running (8 characters at most, VNC ignores the rest):
   > ```bash
   > VBoxManage controlvm "$VM_NAME" vrdeproperty VNCPassword=<new>
   > VBoxManage controlvm "$VM_NAME" vrde off && VBoxManage controlvm "$VM_NAME" vrde on
   > ```
4. Change the default password straight away (the VM is on a NAT Network shared with SO):
   ```bash
   passwd
   ```

### 6.1 Check the interfaces

**Where: inside the Kali VM** (VNC terminal):

```bash
ip -br a
ip addr
```

| Interface | Expected |
|---|---|
| `eth0` | `UP`, an address on `10.0.2.0/24` (likely `10.0.2.5`, since SO has `.4`) |
| `eth1` | `UP`, no IPv4 address (`internal-net` has no DHCP server) |

Match the MACs if the names differ: `VBoxManage showvminfo "$VM_NAME" | grep MAC` on the server.

**Where: on the server** (SSH session as `marylin`, with the §2 settings pasted). Read the same address from the DHCP lease (the method `4.so-vbox-fix-forwards.sh` uses):

```bash
# NIC 1 (eth0, so-net) MAC: showvminfo prints 080027AABBCC, findlease wants 08:00:27:aa:bb:cc
MAC_ETH0=$(VBoxManage showvminfo "$VM_NAME" --machinereadable | sed -n 's/^macaddress1="\(.*\)"/\1/p' \
  | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
echo "$MAC_ETH0"
VBoxManage dhcpserver findlease --network="$NATNET" --mac-address="$MAC_ETH0"
```

Save the address as `KALI_IP` for §7 (same SSH session):

```bash
KALI_IP=$(VBoxManage dhcpserver findlease --network="$NATNET" --mac-address="$MAC_ETH0" \
  | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1)
echo "KALI_IP=$KALI_IP"        # must match eth0 from `ip -br a` in Kali (e.g. 10.0.2.5)
```

If it's empty, set it by hand from the Kali output: `KALI_IP=10.0.2.5`.

### 6.2 SSH server

**Where: inside the Kali VM** (VNC terminal). TigerVNC can't paste into the VM, so these are short commands to type by hand. Kali ships with SSH installed but disabled:

```bash
sudo systemctl enable --now ssh
systemctl is-active ssh
```

- **Check:** the second command prints `active`
- **Undo:** `sudo systemctl disable --now ssh`

### 6.3 `eth1` for injection (for now)

**Where: inside the Kali VM** (VNC terminal).

For `tcpreplay` the interface only needs to be up, without an IP. NetworkManager may keep sending DHCP requests on `eth1`, which would get mixed into the captures, so tell it to leave the interface alone:

```bash
sudo nmcli dev set eth1 managed no
sudo ip link set eth1 up
```

- **Check:** `nmcli dev` shows `eth1` as `unmanaged`
- **Undo:** `sudo nmcli dev set eth1 managed yes`

This only lasts until Kali reboots. §7.1 makes it permanent over SSH, where you can paste.

---

## 7. Port-forward for SSH

On the server. Same pattern as `3.so-vbox-afterinstall.sh`: delete first, then add, bound to `127.0.0.1`.

```bash
echo "KALI_IP=$KALI_IP"   # saved in §6.1; if empty (new SSH session), set it: KALI_IP=10.0.2.5
VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 delete kali-ssh 2>/dev/null || true
VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 "kali-ssh:tcp:[127.0.0.1]:$SSH_HOST_PORT:[$KALI_IP]:22"
ss -tln | grep ":$SSH_HOST_PORT "
```

- **Undo:** `VBoxManage natnetwork modify --netname "$NATNET" --port-forward-4 delete kali-ssh`

Test it on the server before trying from the laptop. Kali's SSH server must answer through the forward:

```bash
timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$SSH_HOST_PORT; head -1 <&3"   # → SSH-2.0-OpenSSH_...
```

If this prints nothing, `sshd` in Kali isn't answering. In the VNC terminal, check `systemctl is-active ssh`. If it's `inactive`, do §6.2. If it's `failed`, see the troubleshooting row in §11.

From the laptop:

```powershell
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2223 kali@127.0.0.1
```

Copy a dataset straight to Kali:

```powershell
scp -J marylin@b5g-bigtwin02.dit.upm.es -P 2223 .\scenario.pcap kali@127.0.0.1:~/
```

> **Note:** `4.so-vbox-fix-forwards.sh` only repairs the SO forwards. If Kali's address changes after a DHCP renewal, repeat this section with the new `KALI_IP`.

### 7.1 Make the `eth1` setting permanent

> **Scripted:** [6.kali-eth1-persist.sh](../../install/kali/6.kali-eth1-persist.sh) does both pieces below (run it inside Kali with `sudo bash`, it is safe to repeat). On the own PC, `HOME_get-SO_env.sh` sends it to Kali over the SSH forward before Kali's snapshot. Not tested yet (2027-01-01). The steps below stay as the manual reference.

**Where: inside the Kali VM, over SSH** (the `ssh -J ... -p 2223` session above, so you can paste).

Two pieces, so the `clean-install` snapshot (§9) keeps them too:

1. A NetworkManager config file keeps `eth1` unmanaged across reboots, so NetworkManager never gives it an address:

   ```bash
   printf '[keyfile]\nunmanaged-devices=interface-name:eth1\n' \
     | sudo tee /etc/NetworkManager/conf.d/99-unmanaged-eth1.conf
   sudo systemctl reload NetworkManager
   ```

2. A systemd unit brings `eth1` up at boot. Once `eth1` is unmanaged, nothing else does, and after a reboot it stays down: Scapy and `tcpreplay` then fail with `Network is down` (seen on 2026-12-08). The unit also turns IPv6 off on `eth1`. Otherwise Kali sends its own IPv6 neighbour discovery and router solicitations into `internal-net`, and SO captures them as noise:

   ```bash
   printf '%s\n' '[Unit]' 'Description=eth1 up, no IP (injection NIC, see kali guide 7.1)' \
     'After=network-pre.target' 'Wants=network-pre.target' '' \
     '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' \
     'ExecStartPre=/usr/sbin/sysctl -w net.ipv6.conf.eth1.disable_ipv6=1' \
     'ExecStart=/usr/sbin/ip link set eth1 up' '' \
     '[Install]' 'WantedBy=multi-user.target' \
     | sudo tee /etc/systemd/system/eth1-up.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now eth1-up.service
   ```

- **Check:** `nmcli device status` shows `eth1` as `unmanaged`. `ip -br a show eth1` shows `UP` (or `UNKNOWN`) with no address at all, IPv6 included. `systemctl is-active eth1-up` → `active`. All three stay that way after `sudo reboot`.
- **Undo:** `sudo systemctl disable --now eth1-up.service && sudo rm /etc/systemd/system/eth1-up.service /etc/NetworkManager/conf.d/99-unmanaged-eth1.conf && sudo systemctl daemon-reload && sudo systemctl reload NetworkManager`

> Live attacks against a victim on `internal-net` need a static address on `eth1`. The subnet is still an open design point (see the safe-handling notes in [§ 0D of to-do-fase-0.md](../../to-do/to-do-fase-0.md)), so it isn't fixed here.

---

### 7.2 Install the tools

The data-source scripts need tools that the image may lack (Suricata, for one). Inside Kali, from a clone of the repo, before the snapshot:

```bash
sudo bash ~/so-threat-fusion/install/kali/7.kali-tools.sh
```

## 8. Verify

| Test | Where | Command / action | Expected |
|---|---|---|---|
| Internet | Kali | `ping -c 3 kali.org` | Replies |
| SO reachable on `so-net` | Kali | `ping -c 3 10.0.2.6` | Replies |
| SOC web UI | Kali (VNC) | Firefox → `https://10.0.2.6`, accept the certificate, log in | SOC loads. The allowed subnet `10.0.2.0/24` from the SO wizard covers Kali |
| Injection reaches SO | Kali + SO | see below | The packets appear on SO's monitoring NIC |

The last test, end to end. In an SSH session on SO:

```bash
sudo tcpdump -ni enp0s8 icmp
```

At the same time on Kali (over SSH, so you can paste), send packets out of `eth1`, which has no IP. `ping` and `hping3` can't do this: they hand the packet to the kernel, which routes it by destination, so it leaves through `eth0` (or `lo`), never `eth1`. Scapy's `sendp` writes the whole Ethernet frame straight onto the interface, the same way `tcpreplay` does:

```bash
sudo python3 -c 'from scapy.all import *; sendp(Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="192.0.2.10",dst="198.51.100.20")/ICMP(), iface="eth1", count=5)'
# → Sent 5 packets.
```

`tcpdump` on SO should show 5 `192.0.2.10 > 198.51.100.20: ICMP echo request` lines. Nothing answers them; that's expected. If they appear, anything replayed on `eth1` (see [0.1.Kali-injection-tools.md](../data-sources/0.1.Kali-injection-tools.md)) reaches Zeek and Suricata.

> `sudo apt update && sudo apt install -y python3-scapy tcpreplay` if either tool is missing.
>
> 📝 2026-12-08: the first version of this test used `hping3 -1 -I eth1 ...`. It printed `HPING 198.51.100.20 (lo ...)`: `-I` doesn't force the outgoing interface, and the packets never left on `eth1`.

---

## 9. Snapshot the clean install

When §8 passes, shut down cleanly and take the reset point, with the same name as SO's:

```bash
VBoxManage controlvm "$VM_NAME" acpipowerbutton
# wait until it no longer appears in:  VBoxManage list runningvms
# then until VirtualBox releases it (taking the snapshot too early fails with NS_ERROR_ABORT):
VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -E '^(VMState|SessionState)='   # → "poweroff", "Unlocked"
VBoxManage snapshot "$VM_NAME" take clean-install --description "Kali: password changed, SSH on, eth1 unmanaged + eth1-up unit"
VBoxManage startvm "$VM_NAME" --type headless
```

---

## 10. Daily use

| Task | Command (on the server unless noted) |
|---|---|
| Start Kali | `VBoxManage startvm kali-injector --type headless` |
| Stop Kali cleanly | `VBoxManage controlvm kali-injector acpipowerbutton` |
| Console | Laptop: `ssh -L 5902:127.0.0.1:5902 marylin@b5g-bigtwin02.dit.upm.es`, then VNC viewer to `localhost:5902` |
| Both consoles in one tunnel | Laptop: `ssh -L 5901:127.0.0.1:5901 -L 5902:127.0.0.1:5902 marylin@b5g-bigtwin02.dit.upm.es` |
| SSH into Kali | Laptop: `ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2223 kali@127.0.0.1` |
| Reset to clean install | `VBoxManage controlvm kali-injector poweroff`, then `VBoxManage snapshot kali-injector restore clean-install` |

---

## 11. Troubleshooting

| Symptom | What to do |
|---|---|
| Black screen or `No bootable medium` | The image may expect EFI. Power off, then `VBoxManage modifyvm kali-injector --firmware efi` and start again |
| VNC pointer doesn't follow the mouse | Check `--mouse usbtablet` (§5.1) |
| Screen resolution stuck / clipboard missing | Expected: VNC has no clipboard and the image's Guest Additions are built for VirtualBox 7. Use SSH (§7) for anything you'd rather paste |
| `eth0` has no address (only `fe80::…`), often right after the first boot | First, toggle the VM's virtual cable from the host: `VBoxManage controlvm kali-injector setlinkstate1 off; sleep 3; VBoxManage controlvm kali-injector setlinkstate1 on` (on a Windows PC use `"/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"` in Git Bash). `nmcli device connect eth0` only waits for a DHCP answer that doesn't come. This fixed it on the own PC on 2027-01-01, and SO's NIC lost its address the same way. If that fails: `VBoxManage natnetwork list` must show `so-net` enabled. Restart it: `VBoxManage natnetwork stop --netname so-net && VBoxManage natnetwork start --netname so-net`. If `start` says the DHCP server is already running, stop that process (see [VBox-useful.md §5](../useful/VBox-useful.md#5-network)) and start again. This also affects SO, so run `bash ~/so-threat-fusion/install/security-onion/4.so-vbox-fix-forwards.sh` afterwards |
| `ssh -J ... -p 2223` ends with `Connection closed by UNKNOWN port 65535` | The jump worked, but nothing answered on Kali:22. On the server, run the banner test in §7. In the VNC console, check `ip -br a` (same IP as `KALI_IP`?) and `systemctl is-active ssh`. If it's `inactive`, run `sudo systemctl enable --now ssh`. If it's `failed`, see the reason with `sudo journalctl -u ssh -n 20`. For missing host keys, run `sudo ssh-keygen -A && sudo systemctl restart ssh`. If the IP changed, repeat §7. **If `sshd` is `active`, the IP is right, and the banner test still prints nothing,** the NAT service didn't pick up the new rule. Restart the NAT Network (row below), rerun `4.so-vbox-fix-forwards.sh`, and repeat §7. This fixed it on 2026-12-07 |
| Scapy or `tcpreplay` on `eth1` fails with `OSError: [Errno 100] Network is down` | `eth1` is down (normal after a reboot without §7.1). Now: `sudo ip link set eth1 up`. For good: the `eth1-up` unit in [§7.1](#71-make-the-eth1-setting-permanent) |
| SO doesn't see the Scapy packets from §8 | Check SO's NIC 2 is on `internal-net` with Allow All, and Kali's NIC 2 is on the same network name: `VBoxManage showvminfo <vm> --machinereadable \| grep intnet2` on both |

---

## 12. Toward the script

What [5.kali-vbox-create.sh](../../install/kali/5.kali-vbox-create.sh) covers, from this procedure:

- [x] §2 settings block, kept in sync with `1.so-vbox-create.sh` (`NATNET`, `INTNET`, `BASE_FOLDER`)
- [x] §4 download + SHA256 + GPG, stopping on any failure. A fingerprint mismatch only warns, as in `0.download-so-bash.sh`
- [x] §5 create the VM, exit if `kali-injector` already exists (same check as script 1)
- [x] §7 port-forward, with the IP read from the DHCP lease instead of typed by hand
- [x] §9 snapshot
- [ ] Steps inside the guest (§6: password, `eth1` unmanaged, SSH) can't be done with `VBoxManage` alone. Options to evaluate: `VBoxManage guestcontrol` (needs working Guest Additions), or a first-boot SSH command with the default `kali` password before it's changed
