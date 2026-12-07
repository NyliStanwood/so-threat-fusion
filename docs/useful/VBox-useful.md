# VirtualBox on the UPM server: useful commands

Quick reference for managing the lab VMs on `bigtwin02` (VirtualBox 6.1, headless, user `marylin`, no sudo). For building the VMs, see [SO-install-[upm-server-virtualbox].md](../install/SO-install-[upm-server-virtualbox].md) and [kali-install-[upm-server-virtualbox].md](../install/kali-install-[upm-server-virtualbox].md). Full reference: [VBoxManage manual](https://www.virtualbox.org/manual/ch08.html).

| VM | Console (VNC) | SSH forward | Web forward |
|---|---|---|---|
| `so-standalone` | `127.0.0.1:5901` | `127.0.0.1:2222` → SO:22 (`so-ssh`) | `127.0.0.1:8443` → SO:443 (`so-web`) |
| `kali-injector` | `127.0.0.1:5902` | `127.0.0.1:2223` → Kali:22 (`kali-ssh`) | — |

Both VMs share the NAT Network `so-net` (`10.0.2.0/24`, NIC1) and the internal network `internal-net` (NIC2).

---

## 1. Is it running?

```bash
VBoxManage list vms                  # every registered VM
VBoxManage list runningvms           # only the ones that are on
```

The state of each VM, with the time it changed:

```bash
for vm in so-standalone kali-injector; do
  printf '%-15s ' "$vm"
  VBoxManage showvminfo "$vm" --machinereadable | grep -E '^VMState(ChangeTime)?=' | tr '\n' ' '; echo
done
```

| `VMState` | Meaning |
|---|---|
| `running` | On |
| `poweroff` | Off (shut down or powered off) |
| `saved` | Suspended to disk. `startvm` resumes it |
| `paused` | Frozen in RAM. `controlvm … resume` |
| `aborted` | Crashed or the host killed it. Start it again and check the guest's disk |

Ports listening on the server (each console only listens while its VM is running):

```bash
ss -tln | grep -E ':(5901|5902|2222|2223|8443) '    # all must be 127.0.0.1, never 0.0.0.0
```

---

## 2. Start and stop

```bash
VM=kali-injector                     # or so-standalone

VBoxManage startvm "$VM" --type headless       # start without a window (always on this server)
VBoxManage controlvm "$VM" acpipowerbutton     # clean shutdown, like pressing the power button
VBoxManage controlvm "$VM" savestate           # suspend to disk, resume with startvm
VBoxManage controlvm "$VM" pause               # freeze ...
VBoxManage controlvm "$VM" resume              # ... and continue
VBoxManage controlvm "$VM" reset               # hard reset (no clean shutdown)
VBoxManage controlvm "$VM" poweroff            # pull the plug: last resort
```

> ⚠️ Prefer `acpipowerbutton`. `poweroff` and `reset` can corrupt SO's Elasticsearch data. SO takes a few minutes to shut down; wait until `list runningvms` no longer shows it.

Wait for a clean shutdown (up to 5 min):

```bash
VBoxManage controlvm "$VM" acpipowerbutton
for i in $(seq 60); do VBoxManage list runningvms | grep -q "\"$VM\"" || break; sleep 5; done
VBoxManage list runningvms
```

---

## 3. Snapshots

```bash
VBoxManage snapshot "$VM" list                                 # tree of snapshots, * = current
VBoxManage snapshot "$VM" take "before-test" --description "…" # works while running, too
VBoxManage snapshot "$VM" restore "clean-install"              # the VM must be off (poweroff or saved)
VBoxManage snapshot "$VM" restorecurrent                       # back to the latest snapshot
VBoxManage snapshot "$VM" delete "before-test"                 # merges it, the VM state is kept
```

Roll back to a clean state:

```bash
VBoxManage controlvm "$VM" poweroff            # the changes are being thrown away anyway
VBoxManage snapshot "$VM" restore clean-install
VBoxManage startvm "$VM" --type headless
```

> Snapshots grow with every change on disk. Check the space: `du -sh ~/"VirtualBox VMs"/*` and `df -h ~`.

---

## 4. VM details

```bash
VBoxManage showvminfo "$VM"                                   # everything, human-readable
VBoxManage showvminfo "$VM" --machinereadable \
  | grep -E '^(VMState|cpus|memory|nic[12]|nat-network1|intnet2|nicpromisc[12]|macaddress[12]|vrde|vrdeport|vrdeaddress)='
VBoxManage list hdds                                          # disks and the VM that uses each one
VBoxManage list hostinfo | grep -E 'Processor count|Memory'   # host CPUs and RAM
free -g                                                       # free RAM on the host
```

Change resources (the VM must be off):

```bash
VBoxManage modifyvm "$VM" --cpus 4 --memory 8192
```

---

## 5. Network

```bash
VBoxManage natnetwork list                     # so-net: CIDR, enabled, DHCP
VBoxManage list intnets                        # internal networks in use (internal-net)
```

### Find a VM's IP on `so-net`

```bash
# showvminfo prints the MAC as 080027AABBCC; findlease wants 08:00:27:aa:bb:cc
MAC_ETH0=$(VBoxManage showvminfo "$VM" --machinereadable | sed -n 's/^macaddress1="\(.*\)"/\1/p' \
  | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
VBoxManage dhcpserver findlease --network=so-net --mac-address="$MAC_ETH0"
# Fallback: the DHCP leases file
grep -i -A3 "$MAC_ETH0" ~/.config/VirtualBox/so-net-Dhcpd.leases
```

Both VMs get their address from DHCP. SO has `10.0.2.6`, reserved for it so it never changes (SO breaks if its management IP changes). Kali has whatever DHCP gives it (`10.0.2.5` so far).

### DHCP reservations

`3.so-vbox-afterinstall.sh` reserves SO's IP. The reservation is tied to the VM name and NIC, so it survives deleting and recreating the VM. VirtualBox 6.1 doesn't print it; read the config file:

```bash
grep -i 'fixedaddress' ~/.config/VirtualBox/VirtualBox.xml
VBoxManage dhcpserver modify --network=so-net --vm=so-standalone --nic=1 --fixed-address=10.0.2.6   # add / change
VBoxManage dhcpserver modify --network=so-net --vm=so-standalone --nic=1 --remove-config              # remove
```

A change takes effect the next time the `so-net` DHCP server starts (restart the NAT Network, below) and the VM asks for an address again (reboot it).

### Port forwards

VirtualBox 6.1 doesn't show the rules in `natnetwork list`. Read them from the config file:

```bash
grep -i 'Forwarding' ~/.config/VirtualBox/VirtualBox.xml
```

Replace a rule (always delete first, `add` fails if the name exists):

```bash
VBoxManage natnetwork modify --netname so-net --port-forward-4 delete kali-ssh
VBoxManage natnetwork modify --netname so-net --port-forward-4 "kali-ssh:tcp:[127.0.0.1]:2223:[10.0.2.5]:22"
```

After an IP change, the scripts redo the forwards for you:

```bash
bash ~/so-threat-fusion/install/security-onion/4.so-vbox-fix-forwards.sh   # SO
bash ~/so-threat-fusion/install/kali/5.kali-vbox-create.sh forwards        # Kali
```

Restart the NAT Network (both VMs lose connectivity for a moment; rerun the two scripts above afterwards):

```bash
VBoxManage natnetwork stop --netname so-net && VBoxManage natnetwork start --netname so-net
pgrep -af 'VBoxNet(NAT|DHCP)'     # both must be running for so-net
```

> ⚠️ **`start` fails with *Cannot start DHCP server because it is already running (pid 0x…)*:** `stop` left the DHCP process behind, and the network is now down for both VMs. Convert the PID from hex (`printf '%d\n' 0x2fe6e`). Check it's the `VBoxNetDHCP` for `so-net` in `pgrep -af VBoxNetDHCP`. It runs as `marylin`, so no sudo is needed: `kill <pid>`, then `VBoxManage natnetwork start --netname so-net` again. Then restore the forwards.

---

## 6. Console and access from the laptop

VNC tunnels from the laptop (one SSH session, keep it open):

```bash
ssh -L 5901:127.0.0.1:5901 -L 5902:127.0.0.1:5902 marylin@b5g-bigtwin02.dit.upm.es
```

Then TigerVNC to `localhost:5901` (SO) or `localhost:5902` (Kali).

SSH straight into a VM through the server:

```bash
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 onionsec@127.0.0.1   # SO
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2223 kali@127.0.0.1       # Kali
```

SOC web UI: add `-D 1080` to the SO command above and open `https://10.0.2.6` in the lab Firefox profile (see §5.4 of the SO guide).

The VNC console asks only for a password, with no username. That password is the VM's **VNC console password** (set when the VM was created), not the guest OS login.

```bash
VBoxManage showvminfo "$VM" --machinereadable | grep -E '^vrde(port|address)?='   # settings
grep -o 'VNCPassword" value="[^"]*' ~/"VirtualBox VMs/$VM/$VM.vbox"                 # forgotten password (plain text)
VBoxManage modifyvm "$VM" --vrdeproperty VNCPassword=<new>                          # change it, VM off
VBoxManage controlvm "$VM" vrdeproperty VNCPassword=<new>                           # change it, VM running ...
VBoxManage controlvm "$VM" vrde off && VBoxManage controlvm "$VM" vrde on           # ... then restart the console
```

VNC passwords are 8 characters at most; anything after that is ignored.

Send a key combination the viewer catches (for example Ctrl+Alt+F1):

```bash
VBoxManage controlvm "$VM" keyboardputscancode 1d 38 3b bb b8 9d
```

---

## 7. Troubleshooting

| Symptom | Check / fix |
|---|---|
| `startvm` fails: *already locked* | Another session holds the VM. `VBoxManage list runningvms`; if it isn't there, wait a few seconds and retry |
| State `aborted` | Usually the host ran out of RAM. `free -g`, then start again |
| VM won't stop with `acpipowerbutton` | The guest ignores ACPI (still booting, or no `acpid`). Use the VNC console, or `poweroff` as last resort |
| VNC port not listening | VM not running, or the VRDE settings are wrong (§6). Check the VNC extension pack: `VBoxManage list extpacks` |
| Forward doesn't answer | The guest IP changed (§5), or the guest service is down (`sshd`) |
| Logs | `~/"VirtualBox VMs"/$VM/Logs/VBox.log` (the newest); `tail -50` it after a failure |
