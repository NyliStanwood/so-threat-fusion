# Daily start: SO and Kali on the own PC

The commands to start a working session on the own PC (Windows, VirtualBox): start the VMs, check their addresses and the forwards, then open SSH and the SOC web UI. For the UPM server, see [daily.md](daily.md). For the full explanations, see the [local install guide](../install/SO-install-[local-virtualbox].md) and [VBox-useful.md](VBox-useful.md).

| What | Address | Windows port (127.0.0.1 only) |
|---|---|---|
| SO SSH | `10.0.2.6:22` | 2222 |
| SO web UI | `https://10.0.2.6` | 8443 (don't browse to it: SO redirects to `10.0.2.6`) |
| Kali SSH | `10.0.2.5:22` | 2223 |
| SO and Kali consoles | n/a | their VirtualBox windows |

Both addresses are reserved in `so-net`'s DHCP server.

Run the commands in **Git Bash**, from the repo folder, unless a step says otherwise. Git Bash doesn't find `VBoxManage` by itself, so in each new window run:

```bash
export PATH="$PATH:/c/Program Files/Oracle/VirtualBox"
cd ~/Documents/MStanwood/so-threat-fusion
```

---

## 1. Start the VMs

```bash
bash install/security-onion/HOME_get-SO_env.sh
```

With both `clean-install` snapshots in place, this installs nothing. It starts `so-net`, starts whichever VM is off, and toggles that VM's network cable 60 s after the start (the DHCP workaround, see step 2a). It doesn't restore any snapshot: the VMs come back as you left them.

The VMs start **headless** (no window). For a console, select the running VM in VirtualBox Manager and click **Show**, or force windows with `START_TYPE=gui bash install/security-onion/HOME_get-SO_env.sh`. Where this page says "in the VM's window", open it that way.

SO takes 10-20 minutes until all its services are up.

## 2. Check the forwards

```bash
# Each line must print SSH-2.0-OpenSSH_...
for p in 2222 2223; do printf '%s: ' $p; timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p; head -1 <&3" 2>/dev/null || echo "NO ANSWER"; done
```

If one says `NO ANSWER`, go through 2a, 2b and 2c in order, and run the loop again after each.

### 2a. Does the VM have its address?

In the VM's window, run `ip -br a`. SO's `enp0s3` must show `10.0.2.6`, Kali's `eth0` `10.0.2.5`.

No address? This happens on this PC: the DHCP server answers, but the VM never gets the reply. Toggle its virtual cable:

```bash
VBoxManage controlvm so-standalone setlinkstate1 off; sleep 3; VBoxManage controlvm so-standalone setlinkstate1 on
VBoxManage controlvm kali-injector setlinkstate1 off; sleep 3; VBoxManage controlvm kali-injector setlinkstate1 on
```

In Kali, if the address is right but SSH still doesn't answer:

```bash
systemctl is-active ssh           # inactive → sudo systemctl enable --now ssh
                                  # failed   → sudo journalctl -u ssh -n 20
```

### 2b. Is `so-net`'s NAT engine running?

When **both** ports say `NO ANSWER` and both VMs have their addresses:

```bash
tasklist | grep -i VBoxNet        # at least one VBoxNetNAT.exe and one VBoxNetDHCP.exe
```

If `VBoxNetNAT.exe` is missing, restart the network. Starting it fails without a message while the DHCP server runs on its own, so stop both first:

```bash
VBoxManage natnetwork stop --netname so-net
VBoxManage dhcpserver stop --network=so-net
VBoxManage natnetwork start --netname so-net
```

Then toggle both cables (step 2a).

### 2c. Repair the forwards

```bash
VBoxManage natnetwork list        # must show kali-ssh, so-ssh and so-web
SO_IP=10.0.2.6   bash install/security-onion/3.so-vbox-afterinstall.sh    # SO: 2222 + 8443
KALI_IP=10.0.2.5 bash install/kali/5.kali-vbox-create.sh forwards         # Kali: 2223
```

Pass the addresses as shown: on this PC the scripts' own lease lookup can fail.

## 3. SSH into the VMs

```bash
ssh -p 2222 onionsec@127.0.0.1    # SO
ssh -p 2223 kali@127.0.0.1        # Kali
```

After a VM is rebuilt, SSH stops with *REMOTE HOST IDENTIFICATION HAS CHANGED*. That's expected (new host keys). Remove the old key, then connect again:

```bash
ssh-keygen -R "[127.0.0.1]:2222"    # SO
ssh-keygen -R "[127.0.0.1]:2223"    # Kali
```

Copy a file to Kali:

```bash
scp -P 2223 file.pcap kali@127.0.0.1:~/
```

**VS Code:** Remote-SSH to Kali with these entries in `C:\Users\<you>\.ssh\config`. They also shorten the commands above to `ssh so-local` and `ssh kali-local`.

```
Host so-local
    HostName 127.0.0.1
    Port 2222
    User onionsec
    ServerAliveInterval 60

Host kali-local
    HostName 127.0.0.1
    Port 2223
    User kali
    ServerAliveInterval 60
```

## 4. SOC web UI

Open Firefox **in Kali's window** and browse to `https://10.0.2.6`. Log in with the SOC account from SO's setup. Windows itself can't reach `so-net`.

To use Windows' Firefox instead, open a SOCKS proxy through SO and leave the window open:

```bash
ssh -p 2222 -D 1080 onionsec@127.0.0.1
```

Then, in a separate Firefox profile, set a manual proxy (SOCKS v5, `localhost`, port `1080`, proxy DNS on) and browse to `https://10.0.2.6`.

## 5. Before testing: Kali's `eth1` and SO's monitoring NIC

```bash
# Kali
ip -br a show eth1                # UP (or UNKNOWN), no address; if DOWN: sudo systemctl restart eth1-up

# SO
sudo so-status                    # all running, Zeek included
free -h                           # SO has 16 GB here: watch the swap
sudo tcpdump -ni enp0s8 not arp   # watch the monitoring NIC while you inject
```

## 6. End of the day

Shut the VMs down before turning off or suspending the PC:

```bash
VBoxManage controlvm kali-injector acpipowerbutton
VBoxManage controlvm so-standalone acpipowerbutton    # SO takes a few minutes; never 'poweroff' unless it hangs
VBoxManage list runningvms                            # repeat until neither is listed
```

Remove big files you no longer need first: [disk-cleanup.md](disk-cleanup.md).

## 7. Start over from the clean snapshot

> ⚠️ This discards **everything** done in the VM since the snapshot: imported data, SOC settings, and in Kali the tools, SSH keys and repo clone added after it.

With the VM powered off:

```bash
VBoxManage snapshot so-standalone restore clean-install
VBoxManage snapshot kali-injector restore clean-install
```

Then start them as in step 1.
