# Daily start: connect to SO and Kali

The commands to start a working session on the UPM server (`bigtwin02`): check the VMs, repair the forwards, then open SSH, the consoles and the SOC web UI. For the full explanations, see [VBox-useful.md](VBox-useful.md), the [SO server guide](../install/SO-install-[upm-server-virtualbox].md) and the [Kali server guide](../install/kali-install-[upm-server-virtualbox].md).

| What | Address | Server port (127.0.0.1 only) |
|---|---|---|
| SO SSH | `10.0.2.6:22` | 2222 |
| SO web UI | `https://10.0.2.6` | 8443 (not used from the laptop: use the SOCKS proxy) |
| SO console (VNC) | n/a | 5901 |
| Kali SSH | `10.0.2.5:22` | 2223 |
| Kali console (VNC) | n/a | 5902 |

The IPs can change after a DHCP renewal or a NAT Network restart. Step 2 finds the current ones and repoints the forwards.

---

## 1. VPN, then the server

Turn on the **UPM VPN** first. Then, from the laptop (PowerShell):

```powershell
ssh marylin@b5g-bigtwin02.dit.upm.es
```

## 2. On the server: VMs running, forwards working

```bash
# Running?
VBoxManage list runningvms        # must list "so-standalone" and "kali-injector"

# Start whichever is missing (SO takes ~5-10 min until all services are up)
VBoxManage startvm so-standalone --type headless
VBoxManage startvm kali-injector --type headless

# Do the forwards answer? Each line must print SSH-2.0-OpenSSH_...
for p in 2222 2223; do printf '%s: ' $p; timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p; head -1 <&3" 2>/dev/null || echo "NO ANSWER"; done
```

If either one says `NO ANSWER`, repair the forwards. Run them **in this order**: the SO script can restart the `so-net` NAT Network, and that breaks Kali's forward.

```bash
git -C ~/so-threat-fusion fetch origin && git -C ~/so-threat-fusion reset --hard origin/main   # latest scripts
bash ~/so-threat-fusion/install/security-onion/4.so-vbox-fix-forwards.sh    # SO: 2222 + 8443
bash ~/so-threat-fusion/install/kali/5.kali-vbox-create.sh forwards         # Kali: 2223
```

Run the `for` loop again afterwards. If 2223 still has no answer, the problem is inside Kali, not the forward. Open the Kali console (step 3) and check:

```bash
ip -br a                          # eth0 must have the IP the forwards script found
systemctl is-active ssh           # inactive → sudo systemctl enable --now ssh
                                  # failed   → sudo journalctl -u ssh -n 20
```

Still nothing, with `sshd` active and the right IP? The NAT service didn't pick up the rule. Restart the NAT Network, then run both forward scripts again:

```bash
VBoxManage natnetwork stop --netname so-net && VBoxManage natnetwork start --netname so-net
pgrep -af 'VBoxNet(NAT|DHCP)'     # both must be running
```

If `start` says the DHCP server is already running, see [VBox-useful.md section 5](VBox-useful.md#5-network).

## 3. Consoles (VNC)

From the laptop, one SSH session for both consoles. Keep it open:

```powershell
ssh -L 5901:127.0.0.1:5901 -L 5902:127.0.0.1:5902 marylin@b5g-bigtwin02.dit.upm.es
```

Then TigerVNC Viewer to `localhost:5901` (SO) or `localhost:5902` (Kali). It asks for the **VNC console password**, not the guest login.

## 4. SSH into the VMs

From the laptop, one window each:

```powershell
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 onionsec@127.0.0.1    # SO
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2223 kali@127.0.0.1        # Kali
```

After a VM is rebuilt, SSH stops with *REMOTE HOST IDENTIFICATION HAS CHANGED*. That's expected (new host keys). Remove the old key, then connect again:

```powershell
ssh-keygen -R "[127.0.0.1]:2222"    # SO
ssh-keygen -R "[127.0.0.1]:2223"    # Kali
```

Copy a file to Kali:

```powershell
scp -J marylin@b5g-bigtwin02.dit.upm.es -P 2223 .\file.pcap kali@127.0.0.1:~/
```

### Shorter: SSH aliases

With these in `C:\Users\<you>\.ssh\config` (the first three come from [remote-ssh-vscode-setup.md section 4](remote-ssh-vscode-setup.md#4-add-the-ssh-hosts)), the commands become `ssh so-vm`, `ssh kali` and `ssh so-web`. With a key in `authorized_keys` on each host (same file, section 3), the passwords go away too.

```
Host bigtwin02
    HostName b5g-bigtwin02.dit.upm.es
    User marylin
    ServerAliveInterval 60

Host so-vm
    HostName 127.0.0.1
    Port 2222
    User onionsec
    ProxyJump bigtwin02
    ServerAliveInterval 60

Host so-web
    HostName 127.0.0.1
    Port 2222
    User onionsec
    ProxyJump bigtwin02
    DynamicForward 1080
    ServerAliveInterval 60

Host kali
    HostName 127.0.0.1
    Port 2223
    User kali
    ProxyJump bigtwin02
    ServerAliveInterval 60
```

## 5. SOC web UI in Firefox

**From the laptop.** Open the SOCKS proxy through SO and leave the window open:

```powershell
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 -D 1080 onionsec@127.0.0.1     # or: ssh so-web
```

Start the lab Firefox profile (`so-lab`, set up once as in [SO server guide section 5.4](../install/SO-install-[upm-server-virtualbox].md#54-access-the-soc-web-ui): SOCKS v5, `localhost:1080`, proxy DNS on):

```powershell
& "C:\Program Files\Mozilla Firefox\firefox.exe" -P so-lab -no-remote
```

Browse to `https://10.0.2.6`. If it doesn't load, check that the `-D 1080` window is still open. If `ssh` says port 1080 is in use, another proxy session is already open: close it.

**From Kali instead (no proxy):** in the Kali console (VNC 5902), open Firefox to `https://10.0.2.6`. Kali's `eth0` is on `so-net`, next to SO.

## 6. Before testing: Kali's `eth1` and SO's monitoring NIC

```bash
# Kali
ip -br a show eth1                # UP (or UNKNOWN), no address; if DOWN: sudo systemctl restart eth1-up

# SO
sudo so-status                    # all running, Zeek included
sudo tcpdump -ni enp0s8 not arp   # watch the monitoring NIC while you inject
```

## 7. End of the day

Nothing has to be stopped: the VMs keep running on the server. Close the SSH windows. To shut down a VM cleanly (wait until `list runningvms` no longer shows it):

```bash
VBoxManage controlvm kali-injector acpipowerbutton
VBoxManage controlvm so-standalone acpipowerbutton    # SO takes a few minutes; never 'poweroff' unless it hangs
```
