# Security Onion 2.4 — Standalone Installation on the UPM Server (VirtualBox, headless)

**SO version:** 2.4.211  
**Deployment type:** Standalone (all components on one VM)  
**Server:** `b5g-bigtwin02.dit.upm.es` (138.4.21.13), Ubuntu 22.04, SSH only  
**Reference:** https://docs.securityonion.net/en/2.4/installation.html  
**Design and full troubleshooting:** [SO-plan-for-upm-server-VirtualBox.md](SO-plan-for-upm-server-VirtualBox.md)  
**Laptop version of this guide:** [SO-install-[local-virtualbox].md](SO-install-[local-virtualbox].md)

---

## 1. VM Specifications

| Resource | Value |
|---|---|
| VM name | `so-standalone` |
| RAM | 64 GB = 65536 MB |
| CPU cores | 8 (the first install used 16, see the note below) |
| Disk | 400 GB VDI, dynamically allocated, SATA with host I/O cache on |
| VBox tuning | Nested paging + large pages, KVM paravirtualization |

> **Why 8 cores, not 16:** the first install (2026-11-07) used 16 vCPU and default disk settings. After four weeks it had a load average of about 150 and daily `soft lockup` kernel errors. Zeek was down and the SOC login returned 401. Meanwhile the host was nearly idle, so the bottleneck was VirtualBox's emulation overhead, not a lack of CPU. The VM was rebuilt on 2026-12-07 with fewer vCPUs, large pages and the host I/O cache. Details: the note under Step 5 of [so-vbox-create-step-by-step.md](so-vbox-create-step-by-step.md#step-5--cpu-ram-chipset-and-boot-order).
| Network adapters | 2 |

| Adapter | Mode | Name | Role | Promiscuous |
|---|---|---|---|---|
| NIC 1 | NAT Network | `so-net` (`10.0.2.0/24`, DHCP) | Management + internet | Deny |
| NIC 2 | Internal Network | `internal-net` | Monitoring (capture) | Allow All |

The server has no screen, so everything is reached from the laptop through SSH. These ports are bound to `127.0.0.1` on the server and are not published on the university network:

| Server port | Goes to | Used for |
|---|---|---|
| 5901 | VM console (VNC) | Installer and console |
| 8443 | `10.0.2.6:443` | Dashboard health check used by the scripts |
| 2222 | `10.0.2.6:22` | SSH into the SO VM, and the SOCKS proxy for the web UI |

`10.0.2.6` is SO's management IP on bigtwin02. DHCP chose it at install time, and `3.so-vbox-afterinstall.sh` reserves it for the VM ([§5.1](#51-reserve-the-ip-and-add-the-port-forwards)). On another server it may be different: use the IP shown at the end of the SO setup wizard.

---

## 2. Prerequisites

On the laptop:

- Connection to the **UPM VPN**
- SSH access to the server as `marylin`
- **TigerVNC Viewer**. The server has the open-source VNC Extension Pack, so Windows Remote Desktop can't connect to the console.
  - Windows: download **`vncviewer64-1.16.2.exe`**, the 64-bit standalone viewer, which needs no install. `tigervnc64-1.16.2.exe` installs the same viewer, if you want a Start-menu entry. Skip the `winvnc` files (the VNC *server*) and the builds without `64` (32-bit).
  - Downloads: [SourceForge, stable 1.16.2](https://sourceforge.net/projects/tigervnc/files/stable/1.16.2/) · [GitHub releases](https://github.com/TigerVNC/tigervnc/releases) · [tigervnc.org](https://tigervnc.org/)
- The SO ISO, unless you download it directly on the server

Connect to the server and check it is ready:

```bash
ssh marylin@b5g-bigtwin02.dit.upm.es
```

| Check | Command | Expected |
|---|---|---|
| VirtualBox installed | `VBoxManage --version` | A version such as `6.1.50` |
| Kernel driver loaded | `lsmod \| grep vboxdrv` | A `vboxdrv` line |
| Extension Pack | `VBoxManage list extpacks` | VNC pack, `Usable: true` |
| No KVM VMs running | `ps aux \| grep -c [q]emu-system` | `0` |
| Disk space | `df -h ~` | At least 400 GB free on `/` |

> **Shared server:** run every `VBoxManage` command as `marylin`, without `sudo`. VMs belong to the user who creates them. Ask the tutor before making any change that affects the whole host.
>
> **What `sudo` allows on this account** (`sudo -l`): only `apt update`, `apt install *`, `apt remove *` and `apt upgrade`. Installing a missing tool (e.g. `p7zip-full`) is possible, but it's a host-wide change. Nothing else (writing outside `~`, services, network) can be done as root.

---

## 3. Create the VM

### 3.1 Clone the repository on the server

This is the first step. All the scripts are then run from the clone, so nothing needs to be copied from the laptop. On the server:

```bash
cd ~
git clone https://github.com/NyliStanwood/so-threat-fusion.git
ls ~/so-threat-fusion                          # docs  install  Readme.md
ls ~/so-threat-fusion/install/security-onion   # the scripts below
```

To get the latest version of the scripts and guides later:

```bash
cd ~/so-threat-fusion
git fetch origin
git reset --hard origin/main      # make the clone identical to GitHub
```

The clone on the server is **read-only**: files are edited on the laptop, pushed to GitHub, then fetched here. `reset --hard` overwrites the clone with GitHub's version, even if the history on GitHub was rewritten (a plain `git pull` then stops with *divergent branches*). It discards any edits or commits made on the server, but doesn't touch untracked files or anything outside the clone, such as `~/isos`.

The repository stores the scripts with LF line endings (`.gitattributes`), so they run as they are: no `sed` to strip Windows line endings is needed.

Scripts in `~/so-threat-fusion/install/security-onion/`:

| Script | Purpose |
|---|---|
| `0.download-so-bash.sh` | Downloads the ISO and verifies its checksum and signature |
| `1.so-vbox-create.sh` | Creates the NAT Network, the VM, its disk, NICs and console |
| `2.so-vbox-boot-installer.sh` | Boots the installer with readable output |
| `3.so-vbox-afterinstall.sh` | Adds the port-forwards, then takes the clean snapshot |
| `4.so-vbox-fix-forwards.sh` | Detects the VM's current IP and repairs the port-forwards |
| `so-vbox-delete.sh` | Shuts the VM down cleanly and deletes it, with its snapshots and disk, to start over ([§3.3](#33-run-the-vm-script)) |

### 3.2 Get the ISO onto the server

The account's `sudo` is limited, so the ISO goes in the home folder:

```bash
mkdir -p ~/isos
cd ~/isos
bash ~/so-threat-fusion/install/security-onion/0.download-so-bash.sh
```

Or copy it from the laptop (PowerShell, in the folder with the ISO):

```powershell
scp .\securityonion-2.4.211-20260407.iso marylin@b5g-bigtwin02.dit.upm.es:~/isos/
```

### 3.3 Run the VM script

On the server:

```bash
bash ~/so-threat-fusion/install/security-onion/1.so-vbox-create.sh
```

When asked, create a VNC console password. Don't reuse your server password. VNC only uses the first 8 characters.

🔑 **Lab VNC password (shared with the tutor):** `1q2w3e4r`

> ⚠️ **Security:** this password is documented on purpose so the tutor can open the console, and is acceptable only in this isolated lab. In production, keep a randomly generated password in a vault, and use a console with TLS and per-user login. See [§11 of the plan](SO-plan-for-upm-server-VirtualBox.md#11-security-lab-shortcuts-vs-production-practice).

The script ends by checking that the disk is attached to SATA port 0 and that the host I/O cache is on. It stops if the VM already exists.

**To start over** (deletes the VM, its snapshots and its 400 GB disk; the NAT Network and its forwards stay):

```bash
bash ~/so-threat-fusion/install/security-onion/so-vbox-delete.sh
```

The script lists what it will delete and asks you to type the VM name to confirm. It shuts SO down cleanly (up to 10 minutes) and only powers it off if you agree. Then it deletes the VM and checks that nothing is left. `... so-vbox-delete.sh forwards` also removes the `so-web` / `so-ssh` forwards. The same steps by hand:

```bash
VBoxManage controlvm so-standalone acpipowerbutton            # clean shutdown (SO takes a few minutes)
for i in $(seq 120); do VBoxManage list runningvms | grep -q '"so-standalone"' || break; sleep 5; done
VBoxManage list runningvms                                    # so-standalone must be gone; else: controlvm so-standalone poweroff
VBoxManage unregistervm so-standalone --delete
VBoxManage list vms; ls ~/"VirtualBox VMs"                    # → no so-standalone
```

Then run `1.so-vbox-create.sh` again. The SO forwards (`so-ssh`, `so-web`) and the DHCP reservation for `so-standalone` stay in `so-net`. `3.so-vbox-afterinstall.sh` repoints the forwards after the new install. The new VM gets new SSH host keys, so the laptop warns *REMOTE HOST IDENTIFICATION HAS CHANGED* on the first connection ([§5.2](#52-log-in-over-ssh)).

To run the creation one command at a time, with a check and an undo for each change, follow [so-vbox-create-step-by-step.md](so-vbox-create-step-by-step.md) instead.

---

## 4. Installation

### 4.1 Boot the Installer and Open the Console

1. On the laptop, open the console tunnel and leave the window open:
   ```powershell
   ssh -L 5901:127.0.0.1:5901 marylin@b5g-bigtwin02.dit.upm.es
   ```
2. On the server, boot the installer:
   ```bash
   bash ~/so-threat-fusion/install/security-onion/2.so-vbox-boot-installer.sh
   ss -tln | grep 5901          # must show 127.0.0.1:5901, not 0.0.0.0
   ```
3. Connect **TigerVNC Viewer** to `localhost:5901` with the VNC password.

> **Why a boot script instead of a plain `startvm`:** with a plain start, the Oracle Linux boot splash (a row of dots) covers the screen and the installer runs, or fails, invisibly behind it. The script adds `plymouth.enable=0` at the boot menu for this boot only.

Scrolling kernel messages appear first. Three lines reading `vmwgfx … *ERROR* … unsupported hypervisor … likely broken` are harmless. The installer then starts:

![TigerVNC showing the anaconda installer starting for Oracle Linux 9.7](images/server_02_start_os_install.jpg)

> **Known issue:** if TigerVNC stays on dots or a black screen for more than a minute, switch to the installer's console with **Ctrl+Alt+F1**. If the viewer catches that key combination, send it from the server:
> ```bash
> VBoxManage controlvm so-standalone keyboardputscancode 1d 38 3b bb b8 9d
> ```

### 4.2 Install the OS

1. Click inside the TigerVNC window. Type `yes` and press Enter when warned that all data will be erased. This only affects the VM's virtual disk.

![Installer warning in TigerVNC requiring the word "yes" to confirm all data will be destroyed](images/server_01_ask_install.jpg)

2. Create a Linux OS user (e.g. `onionsec`) and password. This is the console and SSH login, separate from the SOC web UI account created later.
3. The OS installs (~10–15 min). It reads its packages from the ISO, so **don't eject the ISO yet**.

![Automated OS install in progress, with storage configured and packages downloading](images/server_03_install-in-progress.jpg)

4. When the screen shows **Initial Install Complete. Press [Enter] to reboot!**, don't press Enter yet.

![Installer screen reading Initial Install Complete, Press Enter to reboot](images/server_04_install_os_complete.jpg)

5. Eject the ISO from the server. The boot order is DVD first, so otherwise the VM would start the installer again. The installer keeps the virtual DVD locked, so `--forceunmount` is needed. Without it, VBox fails with `VERR_PDM_MEDIA_LOCKED`:
   ```bash
   VBoxManage storageattach so-standalone --storagectl IDE --port 1 --device 0 --type dvddrive --medium emptydrive --forceunmount
   VBoxManage showvminfo so-standalone --machinereadable | grep '"IDE-1-0"'    # → "IDE-1-0"="emptydrive"
   ```
6. Press Enter in TigerVNC to reboot. If the reboot hangs (black screen, no progress after a minute), check that the ISO is out (step 5), then run `VBoxManage controlvm so-standalone reset`. The OS install has already finished at this point, so a reset is safe.
7. After the restart, log in with the OS user. The SO setup wizard launches automatically.

> **Known issue:** if it already rebooted into the SO boot menu, eject the ISO as above and then run `VBoxManage controlvm so-standalone reset`.

### 4.3 SO Setup Wizard

Work through each screen using arrow keys and Enter. The screens are the same as in the [laptop guide](SO-install-[local-virtualbox].md#42-so-setup-wizard), which has a capture of each one.

**Step 1 — Installation type**
- Select: **STANDALONE**

**Step 2 — Agree**
- Type: `AGREE`

**Step 3 — Hostname**
- Enter a hostname, e.g. `securityonion-ms`

**Step 3b — Description**
- Enter a short description for this node

**Step 4 — Management Interface**
- Select the NIC whose MAC matches **NIC 1** (NAT Network `so-net`), usually `enp0s3`.
- Check the MAC addresses from the server, because the NIC names can differ:
  ```bash
  VBoxManage showvminfo so-standalone | grep MAC
  ```

**Step 5 — Address assignment**
- Select: **DHCP**
- SO will receive an address on `10.0.2.0/24`. On bigtwin02 that's `10.0.2.6`, reserved by an earlier run of script 3. On a fresh `so-net` it's usually `10.0.2.4`. A new VM has a new MAC, so after a reinstall without the reservation it can get another address.

**Step 6 — Internet access**
- Select: **Direct** (no proxy)
- Keep default Docker IP range: **Yes**

**Step 7 — Monitoring interface**
- Select the NIC whose MAC matches **NIC 2** (Internal Network), usually `enp0s8`.
- Use Space to select it, then Enter to confirm.

**Step 8 — SOC web UI admin account**
- Enter the admin email (e.g. `admin@admin.com`). It is also used for Elasticsearch and Kibana.
- Enter and confirm the admin password

![Security Onion Setup prompt for the SOC administrator email address](images/server_05_create-admin-access-email.jpg)

**Step 9 — Web interface access method**
- Select: **IP**
- Allow access via web interface: **Yes**

**Step 10 — Access control**
- Enter the subnet allowed to reach the web UI:
  ```
  10.0.2.0/24
  ```
  This covers port-forwarded connections from the server and any VM on `so-net`.

> ⚠️ **Security:** this range lets every VM on `so-net` reach the SOC login page, which is convenient for a lab. In production, allow only specific analyst IPs or a dedicated management subnet, and give each person their own SOC account.

**Step 11 — Review and confirm**
- Review the summary. Verify:
  - Management NIC: the one matching NIC 1
  - Management IP: `10.0.2.6` on bigtwin02 (or whatever DHCP gave, see Step 5)
  - Allowed subnet: `10.0.2.0/24`
- Confirm with **Yes**.
- SO installs all services via Salt, which took **20–30 minutes** on the laptop. High CPU activity is normal, and the log can sit at 0% during a package download for some time. This is normal too.

![Setup log during the package download, with the transfer progress still at 0%](images/server_06_securityoninon_install_pkg_download_wait.jpg)

When complete, SO displays the web UI URL and login info. **Note the management IP**: the next section needs it.

---

## 5. Post-Install Verification

### 5.1 Reserve the IP and Add the Port-Forwards

On the server, with the VM running:

```bash
bash ~/so-threat-fusion/install/security-onion/3.so-vbox-afterinstall.sh
```

The script:
1. Reads the VM's IP from VirtualBox's DHCP lease and prints it as `SO management IP`. **It must match the IP from the end of the wizard** (and the `Access the Security Onion web interface at https://...` line on the console login screen).
2. Reserves that IP for `so-standalone` in the `so-net` DHCP server. SO keeps the address it was installed with and stops working if DHCP ever gives it another one. The reservation is tied to the VM name, so it also applies after a delete and reinstall.
3. Points the forwards 8443 and 2222 at it, shows both ports listening on the server and prints the commands to use from the laptop.

If the detected IP is wrong, or no lease is found, pass the IP from the wizard:

```bash
SO_IP=10.0.2.x bash ~/so-threat-fusion/install/security-onion/3.so-vbox-afterinstall.sh
```

Check the reservation (VirtualBox 6.1 doesn't print it, so read the config file):

```bash
grep -A2 'so-standalone' ~/.config/VirtualBox/VirtualBox.xml | grep -i fixedaddress
# → ... fixedAddress="10.0.2.6" ...
```

Undo: `VBoxManage dhcpserver modify --network=so-net --vm=so-standalone --nic=1 --remove-config`

### 5.2 Log In over SSH

From the laptop:

```powershell
ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 onionsec@127.0.0.1
```

**After a reinstall**, this stops with *WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!* and *Host key for [127.0.0.1]:2222 has changed*. That's expected: the new VM generated new SSH host keys, and the laptop still remembers the old VM's key for that address and port. Remove the old key on the laptop, then connect again:

```powershell
ssh-keygen -R "[127.0.0.1]:2222"
```

On the next connection, SSH shows the new key's fingerprint and asks to trust it. To be sure it's really SO, compare it with the key on the VM console (VNC, logged in as `onionsec`) before answering `yes`:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub     # SHA256:... must match what the laptop shows
```

> **Tip:** TigerVNC doesn't let you copy and paste into the VM. Use this SSH session for anything you'd rather paste than type.

### 5.3 Check SO Services

```bash
sudo so-status
```

> **Known issue:** after any reboot, `so-status` first prints *System appears to be starting. No highstate has completed since the system was restarted.* This is not a failure. Salt is still configuring the system and starting its containers. Allow 15–30 minutes and run the command again.

All major services should show `running`:

| Service | What it does |
|---|---|
| `so-elasticsearch` | Core indexed storage |
| `so-kibana` | Visualization |
| `so-logstash` | Log parsing pipeline |
| `so-zeek` | Network protocol metadata |
| `so-suricata` | IDS alerts + PCAP |
| `so-soc` | The SOC web UI |
| `so-elastic-fleet` | Elastic Agent fleet manager |

If a service has failed, restart that component. `so-restart` needs its name:

```bash
sudo so-restart logstash     # or the component-specific script: sudo so-logstash-restart
# Wait 2–3 minutes, then:
sudo so-status
```

### 5.4 Access the SOC Web UI

SO redirects the browser to the address chosen during setup (`https://10.0.2.6`), which the laptop can't reach, so a plain tunnel to `localhost` doesn't work. Use a SOCKS proxy running inside the SO VM instead:

1. From the laptop, open this connection and leave the window open:
   ```powershell
   ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 -D 1080 onionsec@127.0.0.1
   ```
2. Create a separate Firefox profile for the lab, so the proxy doesn't affect your normal browsing. You only need to do this once:
   - Browse to `about:profiles` and click **Create a New Profile**.
   - Give it a name (e.g. `so-lab`) and click **Finish**.
   - Click **Launch profile in new browser** under the new profile. Use this window for the next steps.

3. In the new profile, go to **Settings → Network Settings → Settings…** and set:

   | Field | Value |
   |---|---|
   | Configuration | **Manual proxy configuration** |
   | SOCKS Host | `localhost` |
   | Port | `1080` |
   | SOCKS version | **SOCKS v5** |
   | Proxy DNS when using SOCKS v5 | ✓ |

   ![Firefox Connection Settings with manual proxy, SOCKS host localhost, port 1080, SOCKS v5 and Proxy DNS enabled](images/server_07_firefox_proxy_settings.jpg)

4. Browse to `https://10.0.2.6`, accept the self-signed certificate warning, and log in with the admin email and password from the wizard.

Next time, open the profile from `about:profiles` with **Launch profile in new browser**. It keeps the proxy settings, but the SSH connection from step 1 must be open.

> ⚠️ **Security:** accepting a self-signed certificate is fine in the lab, because the traffic stays inside the SSH connection. In production, install a certificate from the organisation's CA.

---

## 6. Snapshot the Clean Install

Run this only after `so-status` shows the services running. On the server:

```bash
bash ~/so-threat-fusion/install/security-onion/3.so-vbox-afterinstall.sh snapshot
```

Answer `y` at the prompt. The script shuts the VM down cleanly, makes sure the ISO is ejected, takes the `clean-install` snapshot and starts the VM again. It takes no snapshot if the VM hasn't shut down after 10 minutes.

This snapshot is the reset point for the teaching lab and the TFM scenarios. The VM reboots afterwards, so expect the highstate message from [§5.3](#53-check-so-services) again.

---

## 7. Daily Use

| Task | Command (on the server unless noted) |
|---|---|
| Connect to the server | `ssh marylin@b5g-bigtwin02.dit.upm.es` (VPN first) |
| List running VMs | `VBoxManage list runningvms` |
| Start SO | `VBoxManage startvm so-standalone --type headless` |
| Stop SO cleanly | `VBoxManage controlvm so-standalone acpipowerbutton` |
| Force off (last resort) | `VBoxManage controlvm so-standalone poweroff` |
| Console | Laptop: `ssh -L 5901:127.0.0.1:5901 marylin@b5g-bigtwin02.dit.upm.es`, then VNC viewer to `localhost:5901` |
| Web UI | Laptop: `ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 -D 1080 onionsec@127.0.0.1`, then `https://10.0.2.6` in the lab Firefox profile ([§5.4](#54-access-the-soc-web-ui)) |
| SSH into SO | Laptop: `ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2222 onionsec@127.0.0.1` |
| Reset to clean install | `VBoxManage controlvm so-standalone poweroff`, then `VBoxManage snapshot so-standalone restore clean-install` |

---

## 8. Troubleshooting

| Symptom | What to do |
|---|---|
| Dots or a black screen during the install boot | Boot with `2.so-vbox-boot-installer.sh`, and try Ctrl+Alt+F1 ([§4.1](#41-boot-the-installer-and-open-the-console)) |
| Installer stops with `/tmp/part-include: No such file or directory` | No disk is attached. Check with `VBoxManage showvminfo so-standalone --machinereadable \| grep SATA-0-0` |
| The VM boots the installer again after the OS install | The ISO wasn't ejected ([§4.2](#42-install-the-os)) |
| `so-status` says no highstate has completed | Wait ([§5.3](#53-check-so-services)) |
| Port-forward doesn't answer, or `ssh -J` ends with `Connection closed` | Run `bash ~/so-threat-fusion/install/security-onion/4.so-vbox-fix-forwards.sh` on the server. It detects the VM's current IP, repoints the forwards and tests them |
| `ssh -J ... -p 2222` says *REMOTE HOST IDENTIFICATION HAS CHANGED* | Expected after a reinstall (new host keys). On the laptop: `ssh-keygen -R "[127.0.0.1]:2222"`, then connect again and check the fingerprint ([§5.2](#52-log-in-over-ssh)) |
| SO's IP changed (console shows a different `https://10.0.2.x`) | The reservation from [§5.1](#51-reserve-the-ip-and-add-the-port-forwards) is missing. Run `SO_IP=<the IP SO was installed with> bash .../3.so-vbox-afterinstall.sh`, restart the NAT Network so DHCP reads the reservation ([VBox-useful §5](../useful/VBox-useful.md)), then reboot SO so it asks for an address again |
| `VBoxManage list vms` doesn't show the VM | Run it as `marylin`, without `sudo` |
| SOC very slow, login returns 401, `so-status` shows nginx `unhealthy` or Zeek `missing` | In SO, run `uptime` and `vmstat 5 3`, then `sudo dmesg -T \| grep -i 'soft lockup'`. If the load is far above the vCPU count, `wa`/`hi` are high and the host is idle (`uptime` on the server), it's VirtualBox overhead. Check the VM has the §1 settings (8 vCPU, large pages, host I/O cache); see the note under §1 |

For the full list and the debugging commands, see [§8 of the plan](SO-plan-for-upm-server-VirtualBox.md#8-troubleshooting).
