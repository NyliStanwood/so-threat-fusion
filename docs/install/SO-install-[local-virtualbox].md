# Security Onion 2.4 — Standalone Installation on VirtualBox

**SO version:** 2.4.211  
**Deployment type:** Standalone (all components on one VM)  
**Reference:** https://docs.securityonion.net/en/2.4/installation.html  
**Hardware requirements:** https://docs.securityonion.net/en/2.4/hardware.html

> **Scripted alternative (Windows, Git Bash):** `bash install/security-onion/HOME_get-SO_env.sh` does sections 2, 3 and 6.1–6.2 of this guide for you: `so-net`; the Kali VM (verified image, address `10.0.2.5` reserved, started in a window); the verified SO ISO and the SO VM with its address reserved; SO's installer booted. It resumes after the manual parts (Kali's first-boot steps, SO's OS install and setup wizard in section 4) for the SSH port-forwards and both `clean-install` snapshots. Run it again after each manual step. Checklist: to-do fase 0, section 0F.

---

## 1. Minimum VM Specifications

| Resource | Used in this guide | SO's documented minimum (Standalone) | Recommended for lab |
|---|---|---|---|
| RAM | 16 GB = 16384 MB | 24 GB | 16–24 GB |
| CPU cores | 4 | 4 | 4–6 |
| Disk | 200 GB | 200 GB | 250 GB |
| Network adapters | 2 | 2 | 2 |

> **RAM:** SO's hardware page said 16 GB for Standalone until 2 April 2025, and now says 24 GB ("At the bare minimum of 24GB RAM, you may need swap space to avoid issues";

> **Why 2 NICs on a NAT Network:** SO needs a management interface (internet + analyst access) and a separate monitoring interface (promiscuous capture). Using VirtualBox **NAT Network** (not plain NAT) for management gives the VM internet access AND allows a Kali VM on the same NAT Network to reach the SO web UI directly — no port forwarding needed. A Host-Only management adapter fails because Linux's default route goes through the NAT adapter, not Host-Only, and SO rejects this routing mismatch during setup.

---

## 2. Prerequisites — VirtualBox NAT Network

Before creating any VMs, create the shared NAT Network that SO and Kali will both use.

VirtualBox → **Tools → Network Manager → NAT Networks tab → Create**

| Field | Value |
|---|---|
| Name | `so-net` |
| IPv4 Prefix | `10.0.2.0/24` |
| Enable DHCP | ✓ |

Click **Apply**. This network provides internet access and allows VMs on it to communicate with each other.

![NAT Network Manager showing the so-net network with IPv4 prefix 10.0.2.0/24 and DHCP enabled](images/01-new-vm.jpg)

---

## 3. VirtualBox VM Configuration

### 3.1 Create the VM

1. Open VirtualBox → **New**
2. **Name:** `so-standalone` (the same name as on the UPM server, so the commands in this guide and in the repo's scripts work unchanged; the screenshots show the older name `SecurityOnion-2.4`)
3. **ISO Image:** select `securityonion-2.4.211-20260407.iso` (VirtualBox auto-detects OS type Linux, distribution Oracle Linux, version 9.x)
4. Leave **Proceed with Unattended Installation** checked → **Next**

![New Virtual Machine wizard — VM name, VM folder, and ISO image selection](images/02-select-operating-system.jpg)

5. Enter a **User Name**, **Password**, and **Host Name** for the guest OS (e.g. `onionsec`) → **Next**

![VirtualBox unattended guest OS installation prompt for username, password, and hostname](images/03-add-credentials.jpg)

6. **Memory:** 16384 MB (below SO's current 24 GB minimum, but it works for this lab: see [section 1](#1-minimum-vm-specifications))
7. **Processors:** 4
8. **Hard disk:** 200 GB, dynamically allocated → **Finish**

![Specify virtual hardware — base memory 16384 MB, 4 CPUs, 200 GB disk](images/04-select-hw-specs.jpg)

> **Known issue:** VirtualBox's unattended installation generates an answer-file ISO (`Unattended-<guid>-ks.cfg`) to inject the OS user from step 5. If that file already exists from a prior attempt in the same VM folder, the VM aborts on first boot with a storage error (`VERR_ALREADY_EXISTS`) — this is what happened during testing. The fix is to attach the real SO ISO manually ([§3.2](#32-storage--attach-the-iso)) and reconfigure networking ([§3.3](#33-network-adapters)), then restart and confirm the file-deletion prompt (see [§4.1](#41-boot-and-install-the-os)). If you'd rather avoid the error entirely, check **Skip Unattended Installation** in step 4 instead and create the OS user manually when the installer boots.
>
> ![VirtualBox Manager showing the storage error after clicking Finish](images/05-finish-w-expected-error-for-storage.jpg)

### 3.2 Storage — Attach the ISO

Settings → **Storage → Controller: IDE → Empty (CD icon)**

![VM Settings Storage page with the IDE controller and empty optical drive selected](images/06-configure-storage.jpg)

- Click the CD icon on the right → **Choose a disk file**
- Select: `securityonion-2.4.211-20260407.iso`

![Optical drive dropdown listing the securityonion-2.4.211-20260407.iso file to attach](images/07-select-iso.jpg)

### 3.3 Network Adapters

Two adapters total. Power off the VM before changing network settings.

| Adapter | Mode | Name | Role | Promiscuous | Linux interface |
|---|---|---|---|---|---|
| Adapter 1 | NAT Network | `so-net` | Management + internet | Deny | `enp0s3` |
| Adapter 2 | Internal Network | `internal-net` | Monitoring (capture) | Allow All | `enp0s8` |

**Adapter 1 — Management + Internet**

Settings → **Network → Adapter 1**

| Field | Value |
|---|---|
| Enable Network Adapter | ✓ |
| Attached to | **NAT Network** |
| Name | `so-net` |
| Adapter Type | Paravirtualized Network (virtio-net) |
| Promiscuous Mode | Deny |

SO gets its address from the NAT Network's DHCP server. This adapter handles internet access for package downloads and rule updates, and is selected as SO's management NIC during setup.

**Reserve SO's address before the first boot.** SO keeps the management IP it gets during its setup wizard, so pin it now to **`10.0.2.6`**:
- The repo's scripts and docs expect SO at `10.0.2.6` (`SO_SSH=onionsec@10.0.2.6`, the SOC URL, the runbooks), as on the UPM server.
- Without a reservation, DHCP usually hands out `10.0.2.15`. That address, like `10.0.2.16`–`.19`, appears inside the EVTX samples the lab imports, and lab VMs stay off that range (to-do fase 0, Decisions log, 2026-12-20).

VirtualBox's GUI has no field for this, so use `VBoxManage` in **PowerShell**, with the VM powered off and Adapter 1 already attached to `so-net`:

```powershell
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
& $vbox dhcpserver modify --network=so-net --vm=so-standalone --nic=1 --fixed-address=10.0.2.6
```

It reserves the address for the VM's first adapter. After SO's setup, check that the setup summary (section 4.2, step 11) and `ip -br a` on SO both show `10.0.2.6`. If SO already got another address in an earlier attempt, the reservation only applies to new leases: restart the network (`& $vbox natnetwork stop --netname so-net; & $vbox natnetwork start --netname so-net`) before running the setup wizard again.

![VirtualBox Network settings for Adapter 1 — attached to NAT Network so-net, Promiscuous Mode Deny](images/08-configure-nw-adapter1.jpg)

**Adapter 2 — Monitoring interface**

Settings → **Network → Adapter 2**

| Field | Value |
|---|---|
| Enable Network Adapter | ✓ |
| Attached to | **Internal Network** |
| Name | `internal-net` |
| Adapter Type | Paravirtualized Network (virtio-net) |
| Promiscuous Mode | **Allow All** |

SO puts this interface into promiscuous mode so Zeek and Suricata capture all traffic on `internal-net`, not only traffic addressed to this VM.

![VirtualBox Network settings for Adapter 2 — attached to Internal Network internal-net, Promiscuous Mode Allow All](images/09-configure-nw-adapter2.jpg)

### 3.4 Accessing SO from Outside the VM

SO's web UI and Elasticsearch API are on the `so-net` NAT Network (`10.0.2.x`). Your Windows host cannot reach this network directly — only VMs on `so-net` can. Use the **Kali Linux VM** (section 6) as your analyst workstation to reach the SO web UI and run Python scripts against the Elasticsearch API.

---

## 4. Installation

### 4.1 Boot and Install the OS

1. If you hit the unattended-install storage error in [§3.1](#31-create-the-vm), restart the VM now. If prompted to delete leftover unattended-installation files, choose **Yes** — this clears the failed attempt before the installer boots.
2. Start the VM (or continue on from the restart above).
3. The SO installer screen appears. Type `yes` and press Enter when warned that all data will be erased.

![Installer warning screen requiring the word "yes" to confirm all data will be destroyed](images/10-installing-securityonion-warning.jpg)

4. Create a Linux OS user (e.g. `onionsec`) and password. This is the console login — separate from the SOC web UI account created later.
5. The OS installs (~10–15 min). When prompted, **Restart**.
6. After restart, log in with the OS user. The SO setup wizard launches automatically.

### 4.2 SO Setup Wizard

Work through each screen using arrow keys and Enter.

![Welcome to Security Onion Setup screen with the Yes option highlighted to continue](images/11-installing-securityonion-welcome.jpg)

**Step 1 — Installation type**
- Select: **STANDALONE**

**Step 2 — Agree**
- Type: `AGREE`

**Step 3 — Hostname**
- Enter a hostname, e.g. `securityonion-ms`

**Step 3b — Description**
- Enter a short description for this node, e.g. `onionsec-ms` (shown later in the setup summary)

**Step 4 — Management Interface**
- Select the NIC whose MAC matches **Adapter 1** (NAT Network `so-net`). It appears as `enp0s3`.
- Note: MAC addresses are shown in both the VirtualBox adapter settings and the NIC selection screen — match them to pick the right one.

![NIC selection screen for the management interface — enp0s3 and enp0s8 listed with MAC addresses](images/13-select-so-mngmt-adapter1.jpg)

**Step 5 — Address assignment**
- Select: **DHCP**
- SO receives `10.0.2.6`, the address reserved in [section 3.3](#33-network-adapters). If it shows another address, stop here, fix the reservation and restart the VM.

![Management interface address assignment screen with DHCP highlighted](images/12-select-DHCP.jpg)

**Step 6 — Internet access**
- Select: **Direct** (no proxy)
- Keep default Docker IP range: **Yes**

![Docker IP range prompt with Yes highlighted to keep the default range](images/14-select-default-docker.jpg)

**Step 7 — Monitoring interface**
- Select the NIC matching **Adapter 2** (Internal Network). It appears as `enp0s8`.
- Use Space to select it, then Enter to confirm.
- This interface goes into promiscuous mode — no IP is assigned.

![Monitor interface NIC selection screen with enp0s8 checked](images/15-select-so-monitoring-nic.jpg)

**Step 8 — SOC web UI admin account**
- Enter the admin email (e.g. `yourname@example.com`) — used to log in to the SOC web UI
- Enter and confirm the admin password

![Prompt to enter an administrator email address for the SOC web interface](images/16-write-login-email.jpg)

**Step 9 — Web interface access method**
- Select: **IP** (use IP address to access the web interface)
- Allow access via web interface: **Yes**

![Web interface access method screen with IP highlighted](images/17-select-web-UI-by-IP.jpg)

![Confirmation prompt to allow access to Security Onion via the web interface](images/18-select-web-UI-by-IP-2.jpg)

**Step 10 — Access control**
- Enter the subnet allowed to reach the web UI:
  ```
  10.0.2.0/24
  ```
  This covers the entire NAT Network, including the Kali VM.

**Step 11 — Review and confirm**
- Review the summary. Verify:
  - Management NIC: `enp0s3`
  - Management IP: `10.0.2.6`
  - Allowed subnet: `10.0.2.0/24`
- Confirm with **Yes**.
- SO installs all services via Salt. This takes **20–30 minutes**. High CPU activity is normal.

![Setup summary screen listing hostname, network mode, management IP, and allowed subnet before confirming](images/19-so-install-summary.jpg)

When complete, SO displays the web UI URL and login info. **Note the management IP** — you will use it from Kali.

![STANDALONE setup complete screen showing the SOC web UI URL and login credentials](images/20-so-install-completed.jpg)

### 4.3 If setup stalls or reports a problem

Seen on the own PC (Windows, VirtualBox 7.2.8, Hyper-V backend left on), 2027-01-01: the whole setup took about 2.5 hours instead of 20–30 minutes, and ended with "Install had a problem". The cause was the management NIC (`enp0s3`) losing its DHCP address on `so-net`. Kali lost its address the same way on its first boot.

**Symptoms**
- "Repo Sync" sits at `0` bytes for about 7 minutes before the download starts.
- A loop of `curl: (52) Empty reply from server` and `jq: Cannot iterate over null` (setup polling `http://localhost:5601/api/fleet/...`). Kibana's log (`sudo docker logs --tail 30 so-kibana`) says `connect ENETUNREACH 10.0.2.6:9200`.
- Setup ends with "Install had a problem" and `Failed to complete a chunk of bulk package installs -- /tmp/esfleet_bulk_install_N.json`.

**Check and fix**
1. Open a second console (Alt+F2, or Input → Keyboard → Insert Ctrl-Alt-F2 in the VM menu) and run `ip -br a`. `enp0s3` must show `10.0.2.6/24`. Go back to the setup screen with Alt+F1.
2. If the address is missing, toggle the VM's virtual cable from the host (Git Bash; `VBoxManage` isn't on the PATH on Windows):
   ```bash
   VB="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
   "$VB" controlvm so-standalone setlinkstate1 off; sleep 3; "$VB" controlvm so-standalone setlinkstate1 on
   ```
   The address is back in about 10 seconds, and the setup loop recovers by itself.
3. If setup already ended with "Install had a problem", re-apply SO's Salt states. It is the normal repair, and it is safe to repeat:
   ```bash
   sudo salt-call state.highstate 2>&1 | tail -n 15
   ```
   It took about 15 minutes. `Failed: 0` at the end (1577 states on 2027-01-01) means the missing integration packages are installed. Then `sudo so-status` must say "ready to make your adversaries cry".

**What we found about the lost DHCP reply** (2027-01-01, VirtualBox 7.2.8, Hyper-V backend on). Right after a VM starts, the DHCP server answers but the guest never gets the reply, and the guest's own retries (`nmcli device connect`, a guest reboot) don't help. The host can see this: `VBoxManage dhcpserver findlease --network=so-net --mac-address=<MAC of NIC 1>` says `acked`, and `~/.VirtualBox/so-net-Dhcpd.log` shows the ACK, while the guest has no address. Toggling the virtual cable from the host (step 2) fixed it every time on virtio. What was tried, and didn't change it:
- A DHCP server restart, with or without the VM's reservation (`dhcpserver modify --vm … --remove-config`).
- A 1-day lease instead of 600 s (`dhcpserver modify --default-lease-time/--max-lease-time`). It does help the install itself: fewer renewals to lose, and the scripts now set it.
- The Intel adapter (`--nictype1 82540EM`): worse. The cable toggle no longer helped, and with a mixed pair Linux swapped `eth0` and `eth1`. The scripts stay on virtio.
- Port-forwards (they don't involve DHCP).

Two things in the scripts that did matter:
- `VBoxManage natnetwork start` doesn't start the NAT engine (`VBoxNetNAT`) while the DHCP server is running on its own (for example after `dhcpserver restart` or `natnetwork stop`). It fails quietly, and starting a VM with `VBoxManage startvm` doesn't start the engine either (only the GUI does). The scripts now check `VBoxNetNAT` after starting the network and repair it.
- A reservation (`--fixed-address`) is only loaded after `dhcpserver restart`. Without it the VM got `10.0.2.3` instead of `10.0.2.5`.

`HOME_get-SO_env.sh` now toggles NIC 1's cable `KICK_DELAY` seconds (default 60) after it starts a VM, and prints the toggle command for the SO setup wizard. The cause is still unknown. Untested: turning Hyper-V / Memory integrity off.

**Why read `/root/sosetup.log` with care:** it is full of curl progress bars (carriage returns). Clean it with `sudo bash -c "tr '\r' '\n' < /root/sosetup.log | grep -v -E '^ *[0-9]|Dload|^$' | tail -n 30"`. The glob must be expanded by root, so `sudo tail /root/sosetup*.log` fails with "No such file".

---

## 5. Post-Install Verification

### 5.1 Check SO services on the console

```bash
sudo so-status
```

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

![Output of sudo so-status showing all Security Onion containers running](images/21-so-services-running.jpg)

If any service shows `failed`:
```bash
sudo so-restart
# Wait 2–3 minutes, then:
sudo so-status
```

### 5.2 Access the SOC web UI

From the **Kali VM** (see section 6), open a browser and navigate to:
```
https://<SO_MANAGEMENT_IP>
```
where `<SO_MANAGEMENT_IP>` is the IP shown at the end of the SO setup wizard: `10.0.2.6`, reserved in [section 3.3](#33-network-adapters).

- Accept the self-signed certificate warning.
- Log in with the admin email and password set in the wizard.
- You should see the Security Onion Console with Alerts, Hunt, and Dashboards views.

---

## 6. Kali Linux VM Setup

Kali serves two roles: **analyst workstation** (web UI + API access via `so-net`) and **attacker/injector VM** (traffic generation on `internal-net` captured by SO).

### 6.1 Create the Kali VM

Download the pre-built Kali VM from kali.org → **Virtual Machines → VirtualBox** (a `.7z` archive containing a ready-to-use `.vbox` project and disk image — not the installer ISO). Extract it, then double-click the `.vbox` file to register and open it directly in VirtualBox.

**Default Kali VM login:**

| Field | Value |
|---|---|
| Username | `kali` |
| Password | `kali` |

### 6.2 Network Adapters for Kali

| Adapter | Mode | Name | Adapter Type | Promiscuous | Role |
|---|---|---|---|---|---|
| Adapter 1 | NAT Network | `so-net` | Paravirtualized Network (virtio-net) | Deny | Internet + SO web UI access |
| Adapter 2 | Internal Network | `internal-net` | Paravirtualized Network (virtio-net) | **Allow All** | Traffic injection + Wireshark capture |

Traffic Kali sends on **Adapter 2** (`internal-net` → typically `eth1`) is captured by SO's monitoring interface. Traffic on **Adapter 1** (`so-net` → `eth0`) reaches the SO management interface for web UI and API access.

Adapter 2 does not need promiscuous mode to inject traffic (Kali is sending, not sniffing), but Allow All lets you run Wireshark on `eth1` to verify what SO is actually receiving from tcpreplay or live attacks.

**Reserve Kali's address too** (`10.0.2.5`, as on the UPM server), before Kali's first boot. Rename the imported VM to `kali-injector` first (Settings → General → Name), or put its current name in the command:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" dhcpserver modify --network=so-net --vm=kali-injector --nic=1 --fixed-address=10.0.2.5
```

Kali takes its address from DHCP at every boot, so this also works on a Kali that has already run: restart the VM (or `sudo nmcli connection up` the `eth0` connection) and check with `ip -br a`.

### 6.3 Verify Connectivity and Access the SOC Web UI

1. Start the Kali VM and log in with the default credentials (`kali` / `kali`).
2. Open a terminal and identify Kali's IP on `so-net`:
   ```bash
   ifconfig
   ```
3. Ping the Security Onion management IP to confirm connectivity across `so-net`:
   ```bash
   ping <SO_MANAGEMENT_IP>
   ```
4. Open a browser in Kali and navigate to:
   ```
   https://<SO_MANAGEMENT_IP>
   ```
5. Log in with the SOC admin email and password created during the SO setup wizard ([§4.2, Step 8](#42-so-setup-wizard)).

