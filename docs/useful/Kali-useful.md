# Kali Linux: Overview, Tools and Useful Commands

Quick reference for the Kali VM in this lab (`kali-injector`). For installing it, see [kali-install-[upm-server-virtualbox].md](../install/kali-install-[upm-server-virtualbox].md) (UPM server) or [§6 of the local guide](../install/SO-install-[local-virtualbox].md#6-kali-linux-vm-setup) (laptop). For details on any tool, follow the links in [§8](#8-official-documentation).

---

## 1. What Kali Linux is

Kali is a Debian-based distribution for penetration testing, security research and digital forensics, maintained by OffSec.

| Fact | Detail |
|---|---|
| Base | Debian *testing*, as a **rolling release** (branch `kali-rolling`). New images are published every quarter (`YYYY.1` … `YYYY.4`), but an installed system just keeps updating with `apt` |
| Desktop | Xfce (default) |
| Shell | `zsh` by default (`bash` is also installed) |
| Default user | `kali` / `kali` in the pre-built VM images. It's a normal user, not root: admin commands need `sudo` |
| Tools | Several hundred, grouped into **metapackages** (§4). The VM images ship with `kali-linux-default` |
| Services | Network services such as SSH are installed but **disabled** by default |

> ⚠️ **Change the default password** on first login (`passwd`). The lab VM shares the `so-net` network with SO.

---

## 2. Kali in this lab

Kali has two jobs here: **analyst workstation** (browser to the SOC web UI) and **attacker/injector** (traffic that SO captures).

| Interface | VirtualBox network | Address | Used for |
|---|---|---|---|
| `eth0` | NAT Network `so-net` | DHCP, `10.0.2.x` | Internet, `apt`, SOC web UI at `https://10.0.2.6`, SSH from the laptop |
| `eth1` | Internal Network `internal-net` | None (or a static lab address) | Injection: everything sent here is seen by SO's monitoring NIC (`enp0s8`) |

| Access | How |
|---|---|
| Console (desktop) | Laptop: `ssh -L 5902:127.0.0.1:5902 marylin@b5g-bigtwin02.dit.upm.es`, then VNC to `localhost:5902` |
| SSH | Laptop: `ssh -J marylin@b5g-bigtwin02.dit.upm.es -p 2223 kali@127.0.0.1` |
| Reset | Server: `VBoxManage controlvm kali-injector poweroff`, then `VBoxManage snapshot kali-injector restore clean-install` |

---

## 3. Getting around

### 3.1 System and packages

| Task | Command |
|---|---|
| Update the package lists and upgrade | `sudo apt update && sudo apt full-upgrade -y` |
| Install a tool | `sudo apt install -y <package>` |
| Search for a tool | `apt search <word>` · `apt-cache policy <package>` (installed? which version?) |
| What a package contains | `dpkg -L <package>` |
| Which package has a command | `dpkg -S $(which <command>)` |
| Kali version | `cat /etc/os-release` · `uname -a` |
| Check the repository line | `cat /etc/apt/sources.list` → `deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware` |
| Kali's settings helper (repos, shell, metapackages) | `kali-tweaks` |
| Disk / memory | `df -h` · `free -h` · `htop` |

> Use `full-upgrade`, not plain `upgrade`, on Kali: rolling updates often need packages added or removed.

### 3.2 Network

| Task | Command |
|---|---|
| Interfaces and addresses | `ip -br a` · `ip -br link` (MACs) |
| Routes / DNS | `ip r` · `resolvectl status` or `cat /etc/resolv.conf` |
| Listening ports | `sudo ss -tulpn` |
| Connections in use | `ss -tunp` |
| NetworkManager status | `nmcli device status` · `nmcli connection show` |
| Bring `eth1` up without an IP (for replay) | `sudo ip link set eth1 up` (until reboot). To keep it up and unmanaged across reboots (`eth1-up` unit + NetworkManager config), see [Kali guide §7.1](../install/kali-install-[upm-server-virtualbox].md#71-make-the-eth1-setting-permanent) |
| Static address on `eth1` (live attacks against a victim) | `sudo ip addr add <lab-ip>/24 dev eth1` (temporary) or `sudo nmcli connection add type ethernet ifname eth1 con-name internal-net ipv4.method manual ipv4.addresses <lab-ip>/24` (permanent) |
| Is SO reachable? | `ping -c 3 10.0.2.6` · `curl -kI https://10.0.2.6` |

Match `eth0`/`eth1` to the VirtualBox NICs by MAC: `ip -br link` in Kali against `VBoxManage showvminfo kali-injector | grep MAC` on the server.

### 3.3 Services

| Task | Command |
|---|---|
| Start SSH now and at every boot | `sudo systemctl enable --now ssh` |
| Status / logs of a service | `systemctl status <service>` · `journalctl -u <service> -e` |
| Stop / disable | `sudo systemctl disable --now <service>` |
| PostgreSQL for Metasploit's database | `sudo msfdb init` (starts and sets it up once) |

### 3.4 Files, help and shell

| Task | Command |
|---|---|
| Manual / short help | `man <tool>` · `<tool> --help` · `<tool> -h` |
| Find a file | `locate <name>` (after `sudo updatedb`) · `find / -name '<name>' 2>/dev/null` |
| Wordlists | `/usr/share/wordlists/` (`rockyou.txt.gz` → `sudo gunzip /usr/share/wordlists/rockyou.txt.gz`) |
| Metasploit, nmap scripts, webshells | `/usr/share/metasploit-framework/` · `/usr/share/nmap/scripts/` · `/usr/share/webshells/` |
| Search past commands | `Ctrl+R`, or `history \| grep <word>` |
| Record a terminal session (evidence for a report) | `script -a ~/session-$(date +%F).log` … `exit` |
| Copy a file from the laptop | `scp -J marylin@b5g-bigtwin02.dit.upm.es -P 2223 <file> kali@127.0.0.1:~/` |

> The VNC console has no clipboard. Use the SSH session for anything you'd rather paste than type.

---

## 4. How the tools are organised

Kali groups its tools in **metapackages**: installing one installs a whole set.

| Metapackage | Contents |
|---|---|
| `kali-linux-core` | Base system, no tools |
| `kali-linux-default` | The standard tool set (what the VM image ships with) |
| `kali-linux-large` | Default + many extra tools |
| `kali-linux-everything` | Every tool (very large) |
| `kali-tools-<category>` | One category, e.g. `kali-tools-information-gathering`, `kali-tools-sniffing-spoofing`, `kali-tools-passwords`, `kali-tools-web`, `kali-tools-exploitation`, `kali-tools-forensics` |

```bash
apt-cache search kali-tools-             # list the category metapackages
apt-cache depends kali-tools-web         # what one of them installs
sudo apt install -y kali-tools-sniffing-spoofing
```

The desktop's application menu (top left) follows the same categories, numbered `01 - Information Gathering` … `13 - Social Engineering Tools`.

---

## 5. Tools by category

The tools most useful in this lab, with one example each. Every example targets a lab address: replace `<victim>` with a machine on `internal-net`.

### 5.1 Information gathering

| Tool | Purpose | Example |
|---|---|---|
| `nmap` | Host discovery, port and service scan, NSE scripts | `sudo nmap -sS -sV -O <victim>` · `nmap -sn 192.168.50.0/24` |
| `netdiscover` | ARP discovery on a local segment | `sudo netdiscover -i eth1 -r 192.168.50.0/24` |
| `whatweb` | Identify a web server's technology | `whatweb http://<victim>` |
| `dnsrecon` / `dig` | DNS queries and enumeration | `dig @<dns> example.lab any` |
| `enum4linux` / `smbclient` | SMB/Windows enumeration | `enum4linux -a <victim>` · `smbclient -L //<victim> -N` |

### 5.2 Sniffing and traffic generation (the core of this lab)

| Tool | Purpose | Example |
|---|---|---|
| `tcpdump` | Capture on the command line | `sudo tcpdump -ni eth1 -w capture.pcap` |
| `wireshark` / `tshark` | Graphical / CLI packet analysis | `wireshark &` · `tshark -r capture.pcap -q -z conv,ip` |
| `tcpreplay` | Replay a PCAP onto `eth1` so SO sees it as live traffic | `sudo tcpreplay -i eth1 --mbps=10 scenario.pcap` |
| `tcprewrite` | Rewrite addresses/MACs in a PCAP before replay | `tcprewrite --infile=in.pcap --outfile=out.pcap --dstipmap=0.0.0.0/0:192.168.50.20` |
| `capinfos` | Duration, packet count and size of a PCAP | `capinfos scenario.pcap` |
| `hping3` | Crafted TCP/UDP/ICMP packets, routed by the kernel (needs an interface with an IP) | `sudo hping3 -S -p 80 -c 3 <victim-ip>` |
| `scapy` | Build any packet in Python; `sendp` writes raw frames, so it works on `eth1` without an IP | `sudo scapy` → `sendp(Ether()/IP(dst="192.168.50.20")/ICMP(), iface="eth1")` |

> `tcpreplay` at full speed can drop packets on the capture side. Start with `--mbps=10` (or `--multiplier=1` for the original timing) and compare the counts in SO.

### 5.3 Exploitation

| Tool | Purpose | Example |
|---|---|---|
| `msfconsole` (Metasploit) | Exploit framework, payloads, auxiliary scanners | `sudo msfdb init && msfconsole` → `search type:auxiliary smb`, `use <module>`, `show options`, `set RHOSTS <victim>`, `run` |
| `msfvenom` | Generate payloads | `msfvenom -l payloads \| grep windows/x64` |
| `searchsploit` | Offline copy of Exploit-DB | `searchsploit apache 2.4` · `searchsploit -m <id>` |

### 5.4 Passwords

| Tool | Purpose | Example |
|---|---|---|
| `hydra` | Online brute force against login services (ATT&CK T1110) | `hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://<victim> -t 4` |
| `john` | Offline hash cracking | `john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt` |
| `hashcat` | Offline cracking, GPU-capable (slow in a VM) | `hashcat -m 1000 hashes.txt rockyou.txt` |
| `crunch` / `cewl` | Generate wordlists | `cewl http://<victim> -w words.txt` |

### 5.5 Web applications

| Tool | Purpose | Example |
|---|---|---|
| `burpsuite` | Intercepting proxy | Launch from the menu; set Firefox's proxy to `127.0.0.1:8080` |
| `nikto` | Web server vulnerability scan | `nikto -h http://<victim>` |
| `gobuster` / `dirb` | Find hidden directories | `gobuster dir -u http://<victim> -w /usr/share/wordlists/dirb/common.txt` |
| `sqlmap` | SQL injection testing | `sqlmap -u "http://<victim>/item.php?id=1" --batch` |

### 5.6 Windows / Active Directory

| Tool | Purpose | Example |
|---|---|---|
| Impacket (`impacket-*`) | SMB, Kerberos, remote execution scripts | `impacket-smbexec lab/user:pass@<victim>` |
| `netexec` (formerly `crackmapexec`) | Check credentials across hosts | `netexec smb <victim> -u user -p pass` |
| `evil-winrm` | WinRM shell | `evil-winrm -i <victim> -u user -p pass` |

### 5.7 Adversary emulation: Atomic Red Team

Not part of Kali, but planned for this lab (see [to-do-fase-0.md § 0C](../../to-do/to-do-fase-0.md)). It runs on PowerShell, which Kali packages:

```bash
sudo apt install -y powershell
pwsh
```

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Invoke-AtomicTest T1059.004 -ShowDetailsBrief     # what the test would do
Invoke-AtomicTest T1059.004                       # run it
```

> Atomic tests change the machine they run on. Run them only on lab VMs, and restore the snapshot afterwards. Read `-ShowDetailsBrief` before running a test.

### 5.8 Forensics and analysis

| Tool | Purpose | Example |
|---|---|---|
| `zeek` (not installed by default) | Same logs as SO, locally | `zeek -r scenario.pcap` |
| `foremost` / `binwalk` | Carve files out of data | `binwalk -e firmware.bin` |
| `exiftool` | File metadata | `exiftool file.pdf` |
| `yara` | Match files against rules | `yara rules.yar ./samples/` |

---

## 6. Lab recipes

### 6.1 Check that SO sees what Kali sends

```bash
# On SO (SSH session):
sudo tcpdump -ni enp0s8 icmp
# On Kali:
sudo ip link set eth1 up
sudo python3 -c 'from scapy.all import *; sendp(Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="192.0.2.10",dst="198.51.100.20")/ICMP(), iface="eth1", count=5)'
```

SO's `tcpdump` must show the 5 packets. If it does, anything replayed on `eth1` reaches Zeek and Suricata. Don't use `hping3` or `ping` for this: they go through the kernel's routing, so the packets leave on `eth0`, not on `eth1`, which has no IP.

### 6.2 Replay a scenario PCAP

```bash
capinfos scenario.pcap                       # how long and how big
sudo tcpreplay -i eth1 --mbps=10 --stats=5 scenario.pcap
```

Then look in SOC (`https://10.0.2.6` in Kali's Firefox) → **Alerts** / **Hunt**. Remember that SO shows the events at the replay time, not the original capture time. For details, see [0.1.Kali-injection-tools.md](../data-sources/0.1.Kali-injection-tools.md) and [1.malware-traffic-analysis-pcaps.md](../data-sources/1.malware-traffic-analysis-pcaps.md).

### 6.3 Handle malware PCAPs safely

```bash
mkdir -p ~/lab-data && cd ~/lab-data
7z x -p'infected' 2026-xx-xx-traffic-analysis.pcap.zip    # password as given by the source
sha256sum *.pcap                                          # record what you replayed
```

Unpack only inside the lab VM, replay only on `eth1`, and restore `clean-install` after the session (rules in [to-do-fase-0.md § 0D](../../to-do/to-do-fase-0.md)).

### 6.4 Save evidence for the report

```bash
script -a ~/evidence/session-$(date +%F).log          # every command and its output
sudo tcpdump -ni eth1 -w ~/evidence/sent-$(date +%F-%H%M).pcap   # what was actually sent
```

---

## 7. Troubleshooting

| Symptom | What to do |
|---|---|
| `apt update` fails with signature errors | The archive key is out of date (Kali rotated it in 2025). Follow the key-update instructions on kali.org, then `sudo apt update` again |
| `apt` can't reach the mirrors | Check `ip r` has a default route via `eth0`, and `ping -c 3 http.kali.org` |
| `eth1` keeps getting `169.254.x.x` or sending DHCP requests | `sudo nmcli device set eth1 managed no` fixes it until reboot. For a lasting fix, use the config file in [Kali guide §7.1](../install/kali-install-[upm-server-virtualbox].md#71-make-the-eth1-setting-permanent) |
| `msfconsole`: *database not connected* | `sudo msfdb init`, then `db_status` inside msfconsole |
| Scapy / `tcpreplay` fails with `Network is down` | `eth1` is down: `sudo ip link set eth1 up`. Check `systemctl is-active eth1-up`; if the unit is missing, add it from [Kali guide §7.1](../install/kali-install-[upm-server-virtualbox].md#71-make-the-eth1-setting-permanent) |
| `tcpreplay` drops packets / SO counts don't match | Lower the rate (`--mbps=5`) and check `sudo so-status` on SO |
| Wireshark shows no interfaces | Run it with `sudo`, or add yourself to the group: `sudo usermod -aG wireshark kali`, then log out and in |
| Screen resolution stuck, no clipboard over VNC | Expected on the server. Use SSH for copy and paste |

---

## 8. Official documentation

**Kali**

| Topic | Link |
|---|---|
| Documentation home | https://www.kali.org/docs/ |
| Tool catalogue (one page per tool: description, commands, help output) | https://www.kali.org/tools/ (e.g. https://www.kali.org/tools/nmap/) |
| Metapackages | https://www.kali.org/docs/general-use/metapackages/ |
| Default credentials | https://www.kali.org/docs/introduction/default-credentials/ |
| Downloading and verifying images | https://www.kali.org/docs/introduction/download-official-kali-linux-images/ |
| Pre-built VM images | https://www.kali.org/get-kali/#kali-virtual-machines |
| Release notes and announcements | https://www.kali.org/blog/ |
| Bug tracker | https://bugs.kali.org/ |

**Main tools (upstream documentation)**

| Tool | Link |
|---|---|
| Nmap (reference guide) | https://nmap.org/book/man.html |
| Nmap NSE scripts | https://nmap.org/nsedoc/ |
| Wireshark user's guide | https://www.wireshark.org/docs/wsug_html_chunked/ |
| Wireshark display filters | https://www.wireshark.org/docs/dfref/ |
| tcpdump | https://www.tcpdump.org/manpages/tcpdump.1.html |
| Tcpreplay suite | https://tcpreplay.appneta.com/ |
| Scapy | https://scapy.readthedocs.io/ |
| Metasploit | https://docs.metasploit.com/ |
| Exploit-DB / searchsploit | https://www.exploit-db.com/searchsploit |
| Hashcat | https://hashcat.net/wiki/ |
| Impacket | https://github.com/fortra/impacket |
| Atomic Red Team (tests by ATT&CK technique) | https://github.com/redcanaryco/atomic-red-team |
| Invoke-AtomicRedTeam (the runner) | https://github.com/redcanaryco/invoke-atomicredteam/wiki |
| MITRE ATT&CK | https://attack.mitre.org/ |

> Tool versions in Kali change with every rolling update. When a command here doesn't match, trust `<tool> --help` and the tool's page on kali.org/tools.
