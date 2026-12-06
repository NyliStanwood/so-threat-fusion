# Host Capacity Check (Lab Machines and the UPM Server)

**Purpose:** measure how much CPU, RAM and disk each machine really has, to decide where the per-student Security Onion environments can run (see [to-do-fase-0.md § 0E](../../to-do/to-do-fase-0.md)).

**One student environment** = SO Standalone (24 GB RAM, 4 CPUs, 200 GB disk, per the [SO hardware docs](https://docs.securityonion.net/en/2.4/hardware.html)) + Kali (≈ 4 GB RAM, 2 CPUs, 40 GB disk) + Windows victim (≈ 4 GB RAM, 2 CPUs, 60 GB disk) ≈ **32 GB RAM, 8 CPUs, 300 GB disk**. A Linux victim would add ~2 GB RAM.

## Quick way: run the script

The script runs every command below, adds a summary with an estimated number of student environments, and saves the output to a file. It doesn't need root.

```bash
bash check-host-capacity.sh
# on the lab machines, measure the disk where the VMs will really be stored:
VM_DIR=/mnt/tmp bash check-host-capacity.sh     # lab machines: VMs go to /mnt/tmp/cache/$USER
```

Copy the resulting `capacity-<hostname>-<date>.txt` into [results/](results/) so there's a record of every machine checked.

## The commands, one by one

Use these to check something by hand. All of them work without root, except the two `dmidecode` lines.

### Host

| What | Command | Look for |
|---|---|---|
| OS version | `grep PRETTY_NAME /etc/os-release` | Debian release |
| Is this machine itself a VM? | `systemd-detect-virt` | `none` = physical. If it's a VM, nested virtualization is needed. |
| How busy it is | `uptime` | load average vs. number of CPUs |

### CPU

| What | Command | Look for |
|---|---|---|
| Model, sockets, cores, threads | `lscpu` | `CPU(s)` = threads usable by VMs |
| Usable CPUs | `nproc` | the number to divide by 8 per student |
| Virtualization enabled | `grep -Ec '(vmx\|svm)' /proc/cpuinfo` | **> 0**. A result of 0 means VT-x/AMD-V is off in the BIOS, and VirtualBox can't run 64-bit VMs. |

### Memory

| What | Command | Look for |
|---|---|---|
| Total / used / available | `free -h` | `total` and `available` |
| Exact values | `grep -E 'MemTotal\|MemAvailable\|SwapTotal' /proc/meminfo` | MemTotal in kB |
| Installed RAM modules *(root)* | `sudo dmidecode -t memory \| grep -E 'Size\|Type\|Speed'` | free slots → could RAM be added? |
| Board's maximum RAM *(root)* | `sudo dmidecode -t 16` | `Maximum Capacity` |

### Disk

| What | Command | Look for |
|---|---|---|
| Free space | `df -h` and `df -h ~` | free GB where the VMs would be stored |
| Disk type | `lsblk -d -o NAME,SIZE,ROTA,MODEL` | `ROTA=0` = SSD (good), `1` = HDD (Elasticsearch will be slow) |

### Hypervisor

| What | Command | Look for |
|---|---|---|
| VirtualBox installed | `VBoxManage --version` | a version number |
| Kernel module loaded | `lsmod \| grep -E 'vboxdrv\|kvm'` | `vboxdrv` |
| Extension Pack | `VBoxManage list extpacks` | `Usable: true` (only needed for the VNC console) |
| Existing VMs | `VBoxManage list vms` | what's already using resources |
| User groups | `id` | `vboxusers` |

### What is already using the machine

```bash
ps -eo pid,user,%mem,%cpu,rss,comm --sort=-rss | head -n 11
```

## How to read the result

- **RAM is the hard limit.** Usable RAM = total − about 4 GB for the host, then divide by 32 GB per student.
- **CPU** can be overcommitted a little (for example 1.5×), but SO slows down under heavy contention.
- **Disk:** full copies need about 300 GB each. Linked clones and dynamically allocated disks need far less, so measure real use after one environment is running.
- If a lab PC has 8–16 GB of RAM, it can't host one environment: record it and move on.

## Results

Store each machine's output in [results/](results/), and add a row here:

| Date | Machine | CPUs | RAM | Free disk | VT-x | Environments that fit | Notes |
|---|---|---|---|---|---|---|---|
| | | | | | | | |
