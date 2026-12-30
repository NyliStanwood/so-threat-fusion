# AIT Log Data Set (AIT-LDS v2)

Data source no. 5.1, the first of the multi-source datasets: logs and network traffic from a simulated multi-step attack on a small company. The dataset comes from the [AIT Austrian Institute of Technology](https://zenodo.org/records/19483937) and is injected into Security Onion (SO).

This folder will hold the scripts that download, slice and inject an AIT testbed, and the list of selected testbeds. Background notes, measurements, the reasons for each choice and the manual commands are in [../5.1.AIT-log-dataset.md](../5.1.AIT-log-dataset.md).

**Status (2026-12-30): first draft.** The first testbed (`ait-1`, russellmitchell) has been explored and partly imported by hand. Its network captures are in SO, and the route for its host logs is being tested. The scripts below are planned but not written yet. This readme will be completed when they are.

---

## The data source

AIT built a virtual network for a small company: an intranet with a WordPress server and a file share, a DMZ with VPN, mail and a cloud share, a firewall, and employees working inside and outside the office. Scripted "employees" use it like a normal company for 4–6 days. Then an attacker runs a **multi-step attack**: scans, a webshell, password cracking, a reverse shell, root access and data exfiltration over DNS.

They did this **eight times** (eight "testbeds", each named after a fictitious company), changing the attack's parameters each time. Each testbed is one zip on Zenodo, with:

- **the raw logs of every host**: about 20 log types, including Apache, auth, audit, DNS (dnsmasq), OpenVPN, Suricata, mail, syslog and system metrics;
- **PCAPs** from 7 network sensors;
- **label files**: one per labelled log, with one entry per attack line that names the attack step;
- **the attacker's own log** (`attacks.log`): which step ran, and when.

**Why it's used here:** it's the first dataset in this project where **the same attack is recorded by the network and by the hosts at the same time**, with labels:

| | Days 1–4 (MTA, EVTX, CICIDS2017, UNSW-NB15) | AIT-LDS v2 |
|---|---|---|
| Sources per attack | One: PCAP *or* Windows events | Several: PCAP, Suricata, Apache, auth, audit, DNS, VPN, metrics |
| Attack | Single events, or one malware infection | A full kill chain, from scans to exfiltration |
| Ground truth | Time windows, one row per attack, or one technique per file | Per log line, naming the attack step |
| Repetitions | One recording | Eight variants of the same attack |

That's what the thesis fusion engine needs: an attack whose steps leave traces in different sources, linked by shared entities (the attacker's IP, the compromised user, the web server, the exfiltration domain). It lets us check whether the engine builds **one cluster per attack that spans sources**, and whether its ATT&CK tags follow the chain.

**Its limits:**

- **Linux only:** no Windows, no Sysmon.
- **Only 8 log files are labelled**, mostly on the WordPress server. The PCAPs aren't labelled per packet, so network events are matched to the attack by time window and the attacker's IP.
- **Default logging:** for example, audit has no syscall records, so the reverse shell appears in no host log.
- **Suricata barely sees it:** only the scans raise alerts. Everything else has to come from Zeek and the host logs.
- **SO has no import command for Linux log files** (only for PCAP and EVTX), so the host logs need a route of their own.
- The users are simulated, so normal behaviour is more regular than real traffic.

---

## Files

**Planned.** None of these exist yet. They follow the same conventions as days 1–4.

| File | Runs on | What it will do |
|---|---|---|
| `ait-selected-testbeds.json` | | The Zenodo record, every file with its size and MD5, and the selected testbeds (`ait-1`…), each with its attack window, hosts and IPs, PCAP slice window, `expect` alerts and the log files to ingest. All the scripts read it |
| `ait-download.py <testbed>` | Kali | Downloads a testbed's zip from Zenodo into `~/lab-data/ait/`, resumably, and checks it against the MD5 that Zenodo publishes |
| `ait-analysis.py <id>` | Kali | Unpacks the zip and inventories the logs and labels. It prints the attack timeline, cuts the PCAPs to the attack window and runs offline Suricata on the slices |
| `ait-ingestion.py <id>` | Kali | Shifts every source to now by one offset, imports the PCAP slices with `so-import-pcap` on SO, and loads the host logs into Elasticsearch |
| `ait-labels.py <id>` (optional) | Kali | Turns AIT's labels (file + line number) into byte offsets and counts how many labelled lines SO holds, per label |

The scripts will:

- take a single testbed id, such as `python3 ait-analysis.py ait-1`;
- use only Python's standard library (3.9 or later);
- run **inside the Kali VM**, never on the host or the server;
- save files to `~/lab-data/ait/`, outside the repository. The data isn't re-hosted: the licence allows sharing only under the same terms, and the repository only needs names, sizes and checksums.

**Disk:** the smallest testbed is 7.1 GB zipped and 14 GB unpacked. The PCAP slices of the attack window are only about 0.5 GB.

---

## How the injection works

A testbed holds two kinds of data, and each takes its own route into SO:

```
  Zenodo ──ait-download.py──► Kali VM ──ait-analysis.py──► PCAP slices + offline Suricata
                                 │
                                 └──ait-ingestion.py (one offset: shift to now)
                                        │
                                        ├── PCAP slices ──scp──► SO VM ──so-import-pcap──► Zeek + Suricata
                                        │                                                       │
                                        └── host logs ──────────► Elasticsearch ◄───────────────┘
                                                                        │
                                                                        ▼
                                                                  SOC: Hunt, Alerts
```

| | Network captures (PCAP) | Host logs (Apache, auth, audit, VPN, DNS…) |
|---|---|---|
| Route | `so-import-pcap` on SO, as on days 1 and 3 | Loaded directly into Elasticsearch, with SO's own parsers for the log type (being tested) |
| SO makes | Zeek logs (`conn`, `dns`, `ssl`, `http`…) and Suricata alerts | One event per log line, with ECS fields (`source.ip`, `url.original`, `user.name`…) |
| Matched to the labels by | The attacker's IP and the attack windows from `attacks.log` | File and line number: each line keeps its number, and its byte offset is stored in `log.offset` |

**Every source is shifted by the same offset** (`now − end of the attack window`), so the attack lands in the recent past. SO then raises its alerts (Sigma rules only check recent events), the default Hunt range shows the data, and the sources still line up to the second, which fusion needs. The offset is saved in `import-now.json`, so AIT's 2022 times can be mapped to SO times.

**Why not Elastic Agent for the host logs:** it was the first choice, because it's SO's supported path. In the field test, SO kept the time and line offset of every Apache line, but it labelled every event with the reading machine's name (`kali`) instead of the testbed server's. The fusion engine links events by host, so that breaks it.

**Which sensors:** the first run imports two of the seven sensors. `intranet_server` sees the whole main attack with the victim's real address, and `internal_share` sees the DNS exfiltration at its source. Optional later runs add the firewall (the attack seen from outside, after NAT), then all seven (a realistic, noisier multi-sensor SOC).

**`HOME_NET`:** no change is needed. The testbed's "internet" uses private ranges too, and SO's defaults give more alerts than the testbed's own ranges (measured).

---

## The selected testbeds

| id | Testbed | Attack (UTC) | Scans | Zip (without PCAPs) | Status |
|---|---|---|---|---:|---|
| `ait-1` | russellmitchell | 2022-01-24 03:01–04:39 | Low | 7.1 GB (522 MB) | Explored; PCAPs and Apache access imported by hand |
| `ait-2` | to choose | | | | A contrast: fox or wilson (heavy scans), or wheeler (no password cracking, a 10-hour attack) |

### ait-1: russellmitchell

The smallest testbed with PCAPs, recorded 2022-01-21 → 01-25, with a 98-minute attack. 22 hosts: 4 internal employees, 3 remote ones (over VPN) and 3 external users. The steps, as the logs show them:

| Time (UTC) | Step | Where it shows |
|---|---|---|
| 03:01 | **VPN login** with a real employee's certificate (`jhall`), from the attacker's address 192.168.230.122. Inside the network, the attacker appears as the VPN server (172.19.131.174) | OpenVPN log |
| 03:01–03:58 | **Scans:** DNS brute force, nmap over the DMZ and the intranet, then dirb and WPScan against WordPress | PCAP, Apache (thousands of lines), DNS, Suricata (the only alerts) |
| 03:58 | **Webshell** through a vulnerable WordPress plugin (wpDiscuz, CVE-2020-24186), then 27 discovery commands in one minute, including a dump of the WordPress password hashes | Apache (the network sees only TLS) |
| 03:59–04:37 | **Password cracking** on the victim: John the Ripper from GitHub, and a word list from the attacker's own web server | DNS, PCAP, the victim's CPU metrics |
| 04:37–04:38 | **Reverse shell** from the victim to the attacker (port 47124, plain text), then `su jhall` with the cracked password, then `sudo cat /etc/shadow` | PCAP, auth.log, audit.log |
| 01-21 → 01-24 | **DNS exfiltration** (DNSteal): a separate implant on the file share, sending files as DNS queries for days | DNS log, PCAP |

What makes it a good fusion test:

- **Shared addresses:** every remote employee also reaches the intranet as the VPN server's address. Linking by IP alone merges the attacker with normal users.
- **A user that is both a true link and a false one:** `jhall` ties the VPN login to the escalation, but the real `jhall` is connected too, from another address.
- **Two attacks, not one:** nothing links the DNS exfiltration to steps 1–5. A good engine gives two clusters.
- **Longer than the window:** steps 1–5 take 98 minutes, with a 37-minute gap during the cracking, and the exfiltration runs for days. The engine's default window is 15 minutes.

---

## Credits

AIT-LDS v2 is by Max Landauer, Florian Skopik, Maximilian Frank, Wolfgang Hotwagner, Markus Wurzenberger and Andreas Rauber, at the AIT Austrian Institute of Technology with TU Wien. It's published on [Zenodo](https://zenodo.org/records/19483937) under **CC BY-NC-SA 4.0**: free for research and teaching with attribution, and anything derived from it that gets published carries the same licence. Anyone using it is asked to cite two papers, starting with M. Landauer et al., *Maintainable Log Datasets for Evaluation of Intrusion Detection Systems*, IEEE TDSC, 2023 ([doi:10.1109/TDSC.2022.3201582](https://doi.org/10.1109/TDSC.2022.3201582)). The full list is in [../5.1.AIT-log-dataset.md](../5.1.AIT-log-dataset.md#citation). The data stays on Zenodo; this repository only holds scripts and the pinned sizes and checksums.
