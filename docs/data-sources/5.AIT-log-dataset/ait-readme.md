# AIT Log Data Set (AIT-LDS v2)

Data source no. 5.1, the first of the multi-source datasets: logs and network traffic from a simulated multi-step attack on a small company. The dataset comes from the [AIT Austrian Institute of Technology](https://zenodo.org/records/19483937) and is injected into Security Onion (SO).

This folder holds the scripts that download, slice and inject an AIT testbed, check its labels in SO, and the list of selected testbeds. Background notes, measurements, the reasons for each choice and the manual commands are in [../5.1.AIT-log-dataset.md](../5.1.AIT-log-dataset.md): the hands-on steps are its Annex A, and the scripts' design and tests its Annex B.

**Status (2026-12-31): the four scripts are written and tested** on the first testbed, `ait-1` (russellmitchell), one at a time (Annex B, S1–S4). A fresh import with `ait-ingestion.py` gives exactly what the manual steps gave: the same documents in every data stream, the same Zeek and Suricata events, the same alignment across sources. `ait-labels.py` finds every labelled line of the loaded logs in SO. **Still to do:** the reproducibility run from an empty `~/lab-data/ait/` (S5).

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
| Sources per attack | One: PCAP *or* Windows events | Several: PCAP, Suricata, Apache, auth, audit, DNS, VPN |
| Attack | Single events, or one malware infection | A full kill chain, from scans to exfiltration |
| Ground truth | Time windows, one row per attack, or one technique per file | Per log line, naming the attack step |
| Repetitions | One recording | Eight variants of the same attack |

That's what the thesis fusion engine needs: an attack whose steps leave traces in different sources, linked by shared entities (the attacker's IP, the compromised user, the web server, the exfiltration domain). It lets us check whether the engine builds **one cluster per attack that spans sources**, and whether its ATT&CK tags follow the chain.

**Its limits:**

- **Linux only:** no Windows, no Sysmon.
- **Only 8 log files are labelled**, mostly on the WordPress server. The PCAPs aren't labelled per packet, so network events are matched to the attack by time window and the attacker's IP.
- **Default logging:** for example, audit has almost no syscall records, so the reverse shell appears in no host log.
- **Suricata barely sees it:** only the scans raise alerts. Everything else has to come from Zeek and the host logs.
- **SO has no import command for Linux log files** (only for PCAP and EVTX), so the host logs need a route of their own (below).
- The users are simulated, so normal behaviour is more regular than real traffic.

---

## Files

| File | Runs on | What it does |
|---|---|---|
| [ait-selected-testbeds.json](ait-selected-testbeds.json) | | Read by every script. The Zenodo record, each zip with its size and MD5, and the selected testbeds (`ait-1`…), each with: attack window, PCAP slice window, sensors per run, host fields of the servers, key entities, **the host logs to load** (file, `event.dataset`, route, time format, window end, extra fields), the logs not loaded and why, the Suricata signature ids measured in SO (`expect`), the slices' MD5s and the event counts measured in SO (`so_counts`) |
| [ait-download.py](ait-download.py) `<id>[-no-pcaps]` | Kali | Downloads a testbed's zip from Zenodo into `~/lab-data/ait/`: `ait-1` the full zip (7.1 GB), `ait-1-no-pcaps` the one without PCAPs (522 MB). Checks size and MD5 against Zenodo's record API and the JSON, checks the disk first, resumes an interrupted download, and leaves a `.md5` note so later runs skip the hashing |
| [ait-analysis.py](ait-analysis.py) `<id>` | Kali | Unpacks the zip into `~/lab-data/ait/<testbed>/` (keeps files already there), inventories hosts, logs and labels, prints the attacker's timeline, reads every sensor PCAP, cuts each to the slice window into `~/lab-data/ait/<id>/slices/`, counts the attack's traces per slice, and runs offline Suricata as SO does on the run-1 sensors, with the `expect` check by signature id. Runs `ait-download.py` first if the zip isn't checked yet |
| [ait-ingestion.py](ait-ingestion.py) `<id>` | Kali (+ SO through `ssh`) | **A fresh import into SO:** one new offset for every source, the PCAP slices shifted and imported with `so-import-pcap`, the host logs shifted and loaded into Elasticsearch (route C), then the counts against `so_counts`. Refuses if the testbed was already imported. Runs `ait-analysis.py` first if the slices are missing |
| [ait-labels.py](ait-labels.py) `<id>` | Kali (+ SO through `ssh`) | After the import: for every label of every labelled host log, how many of its lines are in SO (by `host.name` + `log.offset`), and the label's span in SO time. Ends with "FULL MATCH" or the pairs that differ |

The scripts:

- take a single testbed id, such as `python3 ait-analysis.py ait-1`;
- use only Python's standard library (3.9 or later);
- run **inside the Kali VM** and refuse to run outside a VirtualBox guest: the data holds a real webshell, exploit requests and a reverse shell. The two that reach SO do it over `so-net` as `SO_SSH` (default `onionsec@10.0.2.6`), with one `scp` and one `ssh` each: the SO password twice, then `sudo` once;
- keep their data in `~/lab-data/ait/`, outside the repository. The data isn't re-hosted: the licence allows sharing only under the same terms, and the repository only needs names, sizes and checksums.

**Run order** (on Kali, from the repository's clone; each script runs the one before it if its input is missing):
```bash
cd ~/so-threat-fusion/docs/data-sources/5.AIT-log-dataset
export SO_SSH=onionsec@10.0.2.6        # your SO user
python3 ait-download.py ait-1          # 7.1 GB from Zenodo; run it again to resume
python3 ait-analysis.py ait-1          # unpack, inventory, slices, offline Suricata (about 2 min once unpacked)
python3 ait-ingestion.py ait-1         # into SO (about 2 min)
python3 ait-labels.py ait-1            # the labels in SO
```

**Folders:**
```
~/lab-data/ait/
├── russellmitchell.zip (+ .md5 note)     ait-download.py
├── russellmitchell/                      ait-analysis.py: the unpacked testbed (14 GB)
└── ait-1/
    ├── slices/                           ait-analysis.py: one PCAP slice per sensor + offline Suricata
    └── shifted/                          ait-ingestion.py: import-now.json, the shifted host logs, the bulk parts
```

**Disk:** the zip is 7.1 GB and the unpacked testbed 14 GB; the slices about 0.5 GB, the shifted logs and bulk parts about 0.3 GB.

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
                                        └── host logs ──scp──► SO VM ──_bulk──► Elasticsearch ◄─┘
                                                                                      │
                                                                                      ▼
                                                              SOC: Hunt, Alerts      ait-labels.py
```

| | Network captures (PCAP) | Host logs |
|---|---|---|
| Route | `so-import-pcap` on SO, as on days 1 and 3 | **Route C:** our own documents, loaded straight into Elasticsearch (`_bulk` through SO's `so-elasticsearch-query`), one data stream per log type in the `ait` namespace (`logs-<dataset>-ait`) |
| SO makes | Zeek logs (`conn`, `dns`, `ssl`, `http`…) and Suricata alerts | One event per log line. Apache access and error, `auth.log` and `audit.log` go through SO's own pipelines for them; SO has none for OpenVPN and dnsmasq, so the script parses those itself (tag `ait-loader-parsed`) |
| Matched to the labels by | The attacker's IP and the attack windows from `attacks.log` | File and line number: each line keeps its length, so its byte offset is stored in `log.offset` (`ait-labels.py`) |

**The host logs loaded for `ait-1`:**

| Host | Log | Data stream | Parsed by | Events |
|---|---|---|---|---:|
| `intranet-server` | Apache access | `logs-apache.access-ait` | SO's Apache pipeline | 8,530 |
| `intranet-server` | Apache error | `logs-apache.error-ait` | SO's Apache pipeline | 36 |
| `intranet-server` | `auth.log` | `logs-system.auth-ait` | SO's System pipeline | 154 |
| `intranet-server`, `internal-share` | `audit.log` | `logs-auditd.log-ait` | SO's Auditd pipeline | 1,876 + 668 |
| `vpn` | `openvpn.log` | `logs-openvpn.log-ait` | the script | 4,423 |
| `inet-firewall` | `dnsmasq.log` | `logs-dnsmasq.log-ait` | the script | 254,651 |

**Not loaded:** the victim's CPU metrics (Metricbeat). SO isn't a metrics platform, the labs don't need them, and the fusion engine's plan has no metric features. The cost: the password cracking leaves no other trace, so it isn't observable in SO.

**Why not Elastic Agent for the host logs (route A):** it was the first choice, because it's SO's supported path. In the field test, SO kept the time and line offset of every Apache line, but it labelled every event with the reading machine's name (`kali`) instead of the testbed server's. The fusion engine links events by host, so that breaks it.

**Every source is shifted by the same offset**, `now − the latest window end of the testbed` (for `ait-1`, 01-24 14:00, the end of the DNS exfiltration), so the attack lands in the recent past, no line lands in the future, and the sources line up to the second, which fusion needs. Only the time in each line changes. The offset is saved in `~/lab-data/ait/<id>/shifted/import-now.json` before anything is sent, so AIT's 2022 times can be mapped to SO times. **Each import is a fresh one:** if that file exists, `ait-ingestion.py` refuses, because a second import would put a second copy of the attack into SO at other times.

**To import again**, first clean the testbed out of SO (this deletes data: our own imports only; the exact commands, with a count before deleting, are in [Annex B, S3](../5.1.AIT-log-dataset.md#s3-ait-ingestionpy)): the `logs-*-ait` data streams, and the PCAP events in `logs-import-so` by their `import.id`s (in `import-now.json`). Then move `~/lab-data/ait/<id>/shifted` aside and run `ait-ingestion.py` again.

**Which sensors:** the import takes two of the seven sensors. `intranet_server` sees the whole main attack with the victim's real address, and `internal_share` sees the DNS exfiltration at its source. Optional later runs could add the firewall (the attack seen from outside, after NAT), then all seven (a realistic, noisier multi-sensor SOC).

**`HOME_NET`:** no change is needed. The testbed's "internet" uses private ranges too, and SO's defaults give more alerts than the testbed's own ranges (measured).

---

## The selected testbeds

| id | Testbed | Attack (UTC) | Scans | Zip (without PCAPs) | Status |
|---|---|---|---|---:|---|
| `ait-1` | russellmitchell | 2022-01-24 03:01–04:39 | Low | 7.1 GB (522 MB) | In SO by the scripts (2026-12-31); labels FULL MATCH |
| `ait-2` | to choose | | | | A contrast: fox or wilson (heavy scans), or wheeler (no password cracking, a 10-hour attack) |

### ait-1: russellmitchell

The smallest testbed with PCAPs, recorded 2022-01-21 → 01-25, with a 98-minute attack. 22 hosts: 4 internal employees, 3 remote ones (over VPN) and 3 external users. The steps, as the logs show them:

| Time (UTC) | Step | Where it shows in SO |
|---|---|---|
| 03:01 | **VPN login** with a real employee's certificate (`jhall`), from the attacker's address 192.168.230.122. Inside the network, the attacker appears as the VPN server (172.19.131.174) | OpenVPN log |
| 03:01–03:58 | **Scans:** DNS brute force, nmap over the DMZ and the intranet, then dirb and WPScan against WordPress | Zeek, Suricata (the only alerts), Apache access and error, DNS |
| 03:58 | **Webshell** through a vulnerable WordPress plugin (wpDiscuz, CVE-2020-24186), then 27 discovery commands in one minute, including a dump of the WordPress password hashes | Apache (the network sees only TLS) |
| 03:59–04:37 | **Password cracking** on the victim: John the Ripper from GitHub, and a word list from the attacker's own web server | The GitHub lookups (DNS) and the word-list download (Zeek); the cracking itself only in the CPU metrics, not loaded |
| 04:37–04:38 | **Reverse shell** from the victim to the attacker (port 47124, plain text), then `su jhall` with the cracked password, then `sudo cat /etc/shadow` | Zeek, auth.log, audit.log |
| 01-21 → 01-24 13:50 | **DNS exfiltration** (DNSteal): a separate implant on the file share, sending files as DNS queries for days | DNS log (all of it), Zeek (the 2.5 % inside the PCAP slice), audit (its service) |

What makes it a good fusion test:

- **Shared addresses:** every remote employee also reaches the intranet as the VPN server's address. Linking by IP alone merges the attacker with normal users.
- **A user that is both a true link and a false one:** `jhall` ties the VPN login to the escalation, but the real `jhall` is connected too, from another address.
- **Two attacks that touch:** the DNS exfiltration is a separate attack, but the main attack's service scan hits the exfiltration host while it runs. In SO they share an address within minutes, and the right answer is still two clusters.
- **Longer than the window:** steps 1–5 take 98 minutes, with a 37-minute gap during the cracking, and the exfiltration runs for days. The engine's default window is 15 minutes.

The measured lessons are in [../../useful/AIT-lessons-learned.md](../../useful/AIT-lessons-learned.md).

---

## Credits

AIT-LDS v2 is by Max Landauer, Florian Skopik, Maximilian Frank, Wolfgang Hotwagner, Markus Wurzenberger and Andreas Rauber, at the AIT Austrian Institute of Technology with TU Wien. It's published on [Zenodo](https://zenodo.org/records/19483937) under **CC BY-NC-SA 4.0**: free for research and teaching with attribution, and anything derived from it that gets published carries the same licence. Anyone using it is asked to cite two papers, starting with M. Landauer et al., *Maintainable Log Datasets for Evaluation of Intrusion Detection Systems*, IEEE TDSC, 2023 ([doi:10.1109/TDSC.2022.3201582](https://doi.org/10.1109/TDSC.2022.3201582)). The full list is in [../5.1.AIT-log-dataset.md](../5.1.AIT-log-dataset.md#citation). The data stays on Zenodo; this repository only holds scripts and the pinned sizes and checksums.
