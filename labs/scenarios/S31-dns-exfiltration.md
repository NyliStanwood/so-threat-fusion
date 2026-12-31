# S31: DNS exfiltration, inside a full intrusion

**Visibility:** 🔍 (only the scans alert) · **ATT&CK:** T1048.003 / T1071.004 (DNS); the surrounding intrusion (verified 2026-12-31, full list in [all_scenarios.md](all_scenarios.md)): T1133, T1078, T1046, T1190, T1505.003, T1105, T1110.002, T1059.004, T1548.003, T1003.008 · **v1 status:** ✅ measured · **Labs:** L4, L5 (and the capstone S23)

## Story
A company's network is attacked through its VPN: scans, a WordPress plugin webshell, password cracking, a reverse shell, `su` and `sudo`. Separately, another host leaks data in DNS queries. SO's alerts show only the scans. Everything else has to be hunted for in Zeek and the host logs.

## v1 data
AIT-LDS v2 **`ait-1`** (testbed `russellmitchell`): network PCAPs plus host logs (Apache, auth, dnsmasq, VPN, audit…) from one testbed, with AIT's per-line labels. Licence CC BY-NC-SA 4.0. Main attack on 2022-01-24, 03:01–04:39 UTC. It's the only v1 dataset where network and host data come from the same run.

## Load
On Kali, see [5.1.AIT-log-dataset.md](../../docs/data-sources/5.1.AIT-log-dataset.md). Only one testbed can be in SO at a time, and every import is fresh.
```bash
python3 ait-download.py ait-1       # 7.1 GB, MD5 checked (instructor; ship it prepared)
python3 ait-analysis.py ait-1
python3 ait-ingestion.py ait-1      # PCAP slices + host logs, one offset, through ssh to SO
python3 ait-labels.py ait-1         # optional: AIT's labels matched in SO (answer key)
```

## What SO shows (measured, [AIT-lessons-learned.md](../../docs/useful/AIT-lessons-learned.md))
- **Only the scans alert:** `ET SCAN` (NSE and nmap user agents, `Suspicious inbound to` SQL ports, VNC scan) on the intranet server, plus the 5 `ET SCAN` port alerts on the share. The exploit, the webshell, the word-list download, the reverse shell and the DNS exfiltration raise nothing.
- **DNS exfiltration:** DNSteal, 444 queries in the 2-hour window, shaped `<data>.<file>.email-19.kennedy-mendoza.info`, from one internal client at a steady rate, with no alert.
- **Unalerted plain-text links in Zeek:** `GET /rockyou.txt` from `192.168.230.122:80` (`Wget/1.19.4`, 19 MB), and the reverse shell to `192.168.230.122:47124` with `su jhall` and the password visible in it.
- **The escalation lines up across sources:** webshell TLS session → reverse shell 0.1 s later → `su jhall` by `www-data` (auth) → `sudo /bin/cat /etc/shadow`.

## Hunt clues (hunt guide query ids)
- `D1` rare domains: long, high-entropy subdomains of one domain. `D3` record types.
- `H1`/`H2`: the `Wget` user agent and the word-list download by an internal server.
- `Z4` long connections: the raw TCP shell to a high port.
- Host logs: `su` from `www-data`, then `sudo` on the same TTY.

## Ground truth
AIT's labels, matched in SO by `log.offset` (`ait-labels.py`). Some traces are unlabelled (the `rockyou.txt` download and the reverse shell are in the PCAP only), so check `attacks.log` before grading them as false positives.

## Note on the "two attacks"
The DNS exfiltration is a separate attack. The main attack's service scan touches the exfiltration host while DNSteal runs, so the two share an address within minutes. A strong L4 discussion question: one incident or two?
