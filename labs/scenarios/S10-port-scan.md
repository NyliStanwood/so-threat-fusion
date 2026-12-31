# S10: Reconnaissance and port scan

**Visibility:** 🔔 · **ATT&CK:** T1046 Network Service Discovery (T1595 for an external scan) · **v1 status:** ✅ measured · **Labs:** L1

## Story
An external host scans a server's common ports. Students follow the scan from the alert to the Zeek records.

## v1 data
**Kali smoke test 3** ([0.2.Kali-smoke-tests.md](../../docs/data-sources/0.2.Kali-smoke-tests.md#test-3-syn-scan-nmap)): a live nmap SYN scan from Kali on `internal-net`, from `203.0.113.10` (documentation range, "external") to `192.168.100.20` (fake victim), 11 ports, one SYN each. It's live traffic, so it needs no import and can be repeated at any time.

Alternative with real hosts and more volume: CICIDS **`cic-11`** (Friday afternoon: nmap scans, then a DDoS and botnet retries). It's bigger and noisier, so it's better kept for a later lab.

## Load
Inside Kali, from the repo clone:
```bash
sudo bash smoke-test.sh 3
```

## What SO shows (measured, smoke test doc)
- **5 alerts, 1 each:** `ET SCAN NMAP -sS window 1024` (2009582), and `ET SCAN Suspicious inbound to` MSSQL 1433 (2010935), Oracle 1521 (2010936), mySQL 3306 (2010937) and PostgreSQL 5432 (2010939).
- **Zeek `conn`:** 11 records from `203.0.113.10`, one per port, `connection.state: S0` (SYN seen, no reply).

## Hunt clues and queries (from the smoke test doc)
```
event.dataset:suricata.alert AND source.ip:203.0.113.10 | groupby rule.name destination.port
event.dataset:zeek.conn AND source.ip:203.0.113.10 | groupby destination.port connection.state
```
Teaching point: Suricata names 5 of the 11 ports (the "Suspicious inbound" ones). Zeek shows all 11.

## Ground truth
The smoke test's own expected list (11 SYNs, 5 alerts).

## v2
Each student scans their own target ports (a small variation for free), or uses `cic-11` with its KU Leuven labels.
