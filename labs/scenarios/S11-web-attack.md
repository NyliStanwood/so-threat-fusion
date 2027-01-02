# S11: Web application attack

**Visibility:** 🔔 (XSS, SQLi) and 🔍 (the brute force raises nothing) · **ATT&CK:** T1110 Brute Force, T1059.007 JavaScript (XSS), T1190 Exploit Public-Facing Application; host side T1505.003 Web Shell · **v1 status:** 🔄 (`cic-5` measured; `evtx-1` measured; not linked) · **Labs:** L3, L5

## Story
An attacker attacks a web application in three steps: a login brute force, then cross-site scripting, then SQL injection. Did the injection reach the database? On a different (IIS) server, a webshell runs `net user`.

## v1 data
- **`cic-5`** (CICIDS Thursday 12:13–13:45 UTC): `172.16.0.1` (attacker behind the firewall NAT) → DVWA on `192.168.10.50:80`. Brute force 12:19–13:00, XSS 13:15–13:35, SQLi 13:35–13:43. Plain HTTP, so the payloads are readable.
- **`evtx-1`** (host side, a different host): IIS webshell, `w3wp.exe → cmd.exe → net user` (Sysmon 1, 10). It's **not** the same attack or the same server as `cic-5` (DVWA on Linux vs. IIS on Windows), so lab L3 doesn't load it with `cic-5`: students would try to link the two. Use it on its own (a mini-case on web-server process chains) or in v2, once the pipeline can rewrite it onto the attacked server.

## Load
```bash
python3 cicids-ingestion.py cic-5                                  # Kali (lab L3, track A1)

# evtx-1 on its own only, not together with cic-5 (see above)
python3 so-enable-detections.py 8202070f-edeb-4d31-a010-a26c72ac5600  # SO, before the import
python3 evtx-ingestion.py evtx-1                                   # SO
```

## What SO shows (measured)
- `cic-5` (2026-12-26): **1,575 alerts**. `ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt` 891 · `Possible MySQL SQLi Attempt Information Schema Access` 3 · `SELECT USER SQL Injection Attempt in URI` 3 · `SQL Errors in HTTP 200 Response (error in your SQL syntax)` 3. The rest is background.
- **The brute force raises nothing:** 1,802 login `POST`s in 41 minutes, all answered `302`, with no alert and no Zeek notice ([CICID-lessons-learned.md](../../docs/useful/CICID-lessons-learned.md)).
- Zeek's SQL-injection detector stays quiet: about 15 requests, below its default threshold.
- `evtx-1`: Sigma rule `8202070f…` ("Web Server Process"), 1 alert.

## Teaching points
- The volume runs opposite to the severity: 891 XSS alerts versus 3 `SQL Errors in HTTP 200`, and those 3 are the proof that the injection reached the database.
- A silent attack: the brute force is only visible by counting `POST`s per source and URI in Zeek `http` (`H4` in the hunt guide). L5 turns this into a rule.
- For imported EVTX, `host.name` is SO itself. The IIS server is in `winlog.computer_name`.

## Ground truth
KU Leuven labels for `cic-5`; the EVTX sample's title and technique.

## v2
Remap so the webshell runs on the attacked server (one story), and add the web server's own access logs.
