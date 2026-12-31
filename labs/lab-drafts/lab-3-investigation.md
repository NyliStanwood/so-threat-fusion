# L3: Investigation: from the first alert to the endpoint

**Draft v1, 2026-12-31** · From Labs.md 6 + 7 · Level I · One session + homework
**Objectives:** O3.6–O3.10, O3.17, O3.18, O3.21–O3.24 (O3.11 only if Strelka is enabled)

## Goal
Take an alert, rebuild what happened on the network (sessions, payloads, files), then follow the attacker onto Windows hosts with endpoint events, and map each step to ATT&CK.

## Data menu: pick one track per part
The student chooses (or the instructor assigns, so neighbours don't share an answer):

| Part | Track | Send to SO | Scenario |
|---|---|---|---|
| A network | **A1** web attack | `cic-5` | [S11](../scenarios/S11-web-attack.md) |
| A network | **A2** malware infection in AD | MTA `id-5` (Emotet + Trickbot) | [S12](../scenarios/S12-malware-infection.md) |
| B endpoint | **B1** credential theft | `evtx-3`, `evtx-4`, `evtx-9` | [S20](../scenarios/S20-windows-execution-credentials.md) |
| B endpoint | **B2** lateral movement | `evtx-5`, `evtx-6`, `evtx-12`–`14` (+ MTA `id-11`) | [S22](../scenarios/S22-lateral-movement.md) |

The Sigma rules for part B must be enabled **before** the EVTX import (instructor, `so-enable-detections.py`).

**Part A and part B are two separate cases**, from different datasets and different networks. The sheet says so up front ("Case 1: the network", "Case 2: the endpoint"), so nobody spends the session trying to link them. The IIS webshell sample `evtx-1` is left out of track A1 for the same reason: it isn't the server `cic-5` attacks, and students would try to join the two.

## Data sheet (given to the student)
Only the rows of your two tracks are loaded. Each row is its own story.

| Track | Data | Addresses / hosts | Find it with |
|---|---|---|---|
| A1 | `cic-5` | Web server `192.168.10.50` (DVWA, port 80); the attacker reaches it as `172.16.0.1` (the firewall NAT) | `import.id:<id>` |
| A2 | MTA `id-5` | Windows client `10.9.25.102`, domain controller `10.9.25.9`; the C2 servers are internet addresses | `import.id:<id>` |
| B1 | `evtx-3`, `evtx-4`, `evtx-9` | Three samples from three different labs: each host is in `winlog.computer_name`. They aren't one attack | `import.id:<id>` ×3 |
| B2 | `evtx-5`, `evtx-6`, `evtx-12`–`14` | `evtx-5`/`evtx-6`: `10.0.2.18` → `10.0.2.19` (target `IEWIN7`). **Warning below** | `import.id:<id>` ×5 |
| B2 | MTA `id-11` | `192.168.116.x`, five Windows hosts. The same technique family seen on the network, but a different incident from the EVTX samples | `import.id:<id>` |

Every row: the Windows host of an EVTX event is in `winlog.computer_name`; `host.name` is SO itself.

**Warning, track B2: `10.0.2.x` is also our lab's management network.** The EVTX samples were recorded on a network that happens to use `10.0.2.0/24`, the same range as the lab's `so-net` (where SO itself is `10.0.2.6`). A search for `10.0.2.*` also returns SO's own logs. Always filter by `import.id`, never by that range alone. (v2: the pipeline rewrites these addresses out of the management range.)

## Tasks

**Part A: network**
1. Start from the most severe alert of your track. Write down the attacker, the victim, the time and the rule.
2. Rebuild the HTTP sessions from Zeek `http` and the PCAP: requests, payloads, response codes. (A1: the XSS and SQLi payloads. A2: the downloads and the C2.)
3. Zeek `files`: what was transferred, from where, MIME type, hashes.
4. Decode one payload in CyberChef (URL-encoding for A1, an encoded string or script for A2).
5. A1: did the SQL injection reach the database? Which alert proves it? Was there anything before the XSS that raised no alert? (Hint: count `POST`s, `H4`.)
   A2: patient zero, the C2 servers, and the path to the domain controller (`Z3`).
6. List the IOCs: IPs, domains, URLs, hashes.

**Part B: endpoint**
7. For each Sigma alert, open the underlying event. Which host (`winlog.computer_name`, not `host.name`), which user, which process, which parent?
8. B1: who opened LSASS and with what access; what the PowerShell script block does; which account asked for directory replication.
   B2: draw the chain (`WmiPrvSE.exe` → `cmd.exe`; `services.exe` → PsExec service). Do the 5145/7045 events (`evtx-12`–`14`) raise alerts? If not, how would you find them?
9. Map every step of parts A and B to an ATT&CK technique.
10. Manage it in Cases: one case per part, observables, evidence attached, a timeline comment.

## Deliverable
An IOC list, a short "how the attack worked" text per part, the ATT&CK table, and the cases.

## Discussion
- For imported EVTX, `host.name` is SO itself. What other mistakes could that cause in an investigation?
- Several Sigma rules for `evtx-6` can't run in SO (EQL regex errors, wrong field names). What does this mean for "the rule is enabled, so we're covered"? (C1)

## Answer key (skeleton)
- A1 (`cic-5`): XSS 891 alerts; SQLi 3 + 3 + 3; `SQL Errors in HTTP 200` = the injection worked. The brute force: 1,802 `POST`s in 41 min, no alert.
- A2 (`id-5`): **to write** from the MTA answer page and the SO measurement.
- B1: `evtx-3` → `d0d2f720…` ×1; `evtx-4` → `84c174ab…` ×1; `evtx-9` → `17d619c1…` ×3.
- B2: `evtx-5` → 3 rules ×3; `evtx-6` → `e32d4572…` ×3; `evtx-12`–`14` **to measure**.

## Open points
- Strelka is disabled in the lab. Keep O3.11 out, or enable Strelka for this lab only (measure the RAM cost).
- v2: parts A and B as one story on the same hosts (pipeline: address rewriting), so the student pivots from network to endpoint. With that, `evtx-1` can come back as the webshell on the attacked server.
