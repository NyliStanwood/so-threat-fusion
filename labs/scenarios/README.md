# Scenario catalogue (v1, fast track)

Every scenario of the brainstorm catalogue [Scenarios.md](../../docs/useful/workspace/fusin+labs%20brainstorm/Scenarios.md), in one table, whether a lab uses it yet or not. Each one is mapped to data **we already have**: a dataset id from `docs/data-sources/`, loaded with that dataset's own scripts. Plan: [labs-plan.md](../labs-plan.md). Every data item the scenarios can use (MTA, EVTX, CICIDS, AIT), with what it loads and its ATT&CK ids: [all_scenarios.md](all_scenarios.md).

**Ids:** `S` + family digit + number within the family. The numbers follow `Scenarios.md`, so they aren't continuous: a new scenario takes the next free number in its family.

| Family | Name | What it holds |
|---|---|---|
| **S0** | Support | Baselines and teaching aids: benign traffic, the noisy queue, the detection showcase |
| **S1** | Initial access and discovery | How the attacker gets in and looks around |
| **S2** | Intrusion (post-compromise) | What the attacker does on Windows hosts once inside |
| **S3** | Threat hunting | Attacks with few or no alerts: found by hunting |

**Priority** (from `Scenarios.md`): **P1** needed for a lab to work at all · **P2** adds variety.
**Visibility:** 🔔 raises alerts · 🔍 mostly found by hunting.
**v1 status:** ✅ data in SO and measured · 🔄 data scripted, SO results partly measured (or the data covers the scenario only in part) · ⬜ no v1 data (gap).
**Labs:** the five v1 labs (L1–L5), "capstone" for the sixth lab ([other-labs.md](../lab-drafts/other-labs.md)),0 "—" for none yet.

## Catalogue

| Id | Family | Scenario | Prio | Vis. | ATT&CK (main) | v1 data | Status | Labs | Card |
|---|---|---|---|---|---|---|---|---|---|
| S00 | S0 Support | Benign office baseline | P1 | 🔍 | none | CICIDS `cic-10` (Monday, one hour) | ✅ | L1, L2, L4, L5 | [S00](S00-benign-baseline.md) |
| S01 | S0 Support | Noisy alert queue, a few real threats inside (multi-customer SOC) | P1 | 🔔 | T1110.001, T1190, + the MTA infections (to map) | `cic-10` + `cic-4` + MTA `id-7`, `id-6`, `id-1`, side by side. **Needs SO config:** `HOME_NET` += `198.71.247.91` for `id-1` | 🔄 | L2 | [S01](S01-alert-queue.md) |
| S02 | S0 Support | Detection showcase: one hit per detection type | P1 | 🔔 | n/a | Partly: smoke tests 1–5 (Suricata), any EVTX sample with an alert (Sigma). YARA needs Strelka (disabled) | ⬜ | — (optional "Detections" lab) | — |
| S10 | S1 Initial access & discovery | External reconnaissance and port scan | P1 | 🔔 | T1595, T1046 | Smoke test 3 (nmap from Kali, live); alt. `cic-11` | ✅ | L1 | [S10](S10-port-scan.md) |
| S11 | S1 Initial access & discovery | Web application attack (→ webshell) | P1 | 🔔 | T1190, T1110, T1059.007, T1505.003 | CICIDS `cic-5` (brute force, XSS, SQLi); EVTX `evtx-1` (IIS webshell, a different host; optional, loaded on its own) | ✅ | L3, L5 | [S11](S11-web-attack.md) |
| S12 | S1 Initial access & discovery | Malicious download → infection spreading in AD | P1 | 🔔 | T1189, T1204, T1105, T1021.002 | MTA `id-5` (Emotet + Trickbot, reaches the DC) | 🔄 | L3 | [S12](S12-malware-infection.md) |
| S13 | S1 Initial access & discovery | Phishing with a macro document → PowerShell | P2 | 🔔 | T1566.001, T1059.001, T1027 | Only the PowerShell part: `evtx-4` | ⬜ | — | — |
| S14 | S1 Initial access & discovery | Internal discovery after the foothold | P2 | 🔔/🔍 | T1046, T1018, T1087, T1135 | EVTX `evtx-15` (BloodHound), `evtx-16` (`net group`), not tested in SO yet; `cic-1` internal scan | 🔄 | — | — |
| S15 | S1 Initial access & discovery | Brute force / password spraying on an exposed service | P2 | 🔔 | T1110.001, T1110.003, T1078 | CICIDS `cic-4` (SSH-Patator; used inside S01) | ✅ | (L2, inside S01) | — |
| S20 | S2 Intrusion | Execution and persistence on a Windows host | P1 | 🔔 | T1059.001, T1027, T1053.005, T1543.003, T1547.001 | Execution only: `evtx-4` (PowerShell). Persistence is a gap, except a service install (`evtx-13`, not tested yet) | 🔄 | L3 | [S20](S20-windows-execution-credentials.md) (shared with S21) |
| S21 | S2 Intrusion | Credential access in Active Directory | P2 | 🔔 | T1003.001, T1003.006 (T1558.003 Kerberoasting: gap) | EVTX `evtx-3` (Mimikatz), `evtx-4` (LSASS dump), `evtx-9` (DCSync) | ✅ | L3 | [S20](S20-windows-execution-credentials.md) (shared with S20) |
| S22 | S2 Intrusion | Lateral movement | P1 | 🔔/🔍 | T1047, T1021.002, T1569.002, T1543.003, T1570 | EVTX `evtx-5`, `evtx-6` (alert); `evtx-12`–`evtx-14` (not tested yet); MTA `id-11` (network) | 🔄 | L3 | [S22](S22-lateral-movement.md) |
| S23 | S2 Intrusion | Full multi-stage intrusion (S23a data theft, S23b ransomware) | P1 | 🔔/🔍 | the whole chain | AIT `ait-1` as a whole (VPN → scans → webshell → cracking → reverse shell → `su`/`sudo`); see [5.1.AIT-log-dataset.md](../../docs/data-sources/5.1.AIT-log-dataset.md). The fused, per-student version waits for the pipeline | 🔄 | capstone | — |
| S30 | S3 Threat hunting | C2 beaconing | P1 | 🔍 | T1071.001 (T1573 for HTTPS: gap) | CICIDS `cic-2` (Ares botnet, plain HTTP polling) | ✅ | L4, L5 | [S30](S30-c2-beaconing.md) |
| S31 | S3 Threat hunting | DNS tunnelling / exfiltration | P1 | 🔍 | T1071.004, T1048.003 | AIT `ait-1` (DNSteal, inside a full intrusion) | ✅ | L4, L5 | [S31](S31-dns-exfiltration.md) |
| S32 | S3 Threat hunting | Exfiltration to cloud storage / an unusual channel | P2 | 🔍 | T1567.002, T1048, T1030 | none | ⬜ | — | — |
| S33 | S3 Threat hunting | Living off the land (certutil, bitsadmin, rundll32, mshta) | P2 | 🔍 | T1218, T1105, T1197 | none in our selection (EVTX-ATTACK-SAMPLES has candidates) | ⬜ | — | — |
| S34 | S3 Threat hunting | C2 on a non-standard port / odd TLS | P2 | 🔍 | T1571, T1573 | Partly: `cic-1` (Meterpreter to port 444) | 🔄 | — | — |
| S35 | S3 Threat hunting | Insider data collection | P2 | 🔍 | T1039, T1567 | none | ⬜ | — | — |
| S36 | S3 Threat hunting | Clean hunt (negative control) | P2 | 🔍 | none | Same data as S00 (`cic-10`) | ✅ | L4 (control), L5 (false positives) | [S00](S00-benign-baseline.md) |

**In numbers:** 20 scenarios. 9 cards cover 11 of them (S20 and S21 share a card; S36 uses S00's). With data in SO: 8 ✅, 7 🔄, 5 ⬜ (S02, S13, S32, S33, S35).

## Known gaps in v1

- **HTTPS beaconing with jitter (S30 as written):** `cic-2` is plain HTTP polling to a raw IP. That's good for teaching (the URIs are visible), but there's no TLS case. v2: own capture or a Stratosphere CTU capture.
- **Persistence on Windows (S20):** no scheduled-task or Run-key sample in the selection yet.
- **YARA/Strelka (S02, file analysis):** disabled in the lab. File analysis uses Zeek `files` metadata only.
- **One coherent story across network and host:** v1 scenarios mix datasets that don't share hosts, except `ait-1` (one testbed, network + host logs). Fusing them is pipeline work (v2).

## Card template

Each card: story · ATT&CK · v1 data · how to load it (script, where it runs, order) · required SO configuration, if any · what SO shows (**measured**, with the source doc; or **to measure**) · hunt clues and key fields · ground truth · labs · v2 ideas. Numbers in the cards are copied from the docs they cite; anything not measured yet says **to measure**.
