# Data available for ingestion: master list

Every item pinned in a data-source selection JSON in [docs/data-sources/](../../docs/data-sources/0.data-injection.md): what it is, what it loads into SO, its ATT&CK techniques, and which catalogue scenarios use it ([README.md](README.md)). **38 items:** 11 MTA exercises, 20 EVTX samples, 6 CICIDS2017 slices, 1 AIT-LDS testbed. Checked against the JSONs on 2026-12-31.

**ATT&CK:**
- **EVTX and CICIDS:** the ids come from the item's `technique` field in its JSON.
- **MTA and AIT:** their JSONs have no `technique` field. Their ids were **verified on 2026-12-31** with the attack-lookup-curator agent, against the offline Suricata alerts recorded in the repo, the exercise and answer pages, the AIT docs, and attack.mitre.org (ATT&CK v20).
  - Only what the capture or the logs show is listed, not everything the malware family is known to do. For example, encryption (T1486) and keylogging (T1056.001) leave no trace in a PCAP.
  - An id marked `*` is **inferred**: the evidence is an alert name or a tool, and the mapping to the technique is ours. Ids without `*` rest on ground truth (the exercise's answers, AIT's attack steps) or on an alert that names the behaviour.
  - What's left to check is in [Open checks](#open-checks).

## The JSON files

| JSON | Dataset | Format | Items | Load with (where it runs) | Doc |
|---|---|---|---|---|---|
| [mta-selected-exercises.json](../../docs/data-sources/1.malware-traffic-analysis-pcaps/mta-selected-exercises.json) | Malware Traffic Analysis (real infections) | PCAP | `id-1`–`id-11` | `mta-import-now.py <id>` (SO), or `mta-ingestion.py <id> [import\|replay]` (SO or Kali) | [1.malware-traffic-analysis-pcaps.md](../../docs/data-sources/1.malware-traffic-analysis-pcaps.md) |
| [evtx-selected-samples.json](../../docs/data-sources/2.evtx-win-attack-logs/evtx-selected-samples.json) | EVTX-ATTACK-SAMPLES, commit `4ceed2f` | Windows EVTX (Sysmon, Security, System, PowerShell) | `evtx-1`–`evtx-20` | `so-enable-detections.py` **first**, then `evtx-ingestion.py <id>` (SO) | [2.EVTX-ATTACK-SAMPLES.md](../../docs/data-sources/2.EVTX-ATTACK-SAMPLES.md) |
| [cicids-selected-slices.json](../../docs/data-sources/3.cic-id-dataset/cicids-selected-slices.json) | CICIDS2017 (lab-generated attacks), KU Leuven labels | PCAP slice of a day file | `cic-1`, `cic-2`, `cic-4`, `cic-5`, `cic-10`, `cic-11` | `cicids-download.py <day>` → `cicids-slice.py <id>` → `cicids-ingestion.py <id>` (Kali, imports on SO over ssh) | [3.CICIDS2017.md](../../docs/data-sources/3.CICIDS2017.md) |
| [ait-selected-testbeds.json](../../docs/data-sources/5.AIT-log-dataset/ait-selected-testbeds.json) | AIT-LDS v2 | PCAP slices + host logs, labelled per line | `ait-1` | `ait-download.py` → `ait-analysis.py` → `ait-ingestion.py <id>` (Kali, through ssh to SO); `ait-labels.py` for the labels | [5.1.AIT-log-dataset.md](../../docs/data-sources/5.1.AIT-log-dataset.md) |

## Master list

| JSON | Id | Title | What it loads | ATT&CK | Scenarios |
|---|---|---|---|---|---|
| mta | `id-1` | Log4Shell probes on a web server (2022) | PCAP, 2.8 days of traffic to one public web server (`198.71.247.91`): Log4j (CVE-2021-44228) exploit attempts mixed with ordinary internet scanning. No infection. **Needs `HOME_NET` += the server** for the Log4j alerts | T1595.001*, T1595.002, T1190 | S01 |
| mta | `id-2` | You see alerts for Angler EK. Now write a summary. (2015) | PCAP, 8 min, one client: a compromised site redirects to the Angler exploit kit, which drops Bedep. Small, one HTTP chain | T1189, T1203*, T1071.001* | — |
| mta | `id-3` | Where'd the CryptoWall come from? (2015) | PCAP, 7.5 min (the largest file, 52 MB): CryptoWall 3.0 post-infection traffic, to be traced back to an Angler EK chain | T1189, T1203, T1016*, T1071.001 | — |
| mta | `id-4` | A Bridge Too Far Enterprises (2015) | PCAP, 10 min: CryptoWall 3.0 through Angler EK, in a scenario that also involves malicious emails (the emails themselves aren't downloaded) | T1189, T1203, T1016*, T1071.001 (the phishing emails, T1566.001, aren't in the PCAP) | — |
| mta | `id-5` | Emotet infection with Trickbot in AD environment (2019) | PCAP, 83 min, client `10.9.25.102` and DC `10.9.25.9`: Emotet loads Trickbot, which spreads to the domain controller; `nltest`/`ipconfig` output in C2 POSTs, `.onion` lookups | T1105, T1071.001, T1573.002*, T1016, T1482*, T1057, T1041 (T1021.002: to check, see below) | S12 |
| mta | `id-6` | Lumma in the Room-ah! (2026) | PCAP, 10 min, one Windows client in AD: Lumma infostealer, its C2 domains in DNS and TLS SNI | T1071.001, T1082* | S01 |
| mta | `id-7` | Easy as 123 (2026) | PCAP, 4 h 20 min, one client: NetSupport Manager abused as a RAT, C2 over port 443 (266 check-ins offline) | T1219.002, T1071.001*, T1571* | S01 |
| mta | `id-8` | First to Last (2026) | PCAP, 14 min, two clients: FormBook infostealer, C2 check-ins over plain HTTP | T1105*, T1071.001 | — |
| mta | `id-9` | Natureforce (2026) | PCAP, 40 min, one client: CNCmachineRMS RAT; an EXE downloaded from a bare IP on port 9000. Only hunting rules fire | T1105, T1571, T1219.002* | — |
| mta | `id-10` | The Lucky Turkey (2026) | PCAP, 2 h 5 min, one client: NetSupport RAT again (a spare for `id-7`), PowerShell user agent | T1059.001*, T1105*, T1219.002, T1071.001*, T1571* | — |
| mta | `id-11` | PCAP of WannaCry spreading using EternalBlue (2017) | PCAP, 12 min, five Windows hosts incl. a DC and a file server: WannaCry spreading over SMB with EternalBlue (MS17-010) and DoublePulsar. All internal | T1046*, T1210, T1570* | S22 |
| evtx | `evtx-1` | IIS web shell (w3wp → cmd → net user) | 4 Sysmon events (1, 10): the IIS worker process starts `cmd.exe /c net user` | T1505.003 | S11 |
| evtx | `evtx-2` | SMBGhost (CVE-2020-0796) local privilege escalation | 4 Sysmon events (1, 3, 10): a local exploit of the machine's own SMBv3 service ends in a SYSTEM shell. No network side (`127.0.0.1`) | T1068 | — |
| evtx | `evtx-3` | Mimikatz sekurlsa::logonpasswords (LSASS access) | 1 Sysmon event (10): `mimikatz.exe` opens `lsass.exe` | T1003.001 | S21 |
| evtx | `evtx-4` | LSASS dump from PowerShell (MiniDumpWriteDump) | 4 PowerShell events, script block logging (4104) with the dumping code | T1003.001, T1059.001 | S20, S21 (S13, PowerShell part) |
| evtx | `evtx-5` | Impacket wmiexec (remote command over WMI) | 7 Sysmon events (1, 3): `wmiprvse.exe` starts `cmd.exe … whoami /all`, output to the admin share | T1047 | S22 |
| evtx | `evtx-6` | PsExec over SMB (Meterpreter) | 10 Sysmon events (1, 3, 10, 13, 18): a service installed on the target runs encoded PowerShell as SYSTEM | T1021.002, T1569.002 | S22 |
| evtx | `evtx-7` | PrinterBug / SpoolSample (forced authentication over SMB) | 2 Sysmon events (3): the target's `System` process authenticates over SMB to the attacker's host | T1187 | — |
| evtx | `evtx-8` | PrivExchange (Exchange relayed to AD, to Domain Admin) | 8 Security events on the DC (4624, 4662, 4776, 5136): `EXCHANGE$` relayed, then DCSync rights written to the domain | T1557.001 | — |
| evtx | `evtx-9` | DCSync (directory replication from a non-DC) | 3 Security events on the DC (4662): `Administrator` uses the replication rights | T1003.006 | S21 |
| evtx | `evtx-10` | Security log cleared | 112 Security events: the clearing (1102) plus 110 background object accesses | T1070.001 | — (L5, gap G-3) |
| evtx | `evtx-11` | System log cleared | 1 System event (104) | T1070.001 | — (L5, gap G-3) |
| evtx | `evtx-12` | Remote service creation over SMB: svcctl pipe access (target host) | Security 5145: access to the `svcctl` pipe on the target. Pair of `evtx-13`. Not tested in SO yet | T1021.002, T1543.003 | S22 |
| evtx | `evtx-13` | Remote service creation over SMB: service installed (7045, target host) | 3 System events (7045): the service created by the remote side. Not tested in SO yet | T1543.003, T1569.002 | S22, S20 (persistence) |
| evtx | `evtx-14` | Remote file copy over SMB (admin share write) | Security 5145: a file written to an admin share. Not tested in SO yet | T1021.002, T1570 | S22 |
| evtx | `evtx-15` | BloodHound / SharpHound AD recon (target host) | Security 5145 (plus a 1102 at the start: the author cleared the log first). Not tested in SO yet | T1087.002, T1069.002 | S14 |
| evtx | `evtx-16` | Domain Admins group enumeration (net group, DC logs) | Security 4661 on the DC. Not tested in SO yet | T1069.002 | S14 |
| evtx | `evtx-17` | Browser saved credentials accessed (LaZagne: Chrome, Firefox, Opera) | Security 4663: object access to the browsers' credential files. Not tested in SO yet | T1555.003 | — |
| evtx | `evtx-18` | Adobe Flash drive-by CVE-2018-15982 (Internet Explorer spawns the payload) | Sysmon 1, 10: IE starts the payload. Not tested in SO yet | T1189, T1203 | — |
| evtx | `evtx-19` | Keylogger using DirectInput | Sysmon 13 (registry). Not tested in SO yet | T1056.001 | — |
| evtx | `evtx-20` | Process injection: Meterpreter migrates into explorer.exe | Sysmon 8 (remote thread). Not tested in SO yet | T1055 | — |
| cicids | `cic-1` | Infiltration: Meterpreter on .8 and .25, internal port scan from .8 | Thursday 16:58–20:05 UTC: a Vista PC downloads a payload from Dropbox and opens Meterpreter to `205.174.165.73`; a Mac gets a Python Meterpreter on port 444; then an internal port scan from `.8` | T1204.002, T1571, T1046 | S14, S34 |
| cicids | `cic-2` | Botnet ARES: 5 bots talking to one C2 | Friday 13:02–14:05 UTC: five Windows hosts poll `205.174.165.73:8080` (`/api/pop?botid=`), no C2 alert | T1071.001 | S30 |
| cicids | `cic-4` | SSH-Patator: SSH brute force on .50, about 2 hours | Tuesday 17:07–19:06 UTC: `172.16.0.1` → `192.168.10.50:22`; the alerts are named "SSH Scan" | T1110.001 | S01, S15 |
| cicids | `cic-5` | Web attacks on .50: brute force, then XSS, then SQL injection | Thursday 12:13–13:45 UTC: DVWA on `192.168.10.50:80`; the login brute force raises no alert | T1110, T1059.007, T1190 | S11 |
| cicids | `cic-10` | Monday benign baseline | Monday 13:00–14:00 UTC, the whole network, no attack: about 1,900 alerts, all false positives | none | S00, S01, S36 |
| cicids | `cic-11` | Friday afternoon combined: port scan, DDoS and the botnet's retries on their real timeline | Friday 16:53–19:18 UTC: nmap scans of `.50`, a LOIC DDoS, the Ares bots still retrying | T1046, T1499.002, T1071.001 | S10 (alternative) |
| ait | `ait-1` | russellmitchell (AIT-LDS v2 testbed) | PCAP slice 2022-01-24 02:45–04:55 UTC (sensors `intranet_server`, `internal_share`) + host logs: Apache access/error, auth, audit (2 hosts), OpenVPN, dnsmasq; one time offset for all. A full intrusion (VPN login as `jhall` → scans → wpDiscuz webshell → password cracking → reverse shell → `su`/`sudo`) and a separate DNSteal exfiltration. CPU metrics not loaded | Main attack: T1133, T1078, T1018*, T1046, T1595.003*, T1595.002*, T1190, T1505.003, T1082*, T1033*, T1049*, T1057*, T1552.001*, T1105, T1110.002, T1059.004, T1571*, T1548.003, T1003.008. DNS exfiltration: T1048.003, T1071.004 | S31, S23 |

## Open checks

The MTA and AIT verification (2026-12-31) left these questions open. They need the PCAP in Zeek or SO; the SO runbook in the [MTA doc](../../docs/data-sources/1.malware-traffic-analysis-pcaps.md#runbook-measure-the-lab-exercises-in-so-id-1-id-5-id-6-id-7-id-11) covers `id-1`, `id-5` and `id-11`.

| Item | Question | Decides |
|---|---|---|
| `id-1` | Does the server ever connect out after a `jndi:` request (Zeek `conn` with `198.71.247.91` as source)? | T1105 / T1059.004: today "attempted, not successful", so not listed |
| `id-2` | Is there a Flash/SWF download in Zeek `files`? | T1203 (today inferred) |
| `id-5` | SMB or DCE-RPC between `10.9.25.102` and the DC `10.9.25.9` (Zeek `smb_*`, `dce_rpc`, `conn` on 445)? The MTA post says the DC downloaded Trickbot itself, and no EXE went over SMB | T1021.002 (shares) or T1210 (exploit); not listed until seen. This also matters for scenario S12's "spread to the DC" |
| `id-6` | Does "Victim Fingerprinting" mean a system-information upload? | T1082 (today inferred) |
| `id-8` | Does the EXE download belong to the FormBook host? | T1105 (today inferred) |
| `id-9` | What is CNCmachineRMS (a legitimate remote-admin product?) | T1219.002 vs another sub-technique |

**Removed from the first proposal** (the family does it, the capture doesn't show it): T1105 for `id-2`; T1566.001 for `id-4` (the emails are in the exercise's archive, not in the PCAP); T1021.002 for `id-5` (pending the check above); T1555.003 and T1041 for `id-6`; T1056.001 and T1055 for `id-8`. `T1219` became `T1219.002` (Remote Desktop Software) for `id-7`, `id-9` and `id-10`, because ATT&CK v20 added sub-techniques and lists NetSupport Manager under `.002`.

## Not in this list

- **CICIDS2017 optional slices** (FTP brute force, DoS tools, Heartbleed, the other web attacks…): planned in [cicids-readme.md](../../docs/data-sources/3.cic-id-dataset/cicids-readme.md), but they have no entry in the JSON yet, so nothing pins them.
- **UNSW-NB15** ([unsw-selected-slices.json](../../docs/data-sources/4.unsw-nb15-dataset/unsw-selected-slices.json)): dropped on 2026-12-31. The JSON is kept as history; no PCAP was ever injected.
- **AIT-LDS testbeds other than `russellmitchell`:** not selected.
- **Kali smoke tests** (used by S10): live traffic generated by [smoke-test.sh](../../install/kali/smoke-test.sh), not a pinned dataset. Described in [0.2.Kali-smoke-tests.md](../../docs/data-sources/0.2.Kali-smoke-tests.md).
