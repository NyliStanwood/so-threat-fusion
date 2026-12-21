# EVTX-ATTACK-SAMPLES

Data source no. 2: Windows event logs recorded while ATT&CK techniques were run, from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), injected into Security Onion (SO).

This folder holds the script that downloads and analyses a selection of those files, the list of the selected files, and the dataset's own catalogue. Background notes, the reasons for each choice and the open questions are in [../2.EVTX-ATTACK-SAMPLES.md](../2.EVTX-ATTACK-SAMPLES.md).

---

## The data source

EVTX-ATTACK-SAMPLES is a public collection of about 250 Windows event log files (`.evtx`), by Samir Bousseaden. Each file was recorded while one attack technique ran on a lab machine, and holds the events it left:

- **Security** log events (logons 4624/4625, directory access 4662, Kerberos 4771, log cleared 1102…);
- **Sysmon** events (process creation 1, network connection 3, process access 10…), when Sysmon was installed;
- **PowerShell** script block logging (4104) and a few other channels (System, Bits-Client, RdpCoreTs…).

The files are grouped in folders by ATT&CK tactic, and the file name says what was run. The catalogue [EVTX-ATT&CK - Content Summary.xlsx](EVTX-ATT%26CK%20-%20Content%20Summary.xlsx) maps each file to a tactic and technique. It uses old ATT&CK ids (T1075, T1088…), and some files in the repo aren't in it (`Other/emotet/`, ZeroLogon, BlueKeep).

**Why it's used here:** it's the first **host** data in SO. Each file is one technique, so the file name is a ground-truth label: after the import we know which ATT&CK technique the events should be tagged with. The events also carry the entities the thesis fusion engine links together: host names, user accounts, IPs and processes.

**Its limits:**

- It covers the host only. There's no network capture of the same attack (for network data, see the MTA PCAPs in [../1.malware-traffic-analysis-pcaps/](../1.malware-traffic-analysis-pcaps/)).
- The files are separate lab runs, on different machines and in several lab domains (`example.corp`, `insecurebank.local`, `threebeesco.com`…). They aren't one incident, so they can't be fused by host or time, only by technique.
- After the import, Sysmon events keep their original dates (2019–2020 for this set), years away from any live data; Security events get the import time as `@timestamp` (original only in `event.created`), so they land next to live data. Seen on one file of each so far.

---

## Files

| File | What it does |
|---|---|
| [evtx-selected-samples.json](evtx-selected-samples.json) | The selected files. At the top: the repository's raw URL and the pinned commit. Per file: id, title, ATT&CK technique, channel, expected event ids, expected rule keywords (`expect`), the SO rules to enable (`so_rules`), the alerts SO really raises (`so_alerts`, with `so_alerts_note` on the rules that don't fire), the linked MTA exercises (`mta`), scan notes for the newer samples (`notes`), path in the repository, size and SHA-256. The scripts read it. |
| [evtx-analysis.py](evtx-analysis.py) `<id>` | Downloads the file, checks its size, SHA-256 and EVTX header, and analyses it: file facts, event ids, entities, the rules Hayabusa raises offline, the ATT&CK tags compared with the label, and a short timeline |
| [evtx-scan.py](evtx-scan.py) | No arguments. Scans **every** `.evtx` in the repository (at the pinned commit) for two problems when choosing samples: a "log cleared" event (1102/104), and whether it's the first event; and IPs inside our own lab ranges (`so-net` `10.0.2.0/24`, the victim and attacker test ranges). Prints a summary and the status of the current set, and writes the full table to `~/lab-data/evtx-scan/scan.tsv`. Runs on Kali; reuses `evtx-analysis.py`'s download and `evtx_dump` |
| [evtx-ingestion.py](evtx-ingestion.py) `<id>` | **Runs on SO.** Downloads the file (or reuses it) and checks its SHA-256; stops if SO already imported it (and prints how to delete that import); checks that the sample's `so_rules` are enabled, asking before an import that would miss alerts; runs `sudo so-import-evtx --shift <now>`, so the newest event lands at the import time on every channel (Sysmon included) and the rules can fire; waits for the events and prints where to find them (query and time range) and the alert query. Then prints the alerts to expect, from the JSON (`so_alerts` and `so_alerts_note`). The original dates aren't kept in SO: see `evtx-analysis.py`'s timeline |
| [so-enable-detections.py](so-enable-detections.py) `[publicId ...]` | **Runs on SO** (or on Kali with `SO_URL=https://10.0.2.6`). Enables SO detections through SOC's API, as the Detections page does (never by editing `so-detection`). No arguments: every `so_rules` id in the JSON; or the ids given (Sigma ids, or e.g. a Suricata rule). Asks for the SOC login, prints each rule's state, enables the disabled ones in one bulk request and checks them again. Run it before `evtx-ingestion.py` |
| [EVTX-ATT&CK - Content Summary.xlsx](EVTX-ATT%26CK%20-%20Content%20Summary.xlsx) | The dataset's own catalogue (tactic, technique, file), used to pick the files |

The script:

- takes a single sample id, such as `python evtx-analysis.py evtx-1`;
- uses only Python's standard library (3.9 or later);
- runs **inside the Kali VM**. The files are logs, not malware, so it only warns outside a VirtualBox guest. But the command lines in them contain Mimikatz and Meterpreter strings, which antivirus on a laptop may quarantine;
- saves files to `~/lab-data/evtx/<id>/`, outside the repository: the `.evtx`, `records.jsonl` (every event as JSON) and `hayabusa.csv` (the detections).

**Pinned commit:** the files are downloaded from one fixed commit of the GitHub repository (`4ceed2f`, 2023-01-24, the latest), so they can't change under us.

**Checksums:** the repository doesn't publish checksums. The SHA-256 of each file was computed on the first download and recorded in the JSON. Every later download, on any VM, is checked against it.

**Tools:** on the first run the script downloads two single binaries to `~/lab-data/tools/` and checks their SHA-256, which are pinned in the script (x86_64 Linux builds). Nothing to install with `apt` or `pip`.

| Tool | Version | What for |
|---|---|---|
| [evtx_dump](https://github.com/omerbenamram/evtx) | 0.17.0 | Converts the EVTX to JSON lines: counts, dates, event ids, entities |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | 4.5.2 | Runs about 5,000 Sigma and Hayabusa rules over the file: detections with level and ATT&CK tags, and the timeline |

**Expected results:** two checks print `OK` or `MISSING`:

- `event_ids`: the event ids the file should contain (for example 4662 for DCSync);
- `expect`: words that should appear in the names of the rules that fire. The lists are empty until the first run; they get filled from the rule names it shows.

`so_rules` (used by `evtx-ingestion.py`, not by the analysis) lists the Sigma ids of the expected rules that exist in SO: SO's `so_detection.publicId`, which is also the alert's `rule.uuid` (not Hayabusa's `RuleID`, see below). It holds every rule that fires offline (above `[info]`) **and** exists in SO, not only the `expect` ones: these are the alerts to expect in SO. Filled on 2026-12-21 from the `grep` lines the analysis prints: 16 rules over 10 samples; empty for `evtx-7` (nothing above `[info]`). `evtx-10` got its rule (`Security Eventlog Cleared`, `d99b79d2`) after its import: Hayabusa's own `Log Cleared` hides it offline, so it was found by title in SO's rule list. See the [Run log](../2.EVTX-ATTACK-SAMPLES.md#run-log).

**Running the import (on SO):**

```bash
cd ~/so-threat-fusion/docs/data-sources/2.evtx-win-attack-logs
python evtx-ingestion.py evtx-10
```


**Rules and signal (changed 2026-12-21):** the script lists every rule that fires, most severe first, each with its **Sigma id**, the same as SO's `publicId`, so it finds the rule in SO even when Hayabusa shortens the title. That's not the `RuleID` column of Hayabusa's CSV: Hayabusa gives every Sigma rule it converts a new id, and keeps the original in the rule file (`related: - id: … type: derived`), so the script reads it from the rule file. Hayabusa's own rules (`Proc Exec`, `Log Cleared`: `RuleFile` like `Sec_1102_…`) have no Sigma original: they're marked `*`, and SO doesn't have them. "Signal vs noise" counts only the records that match a rule above `[info]`: Hayabusa's `[info]` rules (`Proc Exec`, `Logoff`, `Kerberos TGT Requested`) tag events by their type, so with them almost every record counted as a detection. The timeline also shows only those records, when there are any. Then it prints one `grep` line, to run on SO against `~/sigma-rules.tsv`: the ids SO has (with their enabled state) go into `so_rules`. Multi-line values (PowerShell script blocks) print on one line in the entities.

A third check compares the ATT&CK tags of the rules that fire with the `technique` in the JSON: `OK` for the same technique, `PARENT` if only the parent technique matches (T1003 instead of T1003.001), `MISSING` if none.

---

## How the injection works

SO 2.4 imports EVTX files with its own tool, `so-import-evtx`. There's no replay route as with the PCAPs: the events don't travel over the network, so nothing goes through Kali or `internal-net`.

```
  GitHub (pinned commit) ──download──► Kali VM ──evtx-analysis.py──► expected result
          │                                       (evtx_dump + Hayabusa)
          └──────download──► SO VM ──so-import-evtx──► Elasticsearch ──► SOC UI
                                  (or upload on the SOC Grid page)
```

| | Command (on the SO VM) | Upload (SOC web page) |
|---|---|---|
| Tool | `sudo so-import-evtx /full/path/file.evtx` | **Grid** page, upload the file. It runs `so-import-evtx` |
| Finding it in SO | The command prints a link to the imported events in SOC | To check on the first run |
| Good for | Scripts, repeatable results | Students: no command line needed |

**What the first imports showed** (`evtx-1` Sysmon and `evtx-9` Security, 2026-12-20; the SO docs don't say): Sysmon events keep their **original dates**, Security events don't (see below); they go to the `logs-import-so` data stream (the same as `so-import-pcap`), parsed by Elastic's Windows integration (`event.dataset: windows.sysmon_operational` for Sysmon), with full ECS process, parent, hash and user fields; every event is marked `event.imported: true` with an `import.id`; and `host.*` describes SO, not the Windows host (gotcha below). **Dates depend on the channel:** Sysmon events keep their original date (`evtx-1`), but Security events got the import time as `@timestamp` (`evtx-9`; the original is only in `event.created`), so the SOC link `so-import-evtx` prints (set to the original day) shows nothing for them (confirmed in Hunt: the 3 events sit at the import time). The Security pipeline also leaves `user.name` empty: the account is only in `winlog.event_data.SubjectUserName`. Alerts: `evtx-9`'s Sigma rule fired (3 alerts, `logs-detections.alerts-so`) because its events were stamped now. **Events that keep their old date raise no Sigma alert** (tested 2026-12-21: `evtx-1` re-imported with its rule enabled and loaded, filter matching, 0 alerts): ElastAlert only checks recent `@timestamp`s, so Sysmon files need an `import-now` step to get alerts. A rule must also be enabled **before** the import: SO imports a file only once (its MD5 is the `import.id`; a re-import needs `/nsm/import/<md5>` removed), and only 72 of SO's 1,863 Sigma rules are enabled by default (with defaults, only `evtx-9` alerts). **PowerShell behaves like Security** (`evtx-4`, 2026-12-21): `@timestamp` is the import time (`event.dataset: windows.powershell_operational`), the script text is in `powershell.file.script_block_text`, there's no user field at all, and its Sigma rule fired (1 alert, 2 minutes after the import). **System behaves the same** (`evtx-11`: `system.system`, import time; the user sits in `userdata.LogFileCleared.*`), but its rule didn't fire: **rules with a `Provider_Name` condition never match imported files**, because the converter writes `winlog.provider.name` where SO's rules expect `winlog.provider_name` (gotcha in the main doc). Details in the [Run log](../2.EVTX-ATTACK-SAMPLES.md#run-log).

**The fix for the dates: `so-import-evtx --shift "<date>"`** (found 2026-12-21 by reading the script; the SO docs we read don't mention it). It moves every event so the newest lands at the given date, keeping the gaps between events, and it shifts Sysmon's `UtcTime` too, so Sysmon events get the new date. Tested on `evtx-3`: imported at today's date, and its Sigma rule fired. `evtx-ingestion.py` therefore always imports with `--shift <now>`. The cost: the original dates are no longer in SO (even `event.created` and `message` are shifted); they're in the `.evtx` and in the analysis script's timeline.

**Not every expected alert can come, even with the shift:** some of SO's enabled Sigma rules are broken in SO itself (a regex its EQL can't parse, or a field the Elastic pipelines don't create, such as `winlog.event_data.Details`), so they fail on every run and never fire, on any data. `evtx-2` and `evtx-6` got 3 of 13 expected alerts for this reason. The JSON records, per sample, the alerts SO raises (`so_alerts`) and why the others don't come (`so_alerts_note`); `evtx-ingestion.py` prints both.

**What doesn't carry over:** host names, users, domains and IPs belong to the original lab where the file was recorded, not to ours. That's expected. Original dates can be years apart from other data, which matters for fusion's time window.

**IPs that overlap our lab (gotcha):** three files in the set use addresses inside our own `so-net` range, `10.0.2.0/24`: `evtx-5` wmiexec and `evtx-6` PsExec (`10.0.2.18`, `10.0.2.19`), and `evtx-7` SpoolSample (`10.0.2.15`, `10.0.2.17`). It's VirtualBox's default NAT range, which the dataset's author used too. [evtx-scan.py](evtx-scan.py) found such addresses in 49 of the repository's 278 files. They're kept on purpose: they're the set's lateral-movement files and the ones that carry IPs, which is what lets them be linked with network data; the clean alternatives have no IPs at all. The overlap is in the range, not in the addresses: our VMs are `10.0.2.5` (Kali) and `10.0.2.6` (SO), and nothing in the lab uses `.15` to `.19`. Two rules keep it that way:

- **Lab VMs stay off `10.0.2.15`–`10.0.2.19`.** VirtualBox's DHCP often hands out `.15` first, so a new VM on `so-net` (such as the future Windows victim) gets a reserved address, as `3.so-vbox-afterinstall.sh` already does for SO.
- **Imported and live events are never linked by IP alone.** In SO, an imported `10.0.2.18` looks like a host on our management network. The fusion engine must tell the sources apart and use time as well; the original dates already put the imported events years away from live ones. SO marks every imported event: `event.imported: true`, `import.id`, `tags: import`.

**`host.*` on imported events is SO, not the Windows host (gotcha):** `so-import-evtx` converts the file and SO's own Elastic Agent reads it, so `host.name` is `securityonion-ms2`, `host.ip` holds SO's addresses (`10.0.2.6`, …) and `host.os` is Oracle Linux, on every imported event. The Windows machine the events come from is only in **`winlog.computer_name`** (e.g. `IEWIN7`). For imported EVTX, the fusion engine takes the host entity from `winlog.computer_name` and ignores `host.*`; joining on `host.ip` would tie every imported event to SO's management IP.

**Offline detections compared with SO's:** Hayabusa uses its full ruleset, while SO uses its own Sigma rules in Detections. A rule that fires offline but not in SO is either missing or disabled there.

---

## The selected samples

The starter set: one Active Directory intrusion told in 10 steps (11 files, because log clearing is two). The files are separate lab runs, ordered as one attack story so a lesson can walk through them.

| id | Step | Technique | ATT&CK | Channel / event ids | Size |
|---|---|---|---|---|---|
| `evtx-1` | Foothold | IIS web shell | T1505.003 | Sysmon 1, 10 | 68 KB |
| `evtx-2` | Privilege escalation | SMBGhost (CVE-2020-0796) | T1068 | Sysmon 1, 3, 10 | 68 KB |
| `evtx-3` | Credential theft | Mimikatz `sekurlsa::logonpasswords` | T1003.001 | Sysmon 10 | 68 KB |
| `evtx-4` | Credential theft | LSASS dump from PowerShell | T1003.001, T1059.001 | PowerShell 4104 | 68 KB |
| `evtx-5` | Lateral movement | Impacket wmiexec | T1047 | Sysmon 1, 3 | 68 KB |
| `evtx-6` | Lateral movement | PsExec over SMB | T1021.002, T1569.002 | Sysmon 1, 3, 10, 13, 18 | 68 KB |
| `evtx-7` | Forced authentication | PrinterBug / SpoolSample | T1187 | Sysmon 3 | 68 KB |
| `evtx-8` | Domain escalation | PrivExchange | T1557.001 | Security 4624, 4662, 4776, 5136 | 68 KB |
| `evtx-9` | Domain takeover | DCSync | T1003.006 | Security 4662 | 68 KB |
| `evtx-10` | Covering tracks | Security log cleared | T1070.001 | Security 1102 | 1.1 MB |
| `evtx-11` | Covering tracks | System log cleared | T1070.001 | System 104 | 68 KB |

**MTA-linked set (`evtx-12`–`evtx-20`), added 2026-12-21, not analysed or imported yet (phase 2):** files that show, from the host side, techniques of the MTA exercises (day 1). Each JSON entry names its MTA exercises (`mta`) and what the 2026-12-20 scan knows about it (`notes`); `sha256` gets filled on the first download. Details and alternatives in the [main doc](../2.EVTX-ATTACK-SAMPLES.md#links-to-the-mta-exercises-day-1).

| id | Technique | ATT&CK | Channel / event ids | MTA exercises | Size |
|---|---|---|---|---|---|
| `evtx-12` | Remote service creation over SMB: svcctl pipe access | T1021.002, T1543.003 | Security 5145 | id-11, id-5 | 68 KB |
| `evtx-13` | Remote service creation over SMB: service installed | T1543.003, T1569.002 | System 7045 | id-11, id-5 | 68 KB |
| `evtx-14` | Remote file copy over SMB | T1021.002, T1570 | Security 5145 | id-11 | 1.1 MB |
| `evtx-15` | BloodHound / SharpHound recon (starts with a cleared log) | T1087.002, T1069.002 | Security 5145, 1102 | id-5 | 68 KB |
| `evtx-16` | Domain Admins group enumeration | T1069.002 | Security 4661 (DC) | id-5 | 1.1 MB |
| `evtx-17` | Browser saved credentials (LaZagne) | T1555.003 | Security 4663 | id-6 | 68 KB |
| `evtx-18` | Adobe Flash drive-by CVE-2018-15982 | T1189, T1203 | Sysmon 1, 10 | id-2, id-3, id-4 | 68 KB |
| `evtx-19` | DirectInput keylogger | T1056.001 | Sysmon 13 | id-8 | 68 KB |
| `evtx-20` | Process injection into `explorer.exe` (Meterpreter migrate) | T1055 | Sysmon 8 | id-8 | 68 KB |

### evtx-1: IIS web shell

`Lateral Movement/LM_typical_IIS_webshell_sysmon_1_10_traces.evtx`. A web shell on an IIS server: the web server process (`w3wp.exe`, running as `IIS APPPOOL\DefaultAppPool`) starts `cmd.exe /c net user`, which lists the local accounts (`cmd.exe` → `net.exe` → `net1.exe`). The dataset's catalogue says `whoami`, but the file holds `net user`. That parent–child chain is the classic sign of a compromised web server (as in the Exchange ProxyShell and Hafnium attacks). 4 Sysmon events: process creation (1) and process access (10). Hayabusa: `Suspicious Process By Web Server Process` (high).

### evtx-2: SMBGhost (CVE-2020-0796)

`Privilege Escalation/CVE-2020-0796_SMBV3Ghost_LocalPrivEsc_Sysmon_3_1_10.evtx`. SMBGhost is a 2020 bug in the compression feature of SMBv3 in Windows 10, first called wormable, like EternalBlue. This file records its use for **local** privilege escalation: a public exploit that ends up running code as SYSTEM. 4 Sysmon events: process creation (1), network connections (3) and process access (10). The connections go to `127.0.0.1`: the exploit attacks the machine's own SMB service, so nothing crosses the network and there's no network side to link with Zeek. Hayabusa doesn't recognise the exploit (`MISSING` for T1068); it catches what follows, a SYSTEM shell from an unusual parent (`Abused Debug Privilege by Arbitrary Parent Processes`, high; `Elevated System Shell Spawned`, medium), plus a rule that wrongly names Cobalt Strike. Still a good partner to the WannaCry/EternalBlue PCAP (MTA `id-11`): two famous SMB bugs, one spreading over the network, one used locally.

### evtx-3: Mimikatz `sekurlsa::logonpasswords`

`Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx`. The best-known credential dumper reading passwords and hashes from the memory of `lsass.exe`. One Sysmon event: process access (10) from `mimikatz.exe` to `lsass.exe`. Hayabusa: `HackTool - Generic Process Access` (high) and `Uncommon GrantedAccess Flags On LSASS` (medium).

### evtx-4: LSASS dump from PowerShell

`Credential Access/Powershell_4104_MiniDumpWriteDump_Lsass.evtx`. The same goal as `evtx-3`, done from PowerShell by calling `MiniDumpWriteDump` on `lsass.exe`. Seen through PowerShell script block logging (4104), which records the script's code; the other 3 events in the file are PowerShell start and stop. The only PowerShell file in the set. Hayabusa: `PowerShell Get-Process LSASS in ScriptBlock` (high) and four more.

### evtx-5: Impacket wmiexec

`Lateral Movement/LM_wmiexec_impacket_sysmon_whoami.evtx`. `wmiexec.py`, from the Impacket toolkit, runs commands on a remote machine through WMI, with a stolen password or hash. On the target, the WMI service process (`wmiprvse.exe`) starts `cmd.exe`, which here runs `whoami /all`. 7 Sysmon events: process creation (1) and network connections (3), from `10.0.2.18` to `10.0.2.19` (in our `so-net` range, see the gotcha above). Impacket's fingerprint is in the command lines: `cmd.exe /Q /c … 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1`, the output written to a file on the admin share whose name is the run's Unix time (2019-04-30 20:32:49 UTC, one second before the first event). Hayabusa: `HackTool - Potential Impacket Lateral Movement Activity`, `HackTool - CrackMapExec Execution Patterns` and `Suspicious Redirection to Local Admin Share` (all high), `WmiPrvSE Spawned A Process` (medium). Used in many pentests and real intrusions; another way to move laterally than PsExec (`evtx-6`), with a different trace.

### evtx-6: PsExec over SMB

`Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx`. Remote execution with PsExec (here Meterpreter's version) over SMB: install a service on the target that runs an encoded PowerShell command as SYSTEM. 10 Sysmon events: named pipe (18), the service in the registry (13), process creation (1), network connections (3) between `10.0.2.18` and `10.0.2.19` (in our `so-net` range, see the gotcha above). The richest file in entities (IPs, processes, command lines, hashes). The lateral movement method of most ransomware crews, and the host side of the SMB spreading seen in the WannaCry PCAP (MTA `id-11`).

### evtx-7: PrinterBug / SpoolSample

`Lateral Movement/smb_bi_auth_conn_spoolsample.evtx`. SpoolSample asks a machine's Print Spooler service to report printer changes to a host the attacker chooses. The machine then connects and authenticates to that host over SMB, with its own machine account. Combined with relaying or delegation, that authentication gives the attacker access as that machine (a domain controller, if that's the target). The same idea is behind PetitPotam. 2 Sysmon network connection events (3) by the `System` process, both on port 445 between `10.0.2.15` and `10.0.2.17`, one in each direction. No rule fires beyond Hayabusa's informational `Net Conn` (`MISSING` for T1187): two SMB connections look like any SMB traffic. Like recon, coerced authentication is quiet on the host and better seen on the network. The dataset has a second SpoolSample file (`spoolsample_5145.evtx`, one share access on the target from `10.0.2.17`); it isn't in this set. Both use IPs in our `so-net` range (see the gotcha [above](#how-the-injection-works)).

### evtx-8: PrivExchange

`Privilege Escalation/privexchange_dirkjan.evtx`. Dirk-jan Mollema's 2019 attack: an ordinary mailbox user makes the Exchange server authenticate to the attacker, who relays that authentication to a domain controller over LDAP. Exchange servers had wide rights in AD, so the relay can give the attacker's account the rights to replicate the directory, which leads straight to DCSync (`evtx-9`). From any mailbox to Domain Admin. 8 Security events on the DC: the relayed logons of `EXCHANGE$` (4776, 4624 from `192.168.111.87`), a directory access by `EXCHANGE$` (4662), and two changes to the domain's `nTSecurityDescriptor` (5136), which are the new rights being written. Hayabusa catches the result, not the relay: `Powerview Add-DomainObjectAcl DCSync AD Extend Right` (high) on the 5136 events, tagged T1098 (account manipulation), so the label check says `MISSING` for T1557.001, a correct detection under another technique. The relayed `EXCHANGE$` logon also fires `Pass the Hash Activity 2` (medium), a misreading.

### evtx-9: DCSync

`Credential Access/CA_DCSync_4662.evtx`. The attacker pretends to be a domain controller and asks the real one to replicate the password hashes of every account (`krbtgt` included). On the DC it shows as directory access (4662) with the replication rights: 3 events by `Administrator`. Effectively the end of the domain. Note: 4662 carries no source IP, so on its own it doesn't say which machine asked. Hayabusa: `Active Directory Replication from Non Machine Account - DcSync Indicator` (medium).

### evtx-10 and evtx-11: Event logs cleared

`Defense Evasion/DE_1102_security_log_cleared.evtx` and `Defense Evasion/DE_104_system_log_cleared.evtx`. The attacker clears the Security and System logs to cover their tracks, and Windows logs the clearing itself: 1102 in Security, 104 in System. Here the cleared log **is** the technique. The 1102 file is the largest in the set (1.1 MB, 112 events), but 110 of them are background object access (4663) by `svchost.exe`.

---

## Credits

All event log files are by Samir Bousseaden ([@sbousseaden](https://github.com/sbousseaden)), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), and are used for research and teaching with attribution. The analysis tools are [evtx](https://github.com/omerbenamram/evtx) by Omer Ben-Amram and [Hayabusa](https://github.com/Yamato-Security/hayabusa) by Yamato Security, each under its own licence.
