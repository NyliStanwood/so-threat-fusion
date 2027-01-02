# S20: Execution and credential access on Windows (with S21)

**Visibility:** 🔔 · **ATT&CK:** T1003.001 LSASS Memory, T1059.001 PowerShell, T1003.006 DCSync · **v1 status:** ✅ measured (all three alert) · **Labs:** L3

## Story
After the foothold, the attacker dumps credentials: Mimikatz reads LSASS, a PowerShell script dumps LSASS memory, and finally the attacker asks a domain controller to replicate the directory (DCSync). Each step is one EVTX file from a different host. Students read the endpoint events behind each Sigma alert.

## v1 data (EVTX-ATTACK-SAMPLES, pinned commit `4ceed2f`)

| Id | What | Channel / event ids | Sigma alert in SO |
|---|---|---|---|
| `evtx-3` | Mimikatz `sekurlsa::logonpasswords` (LSASS access) | Sysmon 10 | `d0d2f720…` ×1 ("HackTool - Generic Process Access" / "GrantedAccess Flags On LSASS") |
| `evtx-4` | LSASS dump from PowerShell (`MiniDumpWriteDump`) | PowerShell 4104 | `84c174ab…` ×1 ("LSASS in ScriptBlock") |
| `evtx-9` | DCSync from a non-DC | Security 4662 (DC) | `17d619c1…` ×3 ("DcSync Indicator") |

## Load
On SO, **rules first** (SO imports each file only once, and ElastAlert only checks recent events):
```bash
python3 so-enable-detections.py d0d2f720-d14f-448d-8242-51ff396a334e 84c174ab-d3ef-481f-9c86-a50d0b8e3edb 17d619c1-e020-4347-957e-1d1207455c93
python3 evtx-ingestion.py evtx-3
python3 evtx-ingestion.py evtx-4
python3 evtx-ingestion.py evtx-9
```

## Teaching points
- Sysmon 10 (process access): which process opened `lsass.exe`, and with which `GrantedAccess`.
- PowerShell 4104 (script block logging): read the script, and decode it in CyberChef if it's encoded.
- 4662 on a DC: directory replication rights used by an account that isn't a DC.
- The host is in `winlog.computer_name`, not `host.name`.

## Ground truth
The sample titles and techniques in [evtx-selected-samples.json](../../docs/data-sources/2.evtx-win-attack-logs/evtx-selected-samples.json); Sigma counts measured in SO.

## v2
Kerberoasting (T1558.003) with Zeek `kerberos` from the same run; not in the current selection.
