# S22: Lateral movement

**Visibility:** 🔔 (WMI, PsExec) and possibly 🔍 (the SMB service-creation traces, not tested yet) · **ATT&CK:** T1047 WMI, T1021.002 SMB/Admin Shares, T1569.002 Service Execution, T1543.003 Windows Service, T1570 Lateral Tool Transfer · **v1 status:** 🔄 · **Labs:** L3

## Story
With stolen credentials, the attacker runs commands on other hosts: Impacket `wmiexec` over WMI, then PsExec over SMB, which creates a service on the target and copies a file to its admin share. On the network side, a worm spreads with EternalBlue.

## v1 data

| Id | What | In SO |
|---|---|---|
| `evtx-5` | Impacket wmiexec (Sysmon 1, 3) | 3 Sigma rules, 3 alerts each: `10c14723…`, `058f4380…`, `ab9e3b40…` ("Impacket Lateral Movement", "WmiPrvSE Spawned") |
| `evtx-6` | PsExec over SMB, Meterpreter (Sysmon 1, 3, 10, 13, 18) | `e32d4572…` ×3. Several other rules are broken in SO (EQL regex errors, wrong field names), so they're a C1 talking point |
| `evtx-12` | svcctl pipe access on the target (Security 5145) | not tested yet |
| `evtx-13` | service installed, 7045 (System) | not tested yet |
| `evtx-14` | file written to the admin share (Security 5145) | not tested yet |
| MTA `id-11` | WannaCry spreading with EternalBlue (network) | offline `expect`: ETERNALBLUE, DOUBLEPULSAR; **to measure in SO** |

## Address clash with the lab network
`evtx-5` and `evtx-6` were recorded between `10.0.2.18` and `10.0.2.19`. That's the range of our management network `so-net` (`10.0.2.0/24`, SO itself is `10.0.2.6`), as the EVTX readme's gotcha notes. In SO these addresses mix with SO's own logs: always filter by `import.id`, and tell students so (the L3 data sheet does). v2: the pipeline rewrites them out of the management range. MTA `id-11` (`192.168.116.x`) is a different incident from the EVTX samples: present it as "the same technique seen on the network", not as the same hosts.

## Load
```bash
# SO: rules first, then the EVTX
python3 so-enable-detections.py 10c14723-61c7-4c75-92ca-9af245723ad2 058f4380-962d-40a5-afce-50207d36d7e2 ab9e3b40-0c85-4ba1-aede-455d226fd124 e32d4572-9826-4738-b651-95fa63747e8a
for id in evtx-5 evtx-6 evtx-12 evtx-13 evtx-14; do python3 evtx-ingestion.py $id; done
python3 mta-import-now.py id-11
```

## Teaching points
- Parent/child chains: `WmiPrvSE.exe` → `cmd.exe` is the WMI signature. A service binary started by `services.exe` points to PsExec.
- Read the target host's view (5145, 7045) against the source host's view (Sysmon 3, network connection).
- `evtx-12`–`14`: if they raise no alert in SO, they're the "alerts don't catch this" part of the lab.
- `id-11`: the same technique family seen from the network (Zeek `smb`, `dce_rpc`).

## Ground truth
Sample titles and techniques; the `id-11` guest post on malware-traffic-analysis.net.

## v2
EVTX from several hosts plus the PCAP of the same run, so students can draw the host-to-host map from both sources. That needs the pipeline's entity remapping, or a dataset with both sources (OTRF Security-Datasets).
