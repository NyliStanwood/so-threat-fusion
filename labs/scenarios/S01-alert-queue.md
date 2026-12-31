# S01: Noisy alert queue (multi-customer SOC)

**Visibility:** 🔔 · **ATT&CK:** T1110.001 (brute force, `cic-4`), T1595.002 and T1190 (Log4Shell attempts, `id-1`), T1219.002 (NetSupport, `id-7`), T1071.001 (Lumma C2, `id-6`); full lists in [all_scenarios.md](all_scenarios.md) · **Needs SO config:** `HOME_NET` += `198.71.247.91` (see below) · **v1 status:** 🔄 the CICIDS parts are measured; the MTA parts are measured offline only · **Labs:** L2

## Story
The student is an L1 analyst at a managed SOC that watches several customers. The morning queue holds thousands of alerts: most are noise, some are benign activity that only looks bad, and a few are real infections.

The brainstorm built S01 by fusing other scenarios into one network. v1 doesn't fuse anything. Each dataset keeps its own addresses, and the "several customers" story explains why the address ranges differ. Fusing them is v2 (pipeline).

## v1 data (imported side by side, all shifted to now)

| Part | Data | Role in the queue | In SO |
|---|---|---|---|
| Customer A, background | `cic-10` (see [S00](S00-benign-baseline.md)) | ~1,900 FPs | measured |
| Customer A, brute force | `cic-4`: SSH-Patator, `172.16.0.1` → `192.168.10.50:22`, about 2 h | real attack whose alerts are named "Scan" | measured |
| Customer B | MTA `id-7` "Easy as 123": NetSupport Manager RAT | real infection | offline `expect`: NetSupport; **to measure in SO** |
| Customer C | MTA `id-6` "Lumma in the Room-ah!": Lumma Stealer | real infection | offline `expect`: Lumma; **to measure in SO** |
| Customer D, public web server | MTA `id-1`: three days of Log4Shell (CVE-2021-44228) probes and other scanning against `198.71.247.91` | "attempted, did it work?" verdicts on a public server | offline with `home_net`: 26 Log4j alerts plus DROP, CINS, Sipvicious, Laravel…; in SO **to record** with `HOME_NET` set |

## Required SO configuration: `HOME_NET` (for `id-1`)
Customer D's server has a public address. ET's exploit rules are written `$EXTERNAL_NET → $HOME_NET`, and SO's default `HOME_NET` holds only the RFC 1918 ranges. With the default, `id-1` raises only 3 `ET SCAN` rules (18 alerts) and **no Log4j alert**. The scenario therefore needs a configuration step:

| | What | When |
|---|---|---|
| Set | Append `198.71.247.91/32` to Suricata's `HOME_NET` (and Zeek's, if SO shows one), keeping the private ranges | **Before** `id-1` is imported: Suricata decides as it reads the traffic, so an import made earlier keeps its old result |
| Apply | Salt applies it on its next run; `sudo salt-call state.highstate` applies it now (a few minutes) | Before the import |
| Check | `sudo grep -rn "HOME_NET" /opt/so/conf/suricata/ \| head` shows the address | Before the import |
| Undo | Remove the address again, so the next scenario starts from SO's defaults | At reset |

- **The value comes from the data:** the exercise's `home_net` field in [mta-selected-exercises.json](../../docs/data-sources/1.malware-traffic-analysis-pcaps/mta-selected-exercises.json) (`[198.71.247.91]`).
- **Pipeline:** when a scenario that includes `id-1` is selected, the pipeline does Set → Apply → Check before injecting, and Undo at reset. It has to go through SO's supported configuration (SOC Configuration / Salt), never by editing `suricata.yaml` by hand. How to do that by script is for the pipeline session ([labs-plan.md, section 6](../labs-plan.md#6-handoff-to-the-pipeline-session)).
- **v1, until the pipeline does it:** the instructor follows [step 1b of the MTA doc](../../docs/data-sources/1.malware-traffic-analysis-pcaps.md#step-1b--add-a-public-victim-to-sos-home_net-only-exercises-with-home_net) before loading the queue.
- **Side effect:** `HOME_NET` is global. While it holds `198.71.247.91`, that host's traffic counts as "ours" in every import. That's harmless for the other parts here (all private addresses, none touch that host), but it's one more reason to undo it at reset.

## Load
```bash
# on SO, first: HOME_NET for id-1 (section above), then
python3 mta-import-now.py id-1
python3 mta-import-now.py id-7
python3 mta-import-now.py id-6
# on Kali
python3 cicids-ingestion.py cic-10
python3 cicids-ingestion.py cic-4
```

## What SO shows
- `cic-4` (measured 2026-12-26): **924 alerts**. `ET SCAN Potential SSH Scan OUTBOUND` 586 and `ET SCAN Potential SSH Scan` 31, only between `172.16.0.1` and `.50`. Background as in `cic-10`. Zeek: `SSH::Password_Guessing` 1. Both SSH rules stop at about 18:11 (2017 time), while the attack goes on until 19:04: the slow tail raises nothing.
- `id-7`, `id-6`: **to measure** (alert names, counts, severity, hosts).
- Total queue size: **to measure** once all four are in.

## Expected verdicts (answer-key skeleton)

| Alert group | Verdict | Evidence the student should find |
|---|---|---|
| `ET JA3 Hash ... Possible Adware`, TLS failures, TLD queries (customer A) | FP | Spread over many hosts, no follow-up activity; `cic-10` is labelled all benign |
| `GPL NETBIOS SMB IPC$ unicode share access` | Benign TP | Normal Windows domain traffic (38 an hour on the benign day) |
| `ET SCAN Potential SSH Scan` on `172.16.0.1` → `.50` | **TP, but it's a brute force, not a scan** | Zeek `conn`: thousands of connections to one port on one host (scan = many ports); `SSH::Password_Guessing` notice |
| NetSupport alerts (customer B) | TP, escalate | to measure |
| Lumma alerts (customer C) | TP, escalate | to measure |
| Log4j alerts on `198.71.247.91` (customer D) | TP for the attempt; success **to check** | Zeek `http`: the `jndi:` strings in URIs and headers; does the server ever connect out to an LDAP/RMI address afterwards? (no callback = attempted, not compromised) |
| `ET DROP`/`CINS`/Spamhaus reputation, Zmap/Mirai user agents (customer D) | Benign TP (internet background noise on a public server) | Many unrelated sources, one request each, no follow-up |

## Ground truth
`cic-4`: KU Leuven labels. MTA: the exercise's answer page on malware-traffic-analysis.net (the `page` field of `mta-selected-exercises.json`).

## v2
Fuse the parts into one customer network with consistent hosts, add generated "noisy but legitimate" traffic, and give each student a different variant.
