# Security Onion 2.4: ways to get data in

Every way to put new data into Security Onion (SO) 2.4, what each one accepts, where the data lands, and whether it's been tested in this lab. Use it to pick an ingestion path for a dataset or scenario (see [0.data-injection.md](../data-sources/0.data-injection.md)).

**Status column:**
- ✅ **tested**: done in this lab, with the commands in the linked doc.
- 📖 **documented**: part of SO 2.4's design, not yet tried here. Check it on the lab SO before relying on it, and record the result here.

SO is configured by Salt. Every path below is turned on through the SOC UI (Administration → Configuration), SO's own commands or Elastic Fleet in Kibana, never by editing Logstash, Elasticsearch or firewall files by hand.

---

## Overview

| # | Method | Input | Runs on | Timestamps in SO | Live / replay | Status |
|---|---|---|---|---|---|---|
| 1 | Network sensor (monitoring NIC) | Traffic on the wire | Sensor (`enp0s8` on the standalone) | Time seen on the wire | Live | ✅ |
| 2 | `tcpreplay` into the monitoring network | PCAP file | Any host on `internal-net` (Kali) | **Now** (replay time) | Replay through the live sensor | ✅ |
| 3 | `so-test` | SO's sample PCAPs | SO | Now | Replay | ✅ |
| 4 | `so-import-pcap` | PCAP file | SO (Import, Eval, Standalone nodes) | **Original** capture time | Offline import | 📖 (scripted for day 1, not run yet) |
| 5 | `so-import-evtx` | Windows `.evtx` files | SO | Original event time | Offline import | 📖 (day 2) |
| 6 | Elastic Agent on endpoints (Fleet) | Host logs: Windows events, Sysmon, Linux logs, osquery | Windows / Linux / macOS hosts | Event time | Live | 📖 (0C/0F victim VMs) |
| 7 | Syslog | Syslog from firewalls, routers, Linux hosts, apps | Any device → SO manager | Event time (as parsed) | Live | 📖 |
| 8 | Fleet integrations on SO's own agent | Logs pulled or received by an integration (files, cloud APIs, custom inputs) | SO manager / grid nodes | Event time | Live | 📖 |
| 9 | Additional SO nodes (sensors, receivers) | Traffic or logs from another network segment | Extra SO VMs in the grid | As 1 / 6 / 7 | Live | 📖 (out of scope for the lab) |
| 10 | Elasticsearch REST API | JSON documents | Any client with credentials and firewall access | Whatever the document says | Direct write | 📖 (thesis: `fusion-clusters-*`) |
| 11 | Kibana file upload | CSV, NDJSON, log files | Browser | Parsed from the file | One-off | 📖 |
| 12 | Enrichment and detection content | Zeek intel, Suricata/Sigma/YARA rules | SOC Detections, Salt | n/a (changes how data is tagged, adds no events) | — | ✅ (rules enabled in Detections) |

---

## 1. Network sensor (live traffic)

The core of SO. The monitoring NIC (`enp0s8`, NIC2 on `internal-net`) runs in promiscuous mode and feeds:

| Tool | Produces | Datasets |
|---|---|---|
| Zeek | Protocol logs | `zeek.conn`, `zeek.dns`, `zeek.http`, `zeek.ssl`, `zeek.file`, `zeek.smb_*`, `zeek.kerberos`, `zeek.dhcp`, `zeek.notice`, … |
| Suricata | Alerts (and protocol metadata) | `suricata.alert`, … |
| Stenographer | Full packet capture, retrieved from SOC's PCAP view | (not indexed in Elasticsearch) |
| Strelka | Analysis of files Zeek extracts from the traffic | `strelka.*` |

Anything that reaches the monitoring network is ingested: real hosts, victim VMs, or replayed traffic (method 2).

- **Tested:** `so-test` and the 5 Kali smoke tests ([0.2.Kali-smoke-tests.md](../data-sources/0.2.Kali-smoke-tests.md)): Suricata alerts plus `zeek.conn`, `zeek.dns`, `zeek.http`, `zeek.file`.

## 2. `tcpreplay` from an attack VM

Kali's `eth1` is on `internal-net`, so a PCAP replayed there is seen by the sensor as live traffic: same pipeline as method 1, timestamps are the replay time.

```bash
sudo tcpreplay -i eth1 --mbps=10 capture.pcap
```

- **Good for:** exercising the live sensor, showing alerts "happening now" to students, repeating a scenario at will.
- **Limits:** large PCAPs at high rate make Suricata drop packets (throttle with `--mbps`). The original timeline is lost: events are stamped at replay time.
- **Tested:** smoke test 5 (crafted HTTP session). Day 1 script: `mta-ingestion.py <id> replay` ([1.malware-traffic-analysis-pcaps.md](../data-sources/1.malware-traffic-analysis-pcaps.md)).

## 3. `so-test`

`sudo so-test` replays SO's bundled sample PCAPs on the monitoring NIC. A health check that needs nothing else in the lab.

- **Tested:** 2026-12-11 (fase 0, Step 1): Trojan, C2, policy and recon alerts, plus the Zeek logs for the same flows.

## 4. `so-import-pcap`

Runs Zeek and Suricata **on the file** instead of the wire, and indexes the result with the **original packet timestamps**. Nothing goes on the network.

```bash
sudo so-import-pcap /path/to/capture.pcap
```

- **Good for:** historical datasets (MTA, CICIDS2017, UNSW-NB15) where the real timeline matters, and for the thesis evaluation (ground truth keeps its dates).
- **Watch out:** in Hunt, set the time range to the capture dates, not "last 24 hours". Imported events are tagged with an import id, so one import can be filtered on its own.
- **Status:** not run yet. Scripted for day 1 (`mta-ingestion.py <id>` on SO).

## 5. `so-import-evtx`

The host-side equivalent of method 4: imports Windows event log files (`.evtx`) with their original timestamps, parsed like Elastic Agent's Windows data.

```bash
sudo so-import-evtx /path/to/file.evtx
```

- **Good for:** EVTX-ATTACK-SAMPLES (day 2) and EVTX exported from our own Atomic Red Team runs.
- **Status:** not run yet ([2.EVTX-ATTACK-SAMPLES.md](../data-sources/2.EVTX-ATTACK-SAMPLES.md)).

## 6. Elastic Agent on endpoints (Fleet)

SO runs an Elastic Fleet server. Endpoints install Elastic Agent (installers in SOC → **Downloads**), enrol in Fleet, and ship host data according to their agent policy:

| Source | What it adds |
|---|---|
| Windows event logs (Security, System, PowerShell) | Logons, process creation, service changes |
| Sysmon (if installed on the host) | Process, network, file, registry events: `logs-sysmon-so` appears only with this |
| Linux system logs (auth, syslog, auditd via integrations) | Logons, sudo, process events |
| osquery (Fleet osquery integration) | Host state on demand, queried from SOC/Kibana |

- **Needs:** the endpoint's IP allowed in SO's firewall for Elastic Agent (SOC → Administration → Configuration → firewall → hostgroups → `elastic_agent_endpoint`), and network reachability to SO's **management** IP (TCP 8220 for Fleet, TCP 5055 for the data, which goes to Logstash).
- **Facts from the SO 2.4 docs** (read 2026-12-29, [Elastic Agent](https://docs.securityonion.net/en/2.4/elastic-agent.html), [Elastic Fleet](https://docs.securityonion.net/en/2.4/elastic-fleet.html)):
  - SO receives agent data only on nodes that run **Logstash**: Standalone or distributed. Import and Eval nodes don't.
  - Linux install: `chmod +x ./so-elastic-agent_linux_amd64 && sudo ./so-elastic-agent_linux_amd64`. Options: `-token=` (enrol in another policy), `-fleet=`, `-delay-enroll=`, `-timeout=`. The docs advise against Fleet's "Add Agent" button.
  - An agent from Downloads joins **`endpoints-initial`** (Elastic Defend, Osquery Manager, System, Windows). Its System integration reads the host's `/var/log/auth.log*`, `/var/log/syslog*`, `/var/log/messages*`.
  - Don't change SO's own policies, their settings or their enrolment tokens.
- **Replaying old log files** (day 5.1, AIT): use a **dedicated policy** with the file integrations pointed at the dataset, and enrol the reading host in it with `-token`. Then the host's own logs aren't shipped and SO's policies stay untouched. Details in [5.1.AIT-log-dataset.md, section "Host logs"](../data-sources/5.1.AIT-log-dataset.md#host-logs).
- **Lab design point:** the victims' agents must reach SO's management IP on `so-net`, which has internet. That conflicts with the "no route out" rule for detonation (open item in fase 0, section 0D).
- **Status:** not done; planned with the Windows and Linux victim VMs (fase 0, 0C/0F).

## 7. Syslog

SO can receive syslog from network devices and servers (firewalls such as pfSense, routers, Linux hosts, applications). The sending IP must be allowed in the firewall's syslog hostgroup.

- **Good for:** the "Infrastructure" row of the 0F source table: firewall logs give an extra view of the same flows Zeek sees.
- **From the SO 2.4 docs** (2026-12-29, [Syslog](https://docs.securityonion.net/en/2.4/syslog.html), [Elastic Fleet](https://docs.securityonion.net/en/2.4/elastic-fleet.html)): open it with the `syslog` hostgroup. The grid nodes' policy (`so-grid-nodes_general` in Fleet, "SO-Grid-Nodes" in the docs) already has the `syslog-tcp-514` and `syslog-udp-514` Custom Logs inputs. If the device has its own Elastic integration, the docs recommend that instead, because it parses the data. Custom parsing goes in Elasticsearch ingest pipelines.
- **Not for log files with ground truth:** each line loses its file name and line number. It's unknown whether the event time is parsed or taken as the time of arrival.
- **Status:** not tried. Still to check on the lab SO: the `event.module`/`event.dataset` it sets, and the timestamp.

## 8. Fleet integrations on SO's own agent

The SO nodes run Elastic Agent themselves, so Elastic integrations can be added to the grid's policy in Fleet (Kibana → Fleet): custom log files, HTTP/TCP/UDP inputs, cloud services (AWS, Microsoft 365, …). The data goes through the same pipeline as the rest.

- **Good for:** sources with no agent of their own (an application log on a shared folder, a cloud audit log).
- **Watch out:** SO manages some Fleet policies itself. Add integrations the way the SO docs describe, so a Salt run doesn't undo them.
- **From the SO 2.4 docs** (2026-12-29, [Third Party Integrations](https://docs.securityonion.net/en/2.4/third-party-integrations.html)):
  - Steps: Fleet → Agent policies → choose a policy → Add Integration.
  - Which policy: integrations that **pull** data go on the Fleet Server policy. Integrations that **listen** (syslog, netflow) go there too, or on the Grid Nodes policy with firewall rules that don't open the port on every node. A listening integration usually defaults to `localhost`, so set it to `0.0.0.0`.
  - Which integrations are supported, by release: `system`, `log` (Custom Logs) 2.4.10; `apache`, `auditd` 2.4.20; `journald` 2.4.60; also `tcp`, `udp`, `netflow`, `pfsense`. They're Elastic's, and SO supports them as "best effort". Not updated automatically (`elasticfleet` → `config` → `auto_upgrade_integrations`).
  - Their index templates are managed only after the integration is added to `manager.managed_integrations` (advanced settings).
- **Retention and old event times** ([Elasticsearch](https://docs.securityonion.net/en/2.4/elasticsearch.html)): ILM's `min_age` counts from the index's rollover date. Size-based deletion (`retention_pct`, 50 % of `/nsm/elasticsearch` by default) removes the oldest indices first. Neither uses the event's `@timestamp`, so old-dated events shouldn't be deleted on arrival (to confirm).
- **Status:** not tried.

## 9. Additional SO nodes

A distributed SO grid adds **sensor** nodes (another network segment's traffic), **search/heavy** nodes (capacity) and **receiver** nodes (extra intake for agent and syslog data). Each ships to the same manager, so the data appears in the same SOC.

- **Lab:** out of scope. Each student runs one Standalone node (fase 0 decision, 2026-12-06).

## 10. Elasticsearch REST API

Documents can be written straight into Elasticsearch (port 9200) with the REST API (`_bulk`, `_doc`), from a client whose IP is allowed in SO's firewall, with an Elasticsearch user.

- **Good for:** writing **results**, not raw telemetry. The fusion engine writes its clusters to `fusion-clusters-*` this way (Planning, Phase 2), and reads `logs-zeek-*`, `logs-suricata-*` and Sysmon the same way.
- **Watch out:** documents written directly skip SO's ingest pipelines, so they aren't parsed, enriched or shown in SOC's default views unless they already follow ECS and land in an index pattern SOC searches. Synthetic events are better generated as PCAP/EVTX and imported (methods 4–5).
- **Status:** firewall access and a test client are fase 0, 0B tasks (not done).

## 11. Kibana file upload

Kibana's file upload (Machine Learning → Data Visualizer → upload a file) creates an index from a CSV, NDJSON or log file.

- **Good for:** quick looks at small tabular datasets, e.g. CICIDS2017 / UNSW-NB15 **flow CSVs**, next to the PCAPs.
- **Limits:** the new index isn't part of SO's data views or SOC's Hunt/Alerts. Check that the feature is available in SO's Kibana.
- **Status:** not tried.

## 12. Enrichment and detection content

Not new events, but data that changes how events are tagged and which ones alert:

| Content | How it gets in | Effect |
|---|---|---|
| Suricata rules (ET Open, custom) | SOC → **Detections** (enable/disable, add custom rules) | Which traffic raises alerts |
| Sigma rules | SOC → Detections | Alerts on host/log data (Elastic Agent, EVTX) |
| YARA rules | SOC → Detections (Strelka) | Matches on extracted files |
| Zeek intel (IoC lists: IPs, domains, hashes) | Zeek intel file, managed by Salt | `zeek.intel` hits when traffic matches an IoC |

- **Tested:** enabling Suricata rules in Detections (rule 2009582 for smoke test 3).

---

## Which one to use

| Data | Method |
|---|---|
| Live attack from Kali or a victim VM | 1 (sensor) + 6 (agent on the victim) |
| PCAP, timeline matters (datasets, thesis evaluation) | 4 `so-import-pcap` |
| PCAP, show it live or exercise the sensor | 2 `tcpreplay` |
| Windows `.evtx` files | 5 `so-import-evtx` |
| Firewall / router / server logs | 7 syslog |
| Fusion engine output | 10 Elasticsearch API |
| A quick look at a CSV dataset | 11 Kibana upload (outside SOC) |

To check any of them after ingestion, see the Hunt queries in [zeek-suricata-hunt-guide.md](../useful/zeek-suricata-hunt-guide.md), and the counts per dataset with `| groupby event.dataset`.
