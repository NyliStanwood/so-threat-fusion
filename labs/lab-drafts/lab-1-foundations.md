# L1: Foundations: the console, queries and data sources

**Draft v1, 2026-12-31** · From Labs.md 1 + 2 · Level B · One session (assumed 2 h, to confirm)
**Objectives:** O1.1–O1.8, O3.20 ([Lab-objectives.md](../../docs/useful/workspace/fusin+labs%20brainstorm/Lab-objectives.md))

## Goal
Move around SO's console, see a normal hour of traffic, then run a scan yourself and follow it through every data source.

## Data menu

| Order | Send to SO | Scenario | Who / how | Choice |
|---|---|---|---|---|
| 1 | One benign office hour | [S00](../scenarios/S00-benign-baseline.md) `cic-10` | Pre-loaded by the instructor, or `cicids-ingestion.py cic-10` on Kali | Required |
| 2 | A port scan, live | [S10](../scenarios/S10-port-scan.md), smoke test 3 | **The student** runs it from Kali during the lab | Required |
| 3 | Extra: your own scan | S10 variant | The student picks the ports (keep 1433/3306 to get alerts) | Optional |

## Data sheet (given to the student)
Each row is a separate story. Two addresses from different rows never belong to the same event.

| Data | What it is | Addresses | Find it with |
|---|---|---|---|
| `cic-10` | A normal office hour (CICIDS2017 testbed, recorded in 2017, shown as today) | Office `192.168.10.0/24`; the rest is the internet | `import.id:<id>` (the instructor writes the id here when loading) |
| Smoke test 3 | Your own scan from Kali | Attacker `203.0.113.10` (documentation range, "external") → victim `192.168.100.20` (doesn't exist, so nothing answers) | `source.ip:203.0.113.10` (live traffic: it has no `import.id`) |

## Tasks

**Part A: the platform (S00 loaded)**
1. Draw SO's components and the data flow from a packet on `internal-net` to an event in the console (Zeek, Suricata, Elasticsearch, SOC). Where does `so-import-pcap` enter the flow?
2. Tour of the console: Alerts, Dashboards, Hunt, Cases, PCAP, Detections, Grid. For each, one sentence on "what would I use this for?".
3. In Hunt, list which `event.dataset` values exist for the last 24 h and how many events each has (`* | groupby event.dataset`).
4. Open one `zeek.conn`, one `zeek.dns` and one `suricata.alert` event. Find `source.ip`, `destination.ip`, `destination.port`, `network.community_id` and `@timestamp` in each.

**Part B: following one connection**
5. Pick one alert. Copy its `network.community_id` and find every record with the same value (hunt guide, section 1). Fill in the "one connection, many views" table: dataset, what it adds.
6. Open the PCAP for that connection from the alert.

**Part C: your scan (S10)**
7. Run smoke test 3 from Kali. Within a few minutes, find its alerts (`S1`, `S4` in the hunt guide).
8. In `zeek.conn`, count the ports scanned and their `connection.state`. Why does Suricata name only 5 of the 11 ports?
9. Answer: who scanned, which ports, did any host answer?

## Deliverable
The component diagram, a short "where would you look for X?" questionnaire, the one-connection table, and the queries for tasks 7–9 with their results.

## Discussion
- NSM vs SIEM vs IDS vs EDR: where does SO fit? (O1.1)
- The benign hour raised about 1,900 alerts. What does that tell you about reading alerts? (Leads into L2.)

## Answer key (skeleton)
- Task 3: the datasets present after `cic-10` (**to record**: list and counts from the dry run).
- Task 7: 5 alerts, `ET SCAN NMAP -sS window 1024` + 4 × `ET SCAN Suspicious inbound to`.
- Task 8: 11 `zeek.conn` records, all `S0`. Only the database ports have a "Suspicious inbound" rule; the `-sS window 1024` rule fires once for the scan, not per port.
- Task 9: `203.0.113.10` → `192.168.100.20`; nothing answered (the victim is fake).

## Open points
- Can an analyst account see Grid (O1.9)? Check with the student role. If not, Grid becomes an instructor demo.
- Field names in the hunt guide aren't all verified (its own warning). Check them during the dry run.
