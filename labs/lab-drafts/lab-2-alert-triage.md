# L2: Alert triage: the L1 analyst

**Draft v1, 2026-12-31** · From Labs.md 5 (+ "read a rule" from Lab 4) · Level B/I · One session + homework
**Objectives:** O3.2, O3.4, O3.5, O3.6, O3.17, O2.6 (proposal only), C2, C3 · **Practical type named in the TFM:** alert triage

## Goal
Work a real-sized alert queue the way an L1 analyst does: group it, decide a verdict for each group with evidence, escalate the real threats to Cases, and propose tuning for the noise.

## Data menu
Story: a managed SOC with three customers ([S01](../scenarios/S01-alert-queue.md)).

| Order | Send to SO | Data | Choice |
|---|---|---|---|
| 1 | Customer A, background | `cic-10` | Required |
| 2 | Customer A, overnight brute force | `cic-4` | Required |
| 3 | Customer B infection | MTA `id-7` (NetSupport RAT) | Required: pick **B or C** if time is short |
| 4 | Customer C infection | MTA `id-6` (Lumma Stealer) | as above |
| 5 | Customer D, public web server | MTA `id-1` (Log4Shell probes) | Required. **Selecting it adds a config step:** `HOME_NET` += `198.71.247.91`, before the import (see [S01](../scenarios/S01-alert-queue.md#required-so-configuration-home_net-for-id-1)) |

All are imported "now", so they share one time range in Alerts. The instructor loads them before the session (students have the analyst role). `HOME_NET` is set first: by hand in v1 (step 1b of the MTA doc), by the pipeline once it exists, which also removes it at reset.

## Data sheet (given to the student)
One row per customer. Customers don't share networks: an alert belongs to the customer whose range it involves.

| Customer | Data | Addresses | Find it with |
|---|---|---|---|
| A, office | `cic-10` (one normal hour) + `cic-4` (an overnight SSH brute force) | Office `192.168.10.0/24`; their server `192.168.10.50`; traffic from outside reaches it as `172.16.0.1` (the customer's firewall NAT) | `import.id:<id>` ×2 (the instructor writes the ids here) |
| B | `id-7` | One Windows client `10.2.28.88` | `import.id:<id>` |
| C | `id-6` | One Windows client `10.1.21.58` | `import.id:<id>` |
| D, public web server | `id-1` | Server `198.71.247.91` (public); the sources are internet hosts | `import.id:<id>` |

Customer A's two datasets are the same network on two different days, both shown as today, so the same hosts appear in both. Read them as one customer's day.

## Tasks
1. **Size up the queue.** In Alerts, group by rule name. How many alerts, how many rules? Which three rules make up most of the volume? (`S1`, `S3` in the hunt guide.)
2. **Severity first.** List the high-severity groups (`S2`). Which customer does each belong to (by address range)?
3. **Verdict per group.** For at least 8 groups, fill in the triage sheet: rule, sid, count, hosts, verdict (TP / FP / benign TP), evidence, action (ack / escalate / tune).
   - Evidence must come from at least one source besides the alert itself: Zeek (`conn`, `dns`, `http`, `ssl`) or the PCAP (C2: no "the alert says so").
4. **Read the rule.** For one FP group and one TP group, open the rule in Detections and explain why it fired on this traffic (header, `msg`, `content`, `flow`, `classtype`). (O3.2)
5. **The trap.** `ET SCAN Potential SSH Scan` fires for customer A. Is it a scan? Use `zeek.conn` (how many ports vs. how many connections to one port) and the Zeek notices to decide. (`cic-4`)
6. **Escalate.** Open one case per real threat. Add the alerts, observables (IPs, domains, hashes), a comment with your evidence, and a status.
7. **Tuning proposal.** For the noisiest FP rule, propose a suppression or threshold, and say what it would cost in visibility (O2.6). In v1 this is written only. Applying it is L5.

## Deliverable
The triage sheet (template to write), the cases, and a one-page tuning proposal.

## Discussion
- `ET JA3 Hash ... Possible Adware` fires 1,444 times an hour on a benign network. Disable it, suppress it per host, or keep it? Who decides? (C3)
- Customer D's Log4j alerts only exist because `HOME_NET` includes the server. What would a SOC miss if a customer's public range were left out of `HOME_NET`? (O2.4, C1)
- The SSH brute force kept going for an hour after the SSH rules stopped firing. What does that say about threshold rules? (C1)

## Answer key (skeleton)
- Task 1: `cic-10` alone gives 1,904 alerts (top: JA3 Adware 1,444, TLS Handshake Failure 263). `cic-4` adds 924. MTA counts and the total are **to record** in the dry run.
- Task 5: TP, but a **brute force** (T1110.001), not a scan: `172.16.0.1` → `192.168.10.50:22`, about 2 h, thousands of connections to one port; Zeek `SSH::Password_Guessing` ×1. The rules stop at about 18:11 (2017 time), and the attack ends at 19:04.
- Tasks 3 and 6 for `id-7`/`id-6`: **to write** from the SO measurement and the MTA answer pages.

## Open points
- Triage sheet template (columns as in task 3).
- Do analysts see the rule text in Detections? Check with the student role.
- v2: one fused customer network instead of four datasets side by side (pipeline).
