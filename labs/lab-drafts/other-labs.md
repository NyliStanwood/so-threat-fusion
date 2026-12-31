# Labs not in the first five (backlog)

From [Labs.md](../../docs/useful/workspace/fusin+labs%20brainstorm/Labs.md). The reasons are in [labs-plan.md](../labs-plan.md#3-evaluation-choosing-the-best-5-labs). Where their content went:

| Labs.md | Status | Where its content went / what it would need |
|---|---|---|
| 1 First contact | Merged into **L1** | |
| 2 Queries & data sources | Merged into **L1** | |
| 3 Deploy & configure | Optional / instructor demo | Students get a pre-built OVA and an analyst account. Kept as a demo: users and roles, `HOME_NET` before/after on the same import (MTA `id-1` shows the effect: 3 `ET SCAN` rules without it, the Log4j rules with it), retention |
| 4 Detections & ATT&CK | Spread | "Read a rule and explain why it fired" → L2 task 4; ruleset management and the Navigator layer → L5 tasks 6–7. The S02 detection showcase (one hit per detection type) isn't built; YARA needs Strelka |
| 5 Alert triage | **L2** | |
| 6 Initial access | Merged into **L3** part A | |
| 7 Endpoint & lateral movement | Merged into **L3** part B | |
| 8 Threat hunting | **L4** | |
| 9 Detection engineering | **L5** | |
| 10 Capstone | **Sixth lab, stretch** | See below |

## Capstone (sixth lab) v1 sketch
- **Data:** AIT `ait-1` as a whole, which is a complete intrusion with labels: VPN login as `jhall` → scans → wpDiscuz webshell → password cracking → reverse shell → `su jhall` → `sudo`, plus the separate DNS exfiltration. Network and host logs come from the same run, so no fusion is needed.
- **Tasks:** start from the single `ET SCAN` alert, rebuild the full timeline (patient zero, attacker infrastructure, compromised hosts), manage it in Cases, map it to ATT&CK, and write the incident report (O3.12, O3.18, O3.19, O3.27).
- **Clash with L4:** L4 hunts in the same testbed. Either the capstone uses another AIT-LDS testbed (another `ait-N`), or L4 uses only H-A and the negative control. To decide.
- **Grading:** AIT labels matched in SO (`ait-labels.py`).
- **v2 (pipeline):** the fused S23 with per-student variation (different IPs, hosts, users, time anchor).
