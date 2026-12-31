# L4: Threat hunting: what the alerts didn't catch

**Draft v1, 2026-12-31** · From Labs.md 8 · Level I/A · One session + homework
**Objectives:** O3.13, O3.14, O3.15, O3.25, O3.26, C1, C2 · **Practical type named in the TFM:** threat hunting

## Goal
Start from a hypothesis, not from an alert. Turn it into queries, find attacks that raised no alert (or only side alerts), and write a hunting report, which may come back negative.

## Data menu
The student picks **two hypotheses**. Each one says what data goes to SO. The negative control is required, so that "nothing found" is a possible answer.

| Hypothesis (ATT&CK) | Send to SO | Scenario | What the student should find |
|---|---|---|---|
| H-A "Some hosts are beaconing to a C2" (T1071.001) | `cic-2` | [S30](../scenarios/S30-c2-beaconing.md) | 5 hosts polling a raw IP on port 8080, no C2 alert |
| H-B "Data is leaving in DNS" (T1048.003 / T1071.004) | `ait-1` | [S31](../scenarios/S31-dns-exfiltration.md) | DNSteal queries to one domain |
| H-C "A server was compromised and calls out" (T1505.003 → T1059.004) | `ait-1` | [S31](../scenarios/S31-dns-exfiltration.md) | `rockyou.txt` download, reverse shell, `su`/`sudo` |
| Negative control (phase 1, loaded alone): run your hypotheses on a clean network | `cic-10` | [S00](../scenarios/S00-benign-baseline.md) | Nothing: the hypothesis is refuted, with evidence |

**Two phases, because the control and the botnet share a network.** `cic-10` (benign) and `cic-2` (botnet) are the same CICIDS office on two different days, and both are shifted to "now". Loaded together, the bots would show up inside the "clean" network, and the negative control would stop working. So:

| Phase | What's in SO | What the student does |
|---|---|---|
| 1. Negative control | `cic-10` only | Write both hypotheses and their queries, run them on the clean network, conclude "refuted" (or explain what looked like a hit) |
| *Reset* | The instructor deletes the `cic-10` import (`_delete_by_query` on its `import.id`) or reverts the `data-loaded` snapshot | |
| 2. The hunt | `cic-2` and/or `ait-1`, as the hypotheses need | Run the same queries again: what changed? |

Running the control first also gives students a "normal" picture before they hunt. `ait-1` is heavy (only one testbed in SO at a time, 7 GB download), so the instructor loads it once for phase 2. `cic-2` and `cic-10` can be loaded by the student from Kali.

## Data sheet (given to the student)
| Phase | Data | Network in the story | Addresses | Find it with |
|---|---|---|---|---|
| 1 | `cic-10` | Office A, a normal hour | `192.168.10.0/24` | `import.id:<id>` |
| 2 | `cic-2` | Office A, another day | `192.168.10.0/24`; the outside address it talks to is for you to find | `import.id:<id>` |
| 2 | `ait-1` | Company B (its own network, unrelated to office A) | The testbed's own ranges (its `HOME_NET`): `10.143.0.0/17`, `172.19.0.0/16`, `10.9.0.0/24` | `import.id:<id>` (PCAP); host logs in `logs-*-ait` |

The sheet gives the networks, not the answers: which hosts, which external addresses and which domains are involved is what the hunt finds.

## Tasks
**Phase 1 (only `cic-10` loaded): tasks 1, 2 and 6.** **Phase 2: tasks 2 to 5 and 7.**

1. **Write the hypothesis** in the form "if X is happening, I should see Y in data source Z". Name the ATT&CK technique.
2. **Turn it into queries** (start from the hunt guide: `Z1`–`Z5`, `D1`–`D4`, `H1`–`H4`, `T1`–`T3`). Write down every query, including those that found nothing.
3. **Stack and look for outliers.** Group by the field your hypothesis is about and sort ascending: rare values first. (O3.15)
4. **Check the alerts.** Did any alert touch what you found? (H-A: only `ET INFO` side alerts. H-B: none. H-C: only the earlier scans.)
5. **Scope it.** Which hosts, when it started and ended, how much data, the external infrastructure.
6. **(Phase 1) Run the hypothesis on the negative control** (`cic-10`, alone in SO). Record what each query returns. What would a false positive look like here?
7. **Conclude:** confirmed / refuted / inconclusive, with the evidence. Compare the phase 2 results with phase 1: the difference is the finding.

## Deliverable
A hunting report per hypothesis: hypothesis → queries (all of them) → findings → conclusion → "what detection would have caught this?" (input to L5).

## Discussion
- H-B and H-C come from the same testbed. Is the DNS exfiltration part of the same intrusion? (In the data they're separate attacks that share an address within minutes.)
- What could SO not see here? Encrypted sessions, missing endpoint data, the 37 minutes of password cracking with no network trace. (C1)

## Answer key (skeleton)
- H-A: `GET /api/pop?botid=mitacs-pc<N>&sysinfo=<OS>` to `205.174.165.73:8080`, 666 polls in about 1 h, from `.15 .9 .14 .5 .8`. 271 alerts in the slice, none for the C2. Side alerts: Python-urllib user agent, Dropbox (bot download), PE download.
- H-B: 444 queries in the 2 h window, `<data>.<file>.email-19.kennedy-mendoza.info`, one internal client, steady rate; no alert.
- H-C: `GET /rockyou.txt` from `192.168.230.122:80` (Wget, 19 MB); reverse shell to `192.168.230.122:47124` (plain text, `su jhall` with the password); auth: `su` by `www-data`, then `sudo /bin/cat /etc/shadow`.
- Negative control: **to record** in the dry run, i.e. what each hypothesis's queries return on `cic-10`.
- AIT label matching: `ait-labels.py ait-1` gives the labelled lines in SO.

## Open points
- Beaconing *periodicity* isn't measured yet (only counts). Measure the interval distribution for the answer key.
- Exact field names for the DNS and `conn` queries: check them in the dry run.
