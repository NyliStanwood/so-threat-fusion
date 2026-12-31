# L5: Detection engineering: closing the loop

**Draft v1, 2026-12-31** · From Labs.md 9 (+ rulesets and the ATT&CK Navigator from Lab 4) · Level A · One session + homework
**Objectives:** O2.5, O2.6, O2.11, O3.3, O3.16, C1 · **Practical type named in the TFM:** detection engineering
**Needs:** L4 done (its findings are the input). An account that can manage detections (to agree with the tutor; open `[ASK]` in fase 3).

## Goal
Turn something SO missed into a detection, prove that it fires on the attack and stays quiet on benign traffic, and tune it.

## Data menu
The student picks **two** of the three gaps (at least one network and one host gap). Each one is tested on the attack and on the benign baseline.

| Gap (what SO missed) | Rule type | Attack data (should fire) | Benign data (shouldn't fire) |
|---|---|---|---|
| G-1 Ares C2 polling ([S30](../scenarios/S30-c2-beaconing.md)) | Suricata | `cic-2` | `cic-10` |
| G-2 Silent web login brute force ([S11](../scenarios/S11-web-attack.md)) | Suricata (threshold) | `cic-5` | `cic-10` |
| G-3 "Security log cleared" never alerts on imported events (`evtx-10`) | Sigma | `evtx-10` (+ `evtx-11`, the System log) | the other EVTX samples |
| G-4 (stretch) DNS exfiltration ([S31](../scenarios/S31-dns-exfiltration.md)) | Suricata or Sigma on `zeek.dns` | `ait-1` | `cic-10` |

## Data sheet (given to the student)
The attack data and the benign data of G-1 and G-2 are the **same CICIDS office network** (`192.168.10.0/24`) on different days, all shifted to now. A rule's result is therefore counted **per import**, never by address or time alone:

| Data | Role | Addresses | Count your rule's alerts with |
|---|---|---|---|
| `cic-2` | G-1 attack | `192.168.10.0/24`, the C2 outside | `import.id:<id> AND event.dataset:suricata.alert AND rule.name:"<your rule's msg>"` |
| `cic-5` | G-2 attack | web server `192.168.10.50`, attacker seen as `172.16.0.1` | same |
| `cic-10` | G-1/G-2 benign | `192.168.10.0/24` | same |
| `evtx-10`, `evtx-11` | G-3 attack | the Windows host in `winlog.computer_name` | `logs-detections.alerts-so`: `event_data.import.id:<id>` |
| `ait-1` | G-4 attack (stretch) | the testbed's ranges `10.143.0.0/17`, `172.19.0.0/16`, `10.9.0.0/24` | `import.id:<id>` |

For a cleaner test, load the attack and the benign data one after the other, and reset in between.

**Re-injection matters here.** SO imports a file only once (its MD5), and Sigma only fires on recent events. Every test uses the "import now" scripts, which write a freshly shifted copy: `cicids-ingestion.py <id>`, `evtx-ingestion.py <id>`. A Sigma rule must be enabled before its EVTX test import.

## Tasks
1. **Pick the gap** and say why SO missed it: no rule, a rule that can't match, or a threshold the attack stays under.
   - G-3: the stock Sigma rule checks `winlog.provider_name`, but SO's EVTX converter writes `winlog.provider.name`, so it never matches imported events. (Recorded in `evtx-selected-samples.json`.)
2. **Write the rule.** G-1: `content` on the URI (`/api/pop?botid=`). G-2: `threshold`/`detection_filter` on `POST`s to the login URI from one source. G-3: a Sigma rule on event 1102 with the field names SO actually uses.
3. **Test on the attack.** Re-inject the attack data. Record the alerts: count, first and last time, hosts.
4. **Test on benign data.** Re-inject `cic-10` (or the other EVTX samples). Record any false positives.
5. **Tune** until it's precise enough: tighter `content`, `flow`, thresholds, fields. Record each version and its results.
6. **Map to ATT&CK.** Build a Navigator layer: what SO covered natively for the L4 scenarios, and what your rules add. (O3.3)
7. **Ruleset management.** Disable one noisy stock rule found in L2 (or suppress it for one host), re-inject `cic-10`, and measure the drop. (O2.5, O2.6)

## Deliverable
The rules (each version), a test table (data × version → fires / doesn't fire, counts), the tuning reasons, and the Navigator layer.

## Discussion
- A rule that fires on the attack and never on benign traffic: is it good enough? What about the next botnet? (Content match on one tool vs. behaviour.)
- G-3 shows a rule that is "enabled" but can never match. How would you find such rules systematically? (Link: the research document, fase 1, 1C.)

## Answer key (skeleton)
- G-1: one Suricata rule on `http.uri` `/api/pop?botid=`: should give about 666 alerts on `cic-2` (one per poll) and 0 on `cic-10`. **To verify** in the dry run.
- G-2: the threshold that catches 1,802 `POST`s in 41 min (about 44 a minute) without firing on `cic-10`. **To find** in the dry run.
- G-3: the corrected Sigma rule fires on `evtx-10` (and its System-log twin on `evtx-11`). **To verify.**
- Task 7: `cic-10` without JA3 Adware ≈ 1,904 − 1,444 = 460 alerts. **To verify.**

## Open points
- Who applies the rules: the student (engineer role) or the instructor? This decides whether L5 fits the student environment.
- Custom Suricata rules on imported PCAPs: check that `so-import-pcap` runs with the current custom rules (expected, to verify).
- v2 for the pipeline: a "test this rule" command that resets, re-injects attack + benign data and reports fires / doesn't fire.
