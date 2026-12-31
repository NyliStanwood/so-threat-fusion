# Labs first: plan (fast track)

**Date:** 2026-12-31 · **Status:** draft, to confirm with the tutor in January · **Scope:** the teaching labs and their scenarios only (fase 3). The injection pipeline (fase 2) gets its own session later; [section 6](#6-handoff-to-the-pipeline-session) lists what the labs will ask of it.

## 1. The idea

Design the labs first, then the pipeline. Each lab says which scenarios a student sends to SO ("the data menu"). The pipeline is then built to load exactly those, in the way each lab needs (once, before/after, mixed, reset). This follows the decision already logged in [to-do-fase-3.md](../to-do/to-do-fase-3.md#decisions-log) on 2026-12-28.

**Fast track** means version 1 of every lab uses **only data that is already selected, scripted and (mostly) measured in SO**: the MTA PCAPs, EVTX-ATTACK-SAMPLES, the CICIDS2017 slices, AIT-LDS `ait-1`, and the Kali smoke tests. No new captures, no fusion of datasets, no per-student variation in v1. Each of those is noted as a v2 improvement where it matters.

## 2. Review of the brainstorm

Files reviewed: [TFM oficial](../docs/useful/workspace/fusin+labs%20brainstorm/TFM%20oficial), [Labs.md](../docs/useful/workspace/fusin+labs%20brainstorm/Labs.md), [Lab-objectives.md](../docs/useful/workspace/fusin+labs%20brainstorm/Lab-objectives.md), [Scenarios.md](../docs/useful/workspace/fusin+labs%20brainstorm/Scenarios.md), [scope.md](../docs/useful/workspace/fusin+labs%20brainstorm/scope.md). `pipeline.md` and `Fusion` were skimmed only (pipeline session; `Fusion` is superseded).

**What holds up**
- The objectives (O1–O3, C1–C3) are good: written as "the student will be able to", each checkable. Keep them as the reference list; the lab drafts cite them by ID.
- The 10 labs go from basic to advanced in a sensible order, and the accepted description's three practicals (alert triage, detection engineering, threat hunting) are all there (Labs 5, 9, 8).
- The two visibility classes in `Scenarios.md` (🔔 alerts vs 🔍 hunting) are exactly what our measurements show, and they're the core of the research document too.

**What needs changing for v1**

| # | Issue in the brainstorm | Evidence | Change |
|---|---|---|---|
| 1 | Many scenarios say "Source: generate" | We already have data for almost every P1 scenario (see [scenarios/README.md](scenarios/README.md)) | v1 maps each scenario to an existing dataset id; "generate" only where there's a real gap (S02, HTTPS beaconing with jitter) |
| 2 | S01 (noisy queue) and S23 (capstone) are "built by fusing" other scenarios | Fusion is pipeline work, not ready | S01 v1: several datasets imported side by side as different "customer networks" (no entity remapping needed), including MTA `id-1`, which needs `HOME_NET` set before its import. S23 v1: AIT `ait-1`, which is a complete chain on its own |
| 3 | Labs 4 and 6 lean on Strelka/YARA (O3.11) | Strelka is disabled in our lab to save RAM ([SO-useful.md](../docs/useful/SO-useful.md), "Disable Strelka") | File analysis tasks become optional, using Zeek `files` metadata only; re-enabling Strelka is an instructor choice to measure |
| 4 | Lab 7 and O2.7 assume a Windows endpoint with Elastic Agent | The student environment is SO + Kali; the Windows victim is optional (fase 0) | Endpoint work uses imported EVTX only. Teach the field gotcha: for imported EVTX, `host.*` is SO itself, the Windows host is `winlog.computer_name` |
| 5 | Labs 3, 4, 5, 9 "re-inject" freely | SO imports a file only once (MD5 = `import.id`); Sigma (ElastAlert) only fires on recent `@timestamp`s; Sigma rules must be enabled **before** the EVTX import | Every re-injection uses the "import now" scripts (new timestamps → new file). Flagged for the pipeline (`reset`, `repro`) |
| 6 | Lab 3 (deploy and configure) has students install SO and change `HOME_NET` | Students get a pre-built OVA and an analyst account; configuration goes through Salt | Lab 3 becomes optional / instructor demo ([lab-drafts/other-labs.md](lab-drafts/other-labs.md)) |
| 7 | Detection-engineering tasks need rule management | Students are analysts; rule changes need more rights (open `[ASK]` on roles in fase 3) | Lab 5 needs an engineer-level account or the instructor applies the rules. To ask the tutor |
| 8 | Ground truth is assumed complete | CICIDS labels miss some attack steps (the Dropbox and nmap.org downloads are labelled BENIGN, [CICID-lessons-learned.md](../docs/useful/CICID-lessons-learned.md)) | Answer keys use the KU Leuven labels plus our own measurements, and say where the labels are incomplete |
| 9 | The brainstorm assumes data that fits together; v1 mixes datasets recorded on unrelated networks | Their addresses don't match, so students try to link events that can't be linked. CICIDS slices share one network (`192.168.10.0/24`), so a baseline and an attack overlap on the same hosts once both are shifted to now. `evtx-5`/`evtx-6` use `10.0.2.x`, our own management range | Every lab has a **data sheet** (each dataset, its network in the story, its addresses, its `import.id`). Data a student must link comes from one run only; anything else is presented as a separate case. Controls are loaded alone (L4 runs in two phases). Always filter by `import.id`. Address rewriting is a pipeline requirement ([section 6](#6-handoff-to-the-pipeline-session)) |
| 10 | Session length and group work aren't defined anywhere | | Assumption: one lab = one 2-hour session, done individually, with homework for the deliverable. To confirm with the tutor |

## 3. Evaluation: choosing the best 5 labs

Each of the 10 labs in `Labs.md`, scored 1 (weak) to 3 (strong) on five criteria:

- **A. Accepted description:** named in it (triage, detection engineering, hunting = 3), needed before those (2), other (1)
- **B. Data ready:** the scenario is in SO and measured (3), in SO but not measured (2), still to find or capture (1)
- **C. Pipeline needs:** works with today's per-dataset scripts (3), needs reset/re-inject (2), needs fusion or per-student variation (1)
- **D. Fits the student environment:** SO + Kali, analyst role, Strelka off, no Windows host (3 = fully)
- **E. Feeds the research document:** produces measurements fase 1 needs (3 = directly)

| Lab (Labs.md) | A | B | C | D | E | Total | Verdict |
|---|---|---|---|---|---|---|---|
| 1 First contact | 2 | 3 | 3 | 3 | 1 | 12 | **Merged into L1** |
| 2 Queries & data sources | 2 | 3 | 3 | 3 | 2 | 13 | **Merged into L1** |
| 3 Deploy & configure | 1 | 3 | 2 | 1 | 2 | 9 | Optional / instructor demo |
| 4 Detections & ATT&CK | 2 | 2 | 3 | 2 | 3 | 12 | Spread over L2 (read a rule) and L5 (rulesets, Navigator) |
| 5 Alert triage | 3 | 2 | 2 | 3 | 2 | 12 | **L2** (mandatory: named) |
| 6 Initial access | 2 | 3 | 3 | 2 | 3 | 13 | **Merged into L3** |
| 7 Endpoint & lateral movement | 2 | 3 | 3 | 2 | 3 | 13 | **Merged into L3** |
| 8 Threat hunting | 3 | 3 | 2 | 3 | 3 | 14 | **L4** (mandatory: named) |
| 9 Detection engineering | 3 | 3 | 1 | 2 | 2 | 11 | **L5** (mandatory: named) |
| 10 Capstone | 2 | 2 | 1 | 3 | 3 | 11 | Sixth lab / stretch, with `ait-1` as v1 |

How the five were chosen: the three labs the accepted description names are in regardless of score. The two remaining slots go to the best-scoring pairs, merged so each fits one session: 1+2 (students can't triage before they can query) and 6+7 (investigation from network to endpoint, covers Cases and CyberChef). The capstone is the strongest candidate for a sixth lab, because `ait-1` already gives a full chain with labels.

**The five labs (v1), in teaching order:**

| # | Lab | From Labs.md | Practical type | Main scenarios (v1 data) | Draft |
|---|---|---|---|---|---|
| L1 | Foundations: the console, queries and data sources | 1 + 2 | Foundations | S00 (`cic-10`), S10 (smoke test 3 live from Kali) | [lab-1-foundations.md](lab-drafts/lab-1-foundations.md) |
| L2 | Alert triage: the L1 analyst | 5 (+ 4) | **Alert triage** | S01 v1: `cic-10` + `cic-4` + MTA `id-7` + `id-6` + `id-1` (with `HOME_NET`) | [lab-2-alert-triage.md](lab-drafts/lab-2-alert-triage.md) |
| L3 | Investigation: from the first alert to the endpoint | 6 + 7 | Investigation | S11 (`cic-5`), S12 (MTA `id-5`), S20/S22 (EVTX) | [lab-3-investigation.md](lab-drafts/lab-3-investigation.md) |
| L4 | Threat hunting: what the alerts didn't catch | 8 | **Threat hunting** | S30 (`cic-2`), S31 (`ait-1`), S00 as negative control | [lab-4-threat-hunting.md](lab-drafts/lab-4-threat-hunting.md) |
| L5 | Detection engineering: closing the loop | 9 (+ 4) | **Detection engineering** | L4's findings re-injected + S00 for false positives | [lab-5-detection-engineering.md](lab-drafts/lab-5-detection-engineering.md) |

This matches the provisional top 5 of 2026-12-28 (Foundations, Alert triage, Investigation, Threat hunting, Detection engineering), now with a scored reason behind it.

## 4. Fast-track steps (labs only)

| Step | What | Done when |
|---|---|---|
| 0 | Measure the data the five labs still lack in SO: MTA `id-1` (with `HOME_NET`), `id-5`, `id-6`, `id-7`, `id-11`, and EVTX `evtx-12`–`evtx-20`. Runbooks in the [MTA doc](../docs/data-sources/1.malware-traffic-analysis-pcaps.md#runbook-measure-the-lab-exercises-in-so-id-1-id-5-id-6-id-7-id-11) and the [EVTX doc](../docs/data-sources/2.EVTX-ATTACK-SAMPLES.md#runbook-measure-the-mta-linked-set-in-so-evtx-12evtx-20) | The cards' "to measure" lines are filled |
| 1 | Tutor review (January): the five labs, session length, student roles for L5, the sixth lab | Decisions in the fase 3 Decisions log |
| 2 | Scenario cards for the v1 data ([scenarios/](scenarios/)) | Each card lists its data ids, the measured SO results and what's still "to measure" |
| 3 | Close the "to measure" gaps, one scenario at a time, on our SO (inject with the existing per-dataset scripts, record what SO shows). Same work as fase 1, 1C | No "to measure" left in the cards used by L1–L5 |
| 4 | Write the student sheet and the answer key per lab, from the drafts | Answer key has the exact queries, expected counts and screenshots |
| 5 | Dry run of each lab on a clean SO (clean snapshot → inject as the sheet says → do every task) | Timing noted; problems fixed in the sheet |
| 6 | Collect each lab's data menu into the pipeline requirements ([section 6](#6-handoff-to-the-pipeline-session)) | List agreed before the pipeline session |

**Order of work:** L4 first (its data is the best measured: `cic-2`, `ait-1`, `cic-10`), then L1 (trivial data), L2, L3, and L5 last (it reuses L4's findings).

## 5. Folder layout

```
labs/
  README.md             index: the five labs, the scenario catalogue, status
  labs-plan.md          this plan
  lab-drafts/           one draft per lab (+ other-labs.md: the backlog)
  scenarios/            catalogue (README.md) + one card per scenario used by L1 to L5
```

Scenario ids keep the numbers of `Scenarios.md` (S00, S01, S10…), so the brainstorm and the catalogue stay comparable. Each card adds the v1 data and what SO shows.

## 6. Handoff to the pipeline session

Requirements only, gathered from the lab drafts; the design is for the next session.

| Need | Labs | v1 workaround today |
|---|---|---|
| Load a lab's data menu with one command (several datasets, the right order: Sigma rules before EVTX) | all | Run the per-dataset scripts one by one, as each lab's Setup says |
| **Per-scenario SO configuration:** a scenario can declare settings SO needs before its data goes in, applied before the injection and undone at reset. First case: MTA `id-1` needs `198.71.247.91` in `HOME_NET` (the exercise's `home_net` field), or its Log4j alerts never fire. Through SOC Configuration / Salt only, then apply and check | L2 (S01) | By hand: step 1b of [1.malware-traffic-analysis-pcaps.md](../docs/data-sources/1.malware-traffic-analysis-pcaps.md#step-1b--add-a-public-victim-to-sos-home_net-only-exercises-with-home_net), before the import; undo after the session |
| Import "now", repeatably (SO imports a file only once) | L2, L5 | The import-now scripts shift the time; check that each run gives a new file (new MD5) |
| Reset: remove one scenario's data, and the students' Cases/acks | L2, L5 | Revert to the clean snapshot |
| Several datasets side by side without address clashes | L2 | Datasets use different ranges already (CICIDS `192.168.10.x`, MTA per exercise); the story is a multi-customer SOC |
| Verify: expected alerts and hunt clues after import (the answer key) | all | Manual checks with the queries in each answer key |
| Pre-built slices in the student OVA (CICIDS day PCAPs are 8–13 GB, AIT 7 GB) | L1–L5 | Instructor builds the slices once; ship slices, not day files |
| **Address rewriting (entity remapping)** so the datasets of one lab form one network: L3 parts A and B as one story (and `evtx-1` back on the attacked server); `evtx-5`/`evtx-6` moved out of the lab's management range `10.0.2.0/24`; S01 as one customer network (v2); S23 | L3, L2 v2, capstone | Data sheet per lab, separate cases, filter by `import.id` |
| **A time anchor per dataset:** import-now ends every dataset "now", so datasets from the same network overlap on the same hosts (`cic-10` with `cic-2`/`cic-4`/`cic-5`). The pipeline should be able to place each one in its own time window | L4, L5 | Load the control alone, reset, then load the attack (L4 phases); count per `import.id` (L5) |
| Per-student variation | capstone, optionally L2–L4 | Not in v1 |
