# Teaching lab: Security Onion practicals

Deliverable 1b of the TFM (fase 3): the scenario catalogue and the guided practicals. **Status: drafts (v1, fast track), 2026-12-31, not yet reviewed by the tutor.**

- **Plan, review of the brainstorm and the choice of the five labs:** [labs-plan.md](labs-plan.md)
- **Scenario catalogue:** [scenarios/README.md](scenarios/README.md)
- **All data available for ingestion** (every item of the selection JSONs, with ATT&CK ids): [scenarios/all_scenarios.md](scenarios/all_scenarios.md)
- **Labs not in the first five, and the capstone sketch:** [lab-drafts/other-labs.md](lab-drafts/other-labs.md)

## The five labs

| # | Lab | Practical type | Student sends to SO (data menu) | Draft |
|---|---|---|---|---|
| L1 | Foundations: the console, queries and data sources | Foundations | S00 + a live scan from Kali (S10) | [lab-1](lab-drafts/lab-1-foundations.md) |
| L2 | Alert triage: the L1 analyst | Alert triage | S01: `cic-10`, `cic-4`, MTA `id-7`/`id-6`/`id-1` (`id-1` needs `HOME_NET` set first) | [lab-2](lab-drafts/lab-2-alert-triage.md) |
| L3 | Investigation: from the first alert to the endpoint | Investigation | One network track (S11 or S12) + one endpoint track (S20 or S22) | [lab-3](lab-drafts/lab-3-investigation.md) |
| L4 | Threat hunting: what the alerts didn't catch | Threat hunting | Two hypotheses (S30, S31) + the negative control S00 | [lab-4](lab-drafts/lab-4-threat-hunting.md) |
| L5 | Detection engineering: closing the loop | Detection engineering | Two gaps from L2–L4, each tested on attack + benign data | [lab-5](lab-drafts/lab-5-detection-engineering.md) |

## How a lab sheet is built
Goal · objectives (ids from [Lab-objectives.md](../docs/useful/workspace/fusin+labs%20brainstorm/Lab-objectives.md)) · **data menu** (which scenarios go to SO, and the student's choices) · **data sheet** (each loaded dataset, its network in the story, its addresses and `import.id`, so students never try to link events from different datasets) · tasks · deliverable · discussion · answer key (skeleton until the dry run) · open points.

The data menus are written so that their union is the requirement list for the injection pipeline ([labs-plan.md, section 6](labs-plan.md#6-handoff-to-the-pipeline-session)).

## Where the data comes from
Every scenario in v1 uses a dataset already scripted in [docs/data-sources/](../docs/data-sources/0.data-injection.md), loaded with that dataset's own scripts (they live in the dataset's folder and run inside Kali or SO, never on the host). The safe-handling rules apply: [0.3.safe-handling.md](../docs/data-sources/0.3.safe-handling.md). Queries refer to the ids in [zeek-suricata-hunt-guide.md](../docs/useful/zeek-suricata-hunt-guide.md) (`S1`, `Z2`, `D1`…).
