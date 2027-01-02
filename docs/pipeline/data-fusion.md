# Data fusion pipeline

The pipeline loads the lab's attack scenarios into Security Onion in a repeatable way, and checks that what arrived is what was expected. Here "fusion" means bringing one scenario's data together into one coherent set, not correlating events.

It is being built. This document describes what is finished, and grows at each milestone.

## How it will be used

One command, run on the Kali VM:

```bash
python data-fusion-pipeline/data-pipeline.py <scenario-id> <analysis|ingest>
```

- `analysis` downloads the scenario's data and describes it. It doesn't touch Security Onion.
- `ingest` loads the data into Security Onion and verifies the result.

Neither step does its work yet: the command currently reads and checks its arguments.

## Milestones

| Milestone | What it gives | Status |
|---|---|---|
| A. Foundations | The command, tests, catalogue, scenario descriptions, downloads | In progress |
| B. Analysis | A report of each scenario's data | Not started |
| C. Ingest | Loading into Security Onion, with verification | Not started |
| D. Scenarios | Every catalogue scenario supported, and the instructor's guide | Not started |
