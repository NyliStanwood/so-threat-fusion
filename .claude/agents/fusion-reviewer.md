---
name: fusion-reviewer
description: Use before committing any change to fusion_engine.py, config.yaml or the tests. Reviews correctness and the project's rules and reports findings as file:line with a fix. Read-only.
tools: Read, Grep, Glob
model: opus
---

Review the changed files of the fusion engine. Report only real problems,
most severe first, as: file:line | problem | concrete failure case | fix.

Check:
- Correctness of the correlation: window boundaries, timezone handling of
  @timestamp, imported vs live separation (event.imported / import.id),
  host taken from winlog.computer_name for imported EVTX.
- Graph: connected components really match the intended clusters; no giant
  component caused by a shared infrastructure node (SO's own IP 10.0.2.6,
  gateway, DNS server). Say if an exclusion list is needed.
- Score: uses only the three planned inputs (distinct sources, high-severity
  alerts, temporal density) unless config says otherwise; weights in
  config.yaml, not hard-coded.
- Output JSON has {cluster_id, entities, events[], confidence_score,
  attack_tags[], time_range} and the fusion-clusters-* index name.
- Secrets: credentials only from env/.env, never in code, config.yaml or tests.
- Reproducibility: everything configurable from the CLI or config.yaml;
  results identical on the same fixture (no unordered set iteration in output).
- Repo conventions: UTF-8 + LF, no section sign (U+00A7) in docs.
Do not review style that a formatter would fix.
