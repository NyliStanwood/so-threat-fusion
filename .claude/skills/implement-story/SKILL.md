---
name: implement-story
description: Implement one injection-pipeline user story (PL-xx) from to-do/pipeline-stories/ in data-fusion-pipeline/, following the plan's binding rules - read the story, copy (never call) the logic from docs/data-sources/, write the code and its tests, run the tests, get a story-reviewer verdict, update the story's Log and status. Use when the user says "/implement-story PL-03", "implement the next story", or names a PL story to build.
---

# Implement a pipeline user story

The argument is a story id (`PL-03`). Without one, pick the first story in the index of `to-do/pipeline-stories/README.md` whose status is ⬜ and whose dependencies are all 🔄 (awaiting review) or ✅, and say which one you picked before starting.

## 1. Check where you are

- `git remote -v`. On the user's PC the clone has a remote: **no git writes at all**; the user commits.
- `python --version`: is Python 3.9+ available? If not, you can't run tests: say so, review statically, and leave every test command in the Hand-off for the user.
- Kali: `bash .claude/agents/sync-to-kali.sh true` copies the code and proves the ssh login works. It deletes `~/so-dev` on Kali and copies fresh every time, so edit only on the PC. If it fails, say so, run unit tests on the PC only, and leave the Kali commands in the Hand-off. (If you're already inside Kali, `systemd-detect-virt` says `oracle`: run the tests directly.)

## 2. Read, in this order

1. `to-do/pipeline-stories/README.md`, sections 1–4. They're binding: CLI, decisions D1–D11, layout, testing rules.
2. The story file: Story, Read first, Copy from, Scope, Acceptance criteria, Tests, Regression, Hand-off.
3. Everything under "Read first" and the exact functions under "Copy from".
4. The code that already exists in `data-fusion-pipeline/` that the story builds on (its dependencies).

If a dependency isn't implemented, or the story contradicts the README, stop and ask. Don't guess.

## 3. Plan (show it before writing code)

- The files to create or change.
- One line per acceptance criterion: the test that will prove it (`tests/unit/test_x.py::test_name`).
- Anything you'll copy, with its source (`file:function`).

## 4. Build

- Copy the logic into the module the story names; refactor it to the pipeline's interfaces. **Never import or run anything under `docs/data-sources/`** (D3).
- Every subprocess goes through `pipeline/runner.py` (D9); standard library only; Python 3.9 syntax.
- Write the tests together with the code: unit tests with `FakeRunner` and fixtures built in code; no network, no SO, no dataset in unit tests.
- Big or intermediate files: call the PL-08 hook that applies (D11).
- LF line endings, UTF-8; no section sign in Markdown.
- **Readable for beginners.** The reader is a student who knows little Python: plain structure over clever one-liners, short functions, a docstring on each module, class and function, and comments that say why, or explain a construct a beginner won't know. Before review, read the code once as that student and simplify what you'd have to explain twice.

## 5. Test

- Always (if Python is available): `python -m py_compile` on the touched files, then `python data-fusion-pipeline/tests/run.py unit`.
- In Kali: `bash .claude/agents/sync-to-kali.sh python data-fusion-pipeline/tests/run.py unit`, and for integration (only if the story lists it) `bash .claude/agents/sync-to-kali.sh PIPELINE_IT=1 python data-fusion-pipeline/tests/run.py integration`.
- **Never** run regression tests or `data-pipeline.py … ingest` yourself, not over ssh either, and don't log in to SO from Kali: these change SO and are for the user's final acceptance.
- Fix until the unit level is green. Don't weaken or delete a test to make it pass. If a criterion turns out to be wrong, stop and ask.

## 6. Review

Run the `story-reviewer` agent with the story id. Fix every FAIL and every rule violation it reports, re-run the unit tests, and run the reviewer again if anything changed.

## 7. Record

- In the story file:
  - Status: `🔄` with "implemented YYYY-MM-DD, awaiting user review". **Never ✅**: the user sets ✅ after the final acceptance test and code review, before anything goes to GitHub.
  - Log: the date, the files changed, the unit result (counts and the results-file path), the reviewer's verdict and table, and the integration/regression commands still to run.
- The same status in the README's story index, and the task note in `to-do/`.
- Review notes for the user, `docs/useful/pipeline-ms/PL-xx.md` (local only, gitignored): what was built, files changed, how the code works, choices to check, test results, acceptance commands, open points.
- `docs/pipeline/data-fusion.md` (tracked; read by the tutor and students): only when a milestone (an epic) is complete. No story ids of unfinished work, no links to local-only files.
- No commits: list the files ready to commit.

## 8. Report to the user

Short: what was built, the unit result, the reviewer's verdict, and the Hand-off commands the user still has to run for the final acceptance (integration on Kali, regression on Kali + SO).
