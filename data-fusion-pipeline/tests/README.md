# Pipeline tests

One command, from the repository root:

```bash
python data-fusion-pipeline/tests/run.py unit
```

| Level | Needs | Command |
|---|---|---|
| `unit` | Python 3.9 or later. No network, no Security Onion, no datasets | `python data-fusion-pipeline/tests/run.py unit` |
| `integration` | Kali, network, the small datasets | `PIPELINE_IT=1 python data-fusion-pipeline/tests/run.py integration` |
| `regression` | Kali, and Security Onion restored to the clean snapshot | `PIPELINE_SO=1 SO_SSH=onionsec@10.0.2.6 python data-fusion-pipeline/tests/run.py regression [S00 S10 ...]` |
| `all` | Everything above | Runs the three in order and stops at the first red one |

Without `PIPELINE_IT=1` or `PIPELINE_SO=1`, that level prints "skipped" and exits 0.
There are no integration or regression tests yet.

**Regression changes Security Onion.** Restore the clean snapshot first.

## Results

The screen shows one line per test, grouped by file: `ok`, `FAIL`, `ERROR` or `skip`, and what the test checks
(the first line of its docstring, so write one for every test).

Every run writes `~/lab-data/pipeline/test-results/<date>-<time>-<level>.txt` and prints its path:
commit, Python version, machine, the same list, counts and the tracebacks of failed tests. Paste that file as proof.
A second run in the same minute replaces it.

The commit is `unknown` when the code isn't in a git clone, for example in the copy that
`.claude/agents/sync-to-kali.sh` makes.

Exit code: 0 green (or skipped), 1 a test failed, 2 wrong arguments or `SO_SSH` missing.

## Adding tests

Put a `test_*.py` file in the level's folder. Unit tests start with `import _path`.
Write only to a temporary directory (`tempfile.TemporaryDirectory`) or to `~/lab-data/pipeline/test-*`,
never under the repository. Small PCAPs are built in code: see `fixtures/build.py`.
