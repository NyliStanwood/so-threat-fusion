"""The one test command: python data-fusion-pipeline/tests/run.py unit|integration|regression|all

Each level is a folder next to this file. Every run saves its result to a text file,
which is what gets pasted as proof. Follow main() from top to bottom.
"""
import argparse
import datetime
import os
import platform
import sys
import time
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent  # data-fusion-pipeline/tests/
ROOT = TESTS.parent                      # data-fusion-pipeline/
# So that the tests can write "from pipeline import ..." and "from fixtures import build".
for folder in (ROOT, TESTS):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

# "noqa: E402": these imports must come after the lines above, so code checkers shouldn't complain.
from pipeline.cli import scenario_id  # noqa: E402
from pipeline.runner import CommandError, Runner  # noqa: E402

LEVELS = ("unit", "integration", "regression")
# A level listed here only runs when its variable is set to 1.
SWITCHES = {"integration": "PIPELINE_IT", "regression": "PIPELINE_SO"}
RESULTS_DIR = Path.home() / "lab-data" / "pipeline" / "test-results"


def ask(runner, cmd):
    """Return what a program prints, or "unknown" if it can't tell us."""
    try:
        # check=False: systemd-detect-virt "fails" on a real machine but still prints "none".
        answer = runner.run(cmd, check=False).stdout.strip()
    except CommandError:  # the program isn't installed
        return "unknown"
    return answer or "unknown"


class ListingResult(unittest.TestResult):
    """Collects the results like unittest does, and also writes one line for each test.

    unittest calls the add... methods below as the tests finish. Each line shows the
    outcome and the first line of the test's docstring.
    """

    def __init__(self):
        """Start with no lines."""
        super().__init__()
        self.lines = []
        self.current_file = None
        self.screen = sys.stdout  # kept, because buffer=True swaps sys.stdout during a test
        self.buffer = True        # hide what a passing test prints

    def show(self, line):
        """Keep a line for the results file and print it now."""
        self.lines.append(line)
        print(line, file=self.screen)

    def note(self, outcome, test, extra=""):
        """Write the line of one test, with a heading when a new test file starts."""
        name = type(test).__module__  # the file the test is in, without ".py"
        if name != self.current_file:
            self.current_file = name
            module = sys.modules.get(name)
            about = (module.__doc__ or "").strip() if module else ""
            self.show("")
            self.show(f"{name}: {about.splitlines()[0]}" if about else name)
        # a test without a docstring is shown by its name
        description = test.shortDescription() or test.id().split(".")[-1]
        self.show(f"  {outcome:<6}{description}{extra}")  # <6: pad to 6 characters

    def addSuccess(self, test):
        """A test passed."""
        super().addSuccess(test)
        self.note("ok", test)

    def addFailure(self, test, err):
        """A check in a test was false."""
        super().addFailure(test, err)
        self.note("FAIL", test)

    def addError(self, test, err):
        """A test crashed."""
        super().addError(test, err)
        self.note("ERROR", test)

    def addSkip(self, test, reason):
        """A test wasn't run."""
        super().addSkip(test, reason)
        self.note("skip", test, f" ({reason})")


def summary(result):
    """The counts, then the traceback of every failed test, as a list of lines."""
    lines = ["", f"run: {result.testsRun}, failed: {len(result.failures)}, "
                 f"errors: {len(result.errors)}, skipped: {len(result.skipped)}"]
    # Each entry is a pair: the test, and the traceback as text.
    for test, details in result.failures + result.errors:
        lines.append("")
        lines.append(f"--- {test.id()}")
        lines.append(details.rstrip())
    return lines


def report(level, result, seconds, runner, note):
    """Build the text of one results file. result is None when the level was skipped."""
    lines = [
        f"level: {level}",
        f"commit: {ask(runner, ['git', '-C', ROOT, 'rev-parse', '--short', 'HEAD'])}",
        f"python: {platform.python_version()}",
        f"host: {platform.node()}",
        f"virt: {ask(runner, ['systemd-detect-virt'])}",
    ]
    if result is None:
        lines.append(note)
        lines.append("run: 0, failed: 0, errors: 0, skipped: 0")
    else:
        lines.append(f"seconds: {seconds:.1f}")
        lines.extend(result.lines)  # one line per test
        lines.extend(summary(result))
    return "\n".join(lines) + "\n"


def save(level, text, results_dir):
    """Write one results file and say where it is."""
    results_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now().strftime("%Y-%m-%d-%H%M")
    path = results_dir / f"{now}-{level}.txt"
    path.write_text(text, encoding="utf-8")
    print(f"Results: {path}")


def forget_modules(folder):
    """Unload the test files of one folder, so another folder may use the same file names."""
    # list(...): a copy, because we delete from the dictionary while going through it.
    for name, module in list(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if file and Path(file).parent == folder:
            del sys.modules[name]


def run_tests(folder):
    """Find and run every test_*.py file in a folder. Return the ListingResult."""
    old_path = list(sys.path)  # unittest adds the folder to it
    try:
        suite = unittest.TestLoader().discover(str(folder))
        result = ListingResult()
        suite.run(result)
        print("\n".join(summary(result)))
        return result
    finally:
        sys.path[:] = old_path
        forget_modules(folder)


def run_level(level, env, tests_dir, results_dir, runner):
    """Run one level and return the exit code: 0 green or skipped, 1 red, 2 can't run."""
    switch = SWITCHES.get(level)  # None for unit, which always runs
    if switch and env.get(switch) != "1":
        note = f"skipped: set {switch}=1"
        print(f"{level} {note}")
        save(level, report(level, None, 0, runner, note), results_dir)
        return 0
    if level == "regression" and not env.get("SO_SSH"):
        print("regression needs SO_SSH, e.g. SO_SSH=onionsec@10.0.2.6", file=sys.stderr)
        return 2

    started = time.monotonic()
    result = run_tests(tests_dir / level)
    seconds = time.monotonic() - started
    save(level, report(level, result, seconds, runner, ""), results_dir)
    return 0 if result.wasSuccessful() else 1


def parse(argv):
    """Read the command line."""
    parser = argparse.ArgumentParser(prog="run.py", description="Run the pipeline's tests.")
    parser.add_argument("level", choices=LEVELS + ("all",))
    # nargs="*": none, one or several ids. type= checks and tidies up each one.
    parser.add_argument("scenarios", nargs="*", type=scenario_id, metavar="scenario-id",
                        help="regression only: the scenarios to re-run (default: all)")
    args = parser.parse_args(argv)
    if args.scenarios and args.level not in ("regression", "all"):
        parser.error("scenario ids only apply to regression and all")
    return args


def main(argv=None, env=None, tests_dir=TESTS, results_dir=RESULTS_DIR, runner=None):
    """Run the asked levels and return the exit code.

    Everything after argv exists so that the harness's own tests can swap it.
    """
    args = parse(argv)  # argv None means: what the user typed
    if env is None:
        env = os.environ
    if runner is None:
        runner = Runner()

    # The regression tests read this variable to know which scenarios to run.
    if args.scenarios:
        env["PIPELINE_SCENARIOS"] = " ".join(args.scenarios)
    else:
        env.pop("PIPELINE_SCENARIOS", None)  # no ids: don't keep an old value

    # (args.level,) with the comma is a list of one item (a "tuple"), so the loop works for both.
    wanted = LEVELS if args.level == "all" else (args.level,)
    for level in wanted:
        code = run_level(level, env, tests_dir, results_dir, runner)
        if code != 0:  # stop at the first red level
            return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
