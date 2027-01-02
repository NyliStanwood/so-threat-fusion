"""Tests of Runner and FakeRunner."""
import contextlib
import io
import sys
import unittest

# "noqa: F401": imported only for what it does, so code checkers shouldn't complain.
import _path  # noqa: F401
from pipeline.runner import CommandError, FakeRunner, Runner


class RunnerTest(unittest.TestCase):
    """Starting programs, and pretending to."""
    def test_dry_run_prints_and_runs_nothing(self):
        """AC6: a dry run prints the command and starts nothing."""
        out = io.StringIO()
        runner = FakeRunner(results=[(1, "", "would fail")], dry_run=True)
        with contextlib.redirect_stdout(out):
            result = runner.run(["editcap", "a b.pcap"], env={"TZ": "UTC"}, input="secret")
        self.assertEqual(out.getvalue(), "DRY-RUN: TZ=UTC editcap 'a b.pcap'\n")
        self.assertEqual((result.returncode, runner.calls), (0, []))

    def test_fake_records_in_order_and_returns_scripted_output(self):
        """FakeRunner remembers the commands and answers as told."""
        runner = FakeRunner(results=["first", (3, "", "boom")])
        self.assertEqual(runner.run(["a"]).stdout, "first")
        self.assertEqual(runner.run(["b"], check=False).returncode, 3)
        self.assertEqual(runner.run(["c"]).stdout, "")
        self.assertEqual([c["cmd"] for c in runner.calls], [["a"], ["b"], ["c"]])

    def test_failure_raises_when_checked(self):
        """A failed command raises CommandError."""
        with self.assertRaises(CommandError):
            FakeRunner(results=[(1, "", "boom")]).run(["a"])

    def test_real_runner_passes_env_and_input(self):
        """The added variable and the typed input reach the program."""
        # Starts a second Python, which is on every machine, as the "external program".
        code = "import os, sys; print(os.environ['X'] + sys.stdin.read())"
        result = Runner().run([sys.executable, "-c", code], env={"X": "a"}, input="b")
        self.assertEqual(result.stdout.strip(), "ab")

    def test_missing_program(self):
        """A program that doesn't exist raises CommandError too."""
        with self.assertRaises(CommandError):
            Runner().run(["no-such-program-xyz"])
