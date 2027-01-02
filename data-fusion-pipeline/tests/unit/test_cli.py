"""Tests of the command line. AC1 to AC4 are the story's acceptance criteria."""
import contextlib
import io
import unittest
from unittest import mock

# "noqa: F401": imported only for what it does, so code checkers shouldn't complain.
import _path  # noqa: F401
from pipeline import cli
from pipeline.runner import FakeRunner


def run(*argv):
    """Run one command line. Return (exit code, printed text, parsed arguments or None).

    *argv takes any number of words: run("s01", "ingest"). run(...)[0] is the exit code, [1] the text.
    """
    # Temporarily wrap cli.dispatch to remember what it was called with,
    # and catch what is printed so the test can read it.
    seen = []
    original = cli.dispatch

    def remember(args, runner):
        """Keep the parsed arguments, then do what dispatch normally does."""
        seen.append(args)
        return original(args, runner)

    cli.dispatch = remember
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(argv))
    finally:
        cli.dispatch = original
    return code, out.getvalue(), seen[0] if seen else None


class CliTest(unittest.TestCase):
    """The command line."""
    def test_no_arguments_prints_usage(self):
        """AC1: no arguments print the usage."""
        code, out, args = run()
        self.assertEqual(code, 2)
        for word in ("scenario-id", "analysis|ingest", "--list", "--dry-run", "--replace", "--with-optional"):
            self.assertIn(word, out)
        self.assertIsNone(args)

    def test_id_and_alias_are_normalised(self):
        """AC2: s01 becomes S01, analisys becomes analysis."""
        code, out, args = run("s01", "analisys")
        self.assertEqual((code, args.scenario, args.action), (0, "S01", "analysis"))
        self.assertIn("not implemented yet: analysis S01", out)

    def test_ingest_and_list_reach_the_stub(self):
        """The other valid commands reach the stub."""
        self.assertIn("not implemented yet: ingest S10", run("S10", "ingest", "--replace")[1])
        self.assertIn("not implemented yet: list", run("--list")[1])

    def test_unknown_action(self):
        """AC3: an unknown action shows the valid ones."""
        code, out, _ = run("S01", "inject")
        self.assertEqual(code, 2)
        self.assertIn("analysis or ingest", out)

    def test_bad_scenario_id(self):
        """AC3: a malformed id is rejected."""
        for bad in ("S1", "S001", "X01", "01"):
            code, out, _ = run(bad, "analysis")
            self.assertEqual(code, 2, bad)
            self.assertIn("S and two digits", out)

    def test_incomplete_or_mixed_arguments(self):
        """Missing, clashing and unknown arguments exit with 2."""
        for argv in (["S01"], ["--list", "S01"], ["S01", "ingest", "--nope"]):
            self.assertEqual(run(*argv)[0], 2, argv)

    def test_replace_only_with_ingest(self):
        """AC4: --replace needs ingest."""
        code, out, _ = run("S01", "analysis", "--replace")
        self.assertEqual(code, 2)
        self.assertIn("--replace only applies to ingest", out)

    def test_dry_run_reaches_the_runner(self):
        """AC6: --dry-run on the command line gives a runner that starts nothing."""
        for argv, expected in ((["S01", "ingest", "--dry-run"], True), (["S01", "ingest"], False)):
            # mock.patch.object swaps dispatch for a recorder, and puts it back afterwards.
            with mock.patch.object(cli, "dispatch", return_value=cli.OK) as dispatch:
                cli.main(argv)
            runner = dispatch.call_args[0][1]  # the second argument dispatch was given
            self.assertEqual(runner.dry_run, expected, argv)

    def test_failed_command_exits_2(self):
        """A program that fails ends the run with exit code 2 and its error message."""
        def failing_step(args, runner):
            """A pretend step that runs one program."""
            runner.run(["editcap", "in.pcap"])

        err = io.StringIO()
        with mock.patch.object(cli, "dispatch", failing_step), contextlib.redirect_stderr(err):
            code = cli.main(["S01", "analysis"], runner=FakeRunner([(1, "", "no such file")]))
        self.assertEqual(code, 2)
        self.assertIn("editcap failed (1)", err.getvalue())
        self.assertIn("no such file", err.getvalue())
