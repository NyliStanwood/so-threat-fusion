"""Tests of the test command itself (tests/run.py) and of the PCAP builder.

They run the harness on tiny pretend test folders in a temporary directory.
"""
import contextlib
import hashlib
import io
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _path  # noqa: F401
import run
from fixtures import build
from pipeline.runner import FakeRunner

GREEN = """
import unittest

class T(unittest.TestCase):
    def test_ok(self):
        pass
"""

RED = """
import unittest

class T(unittest.TestCase):
    def test_broken(self):
        self.fail("boom")

    def test_error(self):
        raise ValueError("oops")

    @unittest.skip("not today")
    def test_skipped(self):
        pass
"""

# Writes the scenario ids it was given into a file next to itself.
RECORD_SCENARIOS = """
import os
import unittest
from pathlib import Path

class T(unittest.TestCase):
    def test_record(self):
        ids = os.environ.get("PIPELINE_SCENARIOS", "none")
        Path(__file__).with_name("seen.txt").write_text(ids)
"""


class HarnessTest(unittest.TestCase):
    """The harness. Each test gets its own empty temporary directory."""

    def setUp(self):
        """Runs before each test."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)  # deleted after the test
        self.tests_dir = Path(temporary.name) / "tests"
        self.results_dir = Path(temporary.name) / "results"

    def add_level(self, level, code):
        """Create a pretend level folder with one test file."""
        folder = self.tests_dir / level
        folder.mkdir(parents=True)
        (folder / f"test_pretend_{level}.py").write_text(code, encoding="utf-8")

    def run_harness(self, *argv, env=None, runner=None):
        """Run the harness quietly. Return (exit code, printed text).

        *argv takes any number of words: run_harness("regression", "S00").
        """
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = run.main(list(argv), env={} if env is None else env, tests_dir=self.tests_dir,
                            results_dir=self.results_dir, runner=runner or FakeRunner())
        return code, out.getvalue()

    def result_text(self, level):
        """The content of the level's results file."""
        files = list(self.results_dir.glob(f"*-{level}.txt"))
        self.assertEqual(len(files), 1, level)
        return files[0].read_text(encoding="utf-8")

    def test_unit_runs_only_the_unit_folder(self):
        """AC1: the other levels are not touched."""
        self.add_level("unit", GREEN)
        self.add_level("integration", RED)
        self.add_level("regression", RED)
        code, _ = self.run_harness("unit", env={"PIPELINE_IT": "1", "PIPELINE_SO": "1"})
        self.assertEqual(code, 0)
        self.assertIn("run: 1, failed: 0", self.result_text("unit"))
        self.assertEqual(len(list(self.results_dir.iterdir())), 1)

    def test_levels_are_skipped_without_their_variable(self):
        """AC2: integration and regression need their switch."""
        self.add_level("integration", RED)
        self.add_level("regression", RED)
        for level, switch in (("integration", "PIPELINE_IT"), ("regression", "PIPELINE_SO")):
            code, out = self.run_harness(level)
            self.assertEqual(code, 0, level)
            self.assertIn(f"skipped: set {switch}=1", out)
            self.assertIn(f"skipped: set {switch}=1", self.result_text(level))

    def test_regression_needs_so_ssh(self):
        """AC2: with the switch on, SO_SSH must be set too."""
        self.add_level("regression", GREEN)
        code, out = self.run_harness("regression", env={"PIPELINE_SO": "1"})
        self.assertEqual(code, 2)
        self.assertIn("SO_SSH", out)
        self.assertFalse(self.results_dir.exists())

    def test_scenario_ids_reach_the_regression_tests(self):
        """AC3: they arrive in PIPELINE_SCENARIOS."""
        self.add_level("regression", RECORD_SCENARIOS)
        env = {"PIPELINE_SO": "1", "SO_SSH": "user@so"}
        # The pretend test reads the real environment, so hand the harness the real one.
        with mock.patch.dict(os.environ, env):
            code, _ = self.run_harness("regression", "s00", "S10", env=os.environ)
        self.assertEqual(code, 0)
        self.assertEqual((self.tests_dir / "regression" / "seen.txt").read_text(), "S00 S10")

    def test_ids_are_only_for_regression(self):
        """AC3: ids with another level are a usage error."""
        with self.assertRaises(SystemExit) as stop:
            self.run_harness("unit", "S00")
        self.assertEqual(stop.exception.code, 2)

    def test_all_stops_at_the_first_red_level(self):
        """AC4: regression doesn't run after a red integration."""
        self.add_level("unit", GREEN)
        self.add_level("integration", RED)
        self.add_level("regression", GREEN)
        env = {"PIPELINE_IT": "1", "PIPELINE_SO": "1", "SO_SSH": "user@so"}
        code, _ = self.run_harness("all", env=env)
        self.assertEqual(code, 1)
        self.assertEqual(list(self.results_dir.glob("*-regression.txt")), [])
        self.assertEqual(len(list(self.results_dir.iterdir())), 2)

    def test_results_file_has_every_field(self):
        """AC5: commit, versions, machine, counts and tracebacks."""
        self.add_level("unit", RED)
        runner = FakeRunner(["abc1234\n", (1, "none\n", "")])  # git, then systemd-detect-virt
        _, out = self.run_harness("unit", runner=runner)
        text = self.result_text("unit")
        for wanted in ("commit: abc1234", "python: 3.", "host: ", "virt: none",
                       "run: 3, failed: 1, errors: 1, skipped: 1",
                       "Traceback", "AssertionError: boom", "ValueError: oops"):
            self.assertIn(wanted, text)
        self.assertIn(str(self.results_dir), out)  # the path is printed
        self.assertRegex(next(self.results_dir.iterdir()).name, r"^\d{4}-\d\d-\d\d-\d{4}-unit\.txt$")

    def test_every_test_is_listed(self):
        """AC5: the screen and the file name each test and its outcome."""
        self.add_level("unit", RED)
        _, out = self.run_harness("unit")
        for text in (out, self.result_text("unit")):
            for wanted in ("test_pretend_unit", "FAIL  test_broken", "ERROR test_error",
                           "skip  test_skipped (not today)"):
                self.assertIn(wanted, text)

    def test_unknown_commit_and_virt(self):
        """AC5: a program that fails gives "unknown"."""
        self.add_level("unit", GREEN)
        runner = FakeRunner([(128, "", "not a git repository"), (127, "", "")])
        self.run_harness("unit", runner=runner)
        text = self.result_text("unit")
        self.assertIn("commit: unknown", text)
        self.assertIn("virt: unknown", text)

    def test_exit_code(self):
        """AC6: 0 for green, 1 for a failure or error."""
        self.add_level("unit", GREEN)
        self.assertEqual(self.run_harness("unit")[0], 0)
        (self.tests_dir / "unit" / "test_pretend_red.py").write_text(RED, encoding="utf-8")
        self.assertEqual(self.run_harness("unit")[0], 1)

    def test_results_go_outside_the_repository(self):
        """AC8: the default folder is under the home folder's lab-data."""
        self.assertEqual(run.RESULTS_DIR, Path.home() / "lab-data" / "pipeline" / "test-results")
        self.assertNotIn(run.ROOT.parent, run.RESULTS_DIR.parents)


class FixtureTest(unittest.TestCase):
    """The PCAP builder."""

    def test_pcaps_are_deterministic(self):
        """AC7: the same call gives the same bytes, in every format."""
        for byte_order in ("<", ">"):
            for nanoseconds in (False, True):
                options = {"byte_order": byte_order, "nanoseconds": nanoseconds}
                # **options hands over the dictionary as byte_order=..., nanoseconds=...
                first = hashlib.sha256(build.pcap_bytes(**options)).hexdigest()
                second = hashlib.sha256(build.pcap_bytes(**options)).hexdigest()
                self.assertEqual(first, second, options)

    def test_pcap_layout(self):
        """AC7: the magic number follows the options, and the file has the right length."""
        for byte_order in ("<", ">"):
            for nanoseconds, magic in ((False, 0xA1B2C3D4), (True, 0xA1B23C4D)):
                data = build.pcap_bytes(byte_order=byte_order, nanoseconds=nanoseconds)
                self.assertEqual(struct.unpack(byte_order + "I", data[:4])[0], magic)
                self.assertEqual(len(data), 24 + 2 * (16 + 60))

    def test_write_pcap(self):
        """The file on disk holds the same bytes."""
        with tempfile.TemporaryDirectory() as folder:
            path = build.write_pcap(Path(folder) / "a.pcap")
            self.assertEqual(path.read_bytes(), build.pcap_bytes())


if __name__ == "__main__":
    unittest.main()
