"""Tests of --list. AC5 is the story's acceptance criterion."""
import contextlib
import io
import unittest

import _path  # noqa: F401
from pipeline import cli, manifest


class ListTest(unittest.TestCase):
    """data-pipeline.py --list"""

    def setUp(self):
        """Run --list once before each test and keep what it printed."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.code = cli.main(["--list"])
        self.text = out.getvalue()

    def test_one_line_per_scenario(self):
        """AC5: a header, then id, family, status, item count and labs of the 15 scenarios with data."""
        self.assertEqual(self.code, 0)
        header, *lines = self.text.splitlines()  # the first line, and a list with the rest
        self.assertEqual(header.split(), ["Id", "Family", "Status", "Items", "Labs"])
        self.assertEqual(len(lines), 15)
        # split() cuts at spaces, so the column widths don't matter here
        rows = {line.split()[0]: line.split() for line in lines}
        self.assertEqual(rows["S01"], ["S01", "S0", "partial", "5", "L2"])
        self.assertEqual(rows["S00"], ["S00", "S0", "ready", "1", "L1,", "L2,", "L4,", "L5"])
        self.assertEqual(rows["S15"], ["S15", "S1", "ready", "1", "-"])  # no lab
        self.assertEqual(rows["S11"], ["S11", "S1", "ready", "1", "(+1", "optional)", "L3,", "L5"])

    def test_no_data_scenarios_are_hidden(self):
        """AC5: a scenario that can't be run isn't listed."""
        self.assertNotIn("no-data", self.text)
        for scenario in manifest.all():
            if scenario["status"] == "no-data":
                self.assertNotIn(scenario["id"], self.text)

    def test_titles_are_not_shown(self):
        """Students can run --list, so it doesn't say which attack a scenario is."""
        for scenario in manifest.all():
            self.assertNotIn(scenario["title"], self.text)
