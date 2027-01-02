"""Keeps the rule that only runner.py starts programs, by searching the source text."""
import re
import unittest

from _path import SOURCES, TEST_HELPERS

# A search pattern for any way of starting a program; | means "or".
STARTS_A_PROGRAM = re.compile(r"subprocess\.|import subprocess|from subprocess|os\.system|os\.popen")


class NoSubprocessTest(unittest.TestCase):
    """One rule about the source files."""
    def test_only_the_runner_starts_programs(self):
        """AC5: no file but runner.py starts programs."""
        found = []
        for path in SOURCES + TEST_HELPERS:
            if path.name != "runner.py" and STARTS_A_PROGRAM.search(path.read_text(encoding="utf-8")):
                found.append(path.name)
        self.assertEqual(found, [])
