"""Security Onion and older lab machines have Python 3.9: reject newer syntax.

ast turns source code into a tree without running it.
"""
import ast
import unittest

from _path import SOURCES, TEST_HELPERS


def uses_bar(hint):
    """True if a type hint contains the | sign, as in int | str."""
    if hint is None:
        return False
    for part in ast.walk(hint):
        if isinstance(part, ast.BinOp):
            return True
    return False


class Python39Test(unittest.TestCase):
    """The code must run on Python 3.9."""

    def test_sources_parse_as_3_9(self):
        """AC7: every source file is valid 3.9."""
        for path in SOURCES + TEST_HELPERS:
            tree = ast.parse(path.read_text(encoding="utf-8"), str(path), feature_version=(3, 9))
            # int | str in a type hint parses fine but fails on 3.9, so look for it by hand.
            # A node keeps its hint in "annotation" (arguments, variables) or "returns"
            # (functions). getattr(..., None) gives None when it has neither.
            for node in ast.walk(tree):
                for hint in (getattr(node, "annotation", None), getattr(node, "returns", None)):
                    self.assertFalse(uses_bar(hint), f"{path.name}: X | Y annotation")
