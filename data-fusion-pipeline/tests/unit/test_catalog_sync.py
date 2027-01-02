"""The catalogue is a copy of the selection files in docs/data-sources/ (decision D4).

These tests fail when the two copies no longer agree on a pinned field.
"""
import json
import unittest

import _path
from pipeline import catalog

DATA_SOURCES = _path.ROOT.parent / "docs" / "data-sources"

# source: (the selection file, fields each item pins, fields the whole file pins)
PINNED = {
    "mta": ("1.malware-traffic-analysis-pcaps/mta-selected-exercises.json",
            ("zip", "size", "sha256", "home_net", "expect", "so_rules", "so_alerts"), ()),
    "evtx": ("2.evtx-win-attack-logs/evtx-selected-samples.json",
             ("path", "size", "sha256", "so_rules", "so_alerts", "so_alerts_note", "expect"),
             ("repo", "commit")),
    "cicids": ("3.cic-id-dataset/cicids-selected-slices.json",
               ("day", "window_utc", "slice_sha256", "so_rules", "so_alerts", "expect"),
               ("mirror", "files")),
    "ait": ("5.AIT-log-dataset/ait-selected-testbeds.json",
            ("zip", "zip_no_pcaps", "slice", "slice_md5", "expect", "so_counts"),
            ("download", "files")),
}


def differences(source, ours, theirs):
    """Compare two loaded JSON files. Return one message per difference."""
    _, item_fields, file_fields = PINNED[source]
    list_key = catalog.SOURCES[source][0]
    found = []
    for field in file_fields:
        if ours.get(field) != theirs.get(field):
            found.append(f"{source}: {field}: catalogue {ours.get(field)!r}, docs {theirs.get(field)!r}")

    # {id: entry} for each side, so they can be matched by id
    our_items = {entry["id"]: entry for entry in ours[list_key]}
    their_items = {entry["id"]: entry for entry in theirs[list_key]}
    # ^ gives the ids that are on one side only
    for ident in sorted(set(our_items) ^ set(their_items)):
        found.append(f"{source}:{ident}: only in one of the two copies")
    for ident in sorted(set(our_items) & set(their_items)):  # & : ids on both sides
        for field in item_fields:
            mine = our_items[ident].get(field)
            other = their_items[ident].get(field)
            if mine != other:
                found.append(f"{source}:{ident}: {field}: catalogue {mine!r}, docs {other!r}")
    return found


def read(path):
    """Load one JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


@unittest.skipUnless(DATA_SOURCES.is_dir(), "docs/data-sources/ isn't here: nothing to compare with")
class SyncTest(unittest.TestCase):
    """AC4."""

    def test_pinned_fields_are_equal(self):
        """AC4: every copy agrees."""
        found = []
        for source, (file, _, _) in PINNED.items():
            ours = read(catalog.CATALOG_DIR / f"{source}.json")
            found += differences(source, ours, read(DATA_SOURCES / file))
        self.assertEqual(found, [], "\n" + "\n".join(found))

    def test_a_difference_is_reported(self):
        """AC4: the message names the item, the field and both values."""
        theirs = read(DATA_SOURCES / PINNED["cicids"][0])
        ours = read(catalog.CATALOG_DIR / "cicids.json")
        ours["slices"][0]["slice_sha256"] = "changed"
        ours["files"]["monday"]["size"] = 1
        del ours["slices"][-1]
        message = "\n".join(differences("cicids", ours, theirs))
        for wanted in ("cicids:cic-1: slice_sha256: catalogue 'changed', docs '2c9158",
                       "cicids: files:", "cicids:cic-10: only in one"):
            self.assertIn(wanted, message)
