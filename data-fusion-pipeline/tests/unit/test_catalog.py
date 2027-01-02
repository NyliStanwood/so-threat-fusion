"""Tests of the catalogue. AC1 to AC5 are the story's acceptance criteria."""
import re
import unittest

import _path
from pipeline import catalog

# labs/scenarios/all_scenarios.md, where the MTA and AIT techniques were verified
MASTER_LIST = _path.ROOT.parent / "labs" / "scenarios" / "all_scenarios.md"
# The selection file has no hash for these yet.
NO_HASH_YET = {f"evtx:evtx-{number}" for number in range(12, 21)}
# No documented ATT&CK technique: benign traffic, and smoke tests outside the scenarios.
NO_TECHNIQUE = {"cicids:cic-10", "live:smoke-1", "live:smoke-2", "live:smoke-4", "live:smoke-5"}
# source: what a later step needs to download (or send) and verify an item
NEEDED = {
    "mta": ("site", "zip", "size", "sha256"),
    "evtx": ("repo", "commit", "path", "size", "sha256"),
    "cicids": ("mirror", "day", "day_file", "window_utc", "slice_sha256"),
    "ait": ("download", "files", "zip", "slice", "slice_md5"),
    "live": ("script", "test", "so_rules", "so_alerts"),
}


class CatalogTest(unittest.TestCase):
    """The catalogue files and how items are looked up."""

    def test_counts(self):
        """AC3: 43 items."""
        counts = {source: len(catalog.items(source)) for source in catalog.SOURCES}
        self.assertEqual(counts, {"mta": 11, "evtx": 20, "cicids": 6, "ait": 1, "live": 5})
        self.assertEqual(len(catalog.items()), 43)
        self.assertEqual(len({item["ref"] for item in catalog.items()}), 43)  # no repeats

    def test_get_by_ref_and_bare_id(self):
        """AC1: both forms find the item."""
        self.assertEqual(catalog.get("mta:id-1")["home_net"], "[198.71.247.91]")
        self.assertEqual(catalog.get("cic-10")["ref"], "cicids:cic-10")

    def test_unknown_ref_lists_close_ones(self):
        """AC1: the error suggests similar names."""
        with self.assertRaises(catalog.CatalogError) as caught:
            catalog.get("cicids:cic-3")
        self.assertIn("cicids:cic-", str(caught.exception))
        with self.assertRaises(catalog.CatalogError):
            catalog.items("unsw")

    def test_every_item_has_the_common_fields(self):
        """AC2: ref, source, id, title and technique."""
        for item in catalog.items():
            for key in ("ref", "source", "id", "title", "technique", "technique_inferred"):
                self.assertIn(key, item, item["ref"])
            self.assertTrue(item["title"], item["ref"])
            if item["ref"] not in NO_TECHNIQUE:
                self.assertTrue(item["technique"], item["ref"])
            for technique in item["technique"] + item["technique_inferred"]:
                self.assertRegex(technique, r"^T\d{4}(\.\d{3})?$", item["ref"])

    def test_every_source_has_its_download_fields(self):
        """AC2: hash, size, URL or path."""
        for item in catalog.items():
            for key in NEEDED[item["source"]]:
                self.assertIn(key, item, item["ref"])
                if not (key == "sha256" and item["ref"] in NO_HASH_YET):
                    self.assertTrue(item[key], f"{item['ref']}: {key} is empty")

    @unittest.skipUnless(MASTER_LIST.exists(), "labs/scenarios/all_scenarios.md isn't here")
    def test_techniques_match_the_master_list(self):
        """AC2: MTA and AIT techniques are the verified ones; * means inferred."""
        checked = 0
        for row in MASTER_LIST.read_text(encoding="utf-8").splitlines():
            cells = [cell.strip() for cell in row.split("|")]
            if len(cells) < 7 or cells[1] not in ("mta", "ait"):
                continue
            item = catalog.get(cells[2].strip("`"))
            # Drop the remarks in brackets: they mention techniques that are NOT listed.
            cell = re.sub(r"\([^)]*\)", "", cells[5])
            # findall gives one (technique, star) pair for each technique in the cell
            found = re.findall(r"(T\d{4}(?:\.\d{3})?)(\*?)", cell)
            sure = sorted(technique for technique, star in found if not star)
            inferred = sorted(technique for technique, star in found if star)
            self.assertEqual(sorted(item["technique"]), sure, item["ref"])
            self.assertEqual(sorted(item["technique_inferred"]), inferred, item["ref"])
            checked += 1
        self.assertEqual(checked, 12)

    def test_measured_results_are_copied(self):
        """AC5: what SO showed is in the catalogue."""
        self.assertEqual(catalog.get("cic-10")["so_alerts"]["ET INFO TLS Handshake Failure"], 263)
        self.assertEqual(catalog.get("evtx-9")["so_alerts"],
                         {"17d619c1-e020-4347-957e-1d1207455c93": 3})
        self.assertEqual(catalog.get("ait-1")["so_counts"]["logs-dnsmasq.log-ait"], 254651)
        self.assertEqual(len(catalog.get("smoke-3")["so_alerts"]), 5)
        self.assertEqual(catalog.get("smoke-3")["expected_zeek"]["count"], 11)
