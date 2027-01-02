"""Tests of the scenario manifests. AC1 to AC4 and AC6 are the story's acceptance criteria."""
import contextlib
import copy
import io
import re
import tempfile
import unittest
from pathlib import Path

import _path
from pipeline import catalog, cli, manifest

REPO = _path.ROOT.parent
SCENARIO_TABLE = REPO / "labs" / "scenarios" / "README.md"

READY = ["S00", "S10", "S11", "S15", "S21", "S30", "S31", "S36"]
PARTIAL = ["S01", "S12", "S14", "S20", "S22", "S23", "S34"]
NO_DATA = ["S02", "S13", "S32", "S33", "S35"]

# What each scenario loads, in load order (the plan's support matrix)
ITEMS = {
    "S00": ["cicids:cic-10"],
    "S01": ["cicids:cic-10", "cicids:cic-4", "mta:id-7", "mta:id-6", "mta:id-1"],
    "S10": ["live:smoke-3"],
    "S11": ["cicids:cic-5", "evtx:evtx-1"],
    "S12": ["mta:id-5"],
    "S14": ["evtx:evtx-15", "evtx:evtx-16", "cicids:cic-1"],
    "S15": ["cicids:cic-4"],
    "S20": ["evtx:evtx-4", "evtx:evtx-13"],
    "S21": ["evtx:evtx-3", "evtx:evtx-4", "evtx:evtx-9"],
    "S22": ["evtx:evtx-5", "evtx:evtx-6", "evtx:evtx-12", "evtx:evtx-13", "evtx:evtx-14", "mta:id-11"],
    "S23": ["ait:ait-1"],
    "S30": ["cicids:cic-2"],
    "S31": ["ait:ait-1"],
    "S34": ["cicids:cic-1"],
    "S36": ["cicids:cic-10"],
}


def prepare(scenario_id, with_optional=False):
    """Return the resolved so_prepare of one scenario."""
    return manifest.resolve_so_prepare(manifest.load(scenario_id), catalog, with_optional)


class ManifestFilesTest(unittest.TestCase):
    """The 20 files in scenarios/."""

    def test_exactly_the_catalogue_ids(self):
        """AC1: 20 manifests, one per catalogue id, each in its family."""
        names = sorted(path.stem for path in manifest.SCENARIO_DIR.glob("*.json"))
        self.assertEqual(names, sorted(READY + PARTIAL + NO_DATA))
        self.assertEqual(len(names), 20)
        for scenario in manifest.all():
            self.assertEqual(scenario["family"], scenario["id"][:2])

    def test_all_manifests_are_valid(self):
        """AC2: every manifest follows the rules and its references exist."""
        for scenario in manifest.all():
            self.assertEqual(manifest.validate(scenario, catalog), [], scenario["id"])

    def test_items(self):
        """AC2: every scenario loads the planned items, in order."""
        for scenario in manifest.all():
            refs = [item["ref"] for item in scenario["items"]]
            self.assertEqual(refs, ITEMS.get(scenario["id"], []), scenario["id"])
        self.assertEqual(manifest.load("S13")["partial_items"], ["evtx:evtx-4"])

    def test_status(self):
        """AC3: ready, partial and no-data."""
        for scenario_ids, status in ((READY, "ready"), (PARTIAL, "partial"), (NO_DATA, "no-data")):
            for scenario_id in scenario_ids:
                self.assertEqual(manifest.load(scenario_id)["status"], status, scenario_id)

    @unittest.skipUnless(SCENARIO_TABLE.exists(), "labs/scenarios/README.md isn't here")
    def test_manifests_match_the_catalogue_readme(self):
        """AC1, AC3: ids, family, priority, status, labs and card are those of the catalogue table."""
        icons = {"✅": "ready", "🔄": "partial", "⬜": "no-data"}
        seen = []
        for row in SCENARIO_TABLE.read_text(encoding="utf-8").splitlines():
            cells = [cell.strip() for cell in row.split("|")]
            if not re.fullmatch(r"S\d\d", cells[1] if len(cells) > 1 else ""):
                continue  # not a row of the catalogue table
            scenario = manifest.load(cells[1])
            self.assertEqual(scenario["family"], cells[2][:2], cells[1])
            self.assertEqual(scenario["priority"], cells[4], cells[1])
            self.assertEqual(scenario["status"], icons[cells[8]], cells[1])
            # Brackets hold remarks: "(L2, inside S01)" means no lab loads the scenario itself.
            labs = re.findall(r"L\d|capstone", re.sub(r"\([^)]*\)", "", cells[9]))
            self.assertEqual(scenario["labs"], labs, cells[1])
            link = re.search(r"\]\(([^)]+)\)", cells[10])  # [S00](file.md)
            card = f"labs/scenarios/{link.group(1)}" if link else None
            self.assertEqual(scenario["card"], card, cells[1])
            if card:
                self.assertTrue((REPO / card).exists(), card)
            seen.append(cells[1])
        self.assertEqual(sorted(seen), sorted(READY + PARTIAL + NO_DATA))

    def test_schema_explains_every_field(self):
        """AC2: schema.md has a row for each field the code knows."""
        text = (manifest.SCENARIO_DIR / "schema.md").read_text(encoding="utf-8")
        for field in list(manifest.REQUIRED) + list(manifest.OPTIONAL):
            self.assertIn(f"| `{field}` |", text)


class ValidateTest(unittest.TestCase):
    """Mistakes in a manifest are found."""

    def check(self, scenario_id, change, expected):
        """Apply change() to a copy of a good manifest: validate must report the expected text."""
        broken = copy.deepcopy(manifest.load(scenario_id))  # deepcopy also copies the lists inside
        change(broken)
        problems = "\n".join(manifest.validate(broken, catalog))
        self.assertIn(expected, problems)

    def test_validate_reports_each_mistake(self):
        """AC2: each broken rule gives its own message."""
        # m.update({...}) changes those fields of the manifest m
        cases = [
            ("S00", lambda m: m.pop("title"), "'title' is missing"),
            ("S00", lambda m: m.update({"titel": "x"}), "'titel' is not a manifest field"),
            ("S00", lambda m: m.update({"labs": "L1"}), "'labs' has the wrong type"),
            ("S00", lambda m: m.update({"labs": [1]}), "lab 1 must be a text"),
            ("S00", lambda m: m.update({"id": "S1"}), "not S and two digits"),
            ("S00", lambda m: m.update({"title": ""}), "title is empty"),
            ("S00", lambda m: m.update({"family": "S1"}), "doesn't match the id"),
            ("S00", lambda m: m.update({"priority": "P3"}), "priority 'P3'"),
            ("S00", lambda m: m.update({"status": "done"}), "status 'done'"),
            ("S00", lambda m: m.update({"items": []}), "needs at least one item"),
            ("S01", lambda m: m.pop("missing"), "needs 'missing'"),
            ("S32", lambda m: m.pop("rework"), "needs 'rework'"),
            ("S32", lambda m: m.update({"items": [{"ref": "mta:id-1", "role": "x"}]}), "has no items"),
            ("S13", lambda m: m.update({"partial_items": ["evtx:evtx-99"]}), "no item 'evtx:evtx-99'"),
            ("S13", lambda m: m.update({"partial_items": [4]}), "a reference is a text"),
            ("S00", lambda m: m["items"][0].update({"ref": "cicids:cic-99"}), "no item 'cicids:cic-99'"),
            ("S00", lambda m: m["items"][0].update({"ref": "cic-10"}), "write the full reference"),
            ("S00", lambda m: m["items"][0].pop("role"), "needs 'ref' and 'role'"),
            ("S00", lambda m: m["items"][0].update({"optinal": True}), "'optinal' is not an item field"),
            ("S00", lambda m: m["items"][0].update({"optional": "yes"}), "must be true or false"),
            ("S00", lambda m: m["items"].append(m["items"][0]), "listed twice"),
            ("S00", lambda m: m["so_prepare"].pop("sigma_rules"), "so_prepare.sigma_rules must be a list"),
            ("S00", lambda m: m["so_prepare"].update({"suricata_rules": "from_items"}), "must be a list"),
            ("S00", lambda m: m["so_prepare"].update({"suricata_rules": [2009582]}), "must be a text"),
            ("S00", lambda m: m["so_prepare"].update({"home_net_add": ["server"]}), "'server' is not a network"),
            ("S00", lambda m: m["so_prepare"].update({"zeek": []}), "so_prepare.zeek is not a setting"),
            ("S00", lambda m: m.update({"checks": [{"name": "x"}]}), "needs exactly"),
        ]
        for scenario_id, change, expected in cases:
            with self.subTest(expected):  # a failure names the case, and the others still run
                self.check(scenario_id, change, expected)
        self.assertEqual(manifest.validate([], catalog), ["the manifest must be a JSON object: { ... }"])

    def test_load_stops_on_a_bad_file(self):
        """AC2: load() refuses a file that isn't JSON, breaks a rule or has another id."""
        good = (manifest.SCENARIO_DIR / "S00.json").read_text(encoding="utf-8")
        bad_files = {
            "S00": ("{", "not valid JSON"),
            "S01": (good.replace("P1", "P9"), "priority 'P9'"),
            "S02": (good, "the file is S02.json"),
        }
        with tempfile.TemporaryDirectory() as name:
            for scenario_id, (text, expected) in bad_files.items():
                (Path(name) / f"{scenario_id}.json").write_text(text, encoding="utf-8")
                with self.assertRaises(manifest.ManifestError) as caught:
                    manifest.load(scenario_id, Path(name))
                self.assertIn(expected, str(caught.exception))


class PrepareTest(unittest.TestCase):
    """What SO needs before the data goes in."""

    def test_so_prepare_is_resolved(self):
        """AC4: HOME_NET, Suricata and Sigma rules."""
        self.assertEqual(prepare("S01")["home_net_add"], ["198.71.247.91/32"])
        self.assertEqual(prepare("S10"),
                         {"home_net_add": [], "suricata_rules": ["2009582"], "sigma_rules": []})
        self.assertEqual(prepare("S21")["sigma_rules"],
                         ["d0d2f720-d14f-448d-8242-51ff396a334e",
                          "84c174ab-d3ef-481f-9c86-a50d0b8e3edb",
                          "17d619c1-e020-4347-957e-1d1207455c93"])

    def test_every_evtx_rule_is_collected(self):
        """AC4: each EVTX item's so_rules are in its scenario's Sigma rules."""
        for scenario in manifest.all():
            expected = set()
            for item in scenario["items"]:
                if item["ref"].startswith("evtx:"):
                    expected.update(catalog.get(item["ref"])["so_rules"])
            resolved = prepare(scenario["id"], with_optional=True)["sigma_rules"]
            self.assertEqual(set(resolved), expected, scenario["id"])
            self.assertEqual(len(resolved), len(expected), scenario["id"])  # no repeats

    def test_optional_items_only_when_asked(self):
        """S11's optional item, and its rule, count only with --with-optional."""
        scenario = manifest.load("S11")
        for with_optional, refs in ((False, ["cicids:cic-5"]), (True, ["cicids:cic-5", "evtx:evtx-1"])):
            items = manifest.items_to_load(scenario, catalog, with_optional)
            self.assertEqual([item["ref"] for item in items], refs)
        self.assertEqual(prepare("S11")["sigma_rules"], [])
        self.assertEqual(prepare("S11", True)["sigma_rules"], ["8202070f-edeb-4d31-a010-a26c72ac5600"])

    def test_lists_written_by_hand_are_kept(self):
        """A list in so_prepare is used as it is."""
        scenario = manifest.load("S01")
        scenario["so_prepare"]["home_net_add"] = ["203.0.113.0/24"]
        resolved = manifest.resolve_so_prepare(scenario, catalog)
        self.assertEqual(resolved["home_net_add"], ["203.0.113.0/24"])


class CommandTest(unittest.TestCase):
    """How the command line uses the manifests."""

    def run_cli(self, *argv):
        """Return (exit code, everything that was printed)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_no_data_scenario_exits_3(self):
        """AC6: a scenario with no data prints its rework text and exits with 3."""
        code, out = self.run_cli("S32", "analysis")
        self.assertEqual(code, 3)
        self.assertIn(manifest.load("S32")["rework"], out)

    def test_unknown_scenario_exits_2(self):
        """An id that isn't in the catalogue is a usage error."""
        code, out = self.run_cli("S99", "analysis")
        self.assertEqual(code, 2)
        self.assertIn("no scenario 'S99'", out)
