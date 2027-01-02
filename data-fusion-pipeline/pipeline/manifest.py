"""The scenario manifests: what each catalogue scenario loads, read from scenarios/S00.json ... S36.json.

A manifest only names its data items ("cicids:cic-10"). Hashes, rules and expected alerts
stay in the catalogue (catalog.py). The fields are explained in scenarios/schema.md.
"""
import ipaddress
import json
import re
from pathlib import Path

from . import catalog as pipeline_catalog

SCENARIO_DIR = Path(__file__).resolve().parents[1] / "scenarios"

STATUSES = ("ready", "partial", "no-data")
PRIORITIES = ("P1", "P2")
FROM_ITEMS = "from_items"  # "take the values from the catalogue items"

# field: the type its value must have. None in JSON (null) has the type type(None).
REQUIRED = {
    "id": str,
    "family": str,
    "title": str,
    "priority": str,
    "status": str,
    "labs": list,
    "card": (str, type(None)),  # one or the other
    "items": list,
    "so_prepare": dict,
    "checks": list,
    "notes": str,
}
# Only some manifests have these
OPTIONAL = {"missing": str, "rework": str, "partial_items": list}


class ManifestError(Exception):
    """A scenario that doesn't exist, or a manifest with mistakes in it."""


# --- Reading ---------------------------------------------------------------

def load(scenario_id, folder=SCENARIO_DIR):
    """Return the manifest of one scenario, e.g. "S01". Stops if the file has mistakes."""
    path = folder / f"{scenario_id}.json"
    if not path.exists():
        raise ManifestError(f"no scenario '{scenario_id}' in the catalogue: see --list")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as problem:
        raise ManifestError(f"{path.name} is not valid JSON: {problem}")

    problems = validate(manifest, pipeline_catalog)
    if not problems and manifest["id"] != scenario_id:
        problems = [f"id is {manifest['id']}, but the file is {path.name}"]
    if problems:
        raise ManifestError(f"{path.name} has mistakes:\n  " + "\n  ".join(problems))
    return manifest


def all(folder=SCENARIO_DIR):
    """Return every manifest, in id order. (In this file, it replaces Python's own all().)"""
    return [load(path.stem, folder) for path in sorted(folder.glob("S*.json"))]  # stem: name without .json


# --- Checking --------------------------------------------------------------

def validate(manifest, catalog):
    """Check a manifest against the rules in schema.md. Return the mistakes as a list of texts."""
    problems = check_fields(manifest)
    if problems:
        return problems  # the checks below need every field to be there, with the right type
    return (check_values(manifest)
            + check_items(manifest, catalog)
            + check_so_prepare(manifest["so_prepare"])
            + check_checks(manifest["checks"]))


def check_fields(manifest):
    """Every required field is there, no unknown ones, and each has the right type."""
    if not isinstance(manifest, dict):
        return ["the manifest must be a JSON object: { ... }"]
    problems = []
    for field in REQUIRED:
        if field not in manifest:
            problems.append(f"'{field}' is missing")
    known = {**REQUIRED, **OPTIONAL}  # both dictionaries in one
    for field, value in manifest.items():
        if field not in known:
            problems.append(f"'{field}' is not a manifest field")
        elif not isinstance(value, known[field]):
            problems.append(f"'{field}' has the wrong type")
    return problems


def check_values(manifest):
    """The allowed values, and the fields that depend on the status."""
    problems = []
    if not re.fullmatch(r"S[0-9]{2}", manifest["id"]):
        problems.append(f"id '{manifest['id']}' is not S and two digits")
    if manifest["family"] != manifest["id"][:2]:
        problems.append(f"family '{manifest['family']}' doesn't match the id")
    if not manifest["title"]:
        problems.append("title is empty")
    if manifest["priority"] not in PRIORITIES:
        problems.append(f"priority '{manifest['priority']}': use {', '.join(PRIORITIES)}")
    for lab in manifest["labs"]:
        if not isinstance(lab, str):
            problems.append(f"lab {lab} must be a text such as \"L2\"")

    status = manifest["status"]
    if status not in STATUSES:
        problems.append(f"status '{status}': use {', '.join(STATUSES)}")
    if status == "partial" and not manifest.get("missing"):
        problems.append("a partial scenario needs 'missing': what isn't measured yet")
    if status == "no-data":
        if not manifest.get("rework"):
            problems.append("a no-data scenario needs 'rework': what data would fill the gap")
        if manifest["items"]:
            problems.append("a no-data scenario has no items: use 'partial_items'")
    elif not manifest["items"]:
        problems.append(f"a {status} scenario needs at least one item")
    return problems


def check_items(manifest, catalog):
    """Every item has a role and a reference that exists in the catalogue, used once."""
    problems = []
    refs = []
    for item in manifest["items"]:
        if not isinstance(item, dict) or not item.get("ref") or not item.get("role"):
            problems.append(f"item {item} needs 'ref' and 'role'")
            continue
        for key in item:
            if key not in ("ref", "role", "optional"):
                problems.append(f"item {item['ref']}: '{key}' is not an item field")
        if not isinstance(item.get("optional", False), bool):
            problems.append(f"item {item['ref']}: 'optional' must be true or false")
        refs.append(item["ref"])

    for ref in refs + manifest.get("partial_items", []):
        if not isinstance(ref, str):
            problems.append(f"item {ref}: a reference is a text such as \"cicids:cic-10\"")
            continue
        try:
            found = catalog.get(ref)
        except catalog.CatalogError as problem:
            problems.append(str(problem))
            continue
        # The catalogue also accepts "cic-10". Manifests always use the full form.
        if found["ref"] != ref:
            problems.append(f"item '{ref}': write the full reference, {found['ref']}")
        if refs.count(ref) > 1:
            problems.append(f"item '{ref}' is listed twice")
    return problems


def check_so_prepare(so_prepare):
    """The three settings are there. Each is a list of texts, or "from_items" where that's allowed."""
    problems = []
    for key in ("home_net_add", "suricata_rules", "sigma_rules"):
        value = so_prepare.get(key)
        # Suricata rules are always listed by hand: only the ones that are off by default.
        from_items_allowed = key != "suricata_rules"
        if from_items_allowed and value == FROM_ITEMS:
            continue
        if not isinstance(value, list):
            message = f"so_prepare.{key} must be a list"
            if from_items_allowed:
                message += ' or "from_items"'
            problems.append(message)
            continue
        for entry in value:
            if not isinstance(entry, str):
                problems.append(f"so_prepare.{key}: {entry} must be a text, in quotes")
            elif key == "home_net_add" and not is_network(entry):
                problems.append(f"so_prepare.{key}: '{entry}' is not a network such as 203.0.113.0/24")
    for key in so_prepare:
        if key not in ("home_net_add", "suricata_rules", "sigma_rules"):
            problems.append(f"so_prepare.{key} is not a setting")
    return problems


def is_network(text):
    """True for "203.0.113.0/24" or a single address."""
    try:
        ipaddress.ip_network(text)
    except ValueError:
        return False
    return True


def check_checks(checks):
    """Every scenario check says what it proves, how to ask SO, and the right answer."""
    problems = []
    for check in checks:
        if not isinstance(check, dict) or set(check) != {"name", "query", "expected"}:
            problems.append(f"check {check} needs exactly 'name', 'query' and 'expected'")
    return problems


# --- Using a manifest ------------------------------------------------------

def items_to_load(manifest, catalog, with_optional=False):
    """Return the catalogue items in load order. Optional ones only if asked for."""
    chosen = []
    for item in manifest["items"]:
        if with_optional or not item.get("optional", False):
            chosen.append(catalog.get(item["ref"]))
    return chosen


def resolve_so_prepare(manifest, catalog, with_optional=False):
    """Return so_prepare with every "from_items" replaced by the values of the items."""
    items = items_to_load(manifest, catalog, with_optional)
    resolved = dict(manifest["so_prepare"])  # a copy: the manifest itself doesn't change
    if resolved["home_net_add"] == FROM_ITEMS:
        resolved["home_net_add"] = home_nets_of(items)
    if resolved["sigma_rules"] == FROM_ITEMS:
        resolved["sigma_rules"] = sigma_rules_of(items)
    return resolved


def home_nets_of(items):
    """Return the public victims' networks: "[198.71.247.91]" in an item gives "198.71.247.91/32"."""
    networks = []
    for item in items:
        text = item.get("home_net", "").strip("[]")
        for address in text.split(","):
            if address.strip():
                # ip_network adds the /32 to a single address
                network = str(ipaddress.ip_network(address.strip()))
                if network not in networks:
                    networks.append(network)
    return networks


def sigma_rules_of(items):
    """Return the Sigma rule ids of the EVTX items, without repeats."""
    rules = []
    for item in items:
        if item["source"] != "evtx":  # the so_rules of live items are Suricata rules
            continue
        for rule in item["so_rules"]:
            if rule not in rules:
                rules.append(rule)
    return rules
