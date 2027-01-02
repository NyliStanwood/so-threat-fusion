"""The catalogue: every data item the pipeline can load, read from the files in catalog/.

An item is a dictionary. Its reference is "<source>:<id>", e.g. "cicids:cic-10".
Each file holds a list of entries plus shared facts (where to download from);
load() adds to every item the shared facts it needs.
"""
import difflib
import json
from pathlib import Path

CATALOG_DIR = Path(__file__).resolve().parents[1] / "catalog"

# source: (the key of the list inside <source>.json, the shared facts its items need)
SOURCES = {
    "mta": ("exercises", ("site",)),
    "evtx": ("samples", ("repo", "commit")),
    "cicids": ("slices", ("mirror",)),
    "ait": ("testbeds", ("record", "download", "files")),
    "live": ("tests", ("script",)),
}


class CatalogError(Exception):
    """A reference or source that the catalogue doesn't have."""


def load_source(source, folder):
    """Return the items of one file, e.g. cicids.json."""
    data = json.loads((folder / f"{source}.json").read_text(encoding="utf-8"))
    list_key, shared = SOURCES[source]
    items_found = []
    for entry in data[list_key]:
        item = dict(entry)  # a copy
        item["source"] = source
        item["ref"] = f"{source}:{item['id']}"
        # setdefault: add the key only if the entry doesn't have it
        item.setdefault("technique_inferred", [])
        for key in shared:
            item[key] = data[key]
        if source == "cicids":
            item["day_file"] = data["files"][item["day"]]  # name, size, sha256 of the day's capture
        items_found.append(item)
    return items_found


def load(folder=CATALOG_DIR):
    """Return every item of every source."""
    everything = []
    for source in SOURCES:
        everything.extend(load_source(source, folder))
    return everything


def items(source=None):
    """Return all items, or those of one source such as "mta"."""
    if source is None:
        return load()
    if source not in SOURCES:
        raise CatalogError(f"no source '{source}': use {', '.join(SOURCES)}")
    return load_source(source, CATALOG_DIR)


def get(ref):
    """Return one item by "cicids:cic-10", or by "cic-10" if only one source has that id."""
    everything = load()
    matches = []
    for item in everything:
        if ref in (item["ref"], item["id"]):
            matches.append(item)
    if len(matches) == 1:
        return matches[0]
    if matches:
        refs = ", ".join(item["ref"] for item in matches)
        raise CatalogError(f"'{ref}' is in several sources, say which: {refs}")

    names = [item["ref"] for item in everything] + [item["id"] for item in everything]
    # cutoff=0: always suggest the 3 most similar names, however different they are
    close = difflib.get_close_matches(ref, names, n=3, cutoff=0)
    raise CatalogError(f"no item '{ref}' in the catalogue. Closest: {', '.join(close)}")
