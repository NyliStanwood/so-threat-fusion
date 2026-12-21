#!/usr/bin/env python3
"""Import one EVTX-ATTACK-SAMPLES file into Security Onion with so-import-evtx.

Run on the SO VM (so-import-evtx only exists there):
    python3 evtx-ingestion.py id-4

Steps: download the file from the pinned commit (or reuse it) and check its SHA-256; stop if SO
already imported it; check that the sample's Sigma rules (so_rules in the JSON) are enabled;
run so-import-evtx; wait for the events and print where to find them and whether alerts can come.

Why the rules are checked first: SO imports a file only once (its MD5 is the import.id), and
ElastAlert only checks events with a recent @timestamp. A rule enabled after the import never
sees the events.

Why Sysmon files get a warning: SO keeps their original date (2018-2022) as @timestamp, so they
sit on that old day in Hunt and raise no Sigma alert. Security and PowerShell files are stamped
at the import time and do alert. (Shifting Sysmon dates: the "EVTX import-now" task, phase 0.)

Files go to ~/lab-data/evtx/<id>/ (the same place evtx-analysis.py uses on Kali).
Standard library only (Python 3.9+): SO is Salt-managed, nothing is pip-installed there.
"""
import datetime
import hashlib
import json
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

JSON_INPUT = Path(__file__).resolve().parent / "evtx-selected-samples.json"
WAIT_SECONDS = 120  # how long to wait for the events to reach Elasticsearch


def main():
    # One positional argument: a sample id from the JSON. "s" is that sample's entry.
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    samples = data["samples"]
    ids = [x["id"] for x in samples]
    if len(sys.argv) != 2 or sys.argv[1] not in ids:
        sys.exit(f"usage: python3 {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
    s = next(x for x in samples if x["id"] == sys.argv[1])
    print(f"{s['id']}: {s['title']} ({', '.join(s['technique'])}), channel {s['channel']}")

    if not shutil.which("so-import-evtx"):
        sys.exit("so-import-evtx not found: run this on the SO VM.")

    # 1. The file: download it (pinned commit) if missing, then check size and SHA-256.
    folder = Path.home() / "lab-data" / "evtx" / s["id"]
    folder.mkdir(parents=True, exist_ok=True)
    evtx = folder / Path(s["path"]).name
    if evtx.exists():
        print(f"Already downloaded: {evtx}")
    else:
        # quote(): the repo paths have spaces ("Credential Access/..."), which URLs can't hold
        url = f"{data['repo']}/{data['commit']}/{urllib.parse.quote(s['path'])}"
        print(f"Downloading {url}")
        download(url, evtx)
    content = evtx.read_bytes()
    if len(content) != s["size"]:
        sys.exit(f"Size {len(content)} bytes, expected {s['size']}: delete {evtx} and retry.")
    if hashlib.sha256(content).hexdigest() != s["sha256"]:
        sys.exit(f"SHA-256 doesn't match the JSON: delete {evtx} and retry.")
    print("Size and SHA-256 OK")

    # 2. Already imported? so-import-evtx names the import after the file's MD5 and skips the
    # file when /nsm/import/<md5> exists. Checked here so we can say what to do about it.
    # sudo: /nsm/import belongs to root.
    import_id = hashlib.md5(content).hexdigest()
    print(f"import.id (MD5): {import_id}")
    if subprocess.run(["sudo", "test", "-d", f"/nsm/import/{import_id}"]).returncode == 0:
        print(f"\nAlready imported: SO won't import it again. In Hunt or Dashboards: import.id:{import_id}")
        print("To import it again (e.g. after enabling a rule), delete this import first:")
        print(f"  sudo so-elasticsearch-query 'logs-import-so/_delete_by_query?q=import.id:{import_id}' -XPOST")
        print(f"  sudo rm -rf /nsm/import/{import_id}")
        return

    # 3. Sysmon or not: decides the date the events get, and whether alerts can come at all.
    sysmon = s["channel"].lower().startswith("sysmon")
    if sysmon:
        print("\nWARNING: Sysmon file. SO keeps the events' original date (years ago), so:")
        print("  - they won't show under 'last 24 hours': set the time range to their original day")
        print("    (printed below, after the import);")
        print("  - no Sigma alert will come, even with the rule enabled (ElastAlert only checks")
        print("    recent events). Use the expected detections from evtx-analysis.py (Hayabusa) instead.")
    else:
        # Rules only matter when alerts can come. Each id is a Sigma rule's publicId in SO
        # (the Sigma id evtx-analysis.py prints, not Hayabusa's RuleID). Queried by publicId: SOC's search box also matches pieces of it.
        if not check_rules(s) and not confirm("Import anyway? Rules enabled later won't see these events. [y/N] "):
            sys.exit("Nothing imported. Enable the rules in SOC > Detections, then run this again.")

    # 4. Import. so-import-evtx prints its own link and time range: for Security and PowerShell
    # files that range is the original day, which is wrong (the events are stamped now).
    started = datetime.datetime.now(datetime.timezone.utc)
    print(f"\nImport started at {started:%Y-%m-%d %H:%M:%S} UTC")
    rc = subprocess.run(["sudo", "so-import-evtx", str(evtx)]).returncode
    if rc != 0:
        sys.exit(f"so-import-evtx failed (exit {rc}).")

    # 5. Wait for the events: SO's Elastic Agent reads the converted file in the background.
    print(f"\nWaiting for the events in logs-import-so (up to {WAIT_SECONDS} s)...")
    count, last = 0, -1
    deadline = time.time() + WAIT_SECONDS
    while time.time() < deadline:
        count = (es(f"logs-import-so/_count?q=import.id:{import_id}") or {}).get("count", 0)
        if count and count == last:  # two equal counts in a row: done arriving
            break
        last = count
        time.sleep(10)
    if not count:
        sys.exit(f"No events yet. Check later in Hunt: import.id:{import_id} (Sysmon: original day; others: now).")
    first = es(f"logs-import-so/_search?q=import.id:{import_id}&size=1"
               "&_source_includes=@timestamp,event.created,event.dataset") or {}
    src = (first.get("hits", {}).get("hits") or [{}])[0].get("_source", {})
    stamp = src.get("@timestamp", "")
    created = src.get("event", {}).get("created", "")
    print(f"{count} events, event.dataset {src.get('event', {}).get('dataset', '?')}")
    print(f"  @timestamp {stamp}   original time (event.created) {created}")

    # 6. Where to look. Decided from the stored @timestamp, not only the JSON's channel, so a
    # channel not tested yet (System, id-11) is reported as it really came out.
    query = f"import.id:{import_id}"
    old = stamp[:10] < (started - datetime.timedelta(days=1)).date().isoformat()
    print("\nWhere to find them (Hunt or Dashboards):")
    print(f"  query: {query}")
    if old:
        day = stamp[:10]
        print(f"  time range: {day} (the original day, UTC), not the last hours.")
        print("  Alerts: none expected. The events keep their old date, which ElastAlert doesn't check.")
        if not sysmon:
            print(f"  Note: the JSON says channel {s['channel']}, but the events kept their old date.")
    else:
        print(f"  time range: from {started:%Y-%m-%d %H:%M} UTC (import time; the original date is only in event.created).")
        print("  They drop out of 'last 1 hour' an hour after the import.")
        if s["so_rules"]:
            print("  Alerts: about 2 minutes after the import, on the Alerts page. Or:")
            for pid in s["so_rules"]:
                print(f"    sudo so-elasticsearch-query 'logs-detections.alerts-so/_count?q=rule.uuid:{pid}'")
        else:
            print("  Alerts: no so_rules in the JSON for this sample, so none expected from the listed rules.")


def check_rules(s):
    """Print each so_rules id with its title and state. True if all exist and are enabled."""
    if not s["so_rules"]:
        print("\nNo so_rules in the JSON for this sample (its expected rules aren't in SO, or the ids")
        print("aren't filled in yet): no Sigma alert to wait for.")
        return True
    print("\nSigma rules for this sample (SO > Detections):")
    ok = True
    for pid in s["so_rules"]:
        r = es(f"so-detection/_search?q=so_detection.publicId:{pid}"
               "&_source_includes=so_detection.title,so_detection.isEnabled") or {}
        hits = r.get("hits", {}).get("hits", [])
        if not hits:
            print(f"  NOT IN SO  {pid}")
            ok = False
            continue
        d = hits[0]["_source"]["so_detection"]
        print(f"  {'enabled ' if d['isEnabled'] else 'DISABLED'}  {pid}  {d['title']}")
        if not d["isEnabled"]:
            ok = False
            print(f"    Enable it: SOC > Detections, search {pid}, and check the publicId column")
            print("    (the search also lists rules that only share part of the id).")
    return ok


def es(path):
    """GET an Elasticsearch path with SO's own query tool and return the parsed JSON, or None."""
    r = subprocess.run(["sudo", "so-elasticsearch-query", path], capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        print(f"  (query failed: {path})")
        return None


def confirm(prompt):
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:  # no keyboard (e.g. run from another script): the safe answer is no
        return False


def download(url, dest):
    """Save url to dest. Written to <dest>.part first and renamed at the end, so an interrupted
    download never looks like a finished file on the next run."""
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=120) as r, tmp.open("wb") as f:
        shutil.copyfileobj(r, f)
    tmp.rename(dest)


if __name__ == "__main__":
    main()
