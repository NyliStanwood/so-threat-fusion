#!/usr/bin/env python3
"""Import one EVTX-ATTACK-SAMPLES file into Security Onion with so-import-evtx.

Run on the SO VM (so-import-evtx only exists there):
    python evtx-ingestion.py evtx-4

Steps: download the file from the pinned commit (or reuse it) and check its SHA-256; stop if SO
already imported it; check that the sample's Sigma rules (so_rules in the JSON) are enabled;
run so-import-evtx --shift <now>; wait for the events and print where to find them and which
alerts to expect.

Why the rules are checked first: SO imports a file only once (its MD5 is the import.id), and
ElastAlert only checks events with a recent @timestamp. A rule enabled after the import never
sees the events.

Why --shift <now>: so-import-evtx's own option. Its timeshift.py (in the so-pcaptools container)
moves @timestamp, event.created and Sysmon's UtcTime so the newest event lands at the given date,
keeping the gaps between events. Without it Sysmon events keep their 2018-2022 date and never
alert, and Security/PowerShell events all get the same import time. The price: the original
dates aren't kept anywhere in Elasticsearch (event.created and message are shifted too); they're
in the evtx-analysis.py output (Hayabusa timeline) and the .evtx itself.

Expected alerts: "so_alerts" in the JSON (publicId -> count), measured on SO on 2026-12-21, with
"so_alerts_note" saying why the other so_rules don't fire (rules broken in SO, or the
winlog.provider_name gap of imported files). The script prints them; it doesn't check them.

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
        sys.exit(f"usage: python {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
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
    sha = hashlib.sha256(content).hexdigest()
    if not s["sha256"]:  # a sample added before its first download
        print(f"SHA-256: {sha}\n  Not in the JSON yet: paste it as \"sha256\" for {s['id']} and commit.")
    elif sha != s["sha256"]:
        sys.exit(f"SHA-256 doesn't match the JSON: delete {evtx} and retry.")
    else:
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

    # 3. The rules. Each id is a Sigma rule's publicId in SO (the Sigma id evtx-analysis.py
    # prints, not Hayabusa's RuleID). Queried by publicId: SOC's search box also matches pieces of it.
    if not check_rules(s) and not confirm("Import anyway? Rules enabled later won't see these events. [y/N] "):
        sys.exit("Nothing imported. Enable the rules first: python so-enable-detections.py "
                 + " ".join(s["so_rules"]) + "   (same folder), then run this again.")

    # 4. Import, shifted so the newest event lands now (whole seconds, UTC: the format
    # timeshift.py reads). so-import-evtx then prints a link and range for today.
    started = datetime.datetime.now(datetime.timezone.utc)
    shift = started.strftime("%Y-%m-%d %H:%M:%S")
    print(f"\nImport started at {shift} UTC, shifted so the last event is at that time")
    rc = subprocess.run(["sudo", "so-import-evtx", "--shift", shift, str(evtx)]).returncode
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
        sys.exit(f"No events yet. Check later in Hunt: import.id:{import_id} (time range: today).")
    # Oldest and newest @timestamp: with the shift, the newest is the import time and the oldest
    # shows how long the attack took
    span = es(f"logs-import-so/_search?q=import.id:{import_id}&size=0",
              {"aggs": {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}}) or {}
    aggs = span.get("aggregations", {})
    oldest = aggs.get("first", {}).get("value_as_string", "")
    newest = aggs.get("last", {}).get("value_as_string", "")
    print(f"{count} events, @timestamp from {oldest} to {newest}")

    # 6. Where to look. Checked against the stored date, in case the shift didn't apply.
    query = f"import.id:{import_id}"
    print("\nWhere to find them (Hunt or Dashboards):")
    print(f"  query: {query}")
    if newest[:10] < (started - datetime.timedelta(days=1)).date().isoformat():
        print(f"  time range: {oldest[:10]} to {newest[:10]} (UTC): the shift did NOT apply, the events kept")
        print("  their original dates. No alerts expected (ElastAlert only checks recent events).")
        return
    print(f"  time range: from {oldest[:16].replace('T', ' ')} UTC. They drop out of 'last 1 hour'"
          " an hour after the import.")
    print("  Original dates: not in SO (shifted); see evtx-analysis.py's timeline for this sample.")
    # 7. Expected alerts: from the JSON ("so_alerts": publicId -> count, measured on SO; the note
    # says why the other rules in so_rules don't fire)
    expected = s.get("so_alerts", {})
    print(f"\nExpected alerts in SO: {sum(expected.values())}")
    for pid, n in expected.items():
        print(f"  {n} x {pid}")
    if s.get("so_alerts_note"):
        print(f"  Note: {s['so_alerts_note']}")
    if expected:
        print("They arrive 2 to 5 minutes after the import, one rule at a time (Alerts page). Count per rule:")
        print(f"  sudo so-elasticsearch-query 'logs-detections.alerts-so/_search?q=event_data.import.id:{import_id}&size=0'"
              " -XPOST -d '{\"aggs\":{\"r\":{\"terms\":{\"field\":\"rule.uuid\"}}}}' | python -m json.tool")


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


def es(path, body=None):
    """Query Elasticsearch with SO's own tool (GET, or POST with a JSON body) and return the
    parsed answer, or None. so-elasticsearch-query already sends the Content-Type header."""
    cmd = ["sudo", "so-elasticsearch-query", path]
    if body is not None:
        cmd += ["-XPOST", "-d", json.dumps(body)]
    r = subprocess.run(cmd, capture_output=True, text=True)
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
