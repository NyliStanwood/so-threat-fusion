#!/usr/bin/env python3
"""Scan every EVTX file of EVTX-ATTACK-SAMPLES for two problems before choosing samples.

Run inside the Kali VM (no arguments):
    python evtx-scan.py

For each .evtx file in the repository, at the commit pinned in evtx-selected-samples.json:
  1. Log cleared: does it hold a "log cleared" event (Security 1102 or System 104), and is it
     the first event? The dataset's author often cleared the log before recording a technique,
     which leaves a high-severity alert that isn't part of the attack.
  2. Lab IPs: does any field hold an IP inside one of our own lab ranges (LAB_NETS below)?
     Imported events with such IPs would look like hosts of our lab in SO.
Prints a summary and writes the full table to ~/lab-data/evtx-scan/scan.tsv (tab-separated,
opens in a spreadsheet). Files are downloaded once to ~/lab-data/evtx-scan/files/ and reused.
Parsing uses evtx_dump through evtx-analysis.py (same pinned tool, same checks). Standard
library only (Python 3.9+).
"""
import importlib.util
import ipaddress
import json
import re
import sys
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN = Path.home() / "lab-data" / "evtx-scan"

# Our lab's address ranges (see the install scripts and 0.2.Kali-smoke-tests.md).
LAB_NETS = {
    "so-net": ipaddress.ip_network("10.0.2.0/24"),           # NAT network: SO, Kali management
    "victim": ipaddress.ip_network("192.168.100.0/24"),      # internal-net victims (RFC 1918)
    "attacker-doc1": ipaddress.ip_network("203.0.113.0/24"),  # documentation ranges used as the
    "attacker-doc2": ipaddress.ip_network("198.51.100.0/24"),  # "external" attacker in tests
}
CLEARED = {("Security", "1102"), ("System", "104")}
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

# Reuse evtx-analysis.py (its file name has a dash, so it's loaded by path, not imported by name)
spec = importlib.util.spec_from_file_location("evtx_analysis", HERE / "evtx-analysis.py")
ea = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ea)


def main():
    data = json.loads(ea.JSON_INPUT.read_text(encoding="utf-8"))
    in_set = {s["path"]: s["id"] for s in data["samples"]}
    dump = ea.tool_evtx_dump()
    if not dump:
        sys.exit("evtx_dump isn't available: nothing to scan with.")

    # List of files: GitHub's API gives the whole tree of the pinned commit in one request.
    # The raw URL in the JSON looks like https://raw.githubusercontent.com/<owner>/<repo>.
    owner_repo = urllib.parse.urlparse(data["repo"]).path.strip("/")
    api = f"https://api.github.com/repos/{owner_repo}/git/trees/{data['commit']}?recursive=1"
    req = urllib.request.Request(api, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        tree = json.load(r)
    files = sorted(t["path"] for t in tree["tree"] if t["type"] == "blob" and t["path"].endswith(".evtx"))
    print(f"{len(files)} .evtx files at commit {data['commit'][:7]}\n")

    (SCAN / "files").mkdir(parents=True, exist_ok=True)
    rows = []
    for n, path in enumerate(files, 1):
        local = SCAN / "files" / path.replace("/", "__")  # flat folder, unique names
        print(f"[{n}/{len(files)}] {path}", flush=True)
        try:
            if not local.exists():
                ea.download(f"{data['repo']}/{data['commit']}/{urllib.parse.quote(path)}", local)
            records = ea.parse_records(dump, local, SCAN / "last-records.jsonl")
        except Exception as e:  # one bad file mustn't stop the scan
            rows.append({"path": path, "error": str(e)[:100]})
            continue
        if records is None:
            rows.append({"path": path, "error": "evtx_dump failed"})
            continue
        rows.append(check(path, records, in_set.get(path, "")))

    write_table(rows)
    summary(rows)


def check(path, records, set_id):
    """The facts for one file: size, dates, channels, cleared log, lab IPs."""
    meta = [ea.system(ev) for ev in records]
    order = sorted(range(len(meta)), key=lambda i: meta[i]["time"])  # event indexes by time
    cleared = [i for i, m in enumerate(meta) if (m["channel"], m["id"]) in CLEARED]
    if not cleared:
        cleared_state = "no"
    elif order and order[0] in cleared:
        cleared_state = "first"  # the file starts with it: the author's clean-up
    else:
        cleared_state = "later"  # cleared during the recording: may be part of the technique

    # Every IPv4 address in any field (System included: some events hold IPs in odd places)
    ips = Counter()
    for ev in records:
        for values in ea.fields(ev).values():
            for value in values:
                ips.update(IPV4.findall(value))
    lab_hits = []
    for ip in sorted(ips):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:  # e.g. a version number like 10.0.17763.1 cut to four parts
            continue
        lab_hits += [f"{ip} ({name})" for name, net in LAB_NETS.items() if addr in net]

    times = sorted(m["time"] for m in meta if m["time"])
    return {
        "path": path,
        "in_set": set_id,
        "records": len(records),
        "first": times[0][:10] if times else "",
        "last": times[-1][:10] if times else "",
        "channels": ", ".join(c for c, _ in Counter(m["channel"] for m in meta).most_common(3)),
        "cleared": cleared_state,
        "lab_ips": ", ".join(lab_hits),
        "all_ips": len(ips),
        "error": "",
    }


COLUMNS = ["path", "in_set", "records", "first", "last", "channels", "cleared", "lab_ips",
           "all_ips", "error"]


def write_table(rows):
    out = SCAN / "scan.tsv"
    with out.open("w", encoding="utf-8") as f:
        f.write("\t".join(COLUMNS) + "\n")
        for row in rows:
            f.write("\t".join(str(row.get(c, "")) for c in COLUMNS) + "\n")
    print(f"\nFull table: {out}")


def summary(rows):
    ok = [r for r in rows if not r.get("error")]
    clean = [r for r in ok if r["cleared"] == "no" and not r["lab_ips"]]
    print(f"\nScanned {len(ok)} of {len(rows)} files ({len(rows) - len(ok)} errors)")
    print(f"  cleared log first: {sum(r['cleared'] == 'first' for r in ok)}")
    print(f"  cleared log later: {sum(r['cleared'] == 'later' for r in ok)}")
    print(f"  lab-range IPs:     {sum(bool(r['lab_ips']) for r in ok)}")
    print(f"  clean (neither):   {len(clean)}")

    print("\nCurrent set (in_set):")
    for r in sorted((r for r in ok if r["in_set"]), key=lambda r: int(r["in_set"].split("-")[1])):
        flags = [f"cleared={r['cleared']}"] + ([f"lab IPs: {r['lab_ips']}"] if r["lab_ips"] else [])
        print(f"  {r['in_set']:<6} {r['path']}\n         {'; '.join(flags)}")
    for r in rows:
        if r.get("error"):
            print(f"  ERROR {r['path']}: {r['error']}")


if __name__ == "__main__":
    main()
