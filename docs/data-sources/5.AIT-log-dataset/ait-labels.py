#!/usr/bin/env python3
"""Match AIT's labels to the events in Security Onion, per label. Runs on Kali, after ait-ingestion.py.

    python3 ait-labels.py ait-1

AIT labels a log line by file and line number. ait-ingestion.py keeps every line's length, so a line's
byte offset in the shifted copy (~/lab-data/ait/<id>/shifted/<host>/<file>) is the log.offset of its
event in SO. This script:
  1. reads every label file of the testbed and, for each label of each labelled host log, the byte
     offsets of its lines in the shifted copy; a line past the end of the copy was cut (after the
     window end) and is counted as "outside the window"; a file the JSON lists under not_loaded is
     reported with its reason;
  2. sends one query per (label, file) to SO in one ssh session: the events of that host and data
     stream whose log.offset is one of the label's offsets (count, first and last @timestamp);
  3. prints, per label and file: labelled lines, in the window, in SO, missing; and the label's span
     in SO time. A full match is "in SO = in the window".
The network sensors have no line numbers, so their events aren't matched here (by address and time
instead; 5.1.AIT-log-dataset.md, Matching SO events to the labels).

SO is reached as SO_SSH (default onionsec@10.0.2.6): scp and ssh ask for the SO password, then sudo
once. Standard library only (Python 3.9+).
"""
import json
import os
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
JSON_INPUT = HERE / "ait-selected-testbeds.json"
DATA = Path.home() / "lab-data" / "ait"
SO_SSH = os.environ.get("SO_SSH", "onionsec@10.0.2.6")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    ids = {t["id"]: t for t in data["testbeds"]}
    if len(sys.argv) != 2 or sys.argv[1] not in ids:
        sys.exit(f"usage: python3 {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
    tb = ids[sys.argv[1]]
    root, shifted = DATA / tb["testbed"], DATA / tb["id"] / "shifted"
    record_file = shifted / "import-now.json"
    if not record_file.exists() or json.loads(record_file.read_text()).get("status") != "loaded":
        sys.exit(f"No loaded import in {record_file}: run ait-ingestion.py {tb['id']} first.")
    record = json.loads(record_file.read_text())
    print(f"{tb['id']}: {tb['testbed']}, import of {record['now_utc']} (offset {record['offset_seconds']} s), SO {SO_SSH}")

    # 1. Labels -> byte offsets in the shifted copies.
    loaded = {(h["host"], h["file"]): h for h in tb["host_logs"]}
    skipped = {(n["host"], n["file"]): n["why"] for n in tb.get("not_loaded", [])}
    queries, rows = [], []
    print("\n== 1. Labels -> log.offset in the shifted copies ==")
    for lab in sorted((root / "labels").rglob("*")):
        if not lab.is_file():
            continue
        host, rel = lab.relative_to(root / "labels").parts[0], "/".join(lab.relative_to(root / "labels").parts[1:])
        entries = [json.loads(l) for l in lab.read_text(errors="replace").splitlines() if l.strip()]
        by_label = defaultdict(list)
        for e in entries:
            for name in e["labels"]:
                by_label[name].append(e["line"])
        if (host, rel) in skipped:
            for name, lines in sorted(by_label.items()):
                rows.append({"label": name, "file": f"{host}/{rel}", "labelled": len(lines), "window": 0,
                             "note": "not loaded: " + skipped[(host, rel)].split(":")[0]})
            print(f"  {host}/{rel}: {len(entries):,} labelled lines, not loaded (JSON: not_loaded)")
            continue
        h = loaded.get((host, rel))
        copy = shifted / host / Path(rel).name
        if not h or not copy.exists():
            sys.exit(f"{host}/{rel} is labelled but has no shifted copy ({copy}): is it in host_logs?")
        offsets = line_offsets(copy)                  # line number -> byte offset, only lines kept
        print(f"  {host}/{rel}: {len(entries):,} labelled lines, copy has {len(offsets):,} lines")
        for name, lines in sorted(by_label.items()):
            kept = sorted(offsets[n] for n in lines if n in offsets)
            q = {"n": len(queries), "label": name, "file": f"{host}/{rel}", "index": f"logs-{h['dataset']}-ait",
                 "host": tb["hosts"][host]["name"], "labelled": len(lines), "window": len(kept),
                 "body": {"size": 0, "track_total_hits": True,
                          "query": {"bool": {"filter": [{"term": {"host.name": tb["hosts"][host]["name"]}},
                                                        {"terms": {"log.offset": kept}}]}},
                          "aggs": {"t": {"stats": {"field": "@timestamp"}}}}}
            queries.append(q)

    # 2. To SO: one scp, one ssh session.
    bundle = shifted / f"labels-{int(time.time())}"
    (bundle / "q").mkdir(parents=True)
    for q in queries:
        (bundle / "q" / f"{q['n']:03d}.json").write_text(json.dumps(q["body"]))
    (bundle / "manifest.json").write_text(json.dumps([{k: v for k, v in q.items() if k != "body"} for q in queries]))
    (bundle / "run.py").write_text(RUN_PY)
    print(f"\n== 2. {len(queries)} queries to SO: scp {bundle.name}, then ssh (SO password, then sudo once) ==")
    if subprocess.run(["scp", "-q", "-r", str(bundle), f"{SO_SSH}:{bundle.name}"]).returncode != 0:
        sys.exit(f"scp failed. Is SO up on so-net, and is SO_SSH ({SO_SSH}) your SO user@address?")
    r = subprocess.run(["ssh", "-t", SO_SSH, f"python3 ~/{bundle.name}/run.py"])
    if rows:
        print("\nNot loaded (from the JSON):")
        for row in rows:
            print(f"  {row['label']:<28} {row['file']:<74} {row['labelled']:>8,}  {row['note']}")
    shutil.rmtree(bundle)
    if r.returncode != 0:
        sys.exit(f"The queries on SO failed (output above). Its files are in ~/{bundle.name}/ on SO.")


def line_offsets(path):
    """{line number: byte offset} of every line of a file (numbered from 1)."""
    out, pos = {}, 0
    with path.open("rb") as f:
        for n, line in enumerate(f, 1):
            out[n] = pos
            pos += len(line)
    return out


# ---- runs on SO: one so-elasticsearch-query per (label, file), then the table ----
RUN_PY = r'''import json, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
manifest = json.load(open(os.path.join(here, "manifest.json")))
rows, bad = [], 0
for q in manifest:
    body = os.path.join(here, "q", "%03d.json" % q["n"])
    out = subprocess.run(["sudo", "so-elasticsearch-query",
                          q["index"] + "/_search?filter_path=hits.total,aggregations,_shards.failed,error",
                          "-XPOST", "--data-binary", "@" + body], capture_output=True, text=True).stdout
    try:
        r = json.loads(out)
    except ValueError:
        r = {"error": out[:200]}
    if r.get("error") or r.get("_shards", {}).get("failed"):
        so, span = -1, str(r.get("error") or r["_shards"])[:120]
    else:
        so = r["hits"]["total"]["value"]
        t = r["aggregations"]["t"]
        span = "%s -> %s" % (t.get("min_as_string", "-")[:19], t.get("max_as_string", "-")[:19]) if so else "-"
    q.update(so=so, span=span)
    rows.append(q)
    bad += so != q["window"]
json.dump(rows, open(os.path.join(here, "results.json"), "w"), indent=1)
print("\n== 3. Labels in SO (log.offset per host and data stream) ==")
print("%-28s %-74s %9s %9s %9s %8s  %s" % ("label", "file", "labelled", "in window", "in SO", "missing", "span in SO (UTC)"))
for q in rows:
    miss = q["window"] - q["so"] if q["so"] >= 0 else "error"
    print("%-28s %-74s %9s %9s %9s %8s  %s" % (q["label"], q["file"], format(q["labelled"], ","), format(q["window"], ","),
          format(q["so"], ",") if q["so"] >= 0 else "ERROR", miss, q["span"]))
lab, win, so = (sum(q[k] for q in rows if q["so"] >= 0) for k in ("labelled", "window", "so"))
print("\nall (label, file) pairs: labelled %s, in the window %s, in SO %s" % (format(lab, ","), format(win, ","), format(so, ",")))
print("FULL MATCH" if not bad else "%d (label, file) pairs differ: see above" % bad)
print("Results also in " + os.path.join(here, "results.json"))
'''


if __name__ == "__main__":
    main()
