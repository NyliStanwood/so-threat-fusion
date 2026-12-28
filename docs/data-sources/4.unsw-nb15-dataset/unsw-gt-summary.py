#!/usr/bin/env python3
"""Summarise UNSW-NB15's ground truth (NUSW-NB15_GT.csv), to choose the slices.

Run on Kali, after `python3 unsw-download.py csv`:
    python3 unsw-gt-summary.py

Reads ~/lab-data/unsw/csv/NUSW-NB15_GT.csv and checks its SHA-256 against unsw-selected-slices.json.
Prints, for the whole file: rows that don't parse cleanly, duplicates, the same flow under two
categories, the commonest attack names and CVEs. Then for each run (the two capture days):
  - time span (UTC) and rate, rows per category, attackers, victims, /24 ranges, protocols;
  - rows per hour and per category;
  - 15- and 30-minute windows holding all nine categories (candidates for unsw-1 / unsw-2);
  - quiet stretches, where no GT attack is active (candidates for unsw-3).
Writes ~/lab-data/unsw/gt-per-minute.csv (rows per minute and category), for the slice choice and
the clock check against capinfos.

Times in the GT are epoch seconds, so everything here is UTC (the lab clock was AEDT, UTC+11).
What the file looks like (checked 2026-12-28 on the pinned copy):
  - valid CSV: 188,913 lines but 174,347 records, because some quoted names span several lines;
    names holding a comma are quoted, so every record has the header's 12 fields;
  - 3,577 records (Fuzzers, nearly all) have a junk name: the real name, then up to 170 lines of
    tab-separated text with no times, and "NULL" as reference. Their first nine fields are fine;
    only the name's first part (up to the first tab or newline) is kept;
  - categories carry stray spaces (" Fuzzers ") and "Backdoors" next to "Backdoor": both cleaned.
Standard library only (Python 3.9+). The GT holds no packets, so no VM check.
"""
import bisect
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

JSON_INPUT = Path(__file__).resolve().parent / "unsw-selected-slices.json"
DATA_DIR = Path.home() / "lab-data" / "unsw"
GT_ID = "csv/NUSW-NB15_GT.csv"
OUT_MINUTES = DATA_DIR / "gt-per-minute.csv"

CATS = ["Exploits", "Fuzzers", "Reconnaissance", "DoS", "Backdoor", "Analysis", "Shellcode", "Worms",
        "Generic"]
CAT_ALIASES = {"Backdoors": "Backdoor"}   # the flow CSVs use both spellings; check the GT too
RUN_GAP = 6 * 3600       # a gap this long between attacks separates the two capture days
WINDOWS = (15, 30)       # slice lengths (minutes) for unsw-1 / unsw-2
TOP_WINDOWS = 5          # candidates shown per list
QUIET_MIN = 10           # shortest quiet stretch shown (minutes)
TOP_QUIET = 10
JUNK = re.compile(r"[\t\r\n]")    # a junk name's extra text starts at the first tab or newline
URL =re.compile(r"\s*\(https?://[^)]*\)")
CVE = re.compile(r"CVE (\d{4}-\d+)")


def main():
    if len(sys.argv) != 1:
        sys.exit(f"usage: python3 {sys.argv[0]}   (no arguments)")
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    gt = DATA_DIR / GT_ID
    if not gt.exists():
        sys.exit(f"No {gt}: run `python3 unsw-download.py csv` first.")
    check_sha(gt, data["files"].get(GT_ID, {}).get("sha256"))

    rows, issues = read_gt(gt)
    rows.sort(key=lambda r: (r["start"], r["last"]))
    print_global(rows, issues)

    runs = split_runs(rows)
    minute_lines = []
    for i, run in enumerate(runs, 1):
        minute_lines += print_run(i, run)
    with OUT_MINUTES.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["run", "minute_utc", "rows"] + CATS + ["other"])
        w.writerows(minute_lines)
    print(f"\nRows per minute and category: {OUT_MINUTES}")
    print("Next: download file 1 of a run, `TZ=UTC capinfos -a -e -c -u` it, and compare its first"
          " packet with the run's first GT row above (clock check).")


def check_sha(path, pinned):
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    if not pinned:
        print(f"Warning: no SHA-256 pinned for {GT_ID} in {JSON_INPUT.name}; got {h.hexdigest()}")
    elif h.hexdigest() != pinned:
        sys.exit(f"{path}: SHA-256 {h.hexdigest()} doesn't match the JSON ({pinned}). Download it again.")


def read_gt(path):
    """Parse every record. Returns (rows, issues): rows are dicts; issues maps what didn't parse
    cleanly to the file lines where it happened (the line where the record ends)."""
    rows, issues = [], defaultdict(list)
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        width = len(next(reader))              # 12: ... Attack Name, Attack Reference, "."
        for f in reader:
            n = reader.line_num
            if not f or not "".join(f).strip():
                continue
            if len(f) != width:
                issues[f"{len(f)} fields instead of {width}, skipped"].append(n)
                continue
            name, ref = f[9], f[10]
            if JUNK.search(name):
                issues["junk name (tab-separated lines inside it), first part kept"].append(n)
                name = JUNK.split(name, 1)[0]
            try:
                start, last = int(f[0]), int(f[1])
                sport, dport = int(f[6] or 0), int(f[8] or 0)
            except ValueError:
                issues["times or ports not numbers, skipped"].append(n)
                continue
            raw_cat = f[2].strip()
            cat = CAT_ALIASES.get(raw_cat, raw_cat)
            if raw_cat != f[2] or raw_cat in CAT_ALIASES:
                issues[f"category spelled {f[2]!r}, counted as {cat}"].append(n)
            if last < start:
                issues["last time before start time"].append(n)
            rows.append({"start": start, "last": last, "cat": cat, "sub": f[3].strip(),
                         "proto": f[4].strip().lower(), "src": f[5].strip(), "sport": sport,
                         "dst": f[7].strip(), "dport": dport, "name": URL.sub("", name).strip(),
                         "cves": CVE.findall(ref)})
    return rows, issues


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def hm(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%H:%M")


def print_global(rows, issues):
    print(f"{GT_ID}: {len(rows):,} attack rows")
    for what, lines in issues.items():
        print(f"  {len(lines):,} rows: {what} (first lines: {', '.join(map(str, lines[:5]))})")

    exact = Counter(tuple((k, tuple(v) if isinstance(v, list) else v) for k, v in r.items()) for r in rows)
    dups = sum(c - 1 for c in exact.values() if c > 1)
    print(f"  {dups:,} rows are exact duplicates of another row")
    by_flow = defaultdict(set)
    for r in rows:
        by_flow[(r["start"], r["proto"], r["src"], r["sport"], r["dst"], r["dport"])].add(r["cat"])
    multi = {k: v for k, v in by_flow.items() if len(v) > 1}
    print(f"  {len(multi):,} flows (start + 5-tuple) are labelled with two or more categories", end="")
    if multi:
        k, v = next(iter(multi.items()))
        print(f", e.g. {utc(k[0])} {k[1]} {k[2]}:{k[3]} -> {k[4]}:{k[5]} = {', '.join(sorted(v))}")
    else:
        print()

    names = Counter(r["name"] for r in rows)
    cves = Counter(c for r in rows for c in set(r["cves"]))
    with_cve = sum(1 for r in rows if r["cves"])
    print(f"\n{len(names):,} distinct attack names; {len(cves):,} distinct CVEs;"
          f" {with_cve:,} rows ({100 * with_cve / max(len(rows), 1):.0f} %) cite a CVE")
    print("Commonest attack names:")
    for name, c in names.most_common(15):
        print(f"  {c:8,}  {name[:110]}")
    print("Commonest CVEs:")
    for cve, c in cves.most_common(15):
        print(f"  {c:8,}  CVE-{cve}")


def split_runs(rows):
    runs, cur = [], []
    for r in rows:
        if cur and r["start"] - cur[-1]["start"] > RUN_GAP:
            runs.append(cur)
            cur = []
        cur.append(r)
    if cur:
        runs.append(cur)
    return runs


def print_run(i, run):
    t0, t1 = run[0]["start"], max(max(r["last"], r["start"]) for r in run)
    hours = (t1 - t0) / 3600
    print(f"\n{'=' * 100}\nRun {i}: {utc(t0)} -> {utc(t1)} UTC ({hours:.1f} h), {len(run):,} rows,"
          f" {len(run) / max(t1 - t0, 1):.2f} attacks/s on average")
    print("First rows (for the clock check against capinfos):")
    for r in run[:3]:
        print(f"  {utc(r['start'])}  {r['cat']:<14} {r['proto']} {r['src']}:{r['sport']} ->"
              f" {r['dst']}:{r['dport']}  {r['name'][:60]}")

    cats = Counter(r["cat"] for r in run)
    extra = sorted(set(cats) - set(CATS))
    print("\nRows per category:")
    for c in CATS + extra:
        sub = [r for r in run if r["cat"] == c]
        print(f"  {c:<15}{cats[c]:9,}  {100 * cats[c] / len(run):5.1f} %"
              f"  {len({r['name'] for r in sub}):5,} names  {len({x for r in sub for x in r['cves']}):4,} CVEs")
    show_counter("Attackers (source IP)", Counter(r["src"] for r in run), 10)
    show_counter("Victims (destination IP)", Counter(r["dst"] for r in run), 15)
    show_counter("Source /24", Counter(r["src"].rsplit(".", 1)[0] + ".0/24" for r in run), 10)
    show_counter("Destination /24", Counter(r["dst"].rsplit(".", 1)[0] + ".0/24" for r in run), 10)
    show_counter("Protocols", Counter(r["proto"] for r in run), 8)

    # rows per minute and category, counted at each attack's start
    m0 = t0 // 60
    nmin = t1 // 60 - m0 + 1
    cols = CATS + ["other"]
    per_min = [[0] * len(cols) for _ in range(nmin)]
    for r in run:
        k = CATS.index(r["cat"]) if r["cat"] in CATS else len(CATS)
        per_min[r["start"] // 60 - m0][k] += 1
    minute_lines = [[i, utc((m0 + m) * 60)[:16], sum(v)] + v for m, v in enumerate(per_min)]

    print("\nRows per hour (UTC) and category:")
    short = [c[:5] for c in cols]
    print("  hour   " + "".join(f"{s:>7}" for s in ["rows"] + short))
    for h in range(0, nmin, 60):
        block = per_min[h:h + 60]
        tot = [sum(v[k] for v in block) for k in range(len(cols))]
        print(f"  {hm((m0 + h) * 60)}  " + "".join(f"{x:>7,}" for x in [sum(tot)] + tot))

    starts = [r["start"] for r in run]
    for w in WINDOWS:
        print_windows(run, starts, per_min, m0, w)
    print_quiet(run)
    return minute_lines


def show_counter(title, counter, top):
    items = counter.most_common(top)
    more = f" (+{len(counter) - top} more)" if len(counter) > top else ""
    print(f"{title}: " + ", ".join(f"{k} {v:,}" for k, v in items) + more)


def print_windows(run, starts, per_min, m0, w):
    """w-minute windows (1-minute steps) that hold all nine categories, two rankings."""
    n, k = len(per_min), len(CATS)
    if n < w:
        return
    pref = [[0] * (k + 1)]
    for v in per_min:
        pref.append([a + b for a, b in zip(pref[-1], v)])
    cand = []
    for m in range(n - w + 1):
        counts = [pref[m + w][c] - pref[m][c] for c in range(k + 1)]
        low = min(counts[:k])
        if low > 0:
            cand.append((m, sum(counts), low, CATS[counts.index(low)]))
    print(f"\n{w}-minute windows with all nine categories: {len(cand):,} of {n - w + 1:,} start minutes")
    if not cand:
        return
    rankings = [("most even (rarest category has the most rows)", lambda c: (-c[2], c[1])),
                ("smallest (fewest rows in all)", lambda c: (c[1], -c[2]))]
    for title, key in rankings:
        print(f"  {title}:")
        print(f"    {'start (UTC)':<19}  {'end':>5}  {'rows':>7}  {'rarest':<20} {'names':>5}"
              f" {'CVEs':>5} {'victims':>7}")
        picked = []
        for c in sorted(cand, key=key):
            if all(abs(c[0] - p[0]) >= w for p in picked):
                picked.append(c)
            if len(picked) == TOP_WINDOWS:
                break
        for m, total, low, rare in picked:
            a, b = (m0 + m) * 60, (m0 + m + w) * 60
            sub = run[bisect.bisect_left(starts, a):bisect.bisect_left(starts, b)]
            print(f"    {utc(a)}  {hm(b)}  {total:7,}  {rare + ' ' + str(low):<20}"
                  f" {len({r['name'] for r in sub}):5,} {len({x for r in sub for x in r['cves']}):5,}"
                  f" {len({r['dst'] for r in sub}):7,}")


def print_quiet(run):
    """Stretches of at least QUIET_MIN minutes where no GT attack is active (start..last)."""
    gaps, end = [], run[0]["last"]
    for r in run[1:]:
        if r["start"] - end >= QUIET_MIN * 60:
            gaps.append((r["start"] - end, end, r["start"]))
        end = max(end, r["last"])
    total = sum(g[0] for g in gaps)
    print(f"\nQuiet stretches of {QUIET_MIN}+ minutes (no GT attack active): {len(gaps)},"
          f" {total / 3600:.1f} h in all. Longest:")
    for length, a, b in sorted(gaps, reverse=True)[:TOP_QUIET]:
        print(f"  {utc(a)} -> {hm(b)}  {length / 60:6.1f} min")


if __name__ == "__main__":
    main()
