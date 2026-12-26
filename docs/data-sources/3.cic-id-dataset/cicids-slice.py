#!/usr/bin/env python3
"""Cut one CICIDS2017 slice out of its day PCAP and inspect it before it goes into Security Onion.

Run inside the Kali VM:
    python3 cicids-slice.py cic-1

The slice (day, UTC window, optional BPF filter, expected alerts) is in cicids-selected-slices.json,
next to this script. The day file goes in ~/lab-data/cicids/pcap/; if it isn't there (or isn't
checked yet), this script runs cicids-download.py <day> first.
Steps:
  1. check the day file (size + SHA-256, through cicids-download.py's .sha256 note);
  2. cut the window with editcap, written as classic pcap (-F pcap), into ~/lab-data/cicids/<id>/;
  3. inspect it: capinfos (UTC), SHA-256, top IP conversations, oversized frames, offline Suricata
     with EXTERNAL_NET=any (as SO), rule x count, and the "expect" check (OK / MISSING).
Then: python3 cicids-ingestion.py <id>. Standard library only (Python 3.9+); needs the Wireshark
tools (editcap, capinfos) and Suricata, all on Kali.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
JSON_INPUT = HERE / "cicids-selected-slices.json"
DATA = Path.home() / "lab-data" / "cicids"
TOOLS = ("editcap", "capinfos", "suricata")


def main():
    # One positional argument: a slice id from the JSON. "s" is that slice's entry.
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    ids = [s["id"] for s in data["slices"]]
    if len(sys.argv) != 2 or sys.argv[1] not in ids:
        sys.exit(f"usage: python3 {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
    s = next(x for x in data["slices"] if x["id"] == sys.argv[1])
    day = data["files"][s["day"]]
    print(f"{s['id']}: {s['title']}\n  {s['day']} {s['window_utc'][0]} -> {s['window_utc'][1]}")

    # Lab VM check ("oracle" = VirtualBox guest). The slices hold real attack traffic.
    virt = run(["systemd-detect-virt"], check=False).strip() if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")
    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        sys.exit(f"Missing tools: {', '.join(missing)} (they come with Kali; see 0.1.Kali-injection-tools.md).")

    # 1. The day file, checked. cicids-download.py leaves a "<name>.sha256" note (size, mtime, hash)
    #    once a file passed the check; without a valid note, let it check (or download) the file.
    #    Only needed to cut: a slice already cut is inspected again without the day file.
    pcap = DATA / "pcap" / day["name"]
    if not (DATA / s["id"] / f"{s['id']}.pcap").exists() and not note_ok(pcap, day["sha256"]):
        print(f"\n{pcap.name} not checked yet: running cicids-download.py {s['day']}")
        r = subprocess.run([sys.executable, str(HERE / "cicids-download.py"), s["day"]])
        if r.returncode != 0 or not note_ok(pcap, day["sha256"]):
            sys.exit(f"cicids-download.py {s['day']} failed (output above): nothing cut.")

    # 2. Cut. editcap -A keeps packets at or after the start, -B before the end; times as epoch
    #    seconds, so no time zone can creep in. -F pcap: classic pcap (editcap writes pcapng by
    #    default), lossless here (one Ethernet interface, microsecond timestamps).
    folder = DATA / s["id"]
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / f"{s['id']}.pcap"
    start, end = (epoch(t) for t in s["window_utc"])
    if out.exists():
        print(f"\nSlice already cut: {out} (delete it to cut again)")
    else:
        print(f"\nCutting {start} -> {end} (epoch seconds) into {out}")
        cut = out.with_name(out.name + ".part")
        run(["editcap", "-F", "pcap", "-A", str(start), "-B", str(end), str(pcap), str(cut)])
        if s.get("filter"):
            # Optional BPF filter, to shrink a long slice to the hosts that matter (none so far:
            # decided 2026-12-22, background traffic stays). tcpdump writes classic pcap.
            print(f"Filtering with BPF: {s['filter']}")
            filtered = out.with_name(out.name + ".filtered")
            run(["tcpdump", "-r", str(cut), "-w", str(filtered), s["filter"]])
            cut.unlink()
            cut = filtered
        cut.rename(out)

    # 3. Inspection.
    print("\n== capinfos (UTC) ==")
    print(run(["capinfos", "-c", "-s", "-u", "-a", "-e", "-o", str(out)], env_utc=True).strip())
    sha = sha256(out)
    print(f"SHA-256: {sha}")
    if not s.get("slice_sha256"):
        print(f"  Not in the JSON yet: paste it as \"slice_sha256\" for {s['id']} and commit."
              " The same cut of the same day file always gives the same slice.")
    elif sha != s["slice_sha256"]:
        print(f"  DIFFERENT from the JSON ({s['slice_sha256']}): window, filter or day file changed?")
    else:
        print("  Matches the JSON.")

    # Conversations and oversized frames in one streaming pass. Until 2026-12-26 this was
    # tshark -z conv,ip plus tshark -Y "frame.len > 1514", but tshark keeps state for every
    # packet and was killed (out of memory, -9) on cic-5 (3.7 GB, 3.3 M packets).
    conv, big, first = conversations(out)
    print("\n== Top IP conversations by bytes (start = seconds after the earliest packet) ==")
    print(f"  {'A':<16} {'B':<16} {'A->B pkts':>10} {'B->A pkts':>10} {'MB':>9} {'start s':>9} {'duration s':>10}")
    for (a, b), c in sorted(conv.items(), key=lambda kv: -kv[1][2])[:20]:
        print(f"  {a:<16} {b:<16} {c[0]:>10,} {c[1]:>10,} {c[2] / 1e6:>9.1f}"
              f" {c[3] - first:>9.1f} {c[4] - c[3]:>10.1f}")
    print(f"  ({len(conv):,} IPv4 conversations in all)")
    print(f"\nOversized frames (> 1514 bytes): {big:,}"
          "  (merged by the capture NIC: import keeps them whole; replay would cut them)")

    suricata(out, folder / "suricata", s)
    print(f"\nNext: python3 cicids-ingestion.py {s['id']}")


def suricata(pcap, logdir, s):
    """Offline Suricata as SO runs it (EXTERNAL_NET=any), then rule x count and the expect check."""
    print("\n== Offline Suricata (EXTERNAL_NET=any, as SO) ==")
    if logdir.exists():
        shutil.rmtree(logdir)  # fast.log is appended to: start from an empty folder
    logdir.mkdir()
    # -k none: don't drop packets with bad checksums (the merged segments have them).
    # Suricata prints harmless warnings without root (rule cache, control socket): not shown.
    run(["suricata", "-r", str(pcap), "-l", str(logdir), "-k", "none",
         "--set", "vars.address-groups.EXTERNAL_NET=any"])
    rules = Counter()
    for line in (logdir / "fast.log").read_text(errors="replace").splitlines():
        m = re.search(r"\[\*\*\] \[[\d:]+\] (.*?) \[\*\*\]", line)
        if m:
            rules[m.group(1)] += 1
    print(f"{sum(rules.values())} alerts, {len(rules)} rules. Top 30"
          " (SURICATA ... rules are decoder noise that SO keeps off):")
    for name, n in rules.most_common(30):
        print(f"  {n:8}  {name}")
    if s.get("expect"):
        print("\nExpected rules (from the JSON):")
        for word in s["expect"]:
            hits = sum(n for name, n in rules.items() if word.lower() in name.lower())
            print(f"  {'OK     ' if hits else 'MISSING'}  {word}  ({hits})")
    print(f"Full alerts: {logdir / 'fast.log'}")


def note_ok(pcap, sha):
    """True if cicids-download.py's note says this exact file (size, mtime) has this SHA-256."""
    note = pcap.with_name(pcap.name + ".sha256")
    if not (pcap.exists() and note.exists()):
        return False
    st = pcap.stat()
    return note.read_text().split() == [str(st.st_size), str(int(st.st_mtime)), sha]


def epoch(iso):
    """'2017-07-06T16:58:00Z' -> 1499360280 (UTC)."""
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def conversations(path):
    """Read a classic pcap (Ethernet) packet by packet; constant memory, whatever the size.

    Returns ({(A, B): [packets A->B, packets B->A, bytes, first ts, last ts]}, oversized frames,
    earliest ts). A/B are IPv4 addresses, sorted so both directions land in one entry; bytes are
    the frames' original lengths (as tshark's frame.len). 802.1Q tags are skipped; non-IPv4
    frames count only for the oversized total.
    """
    conv, big, first = {}, 0, None
    with path.open("rb") as f:
        head = f.read(24)
        order = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
                 b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}.get(head[:4])
        if not order or struct.unpack(order[0] + "I", head[20:24])[0] != 1:
            sys.exit(f"{path}: not a classic Ethernet pcap (cicids-slice.py writes one with editcap -F pcap).")
        rec = struct.Struct(order[0] + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            sec, frac, incl, orig = rec.unpack(h)
            data = f.read(incl)
            ts = sec + frac * order[1]
            first = ts if first is None or ts < first else first
            if orig > 1514:
                big += 1
            off, etype = 14, data[12:14]
            while etype in (b"\x81\x00", b"\x88\xa8") and len(data) >= off + 4:  # VLAN tags
                etype, off = data[off + 2:off + 4], off + 4
            if etype != b"\x08\x00" or len(data) < off + 20:
                continue
            src, dst = socket.inet_ntoa(data[off + 12:off + 16]), socket.inet_ntoa(data[off + 16:off + 20])
            key, fwd = ((src, dst), 0) if src <= dst else ((dst, src), 1)
            c = conv.get(key)
            if c is None:
                c = conv[key] = [0, 0, 0, ts, ts]
            c[fwd] += 1
            c[2] += orig
            c[3], c[4] = min(c[3], ts), max(c[4], ts)
    return conv, big, first or 0.0


def run(cmd, check=True, env_utc=False):
    """Run a command, return its stdout. env_utc: TZ=UTC, so capinfos prints UTC times."""
    env = dict(os.environ, TZ="UTC") if env_utc else None
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if check and r.returncode != 0:
        sys.exit(f"{cmd[0]} failed ({r.returncode}):\n{r.stderr.strip()}")
    return r.stdout


if __name__ == "__main__":
    main()
