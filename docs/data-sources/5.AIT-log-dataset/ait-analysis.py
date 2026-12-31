#!/usr/bin/env python3
"""Unpack and inspect one AIT-LDS v2 testbed before it goes into Security Onion.

Run inside the Kali VM:
    python3 ait-analysis.py ait-1

The testbed (zip, slice window, sensors, entities, expected alerts) is in ait-selected-testbeds.json,
next to this script. The full zip goes in ~/lab-data/ait/; if it isn't there (or isn't checked yet),
this script runs ait-download.py <id> first. Steps:
  1. unpack the zip into ~/lab-data/ait/<testbed>/ (files already there with the right size are kept);
  2. inventory: dataset.yaml, the hosts and their logs, every labelled file (labelled lines of total,
     labels), the attacker's timeline (attacks.log);
  3. the sensor PCAPs: capinfos (UTC) of each file;
  4. cut each sensor's PCAP to the slice window with editcap (classic pcap) into
     ~/lab-data/ait/<id>/slices/<sensor>-<file>.pcap; slices already cut are kept;
  5. per slice: packets, and the attack's traces (attacker outside, VPN server <-> victim, reverse
     shell port, the exfiltration domain) counted with tshark;
  6. offline Suricata as SO runs it (EXTERNAL_NET=any) on the run-1 sensors: rule x count, and the
     "expect" check by signature id (OK / MISSING).
Then: python3 ait-ingestion.py <id>. Standard library only (Python 3.9+); needs the Wireshark tools
(capinfos, editcap, mergecap, tshark) and Suricata, all on Kali.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
JSON_INPUT = HERE / "ait-selected-testbeds.json"
DATA = Path.home() / "lab-data" / "ait"
TOOLS = ("capinfos", "editcap", "mergecap", "tshark", "suricata")


def main():
    # One positional argument: a testbed id from the JSON. "tb" is that testbed's entry.
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    ids = {t["id"]: t for t in data["testbeds"]}
    if len(sys.argv) != 2 or sys.argv[1] not in ids:
        sys.exit(f"usage: python3 {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
    tb = ids[sys.argv[1]]
    zpath = DATA / tb["zip"]
    root = DATA / tb["testbed"]
    print(f"{tb['id']}: {tb['testbed']}, attack {tb['attack'][0]} -> {tb['attack'][1]}, slice {tb['slice']['utc']} UTC")

    # Lab VM check ("oracle" = VirtualBox guest). The data holds a real webshell and a reverse shell.
    virt = run(["systemd-detect-virt"], check=False).strip() if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")
    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        sys.exit(f"Missing tools: {', '.join(missing)} (they come with Kali; see 0.1.Kali-injection-tools.md).")

    # 1. The zip, checked (ait-download.py's "<name>.md5" note: size, mtime, MD5), then unpacked.
    md5 = data["files"][tb["zip"]]["md5"]
    if not note_ok(zpath, md5):
        print(f"\n{zpath.name} not checked yet: running ait-download.py {tb['id']}")
        r = subprocess.run([sys.executable, str(HERE / "ait-download.py"), tb["id"]])
        if r.returncode != 0 or not note_ok(zpath, md5):
            sys.exit(f"ait-download.py {tb['id']} failed (output above): nothing unpacked.")
    unpack(zpath, root, tb["testbed"])

    # 2. Inventory.
    inventory(root)

    # 3-5. PCAPs: capinfos, slices, the attack's traces per slice.
    slices = cut_slices(root, tb)
    traces(slices, tb)

    # 6. Offline Suricata on the run-1 sensors, and the expect check.
    for sensor in tb["pcap_sensors"]["run1"]:
        if sensor in slices:
            suricata(slices[sensor], DATA / tb["id"] / "slices" / f"suricata-{sensor}",
                     sensor, tb["expect"].get(sensor, []))
    print(f"\nNext: python3 ait-ingestion.py {tb['id']}")


def unpack(zpath, root, testbed):
    """Unpack zpath into root, keeping files already there with the right size (as unzip -n)."""
    print(f"\n== 1. Unpack {zpath.name} -> {root} ==")
    root.mkdir(parents=True, exist_ok=True)
    done = written = 0
    with zipfile.ZipFile(zpath) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        # Entries may or may not start with "<testbed>/": either way they land under root.
        strip = f"{testbed}/" if all(i.filename.startswith(f"{testbed}/") for i in infos) else ""
        for i in infos:
            rel = i.filename[len(strip):]
            dest = (root / rel).resolve()
            if root.resolve() not in dest.parents:        # never write outside root
                sys.exit(f"Unsafe path in the zip: {i.filename}")
            if dest.exists() and dest.stat().st_size == i.file_size:
                done += 1
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, dest.open("wb") as out:
                shutil.copyfileobj(src, out, 4 * 1024 * 1024)
            written += 1
    print(f"{len(infos)} files: {done} already there, {written} written")


def inventory(root):
    """dataset.yaml, hosts and log files, labelled files, the attacker's timeline."""
    print("\n== 2. Inventory ==")
    ds = root / "dataset.yaml"
    if ds.exists():
        print(f"dataset.yaml: {' | '.join(l.strip() for l in ds.read_text(errors='replace').splitlines() if l.strip())}")
    gather = root / "gather"
    print("\nHosts (files, MB of logs, PCAPs):")
    for host in sorted(p for p in gather.iterdir() if p.is_dir()):
        files = [f for f in host.rglob("*") if f.is_file()]
        pcaps = [f for f in files if ".pcap" in f.name]
        mb = sum(f.stat().st_size for f in files if f not in pcaps) / 1e6
        print(f"  {host.name:<16} {len(files):5} files  {mb:9.1f} MB  {len(pcaps)} PCAP")

    print("\nLabelled files (labelled lines of total; labels):")
    total = 0
    for lab in sorted((root / "labels").rglob("*")):
        if not lab.is_file():
            continue
        rel = lab.relative_to(root / "labels")
        entries = [json.loads(l) for l in lab.read_text(errors="replace").splitlines() if l.strip()]
        src = gather / rel
        n_lines = sum(1 for _ in src.open("rb")) if src.exists() else 0
        labels = Counter(x for e in entries for x in e["labels"])
        total += len(entries)
        print(f"  {str(rel):<72} {len(entries):7,} of {n_lines:9,}  {dict(labels.most_common(8))}")
    print(f"  total labelled lines: {total:,}")

    att = gather / "attacker_0" / "logs" / "attacks.log"
    if att.exists():
        print("\nThe attacker's timeline (attacks.log, UTC):")
        for line in att.read_text(errors="replace").splitlines():
            print(f"  {line[:150]}")


def cut_slices(root, tb):
    """capinfos of every sensor PCAP; cut each to the slice window. Returns {sensor: slice path}."""
    s, e = tb["slice"]["start"], tb["slice"]["end"]
    out_dir = DATA / tb["id"] / "slices"
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"\n== 3. Sensor PCAPs (capinfos, UTC) ==")
    pieces = {}
    for sensor in tb["pcap_sensors"]["all"]:
        files = sorted(root.glob(tb["pcap_glob"].format(sensor=sensor)))
        if not files:
            print(f"  {sensor}: no PCAP")
        for f in files:
            info = capinfos(f)
            print(f"  {sensor:<16} {f.name:<24} {info.get('packets', '?'):>10} pkts"
                  f"  {info.get('first', '?')} -> {info.get('last', '?')}")
            pieces.setdefault(sensor, []).append(f)

    print(f"\n== 4. Slices {s} -> {e} (epoch seconds) into {out_dir} ==")
    slices = {}
    for sensor, files in pieces.items():
        done = sorted(out_dir.glob(f"{sensor}-log.pcap.*.pcap"))
        if done:
            slices[sensor] = done[0] if len(done) == 1 else merge(done, out_dir / f"{sensor}-merged.pcap")
            print(f"  {sensor}: already cut ({', '.join(p.name for p in done)})")
            continue
        cut = []
        for f in files:
            out = out_dir / f"{sensor}-{f.name}.pcap"
            run(["editcap", "-F", "pcap", "-A", str(s), "-B", str(e), str(f), str(out)])
            if capinfos(out).get("packets", "0").replace(",", "") in ("0", ""):
                out.unlink()                              # this file doesn't cover the window
            else:
                cut.append(out)
        if not cut:
            print(f"  {sensor}: nothing in the window")
            continue
        slices[sensor] = cut[0] if len(cut) == 1 else merge(cut, out_dir / f"{sensor}-merged.pcap")
        print(f"  {sensor}: {', '.join(p.name for p in cut)}")
    print("\nSlices (capinfos, UTC):")
    total = 0
    for sensor, p in slices.items():
        info = capinfos(p)
        total += p.stat().st_size
        print(f"  {sensor:<16} {info.get('packets', '?'):>10} pkts  {p.stat().st_size / 1e6:8.1f} MB"
              f"  {info.get('first', '?')} -> {info.get('last', '?')}")
    print(f"  {total / 1e6:.0f} MB in all")
    return slices


def merge(parts, out):
    """More than one file covers the window: merge them by time into one classic pcap."""
    if not out.exists():
        run(["mergecap", "-F", "pcap", "-w", str(out)] + [str(p) for p in parts])
    return out


def traces(slices, tb):
    """Packets per slice for each of the attack's traces (tshark display filters)."""
    en = tb["entities"]
    filters = [
        ("attacker outside", f"ip.addr=={en['attacker_outside']}"),
        ("VPN server <-> victim", f"ip.addr=={en['attacker_inside']} && ip.addr=={en['victim']}"),
        (f"port {en['reverse_shell_port']}", f"tcp.port=={en['reverse_shell_port']}"),
        ("exfil DNS queries", f'dns.qry.name contains "{en["exfil_domain"]}" && dns.flags.response==0'),
    ]
    print("\n== 5. The attack's traces per slice (packets) ==")
    print(f"  {'sensor':<16}" + "".join(f"{name:>24}" for name, _ in filters))
    for sensor, p in slices.items():
        counts = [len(run(["tshark", "-r", str(p), "-Y", flt, "-T", "fields", "-e", "frame.number"],
                          check=False).split()) for _, flt in filters]
        print(f"  {sensor:<16}" + "".join(f"{c:>24,}" for c in counts))


def suricata(pcap, logdir, sensor, expect):
    """Offline Suricata as SO runs it (EXTERNAL_NET=any), then rule x count and the expect check."""
    print(f"\n== 6. Offline Suricata on {sensor} (EXTERNAL_NET=any, as SO) ==")
    if logdir.exists():
        shutil.rmtree(logdir)  # fast.log is appended to: start from an empty folder
    logdir.mkdir(parents=True)
    # -k none: keep packets with bad checksums (host captures with offload have many).
    run(["suricata", "-r", str(pcap), "-l", str(logdir), "-k", "none",
         "--set", "vars.address-groups.EXTERNAL_NET=any"])
    rules, sids = Counter(), Counter()
    for line in (logdir / "fast.log").read_text(errors="replace").splitlines():
        m = re.search(r"\[\*\*\] \[\d+:(\d+):\d+\] (.*?) \[\*\*\]", line)
        if m:
            sids[int(m.group(1))] += 1
            rules[(int(m.group(1)), m.group(2))] += 1
    noise = sum(n for (sid, name), n in rules.items() if name.startswith("SURICATA "))
    print(f"{sum(rules.values()):,} alerts, {len(rules)} rules; {noise:,} of them SURICATA decoder/stream"
          " rules, which SO keeps off. The others:")
    for (sid, name), n in rules.most_common():
        if not name.startswith("SURICATA "):
            print(f"  {n:8,}  {sid}  {name}")
    if expect:
        print("Expected signature ids (from the JSON, measured in SO):")
        for sid in expect:
            print(f"  {'OK     ' if sids[sid] else 'MISSING'}  {sid}  ({sids[sid]})")
    print(f"Full alerts: {logdir / 'fast.log'}")


def capinfos(path):
    """{'packets', 'first', 'last'} from capinfos, in UTC."""
    out = run(["capinfos", "-T", "-r", "-c", "-a", "-e", "-M", str(path)], check=False, env_utc=True)
    cols = out.strip().split("\t")
    return dict(zip(("file", "packets", "first", "last"), cols)) if len(cols) >= 4 else {}


def note_ok(path, md5):
    """True if ait-download.py's note says this exact file (size, mtime) has this MD5."""
    note = path.with_name(path.name + ".md5")
    if not (path.exists() and note.exists()):
        return False
    st = path.stat()
    return note.read_text().split() == [str(st.st_size), str(int(st.st_mtime)), md5]


def run(cmd, check=True, env_utc=False):
    """Run a command, return its stdout. env_utc: TZ=UTC, so capinfos prints UTC times."""
    env = dict(os.environ, TZ="UTC") if env_utc else None
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if check and r.returncode != 0:
        sys.exit(f"{cmd[0]} failed ({r.returncode}):\n{r.stderr.strip()}")
    return r.stdout


if __name__ == "__main__":
    main()
