#!/usr/bin/env python3
"""Send one CICIDS2017 slice into Security Onion. Runs on Kali.

    python3 cicids-ingestion.py cic-1                # import-now (default)
    python3 cicids-ingestion.py cic-1 import         # import with the 2017 dates
    python3 cicids-ingestion.py cic-1 replay         # tcpreplay onto internal-net

The slice is ~/lab-data/cicids/<id>/<id>.pcap. If it isn't there, this script runs
cicids-slice.py <id> first (which downloads the day file if needed), then goes on.

import-now (default): shift every packet by the same offset so the LATEST one lands at the current
  time (editcap -t; the packets aren't in time order, so the offset comes from capinfos' latest time,
  not the last packet), copy the shifted file to SO (scp) and run `sudo so-import-pcap` there (ssh).
  Whole packets, current dates, the recorded rates kept. The offset is saved in
  ~/lab-data/cicids/<id>/import-now.json: KU Leuven's 2017 label times + offset = SO times.
import: the same without the shift. Events keep their 2017 dates.
replay: tcpreplay-edit --mtu-trunc --fixcsum onto Kali's monitoring NIC. Changes the attack rates
  and cuts the oversized frames: only for small slices.

SO is reached over so-net with ssh/scp as SO_SSH (default onionsec@10.0.2.6; set it to your SO
user, e.g. export SO_SSH=analyst@10.0.2.6). ssh asks for the SO password, then sudo asks again
(ssh-copy-id once removes the first). Replay: IFACE (default eth1), MBPS (default 10).
Standard library only (Python 3.9+).
"""
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
JSON_INPUT = HERE / "cicids-selected-slices.json"
DATA = Path.home() / "lab-data" / "cicids"
SO_SSH = os.environ.get("SO_SSH", "onionsec@10.0.2.6")
IFACE = os.environ.get("IFACE", "eth1")
MBPS = os.environ.get("MBPS", "10")
MODES = ("import-now", "import", "replay")


def main():
    # Arguments: a slice id from the JSON, then optionally the mode.
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    ids = [s["id"] for s in data["slices"]]
    args = sys.argv[1:]
    if not 1 <= len(args) <= 2 or args[0] not in ids or (len(args) == 2 and args[1] not in MODES):
        sys.exit(f"usage: python3 {sys.argv[0]} <id> [{'|'.join(MODES)}]   (ids: {', '.join(ids)})")
    s = next(x for x in data["slices"] if x["id"] == args[0])
    mode = args[1] if len(args) == 2 else "import-now"
    print(f"{s['id']}: {s['title']} ({mode})")

    virt = run(["systemd-detect-virt"], check=False).strip() if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")

    folder = DATA / s["id"]
    pcap = folder / f"{s['id']}.pcap"
    # Not cut yet: let cicids-slice.py cut it (it downloads the day file first if needed, and runs
    # the offline inspection: read its output before the import below).
    if not pcap.exists():
        print(f"\n{pcap} not found: running cicids-slice.py {s['id']}\n")
        r = subprocess.run([sys.executable, str(HERE / "cicids-slice.py"), s["id"]])
        if r.returncode != 0 or not pcap.exists():
            sys.exit(f"cicids-slice.py {s['id']} failed (output above): nothing imported.")
        print(f"\n== Back in cicids-ingestion.py: {s['id']} ({mode}) ==")

    # Rules the slice needs that SO keeps off by default (e.g. 2009582 for the port scan).
    if s.get("so_rules"):
        print(f"Rules to enable in SO first (if not done): {', '.join(map(str, s['so_rules']))}\n"
              f"  python3 ../2.evtx-win-attack-logs/so-enable-detections.py {' '.join(map(str, s['so_rules']))}")

    if mode == "replay":
        replay(pcap, s)
        return

    # 1. Shift (import-now) or not (import).
    if mode == "import-now":
        latest = latest_time(pcap)
        offset = int(time.time()) - math.ceil(latest)  # whole seconds: latest packet lands at "now"
        send = folder / f"{s['id']}-now.pcap"
        print(f"Latest packet {utc(latest)}; shift +{offset} s -> it lands at {utc(latest + offset)}")
        run(["editcap", "-F", "pcap", "-t", str(offset), str(pcap), str(send)])
    else:
        offset = 0
        send = pcap

    # so-import-pcap names the import after the file's MD5: compute it here to know the import.id.
    md5 = file_hash(send, hashlib.md5())
    print(f"File to import: {send} (MD5 {md5} = the import.id SO should print)")

    # 2. Copy to SO and import there. One ssh session: import, then remove the copy in the home
    #    folder (so-import-pcap keeps its own copy under /nsm/import/<md5>/).
    remote = f"cicids-{send.name}"
    print(f"\nCopying to {SO_SSH}:~/{remote} (scp; asks for the SO password)")
    r = subprocess.run(["scp", str(send), f"{SO_SSH}:{remote}"])
    if r.returncode != 0:
        sys.exit(f"scp failed. Is SO up on so-net, and is SO_SSH ({SO_SSH}) your SO user@address?")
    print(f"\nImporting on SO (ssh, then sudo asks for the password)")
    r = subprocess.run(["ssh", "-t", SO_SSH,
                        f"sudo so-import-pcap ~/{remote}; rc=$?; rm -f ~/{remote}; exit $rc"])
    if r.returncode != 0:
        sys.exit("so-import-pcap failed (output above). The local file is kept.")

    # 3. Record the shift (needed to match SO events with KU Leuven's 2017 labels), free the disk.
    record = {"id": s["id"], "mode": mode, "import_id": md5, "offset_seconds": offset,
              "imported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "slice_sha256": s.get("slice_sha256", "")}
    (folder / f"{mode}.json").write_text(json.dumps(record, indent=2) + "\n")
    if mode == "import-now":
        send.unlink()  # the shifted copy (GBs); the slice itself stays

    print_truth(s, offset)
    print_hunt(md5, s)
    print(f"\nShift and import id saved in {folder / (mode + '.json')}."
          " Running import-now again makes a second, differently shifted import in SO.")


def replay(pcap, s):
    """tcpreplay-edit onto internal-net: packets are stamped with the replay time."""
    if not shutil.which("tcpreplay-edit"):
        sys.exit("tcpreplay-edit not found (package tcpreplay).")
    size = pcap.stat().st_size
    minutes = size * 8 / (float(MBPS) * 1e6) / 60
    print(f"Replaying {size / 1e9:.2f} GB at {MBPS} Mbit/s on {IFACE}: about {minutes:.0f} min.\n"
          "  The recorded rates are lost and oversized frames are cut to 1500 bytes (--mtu-trunc):"
          " prefer import-now for anything but small slices.")
    r = subprocess.run(["sudo", "tcpreplay-edit", "--mtu-trunc", "--fixcsum", "-i", IFACE,
                        f"--mbps={MBPS}", str(pcap)])
    if r.returncode != 0:
        sys.exit("tcpreplay-edit failed (output above).")
    print("\nDone. In SO, look at the last hour (events carry the replay time, not 2017's).")


def latest_time(pcap):
    """Latest packet time in epoch seconds, from capinfos (-e latest, -S as seconds)."""
    out = run(["capinfos", "-e", "-S", str(pcap)])
    m = re.search(r"Latest packet time:\s+([\d.]+)", out)
    if not m:
        sys.exit(f"Can't read the latest packet time from capinfos:\n{out}")
    return float(m.group(1))


def print_truth(s, offset):
    """KU Leuven's labelled steps (truth rules) in SO time: 2017 time + offset."""
    if not s.get("truth"):
        print("\nNo truth rules for this slice: every alert in it is a false positive." if s["attack"] == "none"
              else "\nNo truth rules in the JSON for this slice yet.")
        return
    print(f"\n== Labelled steps (KU Leuven) in SO time, UTC (+{offset} s). SOC shows your browser's zone ==")
    for t in s["truth"]:
        start = iso_epoch(t["start"]) + offset
        end = iso_epoch(t["end"]) + offset
        extra = " (no payload)" if t.get("fwd_payload_zero") else ""
        print(f"  {utc(start)[11:19]} -> {utc(end)[11:19]}  {t['label']}{extra}:"
              f" {','.join(t['src'])} -> {','.join(t['dst'])}")


def print_hunt(md5, s):
    """Hunt queries to start from (as in 3.CICIDS2017.md)."""
    q = f"import.id:{md5}"
    print("\n== Hunt (time range: the day of the import; filter on the import) ==")
    print(f"  {q} | groupby event.dataset")
    print(f"  {q} AND event.dataset:suricata.alert | groupby rule.name")
    print(f"  {q} AND event.dataset:zeek.notice AND NOT notice.note:\"SSL::Invalid_Server_Cert\" | groupby notice.note")
    for host in s.get("attacker", [])[:2]:
        print(f"  {q} AND (source.ip:{host} OR destination.ip:{host}) | groupby source.ip destination.ip destination.port")
    if s.get("expect"):
        print(f"  Expected rules (offline): {', '.join(s['expect'])}")


def iso_epoch(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def file_hash(path, h):
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        sys.exit(f"{cmd[0]} failed ({r.returncode}):\n{r.stderr.strip()}")
    return r.stdout


if __name__ == "__main__":
    main()
