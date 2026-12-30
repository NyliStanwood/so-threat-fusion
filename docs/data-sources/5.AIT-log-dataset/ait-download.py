#!/usr/bin/env python3
"""Download one AIT-LDS v2 testbed from Zenodo and check it.

Run inside the Kali VM:
    python3 ait-download.py ait-1            # the full zip (logs, labels and PCAPs), e.g. 7.1 GB
    python3 ait-download.py ait-1-no-pcaps   # the zip without PCAPs, e.g. 522 MB

The record, the files and the testbed ids are in ait-selected-testbeds.json, next to this script.
Files go to ~/lab-data/ait/, outside the repository. Standard library only (Python 3.9+).

Checks:
  - size: against Zenodo's record API, and against the JSON when it's pinned there;
  - MD5: against the JSON (pinned from the record), and against the record API.
An interrupted download stays as <name>.part and the next run resumes it. A checked file gets a
<name>.md5 note (size, mtime, MD5), so later runs skip the hashing. Unpacking is ait-analysis.py's job.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

JSON_INPUT = Path(__file__).resolve().parent / "ait-selected-testbeds.json"
DATA_DIR = Path.home() / "lab-data" / "ait"
CHUNK = 4 * 1024 * 1024    # 4 MiB per read
SPARE = 2 * 1024 ** 3      # keep 2 GiB free after the download
RETRIES = 5                # network errors resumed before giving up
UA = {"User-Agent": "ait-download.py (research lab)"}


def main():
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    ids = {t["id"]: t for t in data["testbeds"]}
    arg = sys.argv[1] if len(sys.argv) == 2 else ""
    tid, no_pcaps = (arg[:-len("-no-pcaps")], True) if arg.endswith("-no-pcaps") else (arg, False)
    if tid not in ids:
        sys.exit(f"usage: python3 {sys.argv[0]} <id>[-no-pcaps]   ids: "
                 + ", ".join(f"{i} ({t['testbed']})" for i, t in ids.items()))
    tb = ids[tid]
    name = tb["zip_no_pcaps"] if no_pcaps else tb["zip"]

    # Lab VM check ("oracle" = VirtualBox). The PCAPs and logs carry a real webshell, exploit
    # requests and a reverse shell, so, as for the other datasets, they stay inside the lab VMs.
    virt = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True).stdout.strip() \
        if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")

    pin = data["files"].get(name, {})
    live = record_file(data, name)
    size = live.get("size") or pin.get("size")
    for key in ("size", "md5"):
        if pin.get(key) and live.get(key) and pin[key] != live[key]:
            sys.exit(f"{name}: Zenodo says {key} {live[key]}, the JSON {pin[key]}. The file changed on the"
                     f" record: record it in 5.1.AIT-log-dataset.md before going on.")
    md5 = pin.get("md5") or live.get("md5")
    if not md5:
        sys.exit(f"{name}: no MD5 in the JSON and none from Zenodo: can't check the file.")
    if not size:
        sys.exit(f"{name}: no size in the JSON and none from Zenodo (is the record API reachable?).")
    print(f"{tid} ({tb['testbed']}): {name}, {size / 1e9:.2f} GB, MD5 {md5}")
    get(data, name, size, md5, pin, DATA_DIR / name)


def record_file(data, name):
    """{'size', 'md5'} of one file from Zenodo's record API, or {} if it can't be read."""
    try:
        req = urllib.request.Request(data["record_api"], headers={**UA, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            rec = json.load(r)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"  Zenodo's record API didn't answer ({e}): using the JSON's values only.")
        return {}
    files = rec.get("files")
    entries = files.get("entries", {}).values() if isinstance(files, dict) else (files or [])
    for f in entries:
        if f.get("key") == name:
            algo, _, value = str(f.get("checksum", "")).partition(":")
            return {"size": f.get("size"), "md5": value if algo == "md5" else None}
    print(f"  {name} isn't on the record's file list: using the JSON's values only.")
    return {}


def get(data, name, size, md5, pin, dest):
    """Download one file to dest (unless already there and checked), then check it."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    note = dest.with_name(dest.name + ".md5")

    if dest.exists():
        st = dest.stat()
        words = note.read_text().split() if note.exists() else []
        if words[:2] == [str(st.st_size), str(int(st.st_mtime))] and words[2:3] == [md5]:
            print(f"  Already downloaded and checked: {dest}")
            return
        if st.st_size != size:
            sys.exit(f"  {dest} is {st.st_size} bytes, Zenodo says {size}. Delete it and retry.")
        print("  Already downloaded: checking the MD5")
        h = hashlib.md5()
        hash_file(dest, h, st.st_size)
        finish(dest, note, h.hexdigest(), md5, name, pin)
        return

    part = dest.with_name(dest.name + ".part")
    have = part.stat().st_size if part.exists() else 0
    free = shutil.disk_usage(dest.parent).free
    if free < size - have + SPARE:
        sys.exit(f"Not enough disk in {dest.parent}: {free / 1e9:.1f} GB free, need"
                 f" {(size - have + SPARE) / 1e9:.1f} GB.")
    url = data["download"].format(name=name)
    h = hashlib.md5()
    if have:
        print(f"  Resuming {part.name} at {have / 1e9:.2f} GB: re-reading it for the hash")
        hash_file(part, h, have)
    for attempt in range(1, RETRIES + 1):
        try:
            have, h = fetch(url, part, have, h, size)
            break
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            have = part.stat().st_size if part.exists() else 0
            if attempt == RETRIES:
                sys.exit(f"Download failed ({e}). Run the script again: it resumes {part.name}.")
            print(f"\n  Network error ({e}), retry {attempt}/{RETRIES - 1} from {have / 1e9:.2f} GB")
            time.sleep(10)
            h = hashlib.md5()
            if have:
                hash_file(part, h, have)
    if have != size:
        sys.exit(f"Got {have} bytes, expected {size}: run the script again to resume.")
    part.rename(dest)
    finish(dest, note, h.hexdigest(), md5, name, pin)


def fetch(url, part, have, h, total):
    """Append url's bytes from offset `have` to `part`, feeding them to the hash h."""
    headers = dict(UA)
    if have:
        headers["Range"] = f"bytes={have}-"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        ctype = r.headers.get("Content-Type", "")
        if "text/html" in ctype:
            raise SystemExit(f"  Zenodo sent a web page instead of the file ({ctype}): open {url} in a browser.")
        if have and r.status != 206:
            print("  Server can't resume: starting from zero")
            have, h = 0, hashlib.md5()
        progress = Progress(total, have)
        with part.open("ab" if have else "wb") as out:
            while True:
                chunk = r.read(CHUNK)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                have += len(chunk)
                progress.show(have)
    print()
    return have, h


def hash_file(path, h, size):
    """Feed path's bytes to the hash h, with progress."""
    progress = Progress(size, 0)
    done = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            progress.show(done)
    print()


def finish(dest, note, got, md5, name, pin):
    """Compare with the expected MD5; write the note, or set the file aside."""
    if got != md5:
        bad = dest.with_name(dest.name + ".bad")
        dest.rename(bad)
        sys.exit(f"  MD5 {got} doesn't match {md5}. Moved to {bad}: delete it and download again;"
                 f" if it happens twice, the file changed on Zenodo.")
    st = dest.stat()
    note.write_text(f"{st.st_size} {int(st.st_mtime)} {got}\n")
    print(f"  Size and MD5 OK: {dest}")
    if not pin.get("size"):
        print(f"  Size not pinned yet. Paste into \"files\" in {JSON_INPUT.name}:\n"
              f'    "{name}": {{"size": {st.st_size}, "md5": "{got}"}},')
    print(f"  Next: python3 ait-analysis.py <id>   (unpacks into {dest.parent}/<testbed>/)")


class Progress:
    """One status line, redrawn at most every 2 seconds: percent, GB and speed."""

    def __init__(self, total, start):
        self.total, self.start, self.t0, self.last = max(total, 1), start, time.time(), 0.0

    def show(self, done):
        now = time.time()
        if now - self.last < 2 and done < self.total:
            return
        self.last = now
        speed = (done - self.start) / max(now - self.t0, 1e-6) / 1e6
        left = (self.total - done) / (speed * 1e6) / 60 if speed > 0 else 0
        print(f"\r  {100 * done / self.total:5.1f} %  {done / 1e9:6.2f} / {self.total / 1e9:.2f} GB"
              f"  {speed:6.1f} MB/s  ~{left:4.0f} min left ", end="", flush=True)


if __name__ == "__main__":
    main()
