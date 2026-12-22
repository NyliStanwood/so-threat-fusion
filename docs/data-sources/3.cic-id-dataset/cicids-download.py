#!/usr/bin/env python3
"""Download one CICIDS2017 day PCAP and check its size and SHA-256.

Run inside the Kali VM:
    python3 cicids-download.py thursday

Days: monday, tuesday, wednesday, thursday, friday. Names, sizes and SHA-256 are in
cicids-selected-slices.json, next to this script ("files"). The file goes to
~/lab-data/cicids/pcap/, outside the repository. Standard library only (Python 3.9+).

Two routes, same check at the end:
  - Mirror (what this script downloads): the Hugging Face copy, over HTTPS, no form. It's
    unofficial, but it's the source we use (decided 2026-12-22, see 3.CICIDS2017.md).
  - Official: CIC's download is behind a registration form (personal data), so it can't be
    scripted. When the professor asks for it in class, fill it in by hand, save the day file into ~/lab-data/cicids/pcap/ under the name in
    the JSON, then run this script: it finds the file and only checks it.

The files are 8-13 GB. An interrupted download stays as <name>.part and the next run resumes it.
A checked file gets a small <name>.sha256 note (size, mtime, hash), so later runs skip the
hashing, which takes a few minutes.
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

JSON_INPUT = Path(__file__).resolve().parent / "cicids-selected-slices.json"
PCAP_DIR = Path.home() / "lab-data" / "cicids" / "pcap"
CHUNK = 4 * 1024 * 1024    # 4 MiB per read
SPARE = 2 * 1024 ** 3      # keep 2 GiB free after the download (slices are cut next to it)
RETRIES = 5                # network errors resumed before giving up


def main():
    # One positional argument: a day from the JSON. "f" is that day's entry.
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    days = list(data["files"])
    if len(sys.argv) != 2 or sys.argv[1].lower() not in days:
        sys.exit(f"usage: python3 {sys.argv[0]} <day>   (one of: {', '.join(days)})")
    day = sys.argv[1].lower()
    f = data["files"][day]
    print(f"{day}: {f['name']}, {f['size'] / 1e9:.1f} GB")

    # Lab VM check. "oracle" is what systemd-detect-virt prints inside VirtualBox. The PCAPs hold
    # real attack traffic (a Meterpreter payload on Thursday, the Ares botnet on Friday), so, as for
    # MTA, they stay inside the lab VMs.
    virt = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True).stdout.strip() \
        if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")

    PCAP_DIR.mkdir(parents=True, exist_ok=True)
    pcap = PCAP_DIR / f["name"]
    note = pcap.with_name(pcap.name + ".sha256")

    # 1. Already there: checked before (note matches) or placed by hand (official route).
    if pcap.exists():
        st = pcap.stat()
        if note.exists() and note.read_text().split() == [str(st.st_size), str(int(st.st_mtime)), f["sha256"]]:
            print(f"Already downloaded and checked: {pcap}")
            return
        print(f"Found {pcap}: checking it (official download, or not checked yet)")
        if st.st_size != f["size"]:
            sys.exit(f"Size {st.st_size} bytes, expected {f['size']}: incomplete or a different file."
                     f" Delete it and retry.")
        h = hashlib.sha256()
        hash_file(pcap, h, st.st_size)
        finish(pcap, note, h.hexdigest(), f)
        return

    # 2. Download from the mirror into <name>.part, resuming a previous attempt.
    part = pcap.with_name(pcap.name + ".part")
    have = part.stat().st_size if part.exists() else 0
    free = shutil.disk_usage(PCAP_DIR).free
    if free < f["size"] - have + SPARE:
        sys.exit(f"Not enough disk in {PCAP_DIR}: {free / 1e9:.1f} GB free, need"
                 f" {(f['size'] - have + SPARE) / 1e9:.1f} GB. Delete a day file you have already sliced.")
    print(f"Source: {data['mirror']} (unofficial mirror, checked against the pinned SHA-256)")

    # The hash covers every byte, so a resumed download first re-reads what's already on disk.
    h = hashlib.sha256()
    if have:
        print(f"Resuming {part.name} at {have / 1e9:.2f} GB: re-reading it for the hash")
        hash_file(part, h, have)
    url = f"{data['mirror']}/{f['name']}"
    for attempt in range(1, RETRIES + 1):
        try:
            have, h = fetch(url, part, have, h, f["size"])
            break
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            have = part.stat().st_size if part.exists() else 0
            if attempt == RETRIES:
                sys.exit(f"Download failed ({e}). Run the script again: it resumes {part.name}.")
            print(f"\n  Network error ({e}), retry {attempt}/{RETRIES - 1} from {have / 1e9:.2f} GB")
            time.sleep(10)
    if have != f["size"]:
        sys.exit(f"Got {have} bytes, expected {f['size']}: run the script again to resume.")
    part.rename(pcap)
    finish(pcap, note, h.hexdigest(), f)


def fetch(url, part, have, h, total):
    """Append url's bytes from offset `have` to `part`, feeding them to the hash h. Returns the new
    size and the hash. The mirror redirects to a CDN; urllib follows it and keeps the Range header."""
    headers = {"User-Agent": "Mozilla/5.0"}
    if have:
        headers["Range"] = f"bytes={have}-"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        if have and r.status != 206:
            # The server ignored the Range header and sent the whole file: start over.
            print("  Server can't resume: starting from zero")
            have = 0
            h = hashlib.sha256()  # fresh hash: the bytes on disk are overwritten
        mode = "ab" if have else "wb"
        progress = Progress(total, have)
        with part.open(mode) as out:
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
    """Feed path's bytes to the hash h, with progress (8-13 GB take a few minutes)."""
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


def finish(pcap, note, sha, f):
    """Compare with the pinned SHA-256; on success write the note, on failure set the file aside."""
    if sha != f["sha256"]:
        bad = pcap.with_name(pcap.name + ".bad")
        pcap.rename(bad)
        sys.exit(f"SHA-256 {sha} doesn't match the JSON ({f['sha256']}). Moved to {bad}:"
                 f" delete it and download again. (Official file? Record the mismatch in 3.CICIDS2017.md.)")
    st = pcap.stat()
    note.write_text(f"{st.st_size} {int(st.st_mtime)} {sha}\n")
    print(f"Size and SHA-256 OK: {pcap}")
    print(f"Next: TZ=UTC capinfos -a -e {pcap}   (see 'By hand' in 3.CICIDS2017.md)")


class Progress:
    """One status line, redrawn at most every 2 seconds: percent, GB and speed."""

    def __init__(self, total, start):
        self.total, self.start, self.t0, self.last = total, start, time.time(), 0.0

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
