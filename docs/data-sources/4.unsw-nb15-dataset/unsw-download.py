#!/usr/bin/env python3
"""Download UNSW-NB15 files from the authors' OneDrive share and check them.

Run inside the Kali VM:
    python3 unsw-download.py list    # every PCAP and CSV on the share, with sizes
    python3 unsw-download.py csv     # the CSV folder (ground truth, features, flow records)
    python3 unsw-download.py 1-14    # run 1 (22-1-2015), file 14.pcap; runs: 1 = 53 files, 2 = 27

Share, folders and pinned files are in unsw-selected-slices.json, next to this script. Files go
to ~/lab-data/unsw/ (pcap/<run>/<n>.pcap and csv/), outside the repository. Standard library only
(Python 3.9+).

The share opens with no login: visiting its link once sets a guest cookie, then SharePoint serves
folder listings (REST API) and files (download.aspx) with it. The authors publish no checksums, so:
  - size: checked against the share's listing, and against the JSON when it's pinned there;
  - SHA-256: checked against the JSON when pinned; otherwise printed, to paste into "files".
An interrupted download stays as <name>.part and the next run resumes it (if the server allows
ranges; otherwise it starts again). A checked file gets a <name>.sha256 note (size, mtime, hash), so
later runs skip the hashing.
"""
import hashlib
import http.cookiejar
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

JSON_INPUT = Path(__file__).resolve().parent / "unsw-selected-slices.json"
DATA_DIR = Path.home() / "lab-data" / "unsw"
CHUNK = 4 * 1024 * 1024    # 4 MiB per read
SPARE = 2 * 1024 ** 3      # keep 2 GiB free after the download
RETRIES = 5                # network errors resumed before giving up
UA = {"User-Agent": "Mozilla/5.0"}


def main():
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    arg = sys.argv[1].lower() if len(sys.argv) == 2 else ""
    m = re.fullmatch(r"([12])-(\d+)", arg)
    if arg not in ("list", "csv") and not m:
        sys.exit(f"usage: python3 {sys.argv[0]} list | csv | <run>-<n>   (run 1: 1-1 … 1-53, run 2: 2-1 … 2-27)")

    # Lab VM check ("oracle" = VirtualBox). The PCAPs carry real exploit and shellcode payloads, so,
    # as for MTA and CICIDS2017, they stay inside the lab VMs.
    virt = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True).stdout.strip() \
        if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")

    share = Share(data)
    if arg == "list":
        list_share(share, data)
    elif arg == "csv":
        listing = share.files(data["csv_folder"])
        for name in sorted(listing):
            get(share, data, f"csv/{name}", f"{data['csv_folder']}/{name}", listing[name],
                DATA_DIR / "csv" / name)
    else:
        run, n = m.group(1), int(m.group(2))
        folder = data["runs"][run]
        listing = share.files(folder)
        name = f"{n}.pcap"
        if name not in listing:
            sys.exit(f"No {name} in '{folder}' (the run has {len(listing)} files).")
        get(share, data, arg, f"{folder}/{name}", listing[name], DATA_DIR / "pcap" / run / name)


class Share:
    """The OneDrive share: one visit for the guest cookie, then REST listings and downloads."""

    def __init__(self, data):
        self.site, self.root = data["share_site"], data["share_root"]
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        with self.opener.open(urllib.request.Request(data["share"], headers=UA), timeout=60) as r:
            r.read()
            if r.status != 200:
                sys.exit(f"The share answered {r.status}: check the link on the dataset page.")

    def path(self, rel):
        """Server-relative path of a file or folder under the dataset root, URL-encoded."""
        return urllib.parse.quote(f"{self.root}/{rel}")

    def files(self, folder):
        """{name: size in bytes} of the files directly in folder."""
        url = (f"{self.site}/_api/web/GetFolderByServerRelativeUrl('{self.path(folder)}')"
               f"/Files?$select=Name,Length")
        req = urllib.request.Request(url, headers={**UA, "Accept": "application/json;odata=nometadata"})
        with self.opener.open(req, timeout=60) as r:
            return {f["Name"]: int(f["Length"]) for f in json.load(r)["value"]}

    def url(self, rel):
        return f"{self.site}/_layouts/15/download.aspx?SourceUrl={self.path(rel)}"


def list_share(share, data):
    """Print every PCAP and CSV file with its size, as JSON entries ready for "files"."""
    pinned = data["files"]
    entries = {}
    for run, folder in data["runs"].items():
        listing = share.files(folder)
        for name in sorted(listing, key=lambda s: int(s.split(".")[0]) if s.split(".")[0].isdigit() else 0):
            entries[f"{run}-{name.split('.')[0]}"] = (name, listing[name])
    for name, size in sorted(share.files(data["csv_folder"]).items()):
        entries[f"csv/{name}"] = (name, size)
    total = sum(size for _, size in entries.values())
    print(f"{len(entries)} files, {total / 1e9:.1f} GB. Paste the lines you want into \"files\" in {JSON_INPUT.name}:")
    for fid, (name, size) in entries.items():
        old = pinned.get(fid)
        flag = "" if not old else ("  # pinned" if old["size"] == size else f"  # SIZE CHANGED, JSON has {old['size']}")
        sha = json.dumps(old["sha256"]) if old and old.get("sha256") else "null"
        print(f'    "{fid}": {{"name": "{name}", "size": {size}, "sha256": {sha}}},{flag}')


def get(share, data, fid, rel, share_size, dest):
    """Download one file to dest (unless already there and checked), then check it."""
    pin = data["files"].get(fid, {})
    if pin.get("size") not in (None, share_size):
        sys.exit(f"{fid}: the share says {share_size} bytes, the JSON {pin['size']}. The file changed on"
                 f" the share: record it in 4.UNSW-NB15.md before going on.")
    print(f"{fid}: {rel}, {share_size / 1e6:.1f} MB")
    dest.parent.mkdir(parents=True, exist_ok=True)
    note = dest.with_name(dest.name + ".sha256")

    if dest.exists():
        st = dest.stat()
        words = note.read_text().split() if note.exists() else []
        if words[:2] == [str(st.st_size), str(int(st.st_mtime))] and pin.get("sha256") in (None, words[2]):
            print(f"  Already downloaded and checked: {dest}")
            return
        if st.st_size != share_size:
            sys.exit(f"  {dest} is {st.st_size} bytes, the share says {share_size}. Delete it and retry.")
        h = hashlib.sha256()
        hash_file(dest, h, st.st_size)
        finish(dest, note, h.hexdigest(), fid, pin)
        return

    part = dest.with_name(dest.name + ".part")
    have = part.stat().st_size if part.exists() else 0
    free = shutil.disk_usage(dest.parent).free
    if free < share_size - have + SPARE:
        sys.exit(f"Not enough disk in {dest.parent}: {free / 1e9:.1f} GB free, need"
                 f" {(share_size - have + SPARE) / 1e9:.1f} GB. Delete files you have already sliced.")
    h = hashlib.sha256()
    if have:
        print(f"  Resuming {part.name} at {have / 1e9:.2f} GB: re-reading it for the hash")
        hash_file(part, h, have)
    for attempt in range(1, RETRIES + 1):
        try:
            have, h = fetch(share, share.url(rel), part, have, h, share_size)
            break
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            have = part.stat().st_size if part.exists() else 0
            if attempt == RETRIES:
                sys.exit(f"Download failed ({e}). Run the script again: it resumes {part.name}.")
            print(f"\n  Network error ({e}), retry {attempt}/{RETRIES - 1} from {have / 1e9:.2f} GB")
            time.sleep(10)
            h = hashlib.sha256()
            if have:
                hash_file(part, h, have)
    if have != share_size:
        sys.exit(f"Got {have} bytes, expected {share_size}: run the script again to resume.")
    part.rename(dest)
    finish(dest, note, h.hexdigest(), fid, pin)


def fetch(share, url, part, have, h, total):
    """Append url's bytes from offset `have` to `part`, feeding them to the hash h."""
    headers = dict(UA)
    if have:
        headers["Range"] = f"bytes={have}-"
    with share.opener.open(urllib.request.Request(url, headers=headers), timeout=60) as r:
        ctype = r.headers.get("Content-Type", "")
        if "text/html" in ctype:
            # SharePoint answers an expired or refused guest session with a login page, not an error.
            raise SystemExit(f"  The share sent a web page instead of the file ({ctype}): open the link in"
                             f" a browser to check it still works.")
        if have and r.status != 206:
            print("  Server can't resume: starting from zero")
            have, h = 0, hashlib.sha256()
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


def finish(dest, note, sha, fid, pin):
    """Compare with the pinned SHA-256 (if any); write the note, or set the file aside."""
    if pin.get("sha256") and sha != pin["sha256"]:
        bad = dest.with_name(dest.name + ".bad")
        dest.rename(bad)
        sys.exit(f"  SHA-256 {sha} doesn't match the JSON ({pin['sha256']}). Moved to {bad}:"
                 f" delete it and download again; if it happens twice, the file changed on the share.")
    st = dest.stat()
    note.write_text(f"{st.st_size} {int(st.st_mtime)} {sha}\n")
    if pin.get("sha256"):
        print(f"  Size and SHA-256 OK: {dest}")
    else:
        print(f"  Size OK: {dest}\n  Not pinned yet. Paste into \"files\" in {JSON_INPUT.name}:\n"
              f'    "{fid}": {{"name": "{dest.name}", "size": {st.st_size}, "sha256": "{sha}"}},')
    if dest.suffix == ".pcap":
        print(f"  Next: TZ=UTC capinfos -a -e -c -u {dest}")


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
