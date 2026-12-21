#!/usr/bin/env python3
"""Download one EVTX-ATTACK-SAMPLES file and analyse it before it goes into Security Onion.

Run inside the Kali VM (the command lines in these logs contain Mimikatz/Meterpreter strings,
which antivirus on a laptop may quarantine):
    python evtx-analysis.py evtx-1

The files (id, repo path, size, SHA-256, technique, event ids, optional expect list) are in
evtx-selected-samples.json, next to this script, pinned to one commit of the GitHub repo.
Two tools do the parsing; on first run they're downloaded (pinned version + SHA-256 below)
to ~/lab-data/tools/:
  - evtx_dump (omerbenamram/evtx): EVTX -> JSON lines. Gives counts, dates, event ids, entities.
  - Hayabusa (Yamato-Security): Sigma/Hayabusa rules over the file -> detections with ATT&CK tags.
Files go to ~/lab-data/evtx/<id>/. Standard library only (Python 3.9+).
"""
import csv
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

JSON_INPUT = Path(__file__).resolve().parent / "evtx-selected-samples.json"
TOOLS = Path.home() / "lab-data" / "tools"  # shared by every run, outside the repository

# The two tools, pinned to one release each so every VM gets the same results.
# GitHub doesn't publish checksums for these releases: the SHA-256 values were computed from our
# own download (2026-12-20). To upgrade a tool: change the URL, download it once, paste the new hash.
# "musl" builds are statically linked: they run on any x86_64 Linux without extra libraries.
EVTX_DUMP = {
    "url": "https://github.com/omerbenamram/evtx/releases/download/v0.17.0/"
           "evtx_dump-v0.17.0-x86_64-unknown-linux-musl",
    "sha256": "e4130b58e47563346e139c96df8f7711c5b31f9a2a9e012372eada84ce3d7803",
}
HAYABUSA = {
    "url": "https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/"
           "hayabusa-4.5.2-lin-x64-musl.zip",
    "sha256": "cc9c2e6fd45157f471ba5b79863f0e1981457ee965b1ce99273d46bf88b01274",
    "binary": "hayabusa-4.5.2-lin-x64-musl",  # inside the zip, next to rules/ and config/
}
# EventData / UserData fields that hold the entities the fusion engine joins on.
# The same thing has different names in different events: a process is NewProcessName in Security
# 4688 but Image in Sysmon 1; an IP is IpAddress in Security 4624/5145 but SourceIp/DestinationIp
# in Sysmon 3. Each group lists every name we know, so one count covers all event types.
# To show a new kind of entity, add a group here: print_entities() picks it up.
ENTITY_FIELDS = {
    "Users": ("SubjectUserName", "TargetUserName", "User", "AccountName", "SourceUser", "TargetUser"),
    "IPs": ("IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "ClientAddress"),
    "Hosts": ("WorkstationName", "SourceHostname", "DestinationHostname", "TargetServerName"),
    "Processes": ("Image", "ParentImage", "NewProcessName", "ParentProcessName", "SourceImage",
                  "TargetImage", "ProcessName"),
    "Command lines": ("CommandLine", "ScriptBlockText"),
    "Hashes": ("Hashes",),
}
# Hayabusa's levels, most severe first: sorts the rule list
LEVELS = {"crit": 0, "critical": 0, "high": 1, "med": 2, "medium": 2, "low": 3, "info": 4, "informational": 4}
# Values that mean "nothing here": Windows writes "-" for an empty field, and "%%1793" is an
# unresolved message string that stands for "<value not set>". Counting them would be noise.
EMPTY = {"", "-", "%%1793", "null", "None"}


def main():
    # One positional argument: a sample id from the JSON. "s" is that sample's entry.
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    samples = data["samples"]
    ids = [s["id"] for s in samples]
    if len(sys.argv) != 2 or sys.argv[1] not in ids:
        sys.exit(f"usage: python {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
    s = next(x for x in samples if x["id"] == sys.argv[1])
    print(f"{s['id']}: {s['title']} ({', '.join(s['technique'])}), {s['path']}")

    # Lab VM check. "oracle" is what systemd-detect-virt prints inside VirtualBox. Unlike the MTA
    # script, this only warns: event logs can't infect anything, but antivirus on a host may
    # quarantine them because of the attack strings in their command lines.
    virt = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True).stdout.strip() \
        if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        print(f"Warning: not a VirtualBox VM ({virt or 'unknown'}). These are logs, not malware, so"
              " the script goes on, but run it on Kali: antivirus may quarantine the files.")

    folder = Path.home() / "lab-data" / "evtx" / s["id"]
    folder.mkdir(parents=True, exist_ok=True)
    evtx = folder / Path(s["path"]).name

    # 1. Download (pinned commit), then check size, SHA-256 and the EVTX header.
    # The commit in the URL, not the branch name, means the file can't change if the repo does.
    # quote(): the repo paths have spaces ("Credential Access/..."), which URLs can't hold.
    url = f"{data['repo']}/{data['commit']}/{urllib.parse.quote(s['path'])}"
    if evtx.exists():
        print(f"Already downloaded: {evtx}")
    else:
        print(f"Downloading {url}")
        download(url, evtx)
    # Size first (cheap, catches a cut-off download), then SHA-256 (catches any changed byte).
    # A new sample added to the JSON with an empty sha256 gets its hash printed, to paste in.
    size = evtx.stat().st_size
    if size != s["size"]:
        sys.exit(f"Size {size} bytes, expected {s['size']}: delete {evtx} and retry.")
    sha = hashlib.sha256(evtx.read_bytes()).hexdigest()
    if not s["sha256"]:
        print(f"SHA-256: {sha}\n  Not in the JSON yet: paste it as \"sha256\" for {s['id']} and commit.")
    elif sha != s["sha256"]:
        sys.exit(f"SHA-256 {sha} doesn't match the JSON ({s['sha256']}): delete {evtx}.")
    else:
        print("Size and SHA-256 OK")
    # Every EVTX file starts with the 8 bytes "ElfFile\0". This catches, for example, a GitHub
    # error page saved under the .evtx name (only possible for a sample with no SHA-256 yet).
    if evtx.read_bytes()[:8] != b"ElfFile\x00":
        sys.exit(f"{evtx} has no EVTX header (ElfFile): not an event log?")

    # 2. Parse with evtx_dump: file facts, event ids, entities, dates.
    # Each step only runs if its tool could be fetched, so one missing tool doesn't stop the rest.
    dump = tool_evtx_dump()
    records = parse_records(dump, evtx, folder / "records.jsonl") if dump else None
    if records is not None:
        print_facts(records, s)
        print_entities(records)

    # 3. Offline detections and timeline with Hayabusa (Sigma + Hayabusa rules)
    hayabusa = tool_hayabusa()
    if hayabusa:
        hayabusa_offline(hayabusa, evtx, folder / "hayabusa.csv", s, len(records) if records else None)


def download(url, dest):
    """Save url to dest. Written to <dest>.part first and renamed at the end, so an interrupted
    download never looks like a finished file on the next run."""
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=120) as r, tmp.open("wb") as f:
        shutil.copyfileobj(r, f)
    tmp.rename(dest)


def fetch_tool(spec, dest):
    """Download a pinned release asset and check its SHA-256. False if it can't be used.

    The hash is checked on every run, not only after the download: a tool replaced on disk
    (by mistake or on purpose) is never run.
    """
    if platform.machine() not in ("x86_64", "AMD64"):  # only x86_64 builds are pinned above
        print(f"  {dest.name}: pinned build is x86_64 only, this is {platform.machine()}. Skipped.")
        return False
    if not dest.exists():
        TOOLS.mkdir(parents=True, exist_ok=True)
        print(f"Downloading {spec['url']}")
        download(spec["url"], dest)
    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    if sha != spec["sha256"]:
        print(f"  SHA-256 of {dest} is {sha}, expected {spec['sha256']}: delete it and retry. Skipped.")
        return False
    return True


def tool_evtx_dump():
    """Path to evtx_dump (a single executable file), or None if it can't be used."""
    exe = TOOLS / Path(EVTX_DUMP["url"]).name
    if not fetch_tool(EVTX_DUMP, exe):
        return None
    exe.chmod(0o755)  # a downloaded file isn't executable until we say so
    return exe


def tool_hayabusa():
    """Path to the Hayabusa binary, or None if it can't be used.

    Hayabusa comes as a zip: the binary plus rules/ (the Sigma and Hayabusa rules) and config/.
    It's unpacked once; after that, the unpacked binary is reused without checking the zip again.
    """
    zip_file = TOOLS / Path(HAYABUSA["url"]).name
    home = TOOLS / zip_file.stem  # unpacked: binary + rules/ + config/
    exe = home / HAYABUSA["binary"]
    if exe.exists():
        return exe
    if not fetch_tool(HAYABUSA, zip_file):
        return None
    print(f"Unpacking {zip_file.name} (about 5,000 rules)")
    with zipfile.ZipFile(zip_file) as z:
        z.extractall(home)
    exe.chmod(0o755)  # Python's zipfile doesn't restore Unix permissions
    return exe


def parse_records(dump, evtx, out):
    """Run evtx_dump -o jsonl, keep the output in `out` and return the list of events.

    JSON lines = one event per line, as a JSON object. Each line looks like:
        {"Event": {"System": {...}, "EventData": {...}}}
    "System" is the same for every event (id, time, computer, channel...). "EventData" (or
    "UserData" for some events, such as 1102) holds the fields specific to that event type.
    The file is kept so you can query it by hand (grep, python -c) after the run.
    """
    r = subprocess.run([str(dump), "-o", "jsonl", str(evtx)], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  evtx_dump failed (exit {r.returncode}): {r.stderr.strip()[-300:]}")
        return None
    out.write_text(r.stdout, encoding="utf-8")
    records = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):  # skip anything that isn't an event (blank lines, messages)
            records.append(json.loads(line).get("Event", {}))
    return records


def text(value):
    """A field's value as a string.

    evtx_dump writes an XML element with attributes as {"#text": value, "#attributes": {...}},
    and a plain element as the value itself. EventID, for example, can come either way:
    4624 or {"#text": 4624, "#attributes": {"Qualifiers": ...}}.
    """
    if isinstance(value, dict):
        value = value.get("#text", "")
    if isinstance(value, list):
        value = " ".join(str(v) for v in value)
    return "" if value is None else str(value)


def system(ev):
    """The header fields every event has, from its "System" part.

    Provider name and time are XML attributes, so they sit under "#attributes", for example
    "TimeCreated": {"#attributes": {"SystemTime": "2019-01-20T07:00:50.8002250Z"}}.
    """
    sysd = ev.get("System", {})
    return {
        "id": text(sysd.get("EventID")),
        "channel": text(sysd.get("Channel")),
        "computer": text(sysd.get("Computer")),
        "provider": sysd.get("Provider", {}).get("#attributes", {}).get("Name", ""),
        "time": sysd.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", ""),
    }


def fields(node, found=None):
    """All leaf fields of EventData / UserData, by name: {"SubjectUserName": ["user01"], ...}.

    The nesting differs per event type. Most events are flat:
        "EventData": {"SubjectUserName": "user01", "IpAddress": "10.0.2.17", ...}
    but some are one level deeper, for example event 1102:
        "UserData": {"LogFileCleared": {"SubjectUserName": "Administrator", ...}}
    Walking the whole tree and keeping the innermost names handles both, so the entity lookup
    doesn't need to know each event's layout. A list, because a name can appear more than once.
    """
    found = defaultdict(list) if found is None else found
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "#attributes":  # XML attributes (schema names, qualifiers): not entities
                continue
            if isinstance(value, (dict, list)) and "#text" not in value:  # a group: go inside
                fields(value, found)
            else:
                found[key].append(text(value))
    elif isinstance(node, list):
        for item in node:
            fields(item, found)
    return found


def print_facts(records, s):
    """Like capinfos for a PCAP: how many events, when, from which channels and machines.

    Then the event id histogram, and whether the ids the JSON expects ("event_ids") are there.
    The counts are what SO should show after the import (Hunt: group by event.code).
    """
    meta = [system(ev) for ev in records]
    # The times are ISO-8601 strings in UTC, so sorting them as text sorts them in time order
    times = sorted(m["time"] for m in meta if m["time"])
    print(f"\n=== File facts (evtx_dump)")
    print(f"  Records:   {len(records)}")
    if times:
        print(f"  First:     {times[0]}")
        print(f"  Last:      {times[-1]}   (original dates: see 'Timestamps' in the doc's Gotchas)")
    for label, key in (("Channels", "channel"), ("Providers", "provider"), ("Computers", "computer")):
        counts = Counter(m[key] for m in meta)
        print(f"  {label + ':':<10} " + ", ".join(f"{k or '?'} ({n})" for k, n in counts.most_common(6)))

    print("\n  Event ids (channel / id: count):")
    # Counted per channel too: the same number means different things in different channels
    # (4104 in PowerShell is a script block; 1 in Sysmon is a process start).
    ids = Counter((m["channel"], m["id"]) for m in meta)
    for (channel, eid), n in ids.most_common(20):
        print(f"    {n:>5} x {channel} / {eid}")
    if s.get("event_ids"):
        present = {eid for _, eid in ids}
        print("\n  Expected event ids (\"event_ids\" in the JSON):")
        for eid in s["event_ids"]:
            print(f"    {'OK     ' if str(eid) in present else 'MISSING'} {eid}")


def print_entities(records):
    """Who and what appears in the events, grouped as in ENTITY_FIELDS, most frequent first.

    Note: each field is counted on its own. The output says "7 x user01" and "7 x 10.0.2.17",
    not that they're in the same events; check records.jsonl to pair them.
    """
    found = defaultdict(Counter)  # group -> Counter of values, e.g. "IPs" -> {"10.0.2.17": 7}
    for ev in records:
        # Skip "System": its Computer field is printed apart, and its other fields aren't entities
        data = fields({k: v for k, v in ev.items() if k != "System"})
        for group, names in ENTITY_FIELDS.items():
            for name in names:
                for value in data.get(name, []):
                    # split() + join: line breaks and tabs become one space, so a multi-line
                    # value (a PowerShell script block, a long command line) prints on one line
                    value = " ".join(value.split())
                    if value not in EMPTY:
                        found[group][value] += 1
    print("\n=== Entities (what the fusion engine can join on)")
    computers = Counter(system(ev)["computer"] for ev in records)
    print("  Computer (System): " + ", ".join(f"{k} ({n})" for k, n in computers.most_common(5)))
    for group in ENTITY_FIELDS:
        if not found[group]:
            print(f"  {group}: none")
            continue
        print(f"  {group} ({len(found[group])} distinct):")
        for value, n in found[group].most_common(8):
            short = value if len(value) <= 150 else value[:147] + "..."
            print(f"    {n:>5} x {short}")


def hayabusa_offline(exe, evtx, out, s, total):
    """Run Hayabusa (verbose profile: ATT&CK tags), print the rules that fire, check the label.

    Like offline Suricata for a PCAP: it predicts the alerts SO should raise, since SO's
    Detections also use Sigma rules for host logs. Hayabusa writes one CSV row per detection
    (an event that matched a rule); events that match no rule aren't in the CSV.
    """
    print("\n=== Offline detections (Hayabusa, Sigma + Hayabusa rules)")
    home = exe.parent
    # Hayabusa 4: csv-timeline became dfir-timeline (CSV is still the default output) and --UTC
    # is gone. TZ=UTC gives UTC times whatever the option names, as with capinfos on day 1.
    # --profile verbose: adds the MitreTactics/MitreTags columns. --no-wizard: don't ask which
    # rules to use (all of them). --clobber: overwrite the CSV of an earlier run. --quiet: no banner.
    cmd = [str(exe), "dfir-timeline", "--file", str(evtx), "--output", str(out),
           "--profile", "verbose", "--no-wizard", "--clobber", "--quiet"]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=home,  # cwd: rules/ and config/
                       env={**os.environ, "TZ": "UTC"})
    if r.returncode != 0 or not out.exists():
        print(f"  Hayabusa failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[-400:]}")
        return
    # utf-8-sig: reads the file whether or not it starts with a byte-order mark
    with out.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))  # one dict per detection, keyed by the CSV header
    if not rows:
        print("  No detections.")
    # One line per rule, with the id to look it up in SO. Hayabusa's RuleID is NOT SO's id:
    # Hayabusa converts each Sigma rule to its own format and gives it a new id, keeping the
    # original Sigma id in the rule file under "related: - id: ... type: derived". That original
    # is SO's so_detection.publicId and the alert's rule.uuid. Hayabusa's own rules ("Proc Exec",
    # "Log Cleared": RuleFile like Sec_1102_...) have no Sigma original, so SO doesn't have them.
    derived = sigma_ids(home / "rules", {row.get("RuleFile", "") for row in rows})

    def lookup_id(row):
        """The Sigma id SO knows (derived), or Hayabusa's RuleID with a * if there's none."""
        ids = derived.get(row.get("RuleFile", ""))
        return ids[0] if ids else row.get("RuleID", "") + "*"

    rules = Counter((row.get("Level", ""), row.get("RuleTitle", ""), lookup_id(row)) for row in rows)
    # MitreTags holds technique ids mixed with other tags (tool and group ids such as S0002),
    # separated by "¦". The regex keeps only techniques: T1234 or T1234.567.
    # set(): a rule that lists the same technique twice counts once.
    tags = Counter()
    for row in rows:
        tags.update(set(re.findall(r"T\d{4}(?:\.\d{3})?", row.get("MitreTags", ""))))
    # All rules, most severe first, then most frequent
    print(f"    {'count':>5}   {'Sigma id (= SO publicId)':<37} [level] title")
    for (level, title, rule_id), n in sorted(rules.items(), key=lambda x: (LEVELS.get(x[0][0], 9), -x[1])):
        print(f"    {n:>5} x {rule_id:<37} [{level}] {title}")
    if any(key[2].endswith("*") for key in rules):
        print("    * Hayabusa's own rule (no Sigma original): not in SO")

    # Signal vs noise: one event can match several rules, so count distinct events (RecordID).
    # Hayabusa's [info] rules ("Proc Exec", "Logoff", "Kerberos TGT Requested") tag almost every
    # event by its type: counting them, every record looks like a detection. The signal is the
    # records that match a rule above [info].
    signal = [row for row in rows if row.get("Level", "") not in ("info", "informational")]
    if total:
        hit = len({row.get("RecordID") for row in signal})
        any_hit = len({row.get("RecordID") for row in rows})
        print(f"\n  Signal vs noise: {hit} of {total} records matched a rule above [info]"
              f" ({any_hit} with the [info] event-type rules)")

    # The ids to look up in SO: the Sigma originals of the rules above [info] (Hayabusa's own
    # rules can't be there). SO's rule list comes from the export in the Run log
    # (~/sigma-rules.tsv on SO). The ones SO has go into "so_rules" in the JSON.
    signal_ids = sorted({i for row in signal for i in derived.get(row.get("RuleFile", ""), [])})
    if signal_ids:
        print("  Check these rules in SO (on SO; a missing line = not in SO's ruleset):")
        print(f"    grep -E '{'|'.join(signal_ids)}' ~/sigma-rules.tsv")

    # The file name is the ground truth ("technique" in the JSON). Does any rule agree?
    #   OK      a rule tags this exact technique (T1003.001)
    #   PARENT  only the parent technique (T1003) or a sibling sub-technique (T1003.002)
    #   MISSING no rule tags this technique at all
    if tags:
        print("  ATT&CK tags from the rules: " + ", ".join(f"{t} ({n})" for t, n in tags.most_common(10)))
    print("\n  Filename label (\"technique\" in the JSON) vs rule tags:")
    for tech in s["technique"]:
        parent = tech.split(".")[0]
        exact = tags.get(tech, 0)
        near = sum(n for t, n in tags.items() if t.split(".")[0] == parent)
        state = "OK     " if exact else ("PARENT " if near else "MISSING")
        print(f"    {state} {tech}: {exact} detection(s) with this tag, {near} under {parent}")

    # "expect": words that should appear in the titles of the rules that fire (case-insensitive),
    # filled in by hand after a first run. Same idea as "expect" in the MTA JSON.
    if s.get("expect"):
        print("\n  Expected rules (\"expect\" in the JSON):")
        for word in s["expect"]:
            hits = sum(n for (_, title, _), n in rules.items() if word.lower() in title.lower())
            print(f"    {'OK     ' if hits else 'MISSING'} {word}: {hits} detection(s)")
    else:
        print("\n  No \"expect\" list yet: pick keywords from the rule titles above and add them to the JSON.")

    # Hayabusa's timestamps look like "2019-01-20 07:00:50.800 +00:00": sorting as text works,
    # and [:19] cuts off the milliseconds and the offset (always +00:00 here, because of TZ=UTC).
    # The signal rows only, when there are any: otherwise [info] rows fill the 10 lines
    shown = signal or rows
    print(f"\n  Timeline (first 10 detections{' above [info]' if signal else ''}, UTC):")
    for row in sorted(shown, key=lambda x: x.get("Timestamp", ""))[:10]:
        print(f"    {row.get('Timestamp', '')[:19]}  {row.get('Computer', '')[:20]:<20} "
              f"{row.get('EventID', ''):>5}  [{row.get('Level', '')}] {row.get('RuleTitle', '')}")
    print(f"  Full timeline: {out}")


def sigma_ids(rules_dir, names):
    """For each rule file name in `names`: the original Sigma ids it was derived from.

    Hayabusa's converted Sigma rules start like this (rules/sigma/builtin/...):
        title: Suspicious Process By Web Server Process
        id: 9d4a00f6-0a22-1f2c-821d-63a1b6f37f56          <- Hayabusa's new id (CSV RuleID)
        related:
            - id: 8202070f-edeb-4d31-a010-a26c72ac5600    <- the Sigma id = SO's publicId
              type: derived
    A regex instead of a YAML parser: the standard library has none, and this layout is fixed.
    Files with no "derived" entry (Hayabusa's own rules) get an empty list.
    """
    found = {}
    if not rules_dir.is_dir():
        return found
    for path in rules_dir.rglob("*.yml"):
        if path.name in names and path.name not in found:
            body = path.read_text(encoding="utf-8", errors="replace")
            found[path.name] = re.findall(r"-\s*id:\s*([0-9a-fA-F-]{36})\s*\n\s*type:\s*derived", body)
    return found


if __name__ == "__main__":
    main()
