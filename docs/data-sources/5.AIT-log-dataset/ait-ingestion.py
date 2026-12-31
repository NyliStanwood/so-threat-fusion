#!/usr/bin/env python3
"""Send one AIT-LDS v2 testbed into Security Onion, shifted to now. Runs on Kali.

    python3 ait-ingestion.py ait-1

Always a fresh import: one new offset for every source, so the attack lands in the recent past and
the sources line up to the second. The offset is saved in ~/lab-data/ait/<id>/shifted/import-now.json
before anything is sent; if that file already exists, the testbed was imported before and the script
stops (to import again: clean the AIT data out of SO and move ~/lab-data/ait/<id>/shifted aside).

Steps:
  1. offset = now - the latest window end of the testbed (the PCAP slice and every host log), so no
     line lands in the future;
  2. the PCAP slices of the run-1 sensors, shifted with editcap -t (their MD5 is SO's import.id);
  3. every host log of the JSON: a shifted copy (only the time changes, same line length, so the byte
     offsets match AIT's file and its labels) and Elasticsearch documents, in bulk parts of 20,000:
     through SO's own pipeline (Apache, auth, audit), or parsed here (OpenVPN, dnsmasq: SO has no
     integration for them);
  4. one scp of everything to SO, then one ssh session that checks SO holds no AIT data stream yet,
     imports the slices with so-import-pcap and loads the parts with _bulk (so-elasticsearch-query);
  5. the counts per data stream against the JSON's so_counts, and the attack's key times in SO time.
The slices come from ait-analysis.py <id>, which this script runs first if they're missing.

SO is reached over so-net as SO_SSH (default onionsec@10.0.2.6; e.g. export SO_SSH=analyst@10.0.2.6):
scp and ssh ask for the SO password, then sudo once. Standard library only (Python 3.9+).
"""
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
JSON_INPUT = HERE / "ait-selected-testbeds.json"
DATA = Path.home() / "lab-data" / "ait"
SO_SSH = os.environ.get("SO_SSH", "onionsec@10.0.2.6")
CHUNK = 20000                  # documents per _bulk request (~20 MB, below ES's 100 MB limit)
UTC = dt.timezone.utc
MON = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
DAY = "Mon Tue Wed Thu Fri Sat Sun".split()
IPRE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def main():
    sys.stdout.reconfigure(line_buffering=True)   # keep our lines in order with scp/ssh output when piped to tee
    data = json.loads(JSON_INPUT.read_text(encoding="utf-8"))
    ids = {t["id"]: t for t in data["testbeds"]}
    if len(sys.argv) != 2 or sys.argv[1] not in ids:
        sys.exit(f"usage: python3 {sys.argv[0]} <id>   (one of: {', '.join(ids)})")
    tb = ids[sys.argv[1]]
    root, work = DATA / tb["testbed"], DATA / tb["id"]
    shifted, slices = work / "shifted", work / "slices"
    record_file = shifted / "import-now.json"
    print(f"{tb['id']}: {tb['testbed']}, sensors {', '.join(tb['pcap_sensors']['run1'])}, "
          f"{len(tb['host_logs'])} host logs, SO {SO_SSH}")

    virt = run(["systemd-detect-virt"], check=False).strip() if shutil.which("systemd-detect-virt") else ""
    if virt != "oracle":
        sys.exit(f"Not a VirtualBox VM ({virt or 'unknown'}): run this inside Kali.")
    missing = [t for t in ("editcap", "capinfos", "scp", "ssh") if not shutil.which(t)]
    if missing:
        sys.exit(f"Missing tools: {', '.join(missing)}.")

    # A fresh import only: an existing record means this testbed is already in SO.
    if record_file.exists():
        rec = json.loads(record_file.read_text())
        sys.exit(f"{record_file} exists: {tb['id']} was imported with offset {rec.get('offset_seconds')} s"
                 f" (now = {rec.get('now_utc', rec.get('now'))}). Importing again would put a second copy in SO"
                 f" at other times.\nTo start over: clean the AIT data out of SO (5.1.AIT-log-dataset.md,"
                 f" Annex B, S3), then: mv {shifted} {shifted}.old")

    # The slices (and the unpacked testbed) come from ait-analysis.py.
    want = tb["pcap_sensors"]["run1"]
    if not root.exists() or any(not list(slices.glob(f"{s}-*.pcap")) for s in want):
        print(f"\nSlices or unpacked testbed missing: running ait-analysis.py {tb['id']}\n")
        r = subprocess.run([sys.executable, str(HERE / "ait-analysis.py"), tb["id"]])
        if r.returncode != 0:
            sys.exit(f"ait-analysis.py {tb['id']} failed (output above): nothing imported.")
        print(f"\n== Back in ait-ingestion.py: {tb['id']} ==")

    # 1. The offset, anchored at the latest window end, saved before anything is written.
    anchor = max([tb["slice"]["end"]] + [h["end"] for h in tb["host_logs"]])
    now = int(time.time())
    off = now - anchor
    print(f"\n== 1. Offset ==\nnow {iso(now)}; latest window end {iso(anchor)}; offset {off} s"
          f"\n  the PCAP slice {iso(tb['slice']['start'] + off)} -> {iso(tb['slice']['end'] + off)} (SO time)")
    bundle = shifted / f"to-so-{now}"
    for sub in ("pcap", "bulk"):
        (bundle / sub).mkdir(parents=True, exist_ok=True)
    record = {"id": tb["id"], "testbed": tb["testbed"], "now": now, "now_utc": iso(now),
              "anchor": anchor, "offset_seconds": off, "slice": [tb["slice"]["start"], tb["slice"]["end"]],
              "sensors": want, "status": "shifting"}
    write_record(record_file, record)

    # 2. PCAP slices, shifted.
    print("\n== 2. PCAP slices, shifted (MD5 = SO's import.id) ==")
    imports = {}
    for s in want:
        src = sorted(slices.glob(f"{s}-*.pcap"))[0]
        dst = bundle / "pcap" / f"{tb['id']}-{s}-shifted.pcap"
        run(["editcap", "-F", "pcap", "-t", str(off), str(src), str(dst)])
        imports[s] = md5(dst)
        first_last = run(["capinfos", "-T", "-r", "-a", "-e", "-M", str(dst)], env_utc=True).strip().split("\t")[1:]
        print(f"  {s:<16} {imports[s]}  {' -> '.join(first_last)} UTC")

    # 3. Host logs: shifted copies and bulk parts.
    print("\n== 3. Host logs: shifted copies and bulk parts ==")
    writers, kept = {}, Counter()
    year = int(tb["simulation"][0][:4])
    for h in tb["host_logs"]:
        n, info = host_log(root, shifted, h, tb, off, year, writers, bundle / "bulk")
        kept[f"logs-{h['dataset']}-ait"] += n
        print(info)
    for w in writers.values():
        w.close()
    parts = sorted((bundle / "bulk").glob("*.ndjson"))
    print(f"  {len(parts)} bulk parts in {bundle / 'bulk'}")
    record.update(status="shifted", import_ids=imports, documents=dict(kept))
    write_record(record_file, record)

    # 4. To SO: one scp, one ssh session (sudo once).
    (bundle / "load.sh").write_text(LOAD_SH)
    remote = bundle.name
    print(f"\n== 4. To SO: scp {bundle.name} (asks for the SO password) ==")
    r = subprocess.run(["scp", "-q", "-r", str(bundle), f"{SO_SSH}:{remote}"])
    if r.returncode != 0:
        sys.exit(f"scp failed. Is SO up on so-net, and is SO_SSH ({SO_SSH}) your SO user@address?"
                 f" Nothing was imported; {record_file} is kept (status 'shifted'): move {shifted} aside to retry.")
    print("\n== On SO (ssh, then sudo asks for the password once) ==")
    r = subprocess.run(["ssh", "-t", SO_SSH, f"bash ~/{remote}/load.sh"])
    record.update(status="loaded" if r.returncode == 0 else f"load failed ({r.returncode})",
                  loaded_at=iso(int(time.time())))
    write_record(record_file, record)
    if r.returncode != 0:
        sys.exit(f"The load on SO failed (output above). See {record_file}; SO's own output is in ~/{remote}/ on SO.")

    # 5. Summary: expected counts, key times in SO time.
    print("\n== 5. Expected in SO ==")
    for ds, n in sorted(kept.items()):
        exp = tb["so_counts"].get(ds)
        flag = "" if exp is None else ("  = so_counts" if exp == n else f"  (so_counts: {exp})")
        print(f"  {ds:<26} {n:>8,} documents sent{flag}")
    print(f"  PCAP import ids: {', '.join(f'{s} {m}' for s, m in imports.items())}")
    print("\nKey times in SO time (UTC; SOC shows your browser's zone):")
    for name, t in key_times(root):
        print(f"  {iso(t + off)}  {name}")
    print("\nHunt (date picker: last 7 days): data_stream.namespace:ait | groupby event.dataset")
    print(f"      import.id:{imports[want[0]]} | groupby event.dataset")
    shutil.rmtree(bundle / "pcap")                # the shifted PCAPs (SO keeps its own copy); bulk parts stay
    print(f"\nRecord: {record_file}")


def host_log(root, shifted, h, tb, off, year, writers, bulk_dir):
    """Shift one host log into a copy and documents. Returns (documents, one-line report)."""
    src = root / "gather" / h["host"] / h["file"]
    dst = shifted / h["host"] / Path(h["file"]).name
    dst.parent.mkdir(parents=True, exist_ok=True)
    host = tb["hosts"][h["host"]]
    path = f"{tb['testbed']}/gather/{h['host']}/{h['file']}"
    shift = TIME[h["time"]]
    parse = PARSE.get(h["dataset"])
    w = writers.setdefault(h["dataset"], Parts(bulk_dir, h["dataset"]))
    now = time.time()
    out, n, cut, bad, first, last = bytearray(), 0, None, 0, None, None
    actions, shapes, years = Counter(), Counter(), Counter()
    with src.open("rb") as f:
        for lineno, line in enumerate(f, 1):
            t, new, ts = shift(line, off, year)
            if t is None:
                sys.exit(f"{src} line {lineno}: no time in the expected format ({h['time']}), stopping")
            if t > h["end"] or t + off > now:
                cut = lineno                          # first line after the window: line numbers stay valid
                break
            assert len(new) == len(line), f"{src} line {lineno}: length changed"
            try:
                text = new.rstrip(b"\n").decode("utf-8")
            except UnicodeDecodeError:
                text = new.rstrip(b"\n").decode("utf-8", "backslashreplace")
                bad += 1
            doc = {"@timestamp": ts, "message": text, "tags": ["preserve_original_event"],
                   "data_stream": {"type": "logs", "dataset": h["dataset"], "namespace": "ait"},
                   "event": {"dataset": h["dataset"]}, "host": dict(host),
                   "log": {"file": {"path": path}, "offset": len(out)}}
            for k, v in h.get("extra", {}).items():
                put(doc, k, v)
            if parse:                                 # SO has no pipeline for it: parse here, as steps 12 and 14
                doc["tags"].append("ait-loader-parsed")
                doc["event"].update(kind="event", original=text)
                act = parse(doc, text)
                if act:
                    actions[act] += 1
                else:
                    shapes[re.sub(r"\d+", "N", text[16:])[:60]] += 1
            if h["time"] == "syslog" and not parse:   # SO's pipeline adds the year itself
                years[dt.datetime.fromtimestamp(t + off, UTC).year] += 1
            w.add(doc)
            first = first or (t, t + off)
            last = (t, t + off)
            out += new
            n += 1
    tmp = dst.with_name(dst.name + ".part")
    tmp.write_bytes(out)
    os.replace(tmp, dst)
    info = (f"  {h['host']}/{h['file']}\n    -> logs-{h['dataset']}-ait: {n:,} lines kept, cut at line {cut},"
            f" not UTF-8 {bad}; {iso(first[0])} -> {iso(first[1])} ... {iso(last[1])}")
    if parse:
        info += f"\n    actions {dict(actions)}"
        if shapes:
            info += f"\n    lines with no action, top 3 (a frequent DNS or VPN event here needs a regex): {shapes.most_common(3)}"
    this_year = time.gmtime().tm_year
    if any(y != this_year for y in years):
        info += (f"\n    WARNING: shifted lines fall in {sorted(years)}, but SO's pipeline gives year-less syslog"
                 f" lines the current year ({this_year}): check their @timestamp in SO")
    return n, info


class Parts:
    """Bulk parts of CHUNK documents for one data stream: <dataset>-NNN.ndjson."""

    def __init__(self, folder, dataset):
        self.folder, self.dataset, self.part, self.n, self.fh = folder, dataset, 0, 0, None
        self.action = json.dumps({"create": {"_index": f"logs-{dataset}-ait"}})

    def add(self, doc):
        if self.fh is None or self.n == CHUNK:
            self.close()
            self.fh = (self.folder / f"{self.dataset}-{self.part:03d}.ndjson").open("w", encoding="utf-8")
            self.part, self.n = self.part + 1, 0
        self.fh.write(self.action + "\n" + json.dumps(doc, ensure_ascii=False) + "\n")
        self.n += 1

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None


# ---- time formats: (line, offset, year) -> (original epoch or None, shifted line, @timestamp) ----

APACHE_ACCESS = re.compile(rb"\[(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) \+0000\]")
APACHE_ERROR = re.compile(rb"^\[([A-Z][a-z]{2}) ([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d)\.(\d{6}) (\d{4})\] ")
SYSLOG = re.compile(rb"^([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d) ")
AUDIT = re.compile(rb"msg=audit\((\d{10})\.(\d{3}):\d+\)")
OPENVPN = re.compile(rb"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) ")


def epoch(y, mo, d, H, M, S):
    return int(dt.datetime(y, mo, d, H, M, S, tzinfo=UTC).timestamp())


def t_apache_access(line, off, year):
    m = APACHE_ACCESS.search(line)
    if not m:
        return None, line, None
    d, mo, y, H, M, S = m.groups()
    t = epoch(int(y), MON.index(mo.decode()) + 1, int(d), int(H), int(M), int(S))
    s = dt.datetime.fromtimestamp(t + off, UTC)
    new = b"[%02d/%s/%04d:%02d:%02d:%02d +0000]" % (s.day, MON[s.month - 1].encode(), s.year, s.hour, s.minute, s.second)
    return t, line[:m.start()] + new + line[m.end():], iso(t + off, 0)


def t_apache_error(line, off, year):
    m = APACHE_ERROR.match(line)
    if not m:
        return None, line, None
    wd, mo, d, H, M, S, us, y = m.groups()
    t = epoch(int(y), MON.index(mo.decode()) + 1, int(d), int(H), int(M), int(S))
    s = dt.datetime.fromtimestamp(t + off, UTC)
    dfmt = b"%2d" if d.startswith(b" ") else b"%02d"   # the weekday is recomputed for the new date
    new = (b"[%s %s " % (DAY[s.weekday()].encode(), MON[s.month - 1].encode()) + dfmt % s.day
           + b" %02d:%02d:%02d.%s %d] " % (s.hour, s.minute, s.second, us, s.year))
    return t, new + line[m.end():], iso(t + off, int(us) // 1000)


def t_syslog(line, off, year):
    m = SYSLOG.match(line)
    if not m:
        return None, line, None
    mo, d, H, M, S = m.groups()
    t = epoch(year, MON.index(mo.decode()) + 1, int(d), int(H), int(M), int(S))
    s = dt.datetime.fromtimestamp(t + off, UTC)
    new = b"%s %2d %02d:%02d:%02d " % (MON[s.month - 1].encode(), s.day, s.hour, s.minute, s.second)
    return t, new + line[m.end():], iso(t + off, 0)


def t_audit(line, off, year):
    m = AUDIT.search(line)
    if not m:
        return None, line, None
    t, ms = int(m.group(1)), int(m.group(2))
    return t, line[:m.start(1)] + str(t + off).encode() + line[m.end(1):], iso(t + off, ms)


def t_openvpn(line, off, year):
    m = OPENVPN.match(line)
    if not m:
        return None, line, None
    t = epoch(*map(int, m.groups()))
    s = dt.datetime.fromtimestamp(t + off, UTC)
    return t, s.strftime("%Y-%m-%d %H:%M:%S ").encode() + line[m.end():], iso(t + off, 0)


TIME = {"apache-access": t_apache_access, "apache-error": t_apache_error, "syslog": t_syslog,
        "audit-epoch": t_audit, "openvpn": t_openvpn}


# ---- parsers for the logs SO has no integration for (the same rules as Annex A steps 12a and 14a) ----

VPN_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
VPN_CLIENT = re.compile(r"^(?:(?P<cn>[^/\s\[\]]+)/)?(?P<ip>" + VPN_IP + r"):(?P<port>\d+) (?P<rest>.*)$")
VPN_VERIFY_CN = re.compile(r"VERIFY OK: depth=0, CN=([^,\s]+)")
VPN_PEER_CN = re.compile(r"\[([^\]]+)\] Peer Connection Initiated")
VPN_POOL = re.compile(r"(?:pool returned IPv4=|MULTI: Learn: |primary virtual IP for \S+: )(" + VPN_IP + r")")
VPN_ACTIONS = [("tls-initial", "TLS: Initial packet"), ("cert-verified", "VERIFY OK: depth=0"),
               ("peer-connected", "Peer Connection Initiated"), ("ip-assigned", "pool returned IPv4="),
               ("tls-soft-reset", "TLS: soft reset"), ("disconnected", "client-instance exiting"),
               ("disconnected", "Inactivity timeout"), ("disconnected", "Connection reset")]


def p_openvpn(d, text):
    body = text[20:]                              # after "YYYY-MM-DD HH:MM:SS "
    cm = VPN_CLIENT.match(body)
    cn, rest = None, body
    if cm:
        rest, cn = cm["rest"], cm["cn"]
        d["source"] = {"ip": cm["ip"], "port": int(cm["port"])}
    v = VPN_VERIFY_CN.search(rest) or VPN_PEER_CN.search(rest)
    cn = cn or (v.group(1) if v else None)
    if cn == "UNDEF":                             # OpenVPN's placeholder before the certificate is checked
        cn = None
    p = VPN_POOL.search(rest)
    act = next((a for a, k in VPN_ACTIONS if k in rest), None)
    if cn:
        d["user"] = {"name": cn}
        d["related"] = {"user": [cn]}
    rel = [x for x in (cm["ip"] if cm else None, p.group(1) if p else None) if x]
    if rel:
        d.setdefault("related", {})["ip"] = rel
    if p:
        d["openvpn"] = {"pool": {"ip": p.group(1)}}
    if act:
        d["event"]["action"] = act
    return act


DNS_HEAD = re.compile(r"^(?:\S+ )?(?P<proc>[\w.-]+)\[(?P<pid>\d+)\]: (?P<msg>.*)$")
DNS_QRY = re.compile(r"^query\[(?P<type>\w+)\] (?P<name>\S+) from (?P<ip>\S+)$")
DNS_FWD = re.compile(r"^forwarded (?P<name>\S+) to (?P<ip>\S+)$")
DNS_ANS = re.compile(r"^(?P<act>reply|cached|config|/\S+) (?P<name>\S+) is (?P<ans>.+)$")
DNS_REF = re.compile(r"^nameserver (?P<ip>\S+) refused to do a recursive query$")


def p_dnsmasq(d, text):
    h = DNS_HEAD.match(text[16:])                 # after "Mmm dd HH:MM:SS "
    if not h:
        return None
    d["process"] = {"name": h["proc"], "pid": int(h["pid"])}
    msg, dns, rel, a = h["msg"], None, [], None
    q, fw, r, rf = DNS_QRY.match(msg), DNS_FWD.match(msg), DNS_ANS.match(msg), DNS_REF.match(msg)
    if q:
        a, dns = "query", {"question": {"name": q["name"], "type": q["type"]}}
        if IPRE.match(q["ip"]):
            d["source"] = {"ip": q["ip"]}
            rel.append(q["ip"])
    elif fw:
        a, dns = "forwarded", {"question": {"name": fw["name"]}}
        if IPRE.match(fw["ip"]):
            d["destination"] = {"ip": fw["ip"]}
            rel.append(fw["ip"])
    elif r:
        a = r["act"] if r["act"] in ("reply", "cached", "config") else "hosts-file"
        dns = {"question": {"name": r["name"]}, "answers": [{"data": r["ans"]}]}
        if IPRE.match(r["ans"]):
            rel.append(r["ans"])
    elif rf:                                      # the nameserver refused; the line names no query
        a = "refused"
        if IPRE.match(rf["ip"]):
            d["destination"] = {"ip": rf["ip"]}
            rel.append(rf["ip"])
    if dns:
        dns["question"]["registered_domain"] = ".".join(dns["question"]["name"].rstrip(".").split(".")[-2:])
        d["dns"] = dns
    if rel:
        d["related"] = {"ip": rel}
    if a:
        d["event"]["action"] = a
    return a


PARSE = {"openvpn.log": p_openvpn, "dnsmasq.log": p_dnsmasq}


# ---- the script that runs on SO, in one ssh session ----

LOAD_SH = r"""#!/bin/bash
# Written by ait-ingestion.py: import the shifted PCAP slices and load the bulk parts. Runs on SO.
set -u
cd "$(dirname "$0")"
Q() { sudo so-elasticsearch-query "$@"; }
echo "### AIT data streams already in SO (there must be none)"
Q '_data_stream/logs-*-ait?filter_path=data_streams.name' > existing.json
if grep -q '"name"' existing.json; then
  cat existing.json; echo
  echo "SO already holds AIT data: clean it first (5.1.AIT-log-dataset.md, Annex B, S3). Nothing imported."
  exit 3
fi
echo "none"
for p in pcap/*.pcap; do
  echo "### so-import-pcap $p"
  sudo so-import-pcap "$PWD/$p" || { echo "so-import-pcap failed on $p"; exit 4; }
done
fail=0
for p in bulk/*.ndjson; do
  Q '_bulk?filter_path=errors,items.*.status,items.*.error' -XPOST --data-binary @"$p" > "$p.resp.json"
  python3 - "$p" "$p.resp.json" <<'EOF' || fail=1
import json, sys, collections
r = json.load(open(sys.argv[2]))
items = [list(i.values())[0] for i in r.get("items", [])]
print(sys.argv[1], "| errors:", r.get("errors"), "| items:", len(items), "| by status:", dict(collections.Counter(i["status"] for i in items)))
for i in [i for i in items if "error" in i][:3]: print("  ", json.dumps(i["error"])[:300])
sys.exit(1 if r.get("errors") or not items else 0)
EOF
done
Q 'logs-*-ait/_refresh' -XPOST > /dev/null
echo "### documents per AIT data stream"
for ds in $(ls bulk/*.ndjson | sed -E 's#bulk/(.*)-[0-9]{3}\.ndjson#\1#' | sort -u); do
  printf '%-28s %s\n' "logs-$ds-ait" "$(Q "logs-$ds-ait/_count" | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"])')"
done
rm -f pcap/*.pcap bulk/*.ndjson                   # SO keeps its own PCAP copies; the responses stay
exit $fail
"""


# ---- helpers ----

def key_times(root):
    """The attacker's own timeline (attacks.log), as (step, epoch), a few key steps."""
    keep = ("vpn_connect", "dirb_scan", "upload_rce_shell", "crack_wphash", "open_reverse_shell",
            "login_user", "read_shadow", "vpn_disconnect", "dnsteal_stop")
    out = []
    att = root / "gather" / "attacker_0" / "logs" / "attacks.log"
    for line in att.read_text(errors="replace").splitlines() if att.exists() else []:
        parts = line.split()
        if len(parts) == 3 and parts[2] in keep:
            t = dt.datetime.fromisoformat(f"{parts[0]} {parts[1]}").timestamp()
            out.append((parts[2], int(t)))
    return out


def put(doc, dotted, value):
    """Set doc["a"]["b"] for "a.b"."""
    *path, last = dotted.split(".")
    for k in path:
        doc = doc.setdefault(k, {})
    doc[last] = value


def write_record(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    tmp.write_text(json.dumps(record, indent=2) + "\n")
    os.replace(tmp, path)


def iso(t, ms=None):
    s = dt.datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S")
    return s + (f".{ms:03d}Z" if ms is not None else "Z")


def md5(path):
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, check=True, env_utc=False):
    env = dict(os.environ, TZ="UTC") if env_utc else None
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if check and r.returncode != 0:
        sys.exit(f"{cmd[0]} failed ({r.returncode}):\n{r.stderr.strip()}")
    return r.stdout


if __name__ == "__main__":
    main()
