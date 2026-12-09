# Zeek and Suricata: Short Hunt Guide

**Purpose:** a checklist of what to look at in Zeek and Suricata data in SOC → **Hunt**, what counts as suspicious, and how to pivot between the two. It's the hands-on companion to the [network sensors section](SO-feature-survey-draft3.md#1--network-sensors-what-crosses-the-wire) of the feature survey, which explains what each log is. This guide covers how to use them.  
**Tracks:** to-do-fase-1, task 1A (network sensors). Each check also notes what SO can't do on its own, which feeds the gap analysis (to-do-fase-1, task 1C).  
**Lab:** SOC at `https://10.0.2.6`. Traffic comes from Kali's `eth1` on `internal-net` (see [Kali-useful.md](../useful/Kali-useful.md)).

> ⚠️ **Field names aren't verified yet.** They're the SO 2.4 defaults as I understand them. Before relying on a query, run `event.dataset:zeek.conn` (or the dataset you need) in Hunt, expand one record and check the field names. If a name differs, fix it here.

---

## 0. Before you start

1. **Get some traffic in.** An empty sensor shows nothing. Either replay a PCAP from Kali (`sudo tcpreplay -i eth1 --mbps=10 scenario.pcap`, so events get the replay time), or import one on SO with `sudo so-import-pcap file.pcap`, which keeps the original capture time. With an import, set Hunt's time range to the capture date. Sources: [2.malware-traffic-analysis-pcaps.md](../data-sources/2.malware-traffic-analysis-pcaps.md).
2. **Set the time range first.** Most "no results" problems come from the time picker.
3. **Learn the two Hunt operators.** Most hunting is a filter followed by an aggregation:
   - `| groupby <field> [<field>…]` counts the values. Rare values are often the interesting ones, so sort ascending.
   - `| groupby -sankey <a> <b>` shows who talks to whom.

---

## 1. The pivot that ties it all together: `network.community_id`

Zeek and Suricata both compute the **Community ID** of each flow, a hash of the 5-tuple. It's the same value in a Suricata alert and in the Zeek records of the same connection.

```
# from an alert, copy its network.community_id, then:
network.community_id:"1:abc...=" | groupby event.dataset
```

This returns the alert plus the Zeek `conn`, `dns`, `http`, `ssl` and `files` records for that one flow. In SOC, the alert's action menu does the same through **Hunt** / **Correlate**.

> **Gap:** Community ID links records of **one flow**. It doesn't link different flows from the same attacker, such as a scan followed by an exploit followed by a download. Doing that by shared entity and time window is the fusion engine's job.

---

## 2. Suricata: triage checklist

| # | Check | Query | What to look for |
|---|---|---|---|
| S1 | What fired, by volume | `event.dataset:suricata.alert \| groupby rule.name` | A few noisy rules usually make up most of the alerts. Note them, but don't stop there |
| S2 | Severity first | `event.dataset:suricata.alert AND event.severity_label:high \| groupby rule.name source.ip destination.ip` | Work from high down to low |
| S3 | Category | `event.dataset:suricata.alert \| groupby rule.category` | `ET TROJAN`, `ET MALWARE`, `ET EXPLOIT` and `ET CNC` matter. `ET INFO`, `ET POLICY` and `ET SCAN` are mostly context |
| S4 | Who's involved | `event.dataset:suricata.alert \| groupby -sankey source.ip destination.ip` | An internal host appearing as the **source** of malware or C2 alerts is the key finding |
| S5 | Same host, several rules | `event.dataset:suricata.alert AND source.ip:<ip> \| groupby rule.name` | Different rules on the same host suggest stages of one attack |
| S6 | Read the rule | Detections → search by SID (`rule.uuid`) | What exactly matched, and whether it could be a false positive |
| S7 | Get the packets | Alert → action menu → **PCAP** | Confirm what was sent: payload, URI, downloaded file |

> **Gap:** the Alerts view groups by rule, one alert at a time. S5 is a manual correlation: SO won't tell you that a scan alert, an exploit alert and a C2 alert on the same host belong together.

---

## 3. Zeek: hunting checklist

Zeek records everything, not just matches, so this is where you find what has no Suricata signature.

### conn (`zeek.conn`): every flow

| # | Check | Query | What's suspicious |
|---|---|---|---|
| Z1 | Top talkers and ports | `event.dataset:zeek.conn \| groupby source.ip destination.ip destination.port` | Unexpected ports, or one internal host talking to many others |
| Z2 | Scans | `event.dataset:zeek.conn AND connection.state:(S0 OR REJ) \| groupby source.ip` | One source with many failed connections (`S0` = no answer, `REJ` = refused) to many ports or hosts |
| Z3 | Lateral-movement ports | `event.dataset:zeek.conn AND destination.port:(445 OR 135 OR 3389 OR 5985 OR 22)` | Internal to internal on SMB, RPC, RDP, WinRM or SSH, from a host that doesn't normally do that |
| Z4 | Long connections | `event.dataset:zeek.conn \| groupby source.ip destination.ip` then sort by duration (`event.duration`) | Sessions lasting hours: tunnels, C2, interactive shells |
| Z5 | Beaconing | `event.dataset:zeek.conn AND destination.ip:<ip> \| groupby source.ip` | Many small, similar connections to the same destination at regular intervals |

> **Gap:** Hunt can count connections, but it can't measure how **regular** they are (Z5). A slow scan spread over hours (Z2) also gets lost in a short time range. Both are low-and-slow patterns for the gap analysis (task 1C).

### dns (`zeek.dns`)

| # | Check | Query | What's suspicious |
|---|---|---|---|
| D1 | Rare domains | `event.dataset:zeek.dns \| groupby dns.query.name` (rarest first) | Random-looking names (DGA), or long subdomains (tunnelling) |
| D2 | Failed lookups | `event.dataset:zeek.dns AND dns.response.code_name:NXDOMAIN \| groupby source.ip` | One host with a burst of NXDOMAIN responses: a DGA looking for its C2 |
| D3 | Unusual record types | `event.dataset:zeek.dns \| groupby dns.query.type_name` | Lots of `TXT` or `NULL` records: tunnelling or data exfiltration |
| D4 | Bypassing the resolver | `event.dataset:zeek.conn AND destination.port:53 \| groupby source.ip destination.ip` | Hosts that query a DNS server other than the lab's resolver |

### http (`zeek.http`)

| # | Check | Query | What's suspicious |
|---|---|---|---|
| H1 | Rare user agents | `event.dataset:zeek.http \| groupby http.useragent` | Empty, misspelled or scripted ones (`curl`, `python-requests`, `PowerShell`) |
| H2 | Executable downloads | `event.dataset:zeek.http AND http.uri:(*.exe OR *.dll OR *.ps1 OR *.hta)` | Payload delivery |
| H3 | Raw IPs | `event.dataset:zeek.http \| groupby http.virtual_host` | A raw IP as the host, with no domain name |
| H4 | POST volume | `event.dataset:zeek.http AND http.method:POST \| groupby source.ip destination.ip` | Repeated POSTs to one destination: C2 check-ins or exfiltration |

### ssl (`zeek.ssl`) and x509

| # | Check | Query | What's suspicious |
|---|---|---|---|
| T1 | Rare server names | `event.dataset:zeek.ssl \| groupby ssl.server_name` | Rare or random-looking SNIs, or none at all |
| T2 | Rare client fingerprints | `event.dataset:zeek.ssl \| groupby hash.ja3` | A JA3 that only one host uses often belongs to a tool or malware |
| T3 | Bad certificates | `event.dataset:zeek.x509` (look at subject, issuer and validity) | Self-signed, freshly issued, or a subject equal to the issuer |

### files, notice, weird

| # | Check | Query | What's suspicious |
|---|---|---|---|
| F1 | File types | `event.dataset:zeek.files \| groupby file.mime_type` | `application/x-dosexec` and other executables, scripts and archives |
| F2 | Hashes | `event.dataset:zeek.files AND file.mime_type:"application/x-dosexec" \| groupby hash.sha1` | Look the hashes up in a lab-safe way. Don't submit real or private files to external services |
| N1 | Zeek's own detections | `event.dataset:zeek.notice \| groupby notice.note` | `Scan::Port_Scan`, `Scan::Address_Scan`, SSL issues. Always read these |
| W1 | Protocol anomalies | `event.dataset:zeek.weird \| groupby weird.name` | Usually noise, but a spike during an attack window is worth a look |

---

## 4. Workflow for one investigation

1. **Start from an alert** ([Suricata](#2-suricata-triage-checklist), check S2) or a [Zeek](#3-zeek-hunting-checklist) anomaly.
2. **Same flow:** pivot on [`network.community_id`](#1-the-pivot-that-ties-it-all-together-networkcommunity_id).
3. **Same host:** `source.ip:<ip> OR destination.ip:<ip>`, ±15 min around the event, `| groupby event.dataset`. Which sources saw this host?
4. **Expand:** for each new IP or domain, repeat step 3.
5. **Confirm:** retrieve the PCAP of the key flow.
6. **Record:** open a **Case**, attach the events, and write the exact queries in the case and in this repo.

Steps 3 and 4 are the manual entity and time-window correlation that the fusion engine automates (Planning.md, Phase 2). If you note how long they take by hand in each gap-analysis scenario (task 1C), that's a useful baseline.

---

## 5. Exercise for the lab

1. Replay one malware-traffic-analysis PCAP from Kali (see [Before you start](#0-before-you-start)).
2. Go through [S1–S5](#2-suricata-triage-checklist), then the [Zeek checks](#3-zeek-hunting-checklist) that apply.
3. Write down: which stages of the attack Suricata flagged, which ones only Zeek showed, and which ones nothing showed.

The last item is what goes into the gap analysis.
