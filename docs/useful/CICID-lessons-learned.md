# CICIDS2017: lessons learned for the fusion engine

What the three `[MUST]` slices imported into SO on 2026-12-22 taught: `cic-1` (Infiltration, Thursday), `cic-2` (Botnet ARES, Friday) and `cic-10` (benign Monday). Plus `cic-5` (web brute force, XSS, SQL injection, Thursday), imported on 2026-12-26. The evidence and the exact queries are in the run log of [3.CICIDS2017.md](../data-sources/3.CICIDS2017.md); the slices and their labels are in [3.cic-id-dataset/](../data-sources/3.cic-id-dataset/).

## The short version

1. **Alerts alone miss attacks.** The botnet and a 41-minute web brute force raised no attack alert at all; only Zeek `http`/`conn` show them. The engine has to read Zeek metadata, not only `suricata.alert`.
2. **Raw counts lie.** One reverse shell gave 23,754 alerts; a benign hour gives about 1,900. Aggregate before scoring, and weight by severity and rule family.
3. **Some nodes connect everything.** The domain controller talks to every host. Without handling such hubs, the graph puts the whole network into one cluster.
4. **Attacks outlast 15 minutes.** C2 sessions run 1–2 hours and scans 40 minutes, so the default window cuts them into pieces.
5. **The labels are incomplete.** Some real attack steps (the Dropbox and nmap.org downloads) are labelled BENIGN, so a cluster the labels don't explain isn't automatically a false positive.

## Detection: what SO sees and what it misses

| Lesson | Evidence | For the fusion engine |
|---|---|---|
| Some attacks fire no signature | `cic-2`: no `ET MALWARE`/`ET TROJAN` rule for Ares, offline or in SO; 271 alerts, all `ET INFO` background | Read `zeek.http` and `zeek.conn` as first-class inputs. Features that would catch Ares: HTTP to a raw IP (`http.virtual_host` `205.174.165.73:8080`), a non-standard port, the same URI pattern from many hosts, repeated polling |
| Beaconing is visible in Zeek | 666 `/api/pop?botid=…` polls in about 1 h from 5 hosts; 263–503 connections per bot, all to port 8080 | A fan-in score (and a periodicity score, not measured yet) (many internal hosts → one external IP:port) adds C2 detection that no rule gives |
| SO's Zeek raises no scan notices | `cic-1`: no `Scan::` notices, although `.8` made 86,809 connections to 11 hosts; scans show only through Suricata (`ET SCAN`) | Count fan-out in `zeek.conn` (distinct destination hosts/ports per source per window) instead of waiting for a Zeek notice |
| The strongest signals are few and specific | `cic-1`: `ET MALWARE … DOS prompt command Error` (the remote shell), `ET SCAN NMAP OS Detection`, `Nmap Scripting Engine`, `Suspicious inbound to <database> port`, plus `Reverse Shell Connection` (5) and `cmd.exe banner` (5) | These are the rules that should drive a cluster's score; they're also the `expect` lists of the slices |
| Alerts cover a fraction of each attack | Ground-truth check: scans of 998, 2,030 and 72,097 connections gave 6, 28 and ~1,150 alerts. Of the two compromised hosts in `cic-1`, `.8` (Windows cmd.exe shell) gave ~23,750 alerts and the Mac `.25` (Python Meterpreter, encrypted) gave **0** | The silent Mac connects to the same attacker IP:port (`205.174.165.73:444`) as `.8`: entity correlation pulls it into `.8`'s cluster, alerts alone never would. Scan size comes from `zeek.conn`, not from alert counts |
| A brute force can be silent too | `cic-5`: 1,802 login `POST`s from `172.16.0.1` to DVWA on `.50` in 41 min (about 44 a minute), every one answered `302`: no Suricata alert, no Zeek notice | Count `POST`s per source and URI per window in `zeek.http`, with the status codes; many failures on one login URI is a brute force (T1110). Count requests, not connections: one kept-alive connection carried at least 78 attempts (`trans_depth`) |
| Zeek's SQL injection detector has a threshold | `cic-5`: `detect-sql-injection` is loaded but raised nothing for about 15 injection requests (threshold about 50 in 5 min, default value) | Don't rely on `HTTP::SQL_Injection_*` for short, targeted attacks; the ET `WEB_SERVER` rules caught them (9 alerts) |
| Alert volume can be the reverse of severity | `cic-5`: XSS 891 alerts (one per payload, about 47 a minute); SQL injection 9, including `SQL Errors in HTTP 200 Response`, which shows the injection reached the database | Weight by rule family and by evidence of success (a SQL error from the server), not by count; cap a rule's contribution |
| Precursor steps show up as TLS server names | Dropbox (`dl-web.dropbox.com`) before the infection in both slices, `nmap.org` before the scans in `cic-1`; all encrypted, all low or no alerts | Take `ssl.server_name` (and DNS) into the timeline of a cluster: a download from a file-sharing site or a tool site, followed by attack traffic from the same host, is a chain worth a higher score |
| Near-identical rule names, different meaning | `GPL NETBIOS SMB IPC$ unicode share access`: 38/h on benign Monday (domain traffic). `GPL NETBIOS SMB-DS IPC$ share access`: none on Monday, and all 150 in `cic-1` come from `.8`'s scan. A substring match on "IPC$ share access" mixed them up | Key rule weights and baselines on the signature ID, never on a name substring. And score an alert with its entities (is the source already scanning?), not the rule alone |

## Noise: what to filter or down-weight

| Lesson | Evidence | For the fusion engine |
|---|---|---|
| A benign hour gives about 1,900 alerts | `cic-10`: 1,904 alerts, all `low`/`medium`, almost all `ET INFO`/`ET DNS`/`ET JA3`; no MALWARE, TROJAN or EXPLOIT. Even one `ET SCAN` family fires: `Potential SSH Scan` (+ `OUTBOUND`), 4 + 4 offline | Use `cic-10` as the per-rule background rate; down-weight rules that fire there. Severity and rule family alone already separate this noise from the `cic-1` attack rules |
| One noisy rule dominates | `ET JA3 Hash - [Abuse.ch] Possible Adware`: 1,444 of 1,904 (76 %) on benign traffic | Treat JA3-only alerts as weak evidence; an alert-by-alert view would drown in them |
| The same background appears in every slice | `.cc`/`.to` TLD queries, STUN, ipify, TLS handshake failure in `cic-2` and `cic-10` | The background is stable across days: a static down-weight list is enough for the evaluation |
| Replay artefacts look like findings | `SSL::Invalid_Server_Cert` (most of the 1,600–4,700 notices per slice: 2017 certificates checked in 2026), `CaptureLoss::Too_Much_Loss` (13–38 per slice: CIC's own capture loss), today's threat intelligence on 2017 traffic (`polyfill.io`, CINS) | Keep an exclusion list in the engine's config for replayed data; count these out when scoring. They aren't attacks |
| An alert inside an attack window isn't always the attack | `cic-2`: `ET INFO PE EXE or DLL Windows file download HTTP` (2) and the one exe Zeek carved fall inside the Botnet window, but come from the Mac `.25` downloading "Firefox Setup" from `download.oldapps.com`: not a bot, not the C2 | Attribute evidence to a cluster by shared entities, not by time alone; in the evaluation, match labels on hosts as well as the window |
| Decoder rules are noise and SO keeps them off | Offline: 220 k `SURICATA TCPv4 invalid checksum` in `cic-1` (merged segments); SO: none | Read alerts from SO, not from an offline run with the full ruleset; ignore `SURICATA …` rules if they ever show up |

## Entities and correlation

| Lesson | Evidence | For the fusion engine |
|---|---|---|
| `network.community_id` joins Suricata and Zeek | Filled on every event in SO; the value of one alert was recomputed by hand and matched | Use it as the edge between an alert and its Zeek `conn`/`http`/`ssl` records: no 5-tuple matching needed |
| Hub nodes link everything | The DC `192.168.10.3` talks to every workstation (top source and destination in `cic-10`: DNS, LDAP, Kerberos); the gateway `.1` too | Down-weight or exclude infrastructure hosts (DC, DNS, gateway) as connecting entities, or the graph puts every host in one cluster |
| Source isn't always the attacker | Botnet: the victims are the source (outbound C2). Infiltration: the victim `.8` opens the reverse shell to the attacker. Inbound scans come from the attacker | Build an undirected entity graph and label roles as internal/external, not as src = attacker |
| One attacker, two addresses (NAT) | Inbound attacks come from `172.16.0.1` (the firewall); outbound C2 goes to `205.174.165.73`. The victims have public aliases too: in `cic-5` the attacker's requests name the web server `.50` as `205.174.165.68` (`http.virtual_host`) | Allow an alias table in the config (address → entity), so both map to one attacker node, and `.50` and `205.174.165.68` to one server |
| Several techniques on one target | `cic-5`: brute force (12:19–13:00), XSS (13:15–13:35), SQL injection (13:35–13:43), all `172.16.0.1` → `.50:80`; 1 h 27 min with a 15-minute pause | A test case: the expected result is one cluster with three ATT&CK tags (T1110, T1059.007, T1190). A 15-minute window splits it; merging by shared entities across windows keeps it whole |
| Hosts identify themselves in the traffic | `botid=mitacs-pc<N>&sysinfo=<OS>` in the URI gives each bot's id and OS (pc4 = `.15`, pc6 = `.9`, pc5 = `.14`, pc2 = `.8`, pc3 = `.5`) | Extract extra entities from `http.uri`, user agents and TLS names where they exist; they make a cluster explainable (useful for the LLM narrative) |
| Attacks are long and multi-stage | Meterpreter on `.8`: 87 min; on the Mac `.25`: 2 h 9 min; scan round 3: 41 min; botnet polling: about 1 h, then retries for 6 h | The default 15-min window splits one attack into many clusters: merge clusters that share entities across consecutive windows, or use a longer window for persistent C2 |
| A full kill chain to test against | `cic-1` on `.8`: Dropbox download → reverse shell → scan loop failing (nmap missing) → download from nmap.org → scans of the LAN | A test case for ATT&CK tagging over a sequence (T1105, T1059.003, T1046, T1071) and for the narrative's ordering |
| Attack volume is uneven | `.8` 23,789 events to the attacker, `.25` 27, `.9` 3 | Score by distinct evidence (rules, entities, datasets) as well as volume, or the small but real sessions (`.25`, `.9`) vanish |

## Data handling and evaluation

| Lesson | Evidence | For the fusion engine |
|---|---|---|
| Imports land in their own index | A `zeek.conn` event of `cic-1`: `metadata.raw_index` `logs-import-so` (`soc_source` `.ds-logs-import-so-…`, `data_stream.dataset` `import`, `event.imported` true); the dataset stays in `event.dataset` (`zeek.conn`) | The plan queries `logs-zeek-*` / `logs-suricata-*`: those hold only live sensor data. For imported PCAPs, query `logs-import-so` (or `logs-*`) and filter on `event.dataset`; make the index pattern a setting |
| Zeek field names in SO | `orig_bytes` → `client.bytes`, `resp_bytes` → `server.bytes`, `conn_state` → `connection.state`, `ts` → `@timestamp`; the raw Zeek record is kept in `message` | Map fields once in the engine's config; `message` is a fallback for anything SO renames |
| Work in UTC | SOC shows times in the browser's zone (+01:00); ES stores UTC; CIC's published times are UTC − 3 h | Query and store in UTC; convert only for display |
| Imported data moves in time | import-now shifts each slice so it ends "now": label time + `offset_seconds` (in `import-now.json`) = SO time | The evaluation maps KU Leuven's labels with that offset; the engine itself needs nothing special |
| Scope every query by import | SO holds `cic-1` twice (the hand import and the scripted one) | Filter on `import.id` in the evaluation, or counts double |
| Offline and SO agree | Attack rules within a few alerts (cmd.exe 23,754 vs 23,756; NMAP OS 254 vs 254); benign slice 1,904 vs about 1,900 | Offline Suricata on Kali is a valid way to prepare expected results before importing |
| Counts vary a little between runs | About 0.1 % between two offline runs on the same packets (Suricata threads) | Compare with a tolerance in tests; check "rule fires", not exact counts |
| One long session = one Zeek connection | `.8`'s 87-minute Meterpreter session is a single `conn` (state `S1`, never closed); 15 SYN retries from one source port in 2 s are 15 `REJ` conns with one `community_id` | Collapse by `community_id` (retries) and don't expect a long session to show up as many events in `conn`; its weight comes from the alerts and the other datasets on that `community_id` |
| The labels map cleanly onto Zeek | Every KU Leuven rule of `cic-1` and `cic-2` matched Zeek conns with the right hosts, ports and window; no attacker traffic fell outside the rules | KU Leuven's rules, applied to Zeek `conn` with `@timestamp` and `client.bytes`, are a usable ground truth for scoring clusters in phase 5 |
| Labels are flow-based and incomplete | KU Leuven's rules: IPs, ports, a UTC window on flow start, "Attempted" for no-payload flows; the Dropbox and nmap.org steps aren't labelled | Map labels to Zeek `conn` by IP, port and time; review unexplained clusters by hand before calling them false positives |
| GeoIP and AS lookups work on 2017 IPs | `205.174.165.73` → "Xplore Inc.", Canada; destinations grouped by AS (Amazon, Google, Akamai…) | Enrichment fields are there for scoring and for the narrative |
