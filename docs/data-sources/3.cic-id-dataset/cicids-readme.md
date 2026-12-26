# CICIDS2017 PCAPs

Data source no. 3: a labelled network intrusion dataset from the Canadian Institute for Cybersecurity ([CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)), cut into one slice per attack and injected into Security Onion (SO).

This folder holds the scripts that download the day files, cut the slices and inject them into SO, the list of slices, and KU Leuven's corrected labels for the whole week. Background notes, the reasons for each choice, manual commands and the Run log are in [../3.CICIDS2017.md](../3.CICIDS2017.md).

**Status (2026-12-22):** all three scripts tested. the three `[MUST]` slices, `cic-1` (Infiltration), `cic-2` (Botnet) and `cic-10` (Monday, benign), are in SO, cut and imported with `cicids-slice.py` and `cicids-ingestion.py`.

---

## The data source

CICIDS2017 is five working days (3–7 July 2017) of traffic from a lab network of about 12 machines, recorded as one PCAP per day. Benign traffic runs all week; from Tuesday to Friday the authors launched known attacks at set times. In short (details in [Annex A](#annex-a-cicids2017-at-a-glance)):

- **one PCAP per day**, 8–13 GB each (52 GB in total), classic `.pcap`, not zipped;
- **a published attack schedule**: attacker, victim and time window for every attack;
- **a corrected labelling** of every flow by KU Leuven, who found the original labels wrong for over 20 % of the traffic ([Annex B](#annex-b-ku-leuvens-corrected-labels)).

**Why it's used here:** it's the only network source with **ground truth for every flow, with benign traffic around it**. We know which connections belong to which attack and when, so the thesis fusion engine's clusters can be scored (precision and recall per attack, false clusters on benign traffic), and SO's detections can be compared with published work. It's also one of the most cited IDS datasets.

**Its limits:**

- Network only, lab-generated.
- **Every inbound attack shows the same source, `172.16.0.1`** (the firewall's NAT address), whatever the attack. Linking by IP alone would merge them all; only time keeps them apart.
- Most attacks are a single step (a flood, a brute force). Only Thursday's **Infiltration** (external → victim → internal scan) and Friday's **Botnet** (five bots, one C2) are multi-step, which is what fusion is about.

---

## Files

| File | What it does |
|---|---|
| [cicids-selected-slices.json](cicids-selected-slices.json) | The day files (name, size, SHA-256) and the selected slices: id, day, UTC window, attack, ATT&CK technique, attacker, victims, and the `truth` rules each SO event is checked against. Today it holds the three `[MUST]` slices; the optional ones get added when they're cut |
| [cicids-labels-ku-leuven.json](cicids-labels-ku-leuven.json) | KU Leuven's labelling rules for **all five days** (51 rules), copied exactly from their code: order, every condition, nanosecond bounds. Reference data: the optional slices take their `truth` from it ([Annex B](#annex-b-ku-leuvens-corrected-labels)) |
| [cicids-download.py](cicids-download.py) `<day>` | Downloads one day file (`monday` … `friday`) into `~/lab-data/cicids/pcap/`, checks size and SHA-256, resumes an interrupted download. If the file is already there (downloaded by hand from CIC), it only checks it |
| [cicids-slice.py](cicids-slice.py) `<id>` | On Kali: checks the day file, cuts the slice's window with `editcap` (classic pcap) into `~/lab-data/cicids/<id>/`, then inspects it: capture window in UTC, SHA-256, top conversations, oversized frames, and the alerts Suricata raises offline (set up like SO), with `OK` / `MISSING` for each expected rule |
| [cicids-ingestion.py](cicids-ingestion.py) `<id> [import-now\|import\|replay]` | On Kali: sends the slice to SO. Default `import-now`: shifts the timestamps so the slice ends now, copies it to SO over `so-net` and runs `so-import-pcap` there. Prints KU Leuven's labelled steps in SO time and the Hunt queries, and saves the shift (`import-now.json`) |

The scripts:

- take a single argument (a day, or a slice id such as `cic-1`; the ingestion script also takes the mode);
- use only Python's standard library (3.9 or later), so they also run on the SO VM, which is managed by Salt and doesn't get `pip`;
- run **inside the Kali VM** (the ingestion script reaches SO over `ssh`) and refuse to run outside a VirtualBox guest: the PCAPs hold real attack traffic (a Meterpreter payload on Thursday, the Ares botnet on Friday);
- save files to `~/lab-data/cicids/`, outside the repository.

**Download source:** CIC's official download sits behind a registration form (name, email, organisation…), which is why it isn't used in the scripts. So `cicids-download.py` uses the [Hugging Face mirror](https://huggingface.co/datasets/bencorn/CICIDS2017) (unofficial, HTTPS, no form). Use the official PCAPs instead when the professor asks you to in class: fill in the form by hand, save the day file into `~/lab-data/cicids/pcap/` and run the same command: it finds the file and only checks it.

**Checksums:** CIC publishes none. The sizes and SHA-256 in the JSON come from the mirror's metadata. A day file that doesn't match is renamed `.bad` and not used. A checked file gets a small `.sha256` note next to it, so later runs skip the few minutes of hashing.

**Disk:** a day file is 8–13 GB. The script checks the free space first (file + 2 GB). Cut every slice a day needs, then delete the day file.

```bash
# on Kali, from the repo clone
cd ~/so-threat-fusion/docs/data-sources/3.cic-id-dataset
tmux new -s cic                       # optional: the download survives an SSH drop (Ctrl+b d to leave it)
python3 cicids-download.py thursday   # 8.3 GB; run it again to resume if it stops
```

---

## How the injection works

A whole day is too big for SO (and replaying it would take hours and change the attack rates), so each attack becomes a **slice**: its time window, cut from the day file, with the background traffic kept. A slice then goes in like an MTA exercise:

```
  mirror / CIC ──download──► Kali VM ──editcap -A/-B (cut)──► slice ──editcap -t (shift to now)──┐
                            cicids-download.py        cicids-slice.py        cicids-ingestion.py │
                                                                                                 │ scp + ssh
                                                                                                 ▼
                                    SOC UI ◄── Elasticsearch ◄── Zeek + Suricata ◄── so-import-pcap (SO VM)
```

Each script runs the one before it when its input is missing: `cicids-ingestion.py <id>` cuts the slice with `cicids-slice.py` if it isn't there, and `cicids-slice.py` downloads (or checks) the day file with `cicids-download.py`. So one command goes from nothing to SO; the slice script's offline inspection is printed before the import starts.

All three scripts run on Kali; `cicids-ingestion.py` reaches SO over `so-net` with `scp` and `ssh` (it asks for the SO password, then sudo's). Set your SO user first: `export SO_SSH=<user>@10.0.2.6`.

| | `import-now` (default) | `import` | `replay` |
|---|---|---|---|
| Tool | `editcap -t` on Kali, then `so-import-pcap` on SO | `so-import-pcap` on SO | `tcpreplay-edit --mtu-trunc --fixcsum -i eth1` on Kali |
| Event timestamps | **Now** (the slice ends at the import time) | 2017 | The time of the replay |
| Attack rates | Kept | Kept | Changed by the replay speed |
| Good for | Everything: current dates, whole packets, rates kept for threshold rules (brute force, DoS) | Comparing with the 2017 labels directly | Small slices only |

**SO's settings:** ET rules fire on `$EXTERNAL_NET → $HOME_NET`. `172.16.0.1` is a private address, so it's inside `HOME_NET`; the rules still match because SO's `EXTERNAL_NET` is `any`. Offline Suricata on Kali needs `--set vars.address-groups.EXTERNAL_NET=any` to behave the same.

**Times:** the dataset page gives local time (New Brunswick, UTC−3). The PCAPs, KU Leuven's labels, the JSON and Hunt all use **UTC = published time + 3 h**.

---

## The selected slices

Ids `cic-N`. Windows are KU Leuven's measured windows, widened by about 2 minutes. `[MUST]` slices are the ones the fusion engine and phase 5 need; `[OPTIONAL]` ones are for teaching and for a full comparison, if the tutor wants it. Sizes are unknown until the first cut.

| id | Priority | Day | Window (UTC, 2017) | Attack | In the JSON |
|---|---|---|---|---|---|
| `cic-1` | `[MUST]` | Thu 6 Jul | 16:58–20:05 | Infiltration | yes, 8 `truth` rules |
| `cic-2` | `[MUST]` | Fri 7 Jul | 13:02–14:05 | Botnet ARES | yes, 3 rules |
| `cic-3` | `[OPTIONAL]` | Wed 5 Jul | 18:10–18:35 | Heartbleed | not yet |
| `cic-4` | `[OPTIONAL]` | Tue 4 Jul | 17:07–19:06 | SSH-Patator | yes, 3 rules (in SO 2026-12-26) |
| `cic-5` | `[OPTIONAL]` | Thu 6 Jul | 12:13–13:45 | Web brute force, XSS, SQL injection | yes, 5 rules (in SO 2026-12-26) |
| `cic-6` | `[OPTIONAL]` | Fri 7 Jul | 16:53–18:26 | Port scan | dropped: in `cic-11` |
| `cic-7` | `[OPTIONAL]` | Wed 5 Jul | 12:45–14:23 | DoS: Slowloris, Slowhttptest, Hulk, GoldenEye | not yet |
| `cic-8` | `[OPTIONAL]` | Fri 7 Jul | 18:54–19:18 | DDoS LOIC | dropped: in `cic-11` |
| `cic-9` | `[OPTIONAL]` | Tue 4 Jul | 12:15–13:23 | FTP-Patator | not yet |
| `cic-10` | `[MUST]` | Mon 3 Jul | 13:00–14:00 | none (benign) | yes, no rules: all benign |
| `cic-11` | `[OPTIONAL]` | Fri 7 Jul | 16:53–19:18 | Port scan + DDoS LOIC + the botnet's retries (replaces `cic-6` and `cic-8`) | yes, 5 rules (in SO 2026-12-26) |

### cic-1: Infiltration (Thursday)

The dataset's only multi-stage attack, and the closest to what the fusion engine should rebuild. A Windows Vista PC (`192.168.10.8`) downloads a payload from Dropbox and opens a Meterpreter session to the attacker, `205.174.165.73` (17:19–18:46). A Mac (`.25`) gets a Python Meterpreter on port 444 (17:53–20:02; the original labels missed it). From `.8`, the attacker then port-scans the internal network: `.5` at 17:33, then 11 hosts from 18:05. `.9` makes a few earlier attempts (17:13–17:15). Several hosts, one attacker, external then internal: a multi-host cluster with a story.

### cic-2: Botnet ARES (Friday)

Five Windows machines (`.15`, `.9`, `.14`, `.5`, `.8`) infected with the Ares botnet call its C2 at `205.174.165.73` (13:04–14:02). Here the attacker's real address is visible, because the bots open the connections. After the C2 is shut down, the bots keep retrying until 20:01; the slice keeps only the first minutes of that.

### cic-10: Monday benign baseline

One hour of Monday, when no attacks ran. KU Leuven label the whole day benign, so every alert SO raises here is a false positive, to record with its rule.

### The optional slices

Single-step attacks, all from `172.16.0.1` against the web server `.50` (or `.51` for Heartbleed): two brute-force tools (FTP and SSH-Patator), four DoS tools back to back, Heartbleed, three web attacks, nmap port scans and a LOIC DDoS. Useful for teaching ("this is what Suricata sees for a brute force") and for a full detection comparison. Their rules are ready in [cicids-labels-ku-leuven.json](cicids-labels-ku-leuven.json).

---

## Credits

CICIDS2017 is by the Canadian Institute for Cybersecurity, University of New Brunswick: Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018. The dataset page asks users to cite this paper.

The corrected labels come from two papers by KU Leuven's DistriNet group and co-authors: Gints Engelen, Vera Rimmer, Wouter Joosen, *[Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study](https://doi.org/10.1109/SPW53761.2021.00009)*, IEEE Security and Privacy Workshops (WTMC) 2021; and Lisa Liu, Gints Engelen, Timothy Lynar, Daryl Essam, Wouter Joosen, *[Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018](https://doi.org/10.1109/CNS56114.2022.9947235)*, IEEE CNS 2022. Cite them wherever their labels are used.

The PCAPs are used for research and teaching with attribution, and are never stored in this repository.

---

## Annex A: CICIDS2017 at a glance

**Who and when:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick, Canada. Recorded Monday 3 to Friday 7 July 2017, 9 a.m. to 5 p.m. local time (UTC−3). Published in 2018; one of the most cited IDS benchmark datasets.

**What the authors released:**

| Part | What it is | Used here? |
|---|---|---|
| `PCAPs/` | One full packet capture per day, 8–13 GB | **Yes**: the slices are cut from these |
| `GeneratedLabelledFlows/` | Flow records from CICFlowMeter (about 80 features per flow) with a label | No: KU Leuven's corrected version instead |
| `MachineLearningCSV/` | The same flows without IPs or timestamps, for training classifiers | No: can't be matched to SO events |

**The lab network:** a victim network `192.168.10.0/24` behind a firewall, and an attacker network outside.

| Role | Address |
|---|---|
| Firewall | `205.174.165.80` outside, **`172.16.0.1` inside** |
| DNS and domain controller | `192.168.10.3` |
| Web server (main victim) | `192.168.10.50` |
| Ubuntu server (Heartbleed victim) | `192.168.10.51` |
| Workstations: Ubuntu, Windows 7, 8.1, Vista, 10, Mac | `.5`, `.8`, `.9`, `.12`, `.14`, `.15`, `.16`, `.17`, `.19`, `.25` |
| Attacker (Kali) | `205.174.165.73` |
| DDoS attackers (three Windows 8.1) | `205.174.165.69`, `.70`, `.71` |

Inbound attacks pass the firewall's NAT, so in the PCAPs they all come from `172.16.0.1`. Only connections opened by a compromised victim (Infiltration, Botnet) show the real attacker.

**The week:**

| Day (UTC, 2017) | File | Attacks | Size |
|---|---|---|---|
| Mon 3 Jul | `Monday-WorkingHours.pcap` | none: benign only | 10.8 GB |
| Tue 4 Jul | `Tuesday-WorkingHours.pcap` | FTP-Patator (12:17–13:20), SSH-Patator (17:09–19:04) | 11.0 GB |
| Wed 5 Jul | `Wednesday-workingHours.pcap` (lower-case `w`) | DoS Slowloris, Slowhttptest, Hulk, GoldenEye (12:48–14:20), Heartbleed (18:12–18:32) | 13.4 GB |
| Thu 6 Jul | `Thursday-WorkingHours.pcap` | Web brute force, XSS, SQL injection (12:15–13:42), Infiltration and its port scans (17:00–20:02) | 8.3 GB |
| Fri 7 Jul | `Friday-WorkingHours.pcap` | Botnet ARES (13:04–14:02), port scan (16:55–18:24), DDoS LOIC (18:56–19:16) | 8.8 GB |

**Benign traffic:** generated from profiles of 25 users (web browsing, email, FTP, SSH, HTTPS). The lab was connected to the internet, so the PCAPs also hold 2017 public addresses for these services.

**Known problems:** the original labels were assigned by IP and time window only, the published windows are approximate, and the flow tool (CICFlowMeter) splits and miscounts connections. Two studies re-processed the dataset: KU Leuven ([Annex B](#annex-b-ku-leuvens-corrected-labels)) and Rosay et al. at Le Mans (*LycoS-IDS2017*, ICISSP 2022). KU Leuven found that more than 20 % of the flow records were rebuilt or labelled wrongly, and published corrected labels with an "Attempted" class for attack connections that did nothing. Rosay et al. found duplicated and miscalculated flow features and wrong protocol detection, and noted that every port scan in the labels comes from the firewall address `172.16.0.1`. Neither problem stops us using the PCAPs: we don't use CIC's flow features, only the packets and KU Leuven's corrected labels. Generated benign traffic, fixed tool settings and attacks at predictable times remain, as in any lab dataset.

**Links:** [dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) · [official download (registration form)](http://cicresearch.ca/CICDataset/CIC-IDS-2017/) · [Hugging Face mirror (unofficial)](https://huggingface.co/datasets/bencorn/CICIDS2017).

**Studies of the dataset:**
- KU Leuven, WTMC 2021: [paper (DOI)](https://doi.org/10.1109/SPW53761.2021.00009) · [open-access copy (Lirias)](https://lirias.kuleuven.be/retrieve/713070) · [corrected dataset](https://downloads.distrinet-research.be/WTMC2021/).
- KU Leuven, CNS 2022: [paper (DOI)](https://doi.org/10.1109/CNS56114.2022.9947235) · [project site and corrected dataset](https://intrusion-detection.distrinet-research.be/CNS2022/) · [labelling code](https://github.com/GintsEngelen/CNS2022_Code).
- Rosay, Cheval, Carlier, Leroux, *Network Intrusion Detection: A Comprehensive Analysis of CIC-IDS2017*, ICISSP 2022: [paper (SciTePress, open access)](https://www.scitepress.org/Papers/2022/107740/) · [DOI](https://doi.org/10.5220/0010774000003120) · [HAL copy](https://hal.archives-ouvertes.fr/hal-03563228) · [LycoS-IDS2017 dataset and tool](http://lycos-ids.univ-lemans.fr/).

---

## Annex B: KU Leuven's corrected labels

**Who:** Gints Engelen and Wouter Joosen of the DistriNet research group, KU Leuven (Belgium), with Vera Rimmer (2021) and with Lisa Liu, Timothy Lynar and Daryl Essam (2022).

**Their work:** they re-processed the CICIDS2017 PCAPs and found that **more than 20 % of the original flow records were wrong**: rebuilt wrongly by the flow tool, or labelled wrongly.

- **WTMC 2021** (Engelen, Rimmer, Joosen), *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study*: the first analysis and corrected version ([paper](https://doi.org/10.1109/SPW53761.2021.00009), [open-access copy](https://lirias.kuleuven.be/retrieve/713070), [downloads](https://downloads.distrinet-research.be/WTMC2021/)).
- **IEEE CNS 2022** (Liu, Engelen, Lynar, Essam, Joosen), *Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018*: the improved version, also covering CSE-CIC-IDS-2018 ([paper](https://doi.org/10.1109/CNS56114.2022.9947235), [project site](https://intrusion-detection.distrinet-research.be/CNS2022/)).

**Main findings:**

- **The flow tool splits connections.** CICFlowMeter ends a TCP flow at the first FIN, so the tail of each connection becomes a separate flow with the same label ("TCP appendices", about a quarter of all flows). It also ignores RST. They released a fixed CICFlowMeter.
- **Labels by IP and time only.** Failed or empty connections (no payload sent, server already down) were labelled as attacks. They added an **"Attempted"** label for each attack class, with a category saying why (no payload, port closed, startup or teardown artefact, no malicious payload, attack artefact, attack implemented incorrectly, target unresponsive).
- **Windows re-measured.** The published times are approximate; they measured the first and last packet of each attack, in UTC.
- **Missed attacks.** The Mac's Meterpreter session in Infiltration and two port scans weren't labelled at all.
- **DoS Hulk is mis-implemented:** it sends `Connection: close`, so the server closes each connection and the attack doesn't work as intended.

**What they published:**

| Item | Where | Used here? |
|---|---|---|
| Per-attack labelling logic, explained | [CNS2022/CICIDS2017.html](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html) | Read; it has a few typos, so the code is the reference |
| Labelling code (Jupyter notebook) | [GintsEngelen/CNS2022_Code](https://github.com/GintsEngelen/CNS2022_Code), `Labelling/CICIDS2017_labelling_fixed_CICFlowMeter.ipynb` | **Yes**: copied into [cicids-labels-ku-leuven.json](cicids-labels-ku-leuven.json) |
| Corrected flow CSVs, all days | [CNS2022/Datasets/](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/), `CICIDS2017_improved.zip` (328 MB) | Not yet: only needed for flow-by-flow comparison |
| Fixed CICFlowMeter | CNS2022 project site | No: SO's Zeek builds the flows |

The repo's README says how they produced the flows: `pcapfix` and `reordercap` on the PCAPs first, then their CICFlowMeter with a flow timeout of 120 s and an activity timeout of 5 s.

**How the labelling works** (as copied into our JSON):

- Each rule has a label, source IPs, destination IPs, a start and end time (UTC, nanoseconds), optional ports and optional extra conditions on the flow's statistics (bytes, packets, duration).
- A flow matches when its source and destination are in the lists and its **start time** is between start and end, both inclusive. Source = the side that opened the flow.
- Rules run in order, and a later rule overwrites an earlier one: the "Attempted" rules relabel part of the main rule's flows (for example, those where the attacker sent no payload).
- Anything not matched is benign. **Monday has no rules**: the whole day is benign.
- No global filters: nothing special for `172.16.0.1`, DNS or broadcast.

**How we use them:**

- The three `[MUST]` slices carry a simple form of the rules as `truth` in [cicids-selected-slices.json](cicids-selected-slices.json): IPs, ports, window, and a "no payload" flag (Zeek's `orig_bytes == 0`).
- For scoring, SO's Zeek `conn` events are matched against the rules by IPs, ports and start time. With import-now, subtract the shift first, because the events carry today's dates.
- KU Leuven advise counting "Attempted" flows as benign when training classifiers. We keep them as part of the attack when scoring clusters, because a failed login is still part of the brute-force campaign the analyst should see.
- Counts won't match theirs exactly: CICFlowMeter and Zeek cut flows differently. The comparison is per rule, not per flow.

**Where the page and the code differ** (the JSON follows the code, which produced the published CSVs): two end times are mistyped on the page (`17:00.45.728887`, `18:46.04.331875`); one Thursday port-scan rule is listed twice; "Total length of fwd packet in (176, 20514)" means exactly those two values, not a range; the Botnet "Attempted" category 1 window starts at 14:03:14 on the page, at 14:03:00 in the code.
