# UNSW-NB15 PCAPs

Data source no. 4: a network intrusion dataset from the Cyber Range Lab of UNSW Canberra ([UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)), cut into slices and injected into Security Onion (SO).

This folder holds the script that downloads the files from the authors' share and the list of selected files and slices. More scripts will be added as day 4 goes on. Background notes, the reasons for each choice, the open questions and the Run log are in [../4.UNSW-NB15.md](../4.UNSW-NB15.md).

**Status (2026-12-28): parked.** The ground truth is downloaded and analysed, but no PCAP has been downloaded or injected into SO. The reasons (CICIDS2017 already covers the comparison with a public dataset, and the thesis gap is cross-source fusion) are in [Day 4 parked](../4.UNSW-NB15.md#day-4-parked-2026-12-28), and what the ground truth shows is in [What the ground truth shows](../4.UNSW-NB15.md#what-the-ground-truth-shows). To confirm with the tutor in January.

Where it stood when parked: `unsw-download.py` works. Its first run (`list`, then `csv`) found 88 files (80 PCAPs and 8 files in the CSV folder, 107.1 GB), pinned all their sizes in the JSON, and downloaded the CSV folder, whose SHA-256s are now pinned too. The ground truth holds 174,347 attack records on 188,913 lines: some quoted names span several lines. `unsw-gt-summary.py` works too, and found the candidate slices. They aren't pinned in the JSON, because they're parked.

---

## The data source

UNSW-NB15 is 31 hours of traffic from a cyber range, recorded in two runs: 22 January 2015 (16 h) and 17 February 2015 (15 h). One appliance, an **IXIA PerfectStorm**, generated everything: the normal traffic between its servers and the attacks, taken from its library of attacks against known vulnerabilities. In short:

- **80 PCAP files**, split by run: `pcaps 22-1-2015` (`1.pcap` … `53.pcap`) and `pcaps 17-2-2015` (`1.pcap` … `27.pcap`), about 100 GB in total;
- **nine attack categories** mixed together through both runs: Exploits, Fuzzers, Reconnaissance, DoS, Backdoor, Analysis, Shellcode, Worms and Generic. The paper says one attack per second in run 1 and ten in run 2. The ground truth gives 2.1/s and 3.7/s on average, with bursts of about 12/s in run 2, and covers only 2 of run 1's 16 hours;
- **a ground-truth file**, `NUSW-NB15_GT.csv`, with **one row per attack**: start and end in epoch seconds, the 5-tuple, the category, the attack's name and its reference (CVE, BID, CVSS rating).

**Why it's used here:** the ground truth names **the exact attack and its CVE** for every row. On day 3 we knew *which* flows were the attack. Here we also know *what* the attack was, so we can check whether the Suricata rule that fired matches the vulnerability that was attacked. That gives an independent check of the fusion engine's ATT&CK tags. It's also one of the most cited IDS datasets after CICIDS2017, so results can be compared with published work.

**Its limits:**

- Network only, and synthetic: one appliance plays every host. There are no real operating systems, users or internet traffic.
- **The addresses are public.** Attackers are `175.45.176.0`–`.3` and victims `149.171.126.10`–`.19`. SO's `HOME_NET` only holds private ranges, so most inbound ET rules can't fire until the victims' range is added, both offline and in SO. This is the opposite of day 3, where nothing had to change.
- **Every attack is a single event** (one exploit, one probe), and the events aren't related to each other. Four attackers hitting ten victims up to twelve times a second gives the fusion engine its hardest hub case: linking by IP alone would merge everything into one cluster.
- **Known problems with the labels:**
  - The TTL gives the label away (normal flows 31/29, attack flows 254/252).
  - The same flow sometimes appears under two categories.
  - The training/testing split is reported to hold duplicates.

  We don't train classifiers, so these matter less to us. They're described in [Problems in the dataset](../4.UNSW-NB15.md#problems-in-the-dataset).

---

## Files

| File | What it does |
|---|---|
| [unsw-selected-slices.json](unsw-selected-slices.json) | The share (link, site and folder), the two run folders and the CSV folder. Later it will also hold the pinned files (`files`: size and SHA-256 per file) and the selected slices (`slices`). Both are empty until the first downloads |
| [unsw-download.py](unsw-download.py) `list \| csv \| <run>-<n>` | Downloads from the authors' share into `~/lab-data/unsw/` and checks each file. `list` prints every PCAP and CSV file with its size, ready to paste into the JSON's `files`. `csv` downloads the CSV folder (the ground truth, the feature names, the four flow files) into `csv/`. `1-14` downloads run 1's `14.pcap` into `pcap/1/`. Resumes an interrupted download |
| [unsw-gt-summary.py](unsw-gt-summary.py) (no arguments) | Summarises the ground truth, to choose the slices. For the whole file: rows that don't parse cleanly, duplicates, flows labelled under two categories, the commonest attack names and CVEs. For each run: its time span in UTC, rows per category, attackers, victims and /24 ranges, rows per hour, the 15- and 30-minute windows that hold all nine categories, and the quiet stretches. Writes `~/lab-data/unsw/gt-per-minute.csv` |

To come, following day 3's pattern:
- `unsw-slice.py <id>`: joins the slice's files, cuts its window, and runs offline Suricata with the victims in `HOME_NET`.
- `unsw-ingestion.py <id>`: sends the slice to SO, as `cicids-ingestion.py` does.

The scripts:

- take a single argument (`list`, `csv`, a file such as `1-14`, and later a slice id such as `unsw-1`);
- use only Python's standard library (3.9 or later);
- run **inside the Kali VM** and refuse to run outside a VirtualBox guest. The PCAPs carry real exploit and shellcode payloads, even though no live malware is expected;
- save files to `~/lab-data/unsw/`, outside the repository.

**Download source:** the authors' OneDrive share, linked as "HERE" from the [dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset). The older AARNet CloudStor link that papers and other repos still give no longer works. The share needs no form and no login:
1. The script opens the share link once, which gives it a guest cookie.
2. With that cookie, it lists folders through SharePoint's REST API and downloads files through `download.aspx`.

We found no mirror of the raw PCAPs: the Hugging Face copies hold CSVs or packet fields, not the PCAPs.

**Checksums:** the authors publish none. So:
- every file's **size** is checked against the share's own listing, and against the JSON once the size is pinned there;
- the **SHA-256** is computed on our first download and pinned in the JSON, as for MTA. The script prints the line to paste. Every later download, on any VM, is checked against it, and a file that doesn't match is renamed `.bad`.

A checked file gets a small `.sha256` note next to it, so later runs skip the hashing.

**Disk:** 100 GB doesn't fit on Kali. Download only the files a slice needs, cut it, then delete them. The script checks the free space first (file + 2 GB).

```bash
# on Kali, from the repo clone
cd ~/so-threat-fusion/docs/data-sources/4.unsw-nb15-dataset
python3 unsw-download.py list    # all 80 PCAPs and the CSVs, with sizes
python3 unsw-download.py csv     # ~680 MB: the ground truth comes first
python3 unsw-download.py 1-1     # one PCAP of run 1, when a slice needs it
```

---

## How the injection works

The same route as day 3 (planned): cut a slice on Kali, shift it so it ends now (**import-now**), copy it to SO and run `so-import-pcap` there. The shift gives the events current dates, so SO's default Hunt range shows them and the fusion window lines up with other sources. It also keeps the gaps between packets, so the 1-per-second and 10-per-second rates reach Suricata unchanged.

```
  OneDrive share ──unsw-download.py──► Kali VM ──unsw-slice.py──► slice + offline Suricata
                                          │                       (HOME_NET = victims' range)
                                          └──unsw-ingestion.py──► SO VM ──so-import-pcap──► SOC / Hunt
                                                 (shift to now, scp)
```

Two things differ from day 3:

- **A slice can span several files.** The 80 files aren't split by hour, and nothing published says which time each file covers. Each file's first and last packet get measured when it's downloaded, and a slice that crosses a file boundary joins the files (`mergecap`) before cutting.
- **`HOME_NET` must hold the victims** (`149.171.126.0/24`). Offline, `unsw-slice.py` will set it on the command line. In SO, it's added once through the SOC UI (Administration → Configuration → suricata), never by editing files by hand. Whether it stays there after day 4 is in the main doc's Decisions log.

**Matching SO events to the ground truth:** each GT row gives a 5-tuple and a time window, so it joins SO's Zeek and Suricata events on `network.community_id` plus time overlap, as on day 3. The GT's times have 1-second resolution, and one connection can match several rows (two attacks on the same 5-tuple in the same second). So the match works per connection, not per row.

---

## The selected slices

None cut: parked. The ground-truth summary found these candidates (details in the [main doc](../4.UNSW-NB15.md#candidate-slices)):

| id | Window (UTC) | Rows | Why |
|---|---|---:|---|
| `unsw-1` | Run 1, 22 Jan 2015 12:29–12:44 | 1,252 | The smallest 15-minute window of run 1 with all nine categories: coverage per category and per CVE, and the first cluster test |
| `unsw-2` | Run 2, 18 Feb 2015 07:14–07:29 | 10,897 | About 12 attacks/s: alert volume and cluster size |
| `unsw-3` | Run 2, 18 Feb 2015 00:48–01:06 | 0 | The longest stretch with no ground-truth attack: a second benign baseline, synthetic this time, next to `cic-10` |

---

## Credits

UNSW-NB15 is by Nour Moustafa and Jill Slay, Cyber Range Lab, UNSW Canberra. It's free for academic research; commercial use needs the authors' agreement (the share's ReadMe says it's prohibited). Anyone using it is asked to cite the five papers listed on the dataset page, starting with N. Moustafa, J. Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)*, MilCIS 2015 ([doi:10.1109/MilCIS.2015.7348942](https://doi.org/10.1109/MilCIS.2015.7348942)). The full list is in [../4.UNSW-NB15.md](../4.UNSW-NB15.md#citation). The PCAPs and CSVs stay on the authors' share: this repository only holds scripts and the pinned sizes and checksums.
