# S00: Benign office baseline (and S36, the clean hunt)

**Visibility:** 🔍 · **ATT&CK:** none · **v1 status:** ✅ measured in SO · **Labs:** L1, L2, L4 (negative control), L5 (false-positive test)

## Story
A normal working hour in a small company: web browsing, DNS, Windows domain traffic, updates. Nothing malicious happens, yet SO still raises about 1,900 alerts. Students learn what "normal" looks like and that an alert isn't an attack.

## v1 data
CICIDS2017 slice **`cic-10`**: Monday, 13:00–14:00 UTC (2017-07-03), the whole network. KU Leuven labels all of Monday BENIGN, so every alert is a false positive by definition.

## Load
On Kali, from the repo clone ([3.CICIDS2017.md](../../docs/data-sources/3.CICIDS2017.md)):
```bash
python3 cicids-download.py monday      # once: the 10.8 GB day PCAP (instructor; ship the slice in the OVA)
python3 cicids-slice.py cic-10         # once: the one-hour slice
python3 cicids-ingestion.py cic-10     # import-now: shift to now, scp + so-import-pcap on SO
```

## What SO shows (measured 2026-12-22, from `cicids-selected-slices.json`)
- **1,904 alerts, all false positives**, all low/medium severity, no MALWARE/TROJAN/EXPLOIT rule.
- Top rules: `ET JA3 Hash - [Abuse.ch] Possible Adware` 1,444 · `ET INFO TLS Handshake Failure` 263 · `GPL NETBIOS SMB IPC$ unicode share access` 38 · `ET INFO External IP Lookup Domain (ipify .org)` 30 · `ET DNS Query for .cc TLD` 25 · `.to TLD` 25 · `filemail .com` 21.
- The offline re-run also showed `ET SCAN Potential SSH Scan` (4 + 4 OUTBOUND) on benign traffic: useful in L2, where the same rule fires on a real brute force.

## Teaching points
- A single noisy rule (JA3 "Possible Adware") makes up three quarters of the queue: group by rule first.
- Rule names that sound bad ("Anonymous File Sharing", ".cc TLD") are context, not verdicts.
- As a hunt baseline (S36): any hypothesis tested here should come back negative.

## Don't load it with `cic-2`, `cic-4`, `cic-5` when it's a control
`cic-10` is the same CICIDS network (`192.168.10.0/24`) as the attack slices. Import-now shifts every slice to end now, so loaded together they overlap in time on the same hosts. As a negative control (L4) or a false-positive test (L5), load it alone, or count results per `import.id`. In the L2 queue the overlap is fine: there it's customer A's ordinary day around the brute force.

## Ground truth
No attack. Every alert = FP; record the rule. Source: KU Leuven labels ([cicids-labels-ku-leuven.json](../../docs/data-sources/3.cic-id-dataset/cicids-labels-ku-leuven.json)).

## v2
A longer window (several hours) for S36, and a baseline in the same address space as the attack scenarios (needs entity remapping, pipeline).
