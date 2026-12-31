# S30: C2 beaconing (botnet)

**Visibility:** 🔍 (no signature for the C2) · **ATT&CK:** T1071.001 Web Protocols · **v1 status:** ✅ measured · **Labs:** L4, L5

## Story
Five Windows hosts in the office poll the same server for orders about every few seconds, for an hour. No signature names the malware, but the pattern is plain to see in Zeek.

## v1 data
CICIDS **`cic-2`**: Ares botnet, Friday 13:02–14:05 UTC (2017-07-07). The C2 is `205.174.165.73:8080`. The bots are `192.168.10.15`, `.9`, `.14`, `.5`, `.8`.

## Load
On Kali:
```bash
python3 cicids-ingestion.py cic-2
```

## What SO shows (measured 2026-12-22)
- **271 alerts, none for the C2 itself.** Near the attack: `ET INFO Dropbox.com Offsite File Backup in Use` 9 · `ET INFO PE EXE or DLL Windows file download HTTP` 2 · `ET INFO DropBox User Content Domain` (TLS SNI) 1 · `ET INFO Python-urllib/ Suspicious User Agent` 1 (Ares is written in Python). The rest is background as in `cic-10`.
- **Zeek `http`:** `GET http://205.174.165.73:8080/api/pop?botid=mitacs-pc<N>&sysinfo=<OS>` from each bot, **666 polls** in about an hour. Each bot makes 263–503 connections, all to port 8080.
- Before polling, each bot opens TLS to Dropbox (the download of the bot itself).

## Hunt clues (hunt guide query ids)
- `H3` raw IPs as `http.virtual_host`: `205.174.165.73:8080`.
- `H1` rare user agents: the Python one.
- `Z5` beaconing: many small connections from several internal hosts to one external IP:port (fan-in).
- Timeline: Dropbox TLS, then the polling starts, from the same host.

## Ground truth
KU Leuven labels (Botnet, 13:04:13–14:02:02, plus the "Attempted" retries afterwards).

## Teaching points for L5
The URI `/api/pop?botid=` is a perfect Suricata `content` match. Test the rule on `cic-2` (it should fire) and on `cic-10` (it shouldn't).

## v2
HTTPS beaconing with jitter (S30 as the brainstorm wrote it): own capture or Stratosphere CTU. The periodicity itself isn't measured yet.
