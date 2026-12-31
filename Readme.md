# so-threat-fusion

TFM (master's thesis, UPM): *Diseño de un entorno reproducible de emulación de ataques sobre Security Onion para la evaluación de la detección y el análisis proactivo de amenazas, con aplicación docente en ciberseguridad.*

A reproducible attack-emulation environment on [Security Onion](https://securityonionsolutions.com/) 2.4 (SO), used to:

1. **Research SO's detection and threat-hunting capabilities:** what Zeek, Suricata and the SOC interface (Alerts, Hunt, Cases, CyberChef) detect and correlate natively across the phases of an attack, measured on known scenarios that trace to MITRE ATT&CK.
2. **Inject pre-captured attack scenarios** (PCAP, EVTX) into SO by script, so that each scenario can be reset and repeated with the same result.
3. **Run a teaching lab:** a scenario catalogue and guided practicals (alert triage, detection engineering, threat hunting) for cybersecurity courses, with a deployment guide for university infrastructure.

SO does all the detection. This project prepares, loads and checks the data, and documents what SO shows.

## Lab

- **SO Standalone** VM and a **Kali** injector VM on VirtualBox, on the UPM server (or the laptop, by hand).
- Networks: `so-net` (NAT Network, management, `10.0.2.0/24`) and `internal-net` (monitoring: Kali replays traffic here).
- Data goes in with SO's own tools: `so-import-pcap`, `so-import-evtx`, or `tcpreplay` from Kali.

## Repository structure

```
so-threat-fusion/
├── install/
│   ├── security-onion/   # numbered scripts: download ISO → create VM → installer → forwards/snapshot; student command
│   └── kali/             # Kali image download, VM creation, smoke tests
├── docs/
│   ├── install/          # install guides: laptop (GUI) and UPM server (headless), Kali
│   ├── data-sources/     # one doc + script folder per dataset (MTA, EVTX-ATTACK-SAMPLES, CICIDS2017, AIT-LDS)
│   ├── SO-knowledge/     # SO feature survey (EN + ES)
│   ├── useful/           # SO gotchas, hunt guide, measured findings per dataset
│   └── capacity/         # host capacity check for student environments
├── labs/                 # teaching lab: plan, lab drafts L1–L5, scenario catalogue
├── to-do/                # Planning.md and one to-do list per phase
└── CLAUDE.md
```

Each dataset folder in `docs/data-sources/` follows one pattern: a JSON that pins the selection (ids, hashes, expected alerts), a download and analysis script (run on Kali), an ingestion script, and a readme. The scripts are Python standard library only and run inside the lab VMs, never on the host.

## Status

- Lab infrastructure: SO and Kali built by script on the UPM server.
- Datasets in SO, loaded by script: Malware Traffic Analysis PCAPs, EVTX-ATTACK-SAMPLES, CICIDS2017 slices, AIT-LDS v2 (`russellmitchell`).
- Next: the unified injection pipeline (scenario manifest, verify, reset, repro), the research document, and the lab practicals.

See [to-do/Planning.md](to-do/Planning.md) for the plan and the per-phase to-do lists.
