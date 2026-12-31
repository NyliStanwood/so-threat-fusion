# Disk clean-up: remove what's no longer needed (Kali and SO)

The lab now also runs on a smaller machine (own Kali and SO VMs). Downloads, slices, shifted copies and old imports add up fast: a CICIDS day file is 8–13 GB, the AIT zip 7.1 GB, and every `so-import-pcap` keeps its own copy of the PCAP on SO. **After every measurement or lab session, remove what the next step doesn't need.** The pipeline will do this automatically ([PL-08](../../to-do/pipeline-stories/PL-08-disk-hygiene.md)); until then, use the commands below.

**Rule of thumb:** keep what is small and expensive to rebuild (the MTA zips, the CICIDS slices, the AIT slices and host logs, the run logs); delete what is big and can be rebuilt (day files, unpacked trees, shifted copies, offline Suricata `eve.json`, old imports in SO).

## 1. Look first

```bash
# Kali and SO
du -sh ~/lab-data/* 2>/dev/null | sort -h
df -h ~ /                      # SO: also df -h /nsm
# SO only
sudo du -sh /nsm/* 2>/dev/null | sort -h
sudo du -sh /nsm/import/* 2>/dev/null | sort -h | tail -20
```

## 2. Kali

| What | Where | Size | Delete when | Command |
|---|---|---|---|---|
| CICIDS day files | `~/lab-data/cicids/pcap/<Day>-WorkingHours.pcap` (+ `.sha256` note) | 8–13 GB each | the slices you need from that day are cut and verified (`cicids-slice.py` printed OK) | `rm ~/lab-data/cicids/pcap/Monday-WorkingHours.pcap*` |
| CICIDS shifted copies | `~/lab-data/cicids/<id>/<id>-now.pcap` | as the slice | after the import (a new one is made at every ingest) | `rm ~/lab-data/cicids/*/*-now.pcap` |
| CICIDS slices | `~/lab-data/cicids/<id>/<id>.pcap` | 0.5–1 GB | **keep** while a lab uses them (rebuilding needs the day file again) | — |
| AIT zip | `~/lab-data/ait/russellmitchell.zip` (`_no-pcaps.zip`) | 7.1 GB (0.5 GB) | the slices and host logs are extracted and `ait-analysis.py` passed | `rm ~/lab-data/ait/russellmitchell*.zip` |
| AIT unpacked tree | `~/lab-data/ait/russellmitchell/` | several GB | after the ingest: the ingestion reads host logs from it, so delete it only when `ait-1` won't be re-ingested soon (re-ingest then needs the zip again) | `rm -rf ~/lab-data/ait/russellmitchell/` |
| AIT shifted bundles | `~/lab-data/ait/ait-1/shifted/to-so-*/` | hundreds of MB (bulk parts) | after a successful load | `rm -rf ~/lab-data/ait/ait-1/shifted/to-so-*` |
| MTA unpacked PCAPs | `~/lab-data/mta/<id>/pcap/` | MBs to ~50 MB | after the measurement (the zip stays; unzipping again is cheap). Also less live malware lying around | `rm -rf ~/lab-data/mta/*/pcap/` |
| Offline Suricata output | `~/lab-data/{mta,cicids,ait}/**/suricata*/eve.json` | can be GBs | once `fast.log` and the rule table are recorded (keep `fast.log`) | `find ~/lab-data -path '*suricata*' -name 'eve.json' -delete` |
| EVTX samples and tools | `~/lab-data/evtx/`, `~/lab-data/tools/` | small | keep | — |

## 3. SO

| What | Where | Delete when | Command |
|---|---|---|---|
| MTA shifted copies (`mta-import-now.py` on SO) | `~/lab-data/mta/<id>/shifted/` | right after the import: SO keeps its own copy in `/nsm/import/` | `rm -rf ~/lab-data/mta/*/shifted/` |
| MTA downloads and unpacked PCAPs on SO | `~/lab-data/mta/<id>/` | when the exercise is measured (the zip can stay, it's small) | `rm -rf ~/lab-data/mta/*/pcap/` |
| EVTX downloads on SO | `~/lab-data/evtx/<id>/` | small; keep or delete | — |
| AIT bundle copied to SO | `~/to-so-*/` | after a successful load | `rm -rf ~/to-so-*` |
| **Imports no longer needed** (data + SO's PCAP copy + Zeek's extracted files) | Elasticsearch `logs-import-so`, `logs-detections.alerts-so`, and `/nsm/import/<import.id>/` | when the scenario isn't used in the next session, and before re-importing the same data | the three commands below, per `import.id` |
| AIT host logs | `logs-<dataset>-ait` data streams | before loading another testbed or a fresh `ait-1` | [5.1.AIT-log-dataset.md, Annex B](../data-sources/5.1.AIT-log-dataset.md) |

Removing one import completely (the same commands as in the EVTX and MTA runbooks):

```bash
ID=<import.id>
sudo so-elasticsearch-query "logs-import-so/_delete_by_query?q=import.id:$ID" -XPOST
sudo so-elasticsearch-query "logs-detections.alerts-so/_delete_by_query?q=event_data.import.id:$ID" -XPOST
sudo rm -rf /nsm/import/$ID
```

To list the imports SO holds (folder sizes, newest last): `sudo ls -lt --time-style=+%F /nsm/import/ | tail -30` and `sudo du -sh /nsm/import/*`.

**Don't** delete under `/nsm/` anything but `/nsm/import/<id>/` folders of imports you've removed from Elasticsearch, and don't use `so-elastic-clear` unless you mean to wipe all data (it's for a full reset). Index retention and the general SO disk settings are in [SO-useful.md](SO-useful.md) (sections 8.3 and the retention notes).

## 4. When

- **After each measurement** (the MTA and EVTX runbooks end with a clean-up step).
- **After each lab session:** remove the session's imports, unless the next session uses the same scenario.
- **Before a big download:** check `df -h`; the CICIDS and AIT scripts stop when less than 2 GiB would be left, but on the small machine aim for more headroom.
