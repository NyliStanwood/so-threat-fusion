# Security Onion Overview

---


Security Onion is a free, open-source Linux distribution for network security monitoring (NSM) and log management. It bundles and integrates open-source tools into a single deployable platform used in home labs, SOCs, and enterprises.

Includes: network visibility, host visivility, intrusion, detection honeypots, log management and case management.

It is a **data collection and alerting platform** it doesn't do correlation or response engine. That gap is the research justification for this project.

**Current version:** 2.4.211 (March 2026) — version 3.0 planned for later 2026  
**Official docs:** https://docs.securityonion.net/en/2.4/  
**GitHub:** https://github.com/Security-Onion-Solutions/securityonion

---



## Key Documentation Pages

| Topic | URL |
|---|---|
| Introduction | https://docs.securityonion.net/en/2.4/introduction.html |
| Architecture | https://docs.securityonion.net/en/2.4/architecture.html |
| Hardware requirements | https://docs.securityonion.net/en/2.4/hardware.html |
| Installation | https://docs.securityonion.net/en/2.4/installation.html |
| Elasticsearch | https://docs.securityonion.net/en/2.4/elasticsearch.html |
| so-elasticsearch-query | https://docs.securityonion.net/en/2.4/so-elasticsearch-query.html |
| Zeek | https://docs.securityonion.net/en/2.4/zeek.html |
| Suricata | https://docs.securityonion.net/en/2.4/suricata.html |
| Elastic Agent | https://docs.securityonion.net/en/2.4/elastic-agent.html |
| Firewall management | https://docs.securityonion.net/en/2.4/firewall.html |
| Performance tuning | https://docs.securityonion.net/en/2.4/performance.html |
| Release notes | https://docs.securityonion.net/en/2.4/release-notes.html |
| MISP integration | https://docs.securityonion.net/en/2.4/misp.html |

---


## Bundled Components

### Network Visibility
| Tool | Role |
|---|---|
| **Zeek** | Protocol metadata extraction (conn logs, DNS, HTTP, SSL, files, etc.) |
| **Suricata** | Signature-based NIDS; also performs full packet capture (PCAP) with lz4 compression |
| **Strelka** | Automated file analysis and malware detection on files extracted by Zeek/Suricata |

### Host Visibility
| Tool | Role |
|---|---|
| **Elastic Agent** | Endpoint telemetry collection and log shipping |
| **osquery** | Live SQL-like queries on endpoint state |
| **Sysmon** | Windows event log collection (process creation, network events, registry) |

### Log Pipeline & Storage
| Tool | Role |
|---|---|
| **Logstash** | Parsing, transformation, enrichment |
| **Redis** | Message queue / buffer between Logstash stages |
| **Elasticsearch** | Central indexed storage |
| **Kibana** | Visualization and ad-hoc querying |

### Other
| Tool | Role |
|---|---|
| **Security Onion Console (SOC)** | Custom web UI: alerting, hunting, PCAP retrieval, case management |
| **CyberChef** | In-browser data encoding/decoding utility |
| **TheHive / MISP** | Optional integrations for case management and threat intel feeds |

---

## Deployment Types

| Type | Min RAM | Min Cores | Storage | Use Case |
|---|---|---|---|---|
| **Import** | 4 GB | 2 | 50 GB | Offline PCAP/EVTX forensics only — no live traffic |
| **Evaluation** | 8 GB | 4 | 200 GB | Short-term testing with a live TAP/SPAN port; "NOT designed for production usage" |
| **Standalone** | 24 GB | 4 | 200 GB | Lab, POC, TFM — all components on one machine |
| **Sensor node** | 12 GB | 4 | 200 GB | Distributed: capture + detection only |
| **Search node** | 16 GB | 4 | 200 GB | Distributed: Elasticsearch indexing |
| **Manager node** | 16 GB (16–128 GB with local search) | 4 (8 with local search) | 200 GB | Distributed: SOC UI, Kibana, cluster management |

Source: the minimum-specs table of [SO's hardware page](https://docs.securityonion.net/en/2.4/hardware.html) (checked 2026-12-31). SO calls these "the absolute bare minimum requirements".

**For this TFM:** standalone is the right choice. SO's minimum for it is **24 GB RAM**: "At the bare minimum of 24GB RAM, you may need swap space to avoid issues. Consider 32GB of RAM or more if you plan on monitoring even a small amount of network traffic." (An earlier version of this page said 16 GB; that's the figure for Manager, Search and Heavy nodes, not Standalone.)

Scaling reference: each Suricata/Zeek worker handles ~200 Mbps. A saturated 1 Gbps link needs ~10+ workers.

---

## Data Sources and Elasticsearch Index Patterns

All data lands in Elasticsearch as **data streams** (abstraction above traditional indices).

| Data source | Index pattern |
|---|---|
| Zeek | `logs-zeek-so` |
| Suricata alerts | `logs-suricata-so` |
| Sysmon / Windows | `logs-sysmon-so` |
| Elastic Agent / endpoint | `logs-elastic_agent-so` |
| PCAP metadata | `logs-strelka-so` |

Data streams back individual time-partitioned indices like `.ds-logs-zeek-so-2025-11-01.0001`. Always query via the stream name, not the backing index.

SO uses **ECS (Elastic Common Schema)** for normalization. Key fields to know:
- `@timestamp` — normalized event time (always present)
- `source.ip`, `destination.ip` — network endpoints
- `source.port`, `destination.port`
- `host.name` — originating sensor or endpoint
- `user.name` — authenticated user identity where available
- `network.protocol`, `network.transport`
- `event.category`, `event.type`, `event.action`
- `rule.name`, `rule.id` — Suricata alert signature details

**Field limit:** 5,000 fields per index by default. Configurable via Administration → Configuration → elasticsearch.

---

## What Security Onion Does Not Do


| Gap | Description |
|---|---|
| **No cross-source event correlation** | Zeek, Suricata, and Sysmon alerts are siloed — SO has no engine to link a Zeek conn log, a Suricata alert, and a Sysmon process event that all involve the same attacker IP | 
| **No kill-chain or ATT&CK stage inference** | Individual alerts are not grouped into attack narratives; an analyst must do this manually |
| **No confidence scoring** | Low-severity events that collectively indicate compromise are not surfaced; each event is evaluated in isolation |
| **No automated threat report generation** | All narrative and documentation work falls to human analysts |
| **No structured STIX/TAXII export** | MISP integration exists, but there is no native STIX 2.1 serialization or TAXII publishing pipeline |
| **No anomaly/behavioral detection** | SO is signature-based (Suricata rules, Sigma). Low-and-slow attacks and novel techniques that lack signatures are missed |
| **Basic case management** | TheHive integration exists but is not SOAR-level automation; no playbook-driven response |

---