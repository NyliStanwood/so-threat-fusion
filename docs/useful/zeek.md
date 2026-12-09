In practice Zeek runs as a daemon: a long-running background process that starts when SO boots and keeps running. It doesn't run on demand. In SO it's one of the service containers (so-zeek), started and managed by Salt like everything else.

How it "listens to the wire", in four steps:

The interface gets a copy of all traffic. SO's monitoring NIC (enp0s8) is in promiscuous mode, so it accepts every frame on the segment, not only frames addressed to it. In the lab, VirtualBox's internal network with Allow All delivers every frame on internal-net to that NIC. A real network gets the same copy from a SPAN/mirror port on a switch or from a network TAP.
The interface is passive. It has no IP address, and Zeek never sends anything. Attackers can't reach it, and it doesn't change the traffic. It only watches.
Zeek reads packets straight from the kernel. It uses AF_PACKET, a Linux socket type that hands raw frames to a user-space program. SO usually runs several Zeek worker processes. The kernel spreads flows across them (fanout), so each worker sees whole connections.

### Zeek turns packets into logs. It rebuilds each connection, identifies the protocol (DNS, HTTP, TLS…), and its scripts write one record per connection or transaction to conn.log, dns.log, http.log and so on, under /nsm/zeek/logs/. From there, Elastic Agent ships them to Logstash and then Elasticsearch, which is where Hunt finds them

---

The usual approach is **not** to put SO on the gateway. You place **passive sensors** at a few points where traffic converges and send each one a **copy** of the traffic. In SO terms that means a **distributed deployment**: one manager plus a few sensor nodes.

## Why the gateway alone isn't enough

- **It sees only north–south traffic** (internal ↔ internet). The attacks you most need to see, like lateral movement, SMB/RDP between hosts and internal scanning, are **east–west** and never pass through the gateway.
- **NAT hides internal addresses.** Outside the firewall, every internal host shows up as the public IP. If you monitor the internet link, monitor it **inside** the firewall.
- **SO is passive, not inline.** It isn't a router or firewall, and Suricata in SO runs as an IDS, not an IPS. If it sat inline, an SO failure or overload would take the network down.

## Where to put the sensors (typical priority)

1. **Internet egress, inside the firewall:** all north–south traffic, with real internal IPs.
2. **The core / distribution switch where inter-VLAN routing happens:** traffic between VLANs (users → servers, VLAN → VLAN).
3. **Critical segments:** the data-centre or server VLAN, the DMZ.

```
            Internet
               │
           [Firewall]
               │  ◄── copy 1 (inside the firewall: real IPs, north–south)
          [Core switch / L3, routes between VLANs]
          │      │       │        ◄── copy 2 (mirror of the trunks: east–west between VLANs)
      VLAN 10  VLAN 20  Servers
       Users    Users   (DC)      ◄── copy 3 (critical segment)

  copies ──► SO sensor nodes (monitoring NIC with no IP) ──► SO manager + search nodes
```

## How the copy gets to Zeek

| Method | How it works | Trade-off |
|---|---|---|
| **SPAN / port mirroring** | The switch copies ports or VLANs to a monitoring port | Free, since switches already support it. But it can **drop packets** under load: mirroring a 1 Gbps port in both directions can produce up to 2 Gbps for a 1 Gbps monitoring port, and the switch gives mirroring low priority |
| **Network TAP** | A passive hardware device on the link | Doesn't drop packets and doesn't depend on switch configuration. Costs money, and each TAP covers one link |
| **RSPAN / ERSPAN** | The mirror is sent to a remote sensor (over a VLAN, or encapsulated in GRE) | Lets one sensor watch remote switches. Uses network bandwidth |
| **Packet broker** | Aggregates several TAPs/SPANs, removes duplicates, balances load | For larger networks |

**What this means for VLANs:**
- If you mirror a **trunk**, packets keep their **802.1Q tag**. Zeek and Suricata handle tagged traffic, and Zeek can record the VLAN ID in `conn.log`, so you know which segment each connection came from.
- **Traffic between two hosts in the same VLAN on the same access switch never reaches the core.** No core mirror sees it. Either add mirrors on access switches, or cover it with **host agents** (Elastic Agent + Sysmon). That's the practical reason SO combines network sensors with host agents.
- Watch for **duplicates.** If two mirrors capture the same flow, Zeek logs it twice. Choose the mirror points carefully, or deduplicate in a packet broker.

## The SO side

- **Distributed deployment:** a **manager** (SOC, configuration), **search nodes** (Elasticsearch storage), and one **sensor node** (SO calls it a *forward node*) per capture point. The sensors run Zeek and Suricata and send logs to the manager.
- Each sensor has **two NICs**: management (with an IP) and monitoring (no IP, promiscuous), exactly like `enp0s3`/`enp0s8` in the lab.
- **Size the sensors by throughput**, not by the number of hosts. More Gbps needs more Zeek and Suricata workers, so more CPU cores and RAM. SO's hardware guide (docs.securityonion.net, *Hardware Requirements*) has the figures.
- Encrypted traffic is still useful: Zeek can't see the content, but it logs the TLS metadata (SNI, certificates, JA3).

## How this maps to your lab

`internal-net` with promiscuous *Allow All* plays the role of a SPAN port, and the SO VM is a single sensor in standalone mode. The design above is the same thing scaled up: several sensors, each fed by a mirror or TAP, reporting to one manager.

This would fit as a short "real-world deployment" section in the survey or in `docs/useful/`. Want me to add it?