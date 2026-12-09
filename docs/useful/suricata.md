Suricata works the same way, separately. It opens its own AF_PACKET socket on the same interface and gets its own copy of each packet. Zeek and Suricata read the same traffic in parallel without knowing about each other. That's also why the same flow shows up in both and can be joined by network.community_id.

To see this on your SO VM:


sudo so-status | grep -i zeek        # the so-zeek container is running
ip link show enp0s8                  # flags include PROMISC, and there's no "inet" (no IP)
ls /nsm/zeek/logs/current/           # conn.log, dns.log… being written right now
sudo tail -f /nsm/zeek/logs/current/conn.log   # then send something from Kali's eth1 and watch it appear
The paths and container name are SO 2.4 defaults. If one doesn't match on your VM, check with sudo docker ps.


zeek and suricata are two separate programs that run side by side on the same sensor and never talk to each other.

Zeek	Suricata
What it is	Network analysis framework	IDS (signature engine)
Container in SO	so-zeek	so-suricata
How it gets packets	Its own AF_PACKET socket on enp0s8	Its own AF_PACKET socket on the same enp0s8
What drives it	Zeek scripts (protocol analysis, notices)	Rules (Emerging Threats Open plus your own)
What it writes	One log per protocol (conn.log, dns.log…) under /nsm/zeek/logs/	eve.json (alerts, plus PCAP for alerts) under /nsm/suricata/
What it answers	"What happened on the network?" (records everything)	"Did anything match a known-bad pattern?" (fires on matches)
How they relate:

The kernel gives each one its own copy of every packet. Neither waits for the other, and if one crashes or is overloaded, the other keeps going.
They're configured separately in SOC → Administration → Configuration (zeek, suricata), and either can be turned off without affecting the other.
They're only joined after the fact. Both logs are shipped to Elasticsearch, and the link is made there: the same network.community_id, IPs and timestamps. That's why the hunt guide pivots on community_id. SO doesn't merge them on the sensor.
There is some overlap. Suricata can also produce protocol metadata (DNS, HTTP, TLS records), much like Zeek. SO uses Zeek for metadata by default. As far as I know there's a global setting (the "metadata engine", mdengine) to switch it to Suricata, so a sensor can run only Suricata to save resources
