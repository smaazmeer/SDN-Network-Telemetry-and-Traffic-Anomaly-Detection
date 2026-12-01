# Architecture and Addressing Plan

**Project 27: SDN Network Telemetry and Traffic Anomaly Detection with Flow Statistics**

This document describes the experimental network: the topology, subnets, IP and MAC addresses, ports, devices and
communication flows. Everything runs on one Linux virtual machine (Kali): Mininet emulates the network, Open vSwitch
(OVS) forwards the traffic, and an OS-Ken controller polls OpenFlow statistics, detects anomalies and installs
mitigation rules. Prometheus and Grafana visualise the controller's metrics.

## 1. Topology

```mermaid
graph TD
    C0["c0: OS-Ken controller<br/>OpenFlow 1.3, TCP 127.0.0.1:6653<br/>metrics 127.0.0.1:9101"]
    S1["s1 (root switch, dpid 1)"]
    S2["s2 (access switch, dpid 2)"]
    S3["s3 (access switch, dpid 3)"]
    H1["h1 10.0.0.1<br/>benign host"]
    H3["h3 10.0.0.3<br/>VICTIM"]
    H2["h2 10.0.0.2<br/>benign host"]
    H4["h4 10.0.0.4<br/>ATTACKER"]
    C0 -.-> S1
    C0 -.-> S2
    C0 -.-> S3
    S1 --- S2
    S1 --- S3
    S2 --- H1
    S2 --- H3
    S3 --- H2
    S3 --- H4
    PR["Prometheus 127.0.0.1:9090"] -->|"scrape every 1 s"| C0
    GR["Grafana 127.0.0.1:3000"] -->|"PromQL queries"| PR
```

Dotted lines are the OpenFlow control channel (out of band, over the loopback interface). Solid lines between switches
and hosts are the data-plane links.

ASCII version of the same topology:

```
                     c0  OS-Ken controller  (127.0.0.1:6653, OpenFlow 1.3)
                    . . . . . . . . . . . . . . . . . .   (control channel)
                   .              .                    .
               +----+          +----+               +----+
               | s2 |----------| s1 |---------------| s3 |
               +----+          +----+               +----+
               |    |                               |    |
              h1    h3                             h2    h4
         10.0.0.1  10.0.0.3                    10.0.0.2  10.0.0.4
         benign    VICTIM                      benign    ATTACKER
```

The attacker (h4) and the victim (h3) are on different access switches, so attack traffic crosses **s3, s1 and s2**.
Every switch detects and mitigates independently.

## 2. Addressing plan

All data-plane hosts share one flat IPv4 subnet. The switches operate at Layer 2 and have no IP address. There is no
router and no default gateway.

| Node | Role | IPv4 address | MAC address | Subnet | Attached to |
|---|---|---|---|---|---|
| h1 | Benign host, background traffic | 10.0.0.1/24 | 00:00:00:00:00:01 | 10.0.0.0/24 | s2 (`s2-eth2`) |
| h2 | Benign host, background traffic | 10.0.0.2/24 | 00:00:00:00:00:02 | 10.0.0.0/24 | s3 (`s3-eth2`) |
| h3 | **Victim** (attack target) | 10.0.0.3/24 | 00:00:00:00:00:03 | 10.0.0.0/24 | s2 (`s2-eth3`) |
| h4 | **Attacker** (hping3, nmap) | 10.0.0.4/24 | 00:00:00:00:00:04 | 10.0.0.0/24 | s3 (`s3-eth3`) |
| s1 | Root OVS switch, OpenFlow 1.3, dpid 1 | none (Layer 2) | n/a | n/a | s2, s3 |
| s2 | Access OVS switch, dpid 2 | none (Layer 2) | n/a | n/a | s1, h1, h3 |
| s3 | Access OVS switch, dpid 3 | none (Layer 2) | n/a | n/a | s1, h2, h4 |
| c0 | OS-Ken controller and detector | 127.0.0.1 (loopback) | n/a | localhost | all switches |
| Prometheus | Metrics database | 127.0.0.1 | n/a | localhost | scrapes c0 |
| Grafana | Dashboards | 127.0.0.1 | n/a | localhost | queries Prometheus |

### Links and interfaces

| Link | Interface A | Interface B |
|---|---|---|
| s1 to s2 | `s1-eth1` | `s2-eth1` |
| s1 to s3 | `s1-eth2` | `s3-eth1` |
| s2 to h1 | `s2-eth2` | `h1-eth0` |
| s2 to h3 | `s2-eth3` | `h3-eth0` |
| s3 to h2 | `s3-eth2` | `h2-eth0` |
| s3 to h4 | `s3-eth3` | `h4-eth0` |

All links are plain Mininet links (no delay and no bandwidth limit), so measurements are not shaped by the emulation.

## 3. Ports and protocols

| Port / protocol | Used for | Where |
|---|---|---|
| TCP 6653 | OpenFlow 1.3 control channel (switches to controller) | 127.0.0.1, captured with `tshark` on `lo` |
| TCP 9101 | Controller metrics endpoint (`/metrics`) for Prometheus | 127.0.0.1 |
| TCP 9090 | Prometheus server and HTTP API | 127.0.0.1 |
| TCP 3000 | Grafana web interface | 127.0.0.1 |
| TCP 80 | Target of the SYN flood (`hping3 -S --flood -p 80`) | h4 to h3 |
| UDP 80 | Target of the UDP flood (`hping3 --udp --flood -p 80`) | h4 to h3 |
| TCP 1 to 100 | Port scan (`nmap -n -sS -p 1-100`) | h4 to h3 |
| ICMP | Benign background traffic (`ping`) | h1 to h3, h2 to h1, h4 to h3 |

## 4. Communication flows

### 4.1 Control plane (OpenFlow 1.3)

1. Each switch connects to the controller on TCP 6653. The controller installs a **table-miss rule** (priority 0,
   send to controller).
2. A packet with no matching rule is sent to the controller (**packet-in**). The controller learns the source MAC,
   installs a **forwarding rule** (priority 1) and forwards the packet (**packet-out**).
3. Every polling interval (1 s, 2 s or 5 s) the controller sends a **flow statistics request** and a **port statistics
   request** to every switch and receives the replies. This is the telemetry that feeds the detectors.
4. When a detector fires, the controller installs a **drop rule** (priority 100, match on the source IP, 10 s hard
   timeout) and sends a **barrier request**. The barrier reply confirms that the rule is in place (this gives the
   mitigation time).

Flow rules on the switches:

| Priority | Match | Action | Created by |
|---|---|---|---|
| 0 | everything | send to controller | controller, at connection |
| 1 | `in_port`, `eth_type`, `ip_proto`, `ipv4_src`, `ipv4_dst` (+ `tcp_dst` for TCP requests, + `udp_dst` for UDP) | output to the learned port | controller, on packet-in |
| 100 | `eth_type=0x0800`, `ipv4_src` | drop, hard timeout 10 s | controller, on detection |

TCP replies (non-SYN packets of a conversation the controller has already seen in the other direction) get a rule
**without** the destination port, so a victim answering a flood does not create one rule per reply.

### 4.2 Data plane (benign and attack traffic)

| Flow | From to | Traffic | Purpose |
|---|---|---|---|
| Benign 1 | h1 to h3 | `ping -i 0.2` | normal traffic towards the victim |
| Benign 2 | h2 to h1 | `ping -i 0.5` | normal traffic between hosts |
| Benign 3 | h4 to h3 | `ping -i 0.5` | lets the controller learn a baseline for the attacker before it attacks |
| Attack 1 | h4 to h3 | `hping3 -S --flood -p 80` for 20 s | SYN flood |
| Attack 2 | h4 to h3 | `hping3 --udp --flood -p 80` for 20 s | UDP flood |
| Attack 3 | h4 to h3 | `nmap -n -sS -p 1-100` | port scan |

### 4.3 Monitoring plane

| Flow | Direction | Interval |
|---|---|---|
| Metrics scrape | Prometheus to controller (`:9101/metrics`) | 1 s |
| Dashboard queries | Grafana to Prometheus (`:9090`) | dashboard refresh 5 s |
| Dashboard viewing | browser to Grafana (`:3000`) | on demand |

### 4.4 Capture points

| What | Tool | Interface and filter | Output |
|---|---|---|---|
| OpenFlow control channel | `tshark` | `lo`, `tcp port 6653` | `controlplane.pcapng` in each run folder |
| Controller decisions | OS-Ken event log | `EVENT_LOG` environment variable | `events.csv` in each run folder |
| Controller CPU | `/proc/<pid>/stat`, once per second | n/a | `cpu.csv` in each run folder |

## 5. Detection and mitigation pipeline

```
 hosts --> OVS switches --> (OpenFlow 1.3 stats replies) --> OS-Ken controller
                                                              |
                          +-----------------------------------+-----------------------+
                          |                                   |                       |
                 packet-rate detector                 port-scan detector     new-flow-rate detector
                 EWMA + z-score per host              destination-port       EWMA + z-score on new
                                                      entropy per host       flow rules per host
                          |                                   |                       |
                          +-----------------------------------+-----------------------+
                                                              |
                                          drop rule (priority 100, 10 s) --> switch
                                                              |
                                      Prometheus metrics --> Grafana dashboard
```

| Detector | Signal | Decision rule (defaults) |
|---|---|---|
| Packet rate | Request packets per second per source host, EWMA baseline and z-score | z-score above 3 **and** above 500 PPS, 3 polls in a row. Warm-up of 10 s plus one polling interval. Replies are not counted |
| Port scan | Entropy of the destination ports a host sent to in one polling window | above 3.0 bits **and** at least 10 packets, one window |
| New-flow rate | New flow rules per second per source host, EWMA baseline and z-score | z-score above 3 **and** at least 20 new flows per second, 3 polls in a row |

Settings (environment variables of the controller): `POLL_INTERVAL`, `Z_SCORE`, `MAX_PPS`, `STRIKE_COUNTS`,
`ALPHA` (0.1), `BLOCK_TIMEOUT` (10), `PRIORITY` (100), `ENTROPY_THRESHOLD`, `MIN_SCAN_PACKETS`,
`MIN_NEW_FLOW_RATE`, `METRICS_PORT` (9101), `EVENT_LOG`.

## 6. Experiment timeline (one run)

| Phase | Length | What happens |
|---|---|---|
| Warm-up | 10 s + polling interval + 20 s | benign traffic only; every host learns its baseline |
| Normal window | 30 s | benign traffic only; used for overhead, CPU and false positives |
| SYN flood | 20 s | h4 to h3 |
| Recovery | max(20 s, block timeout + 2 x polling interval + 5 s) | the block expires, traffic returns to normal |
| UDP flood | 20 s | h4 to h3 |
| Recovery | as above | |
| Port scan | about 1 s | h4 to h3 |
| Recovery | as above | |
| Tail | 15 s | benign traffic only |

Three network conditions are compared, one per telemetry polling interval (1 s, 2 s and 5 s), with three runs each.

## 7. Development topology (not used for the results)

During development the controller was tested on a second topology with two Linux routers (`r1` 10.0.1.1 and `r2`
10.0.2.2) between two subnets (10.0.1.0/24 and 10.0.3.0/24) and a 20 ms, 100 Mbit/s link between the routers. That
topology is kept in `custom_topo.py`. All reported results come from the topology in sections 1 and 2.