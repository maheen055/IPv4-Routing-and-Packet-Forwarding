# IPv4 Routing & Packet Forwarding

A Python networking project exploring IPv4 router data-plane forwarding and control-plane route computation in a Linux/Mininet environment. Completed as part of ECE 358 (Computer Networks) at the University of Waterloo.

## Overview

### Data plane — User-space IPv4 forwarding
- Captures IPv4 packets using Scapy and selects forwarding interfaces using longest prefix match (LPM).
- Resolves equal-length prefix matches deterministically by next-hop IP string.
- Implements destination-specific TTL policies for controlled testing, including TTL-expiration drops.
- Clears packet length and checksum fields for recalculation and emits structured forwarding/drop logs.

### Control plane — Shortest-path routing
- Models a weighted network of five routers, three hosts, and six inter-router links.
- Uses heap-based Dijkstra shortest-path computation with deterministic first-hop tie-breaking.
- Generates 15 routing entries, covering three destination subnets from each router.
- Configures Linux interfaces, host gateways and kernel forwarding tables in Mininet.

## Weighted router topology

```mermaid
graph LR
    h1 --- r1
    r1 ---|2| r2
    r1 ---|1| r3
    r1 ---|5| r5
    r2 ---|2| r4
    r3 ---|1| r4
    r4 ---|1| r5
    r4 --- h2
    r5 --- h3
```

The least-cost path from r1 to r5 uses r3 and r4 (total cost 3), rather than the direct link (cost 5).

## Technologies

Python 3, Scapy, Mininet, Linux, IPv4, CIDR, Dijkstra's algorithm, TCP/IP networking, tcpdump and traceroute.

## Repository contents

| File | Purpose |
| --- | --- |
| `router_fw.py` | User-space packet forwarding, LPM and TTL policies |
| `task2_dijkstra.py` | Weighted topology, route computation and Linux route installation |

## Running the project

Use an isolated Linux/Mininet VM with Python 3, Mininet and Scapy installed. Network-emulation commands require appropriate privileges.

Print the calculated routing tables without starting the network:

```bash
python3 task2_dijkstra.py --print-tables
```

Run the multi-router simulation in the isolated VM:

```bash
sudo python3 task2_dijkstra.py --test
```

The data-plane forwarder requires the matching Task 1 topology and interface configuration from the course environment. Course-provided launchers, grading scripts, tests and lab instructions are intentionally excluded from this repository.

Do not import or run the forwarder on a production machine: it changes the kernel IPv4 forwarding setting at module load time. The simulation script also performs local Mininet/controller cleanup.

## Verification

Offline checks of the uploaded implementation confirmed six representative LPM selections, three TTL policy lookups, and all 15 expected Dijkstra route-table entries. Live packet forwarding, ping, traceroute and Mininet integration tests were not rerun during portfolio preparation.

## Academic context

This repository contains implementations from a graded academic lab and may include course-provided scaffolding. It is intended for private portfolio use, subject to course and university rules. The original lab handout and separate course-provided testing/utility scripts are not included.
