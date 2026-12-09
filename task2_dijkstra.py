#!/usr/bin/env python3
# ──────────────────────────────────────────────────────────────────────────────
# task2_dijkstra.py — Task 2: Multi-Router Topology & Dijkstra Link-State Routing
#
# What you need to implement:
#   1. WeightedMeshTopo.build(): Build the 5-router, 3-host Mininet mesh topology
#      using the exact link and interface specifications from Section 5.4.
#   2. compute_routing_table(src_router): Implement Dijkstra's shortest-path algorithm
#      over the router graph to compute the next-hop IP, egress interface, and total
#      cost to reach each host subnet (10.0.1.0/24, 10.0.2.0/24, 10.0.3.0/24).
#      Break equal-cost ties deterministically by selecting the path whose first-hop
#      neighbor router name is lexicographically smaller.
#   3. install_routes(net, all_tables): Configure IP addresses on all interfaces,
#      enable Linux kernel forwarding on r1..r5, set host default gateways, and
#      install the calculated non-direct routes into each router's kernel table.
#
# Mandatory Output Format:
#   When invoked with '--print-tables', this script must output exactly 15 lines
#   (3 lines per router for r1..r5 in sorted order, sorted by destination subnet):
#   [ROUTE] router=<router_name> dst=<subnet_cidr> nh=<next_hop_ip> iface=<egress_iface> cost=<total_cost>
# ──────────────────────────────────────────────────────────────────────────────

import sys, os, heapq
from mininet.net import Mininet
from mininet.topo import Topo
from mininet.link import TCLink
from mininet.log import setLogLevel

# ── Network Specification (from Lab Manual Section 5.4) ───────────────────────
ROUTERS = ['r1', 'r2', 'r3', 'r4', 'r5']
HOSTS   = ['h1', 'h2', 'h3']

# Router graph adjacency with link costs: router -> list of (neighbor, link_cost)
ADJ = {
    'r1': [('r2', 2), ('r3', 1), ('r5', 5)],
    'r2': [('r1', 2), ('r4', 2)],
    'r3': [('r1', 1), ('r4', 1)],
    'r4': [('r2', 2), ('r3', 1), ('r5', 1)],
    'r5': [('r1', 5), ('r4', 1)],
}

# Link details from router to neighbor: (egress_iface, neighbor_ip)
LINK_DETAILS = {
    ('r1', 'r2'): ('r1-eth1', '10.0.12.2'),
    ('r1', 'r3'): ('r1-eth2', '10.0.13.2'),
    ('r1', 'r5'): ('r1-eth3', '10.0.15.2'),
    ('r2', 'r1'): ('r2-eth1', '10.0.12.1'),
    ('r2', 'r4'): ('r2-eth2', '10.0.24.2'),
    ('r3', 'r1'): ('r3-eth1', '10.0.13.1'),
    ('r3', 'r4'): ('r3-eth2', '10.0.34.2'),
    ('r4', 'r2'): ('r4-eth1', '10.0.24.1'),
    ('r4', 'r3'): ('r4-eth2', '10.0.34.1'),
    ('r4', 'r5'): ('r4-eth3', '10.0.45.2'),
    ('r5', 'r1'): ('r5-eth1', '10.0.15.1'),
    ('r5', 'r4'): ('r5-eth2', '10.0.45.1'),
}

# Host subnets and their gateway attachments:
# subnet -> (gateway_router, gateway_iface, gateway_ip, host_name, host_ip)
HOST_SUBNETS = {
    '10.0.1.0/24': ('r1', 'r1-eth0', '10.0.1.254', 'h1', '10.0.1.1'),
    '10.0.2.0/24': ('r4', 'r4-eth0', '10.0.2.254', 'h2', '10.0.2.1'),
    '10.0.3.0/24': ('r5', 'r5-eth0', '10.0.3.254', 'h3', '10.0.3.1'),
}

# Interface IP addresses to configure on nodes:
INTERFACE_IPS = {
    'r1': {'r1-eth0': '10.0.1.254/24', 'r1-eth1': '10.0.12.1/30', 'r1-eth2': '10.0.13.1/30', 'r1-eth3': '10.0.15.1/30'},
    'r2': {'r2-eth1': '10.0.12.2/30', 'r2-eth2': '10.0.24.1/30'},
    'r3': {'r3-eth1': '10.0.13.2/30', 'r3-eth2': '10.0.34.1/30'},
    'r4': {'r4-eth0': '10.0.2.254/24', 'r4-eth1': '10.0.24.2/30', 'r4-eth2': '10.0.34.2/30', 'r4-eth3': '10.0.45.1/30'},
    'r5': {'r5-eth0': '10.0.3.254/24', 'r5-eth1': '10.0.15.2/30', 'r5-eth2': '10.0.45.2/30'},
    'h1': {'h1-eth0': '10.0.1.1/24'},
    'h2': {'h2-eth0': '10.0.2.1/24'},
    'h3': {'h3-eth0': '10.0.3.1/24'},
}


class WeightedMeshTopo(Topo):
    def build(self):
        for h in HOSTS:
            self.addHost(h)

        for r in ROUTERS:
            self.addHost(r)

        self.addLink('h1', 'r1', intfName1='h1-eth0', intfName2='r1-eth0')
        self.addLink('h2', 'r4', intfName1='h2-eth0', intfName2='r4-eth0')
        self.addLink('h3', 'r5', intfName1='h3-eth0', intfName2='r5-eth0')

        self.addLink('r1', 'r2', intfName1='r1-eth1', intfName2='r2-eth1')
        self.addLink('r1', 'r3', intfName1='r1-eth2', intfName2='r3-eth1')
        self.addLink('r1', 'r5', intfName1='r1-eth3', intfName2='r5-eth1')
        self.addLink('r2', 'r4', intfName1='r2-eth2', intfName2='r4-eth1')
        self.addLink('r3', 'r4', intfName1='r3-eth2', intfName2='r4-eth2')
        self.addLink('r4', 'r5', intfName1='r4-eth3', intfName2='r5-eth2')


def compute_routing_table(src_router):
    distances = {r: float('inf') for r in ROUTERS}
    first_hops = {r: None for r in ROUTERS}

    distances[src_router] = 0
    queue = [(0, '', src_router)]

    while queue:
        cost, first_hop, current = heapq.heappop(queue)

        if cost != distances[current]:
            continue

        if current != src_router and first_hop != first_hops[current]:
            continue

        for neighbor, weight in ADJ[current]:
            new_cost = cost + weight

            if current == src_router:
                new_first_hop = neighbor
            else:
                new_first_hop = first_hop

            if (new_cost < distances[neighbor] or
                (new_cost == distances[neighbor] and
                 (first_hops[neighbor] is None or
                  new_first_hop < first_hops[neighbor]))):

                distances[neighbor] = new_cost
                first_hops[neighbor] = new_first_hop
                heapq.heappush(
                    queue,
                    (new_cost, new_first_hop, neighbor)
                )

    table = []

    for subnet in sorted(HOST_SUBNETS):
        gateway, gateway_iface, gateway_ip, host, host_ip = HOST_SUBNETS[subnet]

        if src_router == gateway:
            table.append((subnet, 'DIRECT', gateway_iface, 0))
        else:
            first_hop = first_hops[gateway]
            iface, next_hop = LINK_DETAILS[(src_router, first_hop)]
            table.append((subnet, next_hop, iface, distances[gateway]))

    return table

def install_routes(net, all_tables):
    for node_name, interfaces in INTERFACE_IPS.items():
        node = net.get(node_name)

        for iface, ip_cidr in interfaces.items():
            node.cmd(f'ip addr flush dev {iface}')
            node.cmd(f'ip addr add {ip_cidr} dev {iface}')
            node.cmd(f'ip link set {iface} up')

    for router_name in ROUTERS:
        router = net.get(router_name)

        router.cmd('sysctl -w net.ipv4.ip_forward=1')
        router.cmd('for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done')

        for dst, nh, iface, cost in all_tables[router_name]:
            if nh != 'DIRECT':
                router.cmd(f'ip route replace {dst} via {nh} dev {iface}')

    for subnet, info in HOST_SUBNETS.items():
        gateway_router, gateway_iface, gateway_ip, host_name, host_ip = info

        host = net.get(host_name)
        host_iface = f'{host_name}-eth0'

        host.cmd(f'ip route replace default via {gateway_ip} dev {host_iface}')

def print_tables():
    """Print the routing table for every router in the exact mandatory format."""
    for r in sorted(ROUTERS):
        table = compute_routing_table(r)
        for dst, nh, iface, cost in table:
            print(f"[ROUTE] router={r} dst={dst} nh={nh} iface={iface} cost={cost}", flush=True)


if __name__ == '__main__':
    if '--print-tables' in sys.argv:
        print_tables()
        sys.exit(0)

    # Standalone execution: launch Mininet with WeightedMeshTopo and install routes
    setLogLevel('info')
    os.system('sudo pkill -f ovs-testcontr || true')
    os.system('sudo fuser -k 6653/tcp || true')

    all_tables = {r: compute_routing_table(r) for r in ROUTERS}
    topo = WeightedMeshTopo()
    net = Mininet(topo=topo, controller=None, link=TCLink, autoSetMacs=True, build=True)
    net.start()

    install_routes(net, all_tables)

    print("\nRouting tables calculated by Dijkstra:")
    print_tables()

    h1, h2, h3 = net.get('h1', 'h2', 'h3')
    print("\nTesting pings (will fail until TODOs are completed):")
    print(f"h1 -> h2: {h1.cmd('ping -c2 -W2 10.0.2.1')}")
    print(f"h1 -> h3: {h1.cmd('ping -c2 -W2 10.0.3.1')}")
    print(f"h2 -> h3: {h2.cmd('ping -c2 -W2 10.0.3.1')}")

    if '--test' not in sys.argv:
        input("\n[task2_dijkstra] Press Enter to stop network and cleanup...")

    net.stop()
