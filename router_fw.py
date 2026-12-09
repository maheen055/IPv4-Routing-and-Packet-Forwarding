from scapy.all import sniff, send, IP          # Scapy: sniff packets, send packets, access IP layer
from ipaddress import ip_network, ip_address   # Standard IP math: CIDR parsing & membership checks
import os                                      # For sysctl to disable kernel IP forwarding

# Interfaces we sniff on (ingress).
#   - r1-eth0 faces h1 (source host)
#   - r1-eth1 faces r2 (next hop towards destination hosts)
IN_IFACES = ['r1-eth0', 'r1-eth1']

# User-space routing table for r1.
# Each entry is a tuple: (destination_prefix_CIDR, next_hop_ip, egress_interface).
# Section 5.2 requires exactly 7 routes:
#   1. Specific /24 to 10.0.2.0/24 via r2 (10.0.12.2, r1-eth1)
#   2. Duplicate /24 to 10.0.2.0/24 via decoy r3 (10.0.13.2, r1-eth2) [tie-break test]
#   3. Specific /24 to 10.0.3.0/24 via r2 (10.0.12.2, r1-eth1)
#   4. Specific /24 to 10.0.4.0/24 via r2 (10.0.12.2, r1-eth1)
#   5. Local /24 back towards h1 (10.0.1.1, r1-eth0)
#   6. Aggregate /8 to 10.0.0.0/8 via decoy r3 (10.0.13.2, r1-eth2) [LPM specificity test]
#   7. Default /0 to 0.0.0.0/0 via decoy r3 (10.0.13.2, r1-eth2)
ROUTES = [
    ('10.0.2.0/24', '10.0.12.2', 'r1-eth1'),
    ('10.0.2.0/24', '10.0.13.2', 'r1-eth2'),
    ('10.0.3.0/24', '10.0.12.2', 'r1-eth1'),
    ('10.0.4.0/24', '10.0.12.2', 'r1-eth1'),
    ('10.0.1.0/24', '10.0.1.1', 'r1-eth0'),
    ('10.0.0.0/8', '10.0.13.2', 'r1-eth2'),
    ('0.0.0.0/0', '10.0.13.2', 'r1-eth2')
]

# Per-destination TTL policy table.
#   • 'set40'     → overwrite TTL with 40
#   • 'decrement' → subtract 1 from incoming TTL (drop if incoming TTL <= 1)
TTL_POLICIES = [
    ('10.0.2.0/24', 'set40'),      # Traffic to h2 subnet: force TTL = 40
    ('10.0.4.0/24', 'decrement'),  # Traffic to h4 subnet: TTL := TTL - 1
]

# Disable kernel forwarding to ensure only THIS script forwards on r1.
os.system('sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1')

def lpm_select(dst_ip_str):
    dst = ip_address(dst_ip_str)
    best_route = None
    best_prefix = -1

    for prefix, next_hop, iface in ROUTES:
        network = ip_network(prefix)

        if dst in network:
            if network.prefixlen > best_prefix:
                best_prefix = network.prefixlen
                best_route = (next_hop, iface)

            elif network.prefixlen == best_prefix:
                if next_hop < best_route[0]:
                    best_route = (next_hop, iface)

    if best_route is None:
        return (None, None)

    return best_route

def clear_len_cksum(layer):
    """
    Ask Scapy to recompute length/checksum for a header/payload layer.
    Deleting these attributes forces recomputation when sending.
    """
    for f in ('len', 'chksum'):
        if hasattr(layer, f):
            try:
                delattr(layer, f)
            except Exception:
                pass

def get_ttl_policy(dst_ip_str):
    dst = ip_address(dst_ip_str)

    for prefix, mode in TTL_POLICIES:
        network = ip_network(prefix)

        if dst in network:
            return mode

    return None


def handle(pkt):
    if IP not in pkt:
        return

    dst_ip = pkt[IP].dst

    nh, egress = lpm_select(dst_ip)

    if not nh or not egress:
        print(f"[DROP] dst={dst_ip} reason=NO_ROUTE", flush=True)
        return

    if getattr(pkt, 'sniffed_on', None) == egress:
        return

    ip2 = pkt[IP].copy()
    l4 = pkt[IP].payload.copy()
    ip2.remove_payload()

    mode = get_ttl_policy(dst_ip)

    if mode == 'set40':
        ip2.ttl = 40

    elif mode == 'decrement':
        if ip2.ttl <= 1:
            print(f"[DROP] dst={dst_ip} reason=TTL_EXPIRED", flush=True)
            return

        ip2.ttl -= 1

    clear_len_cksum(ip2)
    clear_len_cksum(l4)

    print(
        f"[FWD] dst={dst_ip} nh={nh} iface={egress} ttl={ip2.ttl}",
        flush=True
    )

    send(ip2 / l4, iface=egress, verbose=False)

if __name__ == '__main__':
    print('[router_fw] listening on', IN_IFACES, flush=True)
    sniff(iface=IN_IFACES, filter="ip", prn=handle, store=False)
