"""Addressing, route ownership and checks shared by commissioning and routed RFsim."""

from ipaddress import ip_network
import re

from tools.reference_plan import check_scope, require

DIRECT = "172.28.0.20"
GNB, SITE = "10.64.0.2", "10.64.0.1"
CORE, AMF, UPF = "172.28.0.30", "172.28.0.12", "172.28.0.19"
SITE_LAN, CORE_LAN = "10.64.0.0/24", "172.28.0.0/24"
PATHS = {"p0": ("10.65.0.1", "10.65.0.2", 10), "p1": ("10.65.0.5", "10.65.0.6", 100)}
PREFIXES = (CORE_LAN, "10.60.0.0/24", "10.62.0.0/24", "10.63.0.0/24", SITE_LAN,
            *(str(ip_network(left + "/30", strict=False)) for left, _, _ in PATHS.values()))
ROUTERS = ("site-router", "core-router")


def preflight(project, occupied, resources):
    check_scope(project, PREFIXES, occupied, resources)


def gnb_address(profile):
    require(profile in ("direct", "routed"), "unknown transport profile")
    return GNB if profile == "routed" else DIRECT


def endpoint_routes(role):
    if role == "gnb":
        return [(peer + "/32", SITE, "site0") for peer in (AMF, UPF)]
    require(role in ("amf", "upf"), "unexpected transport endpoint")
    return [(GNB + "/32", CORE, None)]


def router_route(role, link):
    require(role in ROUTERS and link in PATHS, "unexpected transport path")
    left, right, _ = PATHS[link]
    return (CORE_LAN, right, link) if role == ROUTERS[0] else (SITE_LAN, left, link)


def verify_lookup(rows, destination, gateway, interface):
    require(len(rows) == 1 and rows[0].get("dst") == destination and
            rows[0].get("dev") == interface and rows[0].get("gateway") == gateway and
            rows[0].get("type", "unicast") == "unicast" and "multipath" not in rows[0],
            "unexpected transport next hop")


def forwarding_policy(role, lan, ospf=False):
    """Only the gNB's N2/N3 peers may cross a router. From/to the router is separate."""
    require(role in ROUTERS and re.fullmatch(r"lan0|eth[0-9]+", lan), "unexpected router LAN")
    rows = ["table inet sa_transport {", " chain forward {",
            "  type filter hook forward priority 0; policy drop;"]
    for name in PATHS:
        for src, dst, match in [(GNB, AMF, "sctp dport 38412"), (AMF, GNB, "sctp sport 38412"),
                                (GNB, UPF, "udp dport 2152"), (UPF, GNB, "udp dport 2152")]:
            from_lan = (role == ROUTERS[0]) == (src == GNB)
            entry, exit_link = (lan, name) if from_lan else (name, lan)
            rows.append(f'  iifname "{entry}" oifname "{exit_link}" ip saddr {src} ip daddr {dst} '
                        f'{match} counter accept')
    rows.append("  ip protocol icmp icmp type { destination-unreachable, time-exceeded } ct state related counter accept")
    rows.append(" }")
    if ospf:
        index = ROUTERS.index(role)
        for hook, device, side in (("input", "iifname", 1-index), ("output", "oifname", index)):
            rows += [f" chain {hook} {{", f"  type filter hook {hook} priority 0; policy drop;"]
            for name, spec in PATHS.items():
                rows.append(f'  {device} "{name}" ip protocol 89 ip saddr {spec[side]} '
                            f'ip daddr {{ {spec[1-side]}, 224.0.0.5, 224.0.0.6 }} ip ttl 1 counter accept')
            rows += ["  ip protocol icmp icmp type { destination-unreachable, time-exceeded } "
                     "ct state related counter accept", " }"]
    return "\n".join([*rows, "}", ""])
