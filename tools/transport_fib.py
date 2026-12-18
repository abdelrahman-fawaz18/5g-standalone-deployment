"""Read carrier and forwarded N2/N3 route choices on a common Linux monotonic clock."""

import os
from pathlib import Path
import select
import socket
import struct
import sys
import time

from tools import transport_guard as guard
from tools.n3_guard import check, clock, emit, now

GNB = "10.64.0.2"
PEERS = ("172.28.0.12", "172.28.0.19")


def lookup(source, destination, ingress):
    """RTM_GETROUTE with input interface and both IPv4 addresses. Never install a route."""
    route = struct.pack("=8BI", socket.AF_INET, 32, 32, 0, 0, 0, 0, 0, 0)
    attrs = (struct.pack("=HH4s", 8, 1, socket.inet_aton(destination)) +
             struct.pack("=HH4s", 8, 2, socket.inet_aton(source)) + struct.pack("=HHI", 8, 3, ingress))
    request = struct.pack("=IHHII", 16+len(route)+len(attrs), 26, 1, 1, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(0.2)
        sock.sendto(request+route+attrs, (0, 0))
        reply, sender = sock.recvfrom(65536)
    length, kind, _, sequence, _ = struct.unpack_from("=IHHII", reply)
    check(sender == (0, 0) and sequence == 1 and length == len(reply), "bad route response")
    if kind == guard.NLMSG_ERROR:
        error = -struct.unpack_from("=i", reply, 16)[0]
        check(error in {100, 101, 112, 113}, "unexpected lookup error")
        return ["unreachable", error]
    check(kind == 24 and reply[16] == socket.AF_INET and reply[23] == 1, "unexpected route type")
    fields = guard.attributes(reply[28:])
    check(fields[1] == socket.inet_aton(destination) and 9 not in fields, "wrong destination or multipath")
    return [socket.if_indextoname(struct.unpack("=I", fields[4])[0]), socket.inet_ntoa(fields[5])]


def sample(site, ingress, indices):
    start = now()
    links = {}
    for name, index in indices.items():
        link, up, carrier = guard.query(index)
        check(link["name"] == name, "interface changed")
        links[name] = [up, carrier]
    routes = [lookup(GNB, peer, ingress) if site else lookup(peer, GNB, ingress) for peer in PEERS]
    return dict(earliest_ns=start, latest_ns=now(), links=links, routes=routes)


def watch(trial, net, host, boot, role, lan):
    check(os.readlink(guard.NET) == net != host and
          Path("/proc/sys/kernel/random/boot_id").read_text().strip() == boot, "wrong router")
    check(sorted(l.split() for l in Path("/proc/self/timens_offsets").read_text().splitlines()) ==
          [["boottime", "0", "0"], ["monotonic", "0", "0"]], "clock offset")
    check(role in {"site-router", "core-router"} and
          {n for _, n in socket.if_nameindex()} == {"lo", lan, "p0", "p1"}, "unexpected topology")
    ingress = socket.if_nametoindex(lan)
    indices = {name: socket.if_nametoindex(name) for name in ("p0", "p1")}
    emit("ready", trial=trial, net=net, role=role, lan=lan, indices=indices, clock=clock())
    deadline = time.monotonic() + 155
    while time.monotonic() < deadline:
        emit("sample", **sample(role == "site-router", ingress, indices))
        if select.select([0], [], [], 0.025)[0]:
            check(os.read(0, 1) == b"C", "observer disconnected")
            emit("closed", clock=clock())
            return
    raise TimeoutError("monitor lease expired")


if __name__ == "__main__":
    watch(*sys.argv[1:])
