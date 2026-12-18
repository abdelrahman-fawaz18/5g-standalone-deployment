"""One bounded p0 transition in a verified private site-router namespace."""

import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import sys

from tools import n3_guard as timer
from tools.n3_guard import SECOND, check, clock, emit, now, wait_for

NET = "/proc/self/ns/net"
ADDRESSES = {"lan0": "10.64.0.1", "p0": "10.65.0.1", "p1": "10.65.0.5"}
RTM_NEWLINK, RTM_GETLINK, NLMSG_ERROR = 16, 18, 2
REQUEST, ACK, IFF_UP = 1, 4, 1


def attributes(raw):
    """Read bounded Linux rtattrs including nested IFLA_LINKINFO."""
    fields = {}
    while raw:
        check(len(raw) >= 4, "short attribute")
        size, kind = struct.unpack_from("=HH", raw)
        padded = (size + 3) & ~3
        check(4 <= size <= padded <= len(raw), "bad attribute size")
        fields[kind & 0x3fff] = raw[4:size]
        raw = raw[padded:]
    return fields


def query(index, up=None):
    """Address a specific ifindex. The only writable bit is IFF_UP."""
    change = up is not None
    check(index > 1 and (not change or type(up) is bool), "invalid link request")
    info = struct.pack("=BBHiII", socket.AF_UNSPEC, 0, 0, index, int(bool(up)), IFF_UP if change else 0)
    header = struct.pack("=IHHII", 32, RTM_NEWLINK if change else RTM_GETLINK,
                         REQUEST | (ACK if change else 0), 1, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as channel:
        channel.settimeout(0.15)
        channel.sendto(header + info, (0, 0))
        reply, source = channel.recvfrom(65536)
    size, kind, _, seq, _ = struct.unpack_from("=IHHII", reply)
    check(source == (0, 0) and size == len(reply) and seq == 1, "unmatched netlink reply")
    if change:
        check(kind == NLMSG_ERROR and struct.unpack_from("=i", reply, 16)[0] == 0, "link change rejected")
        return
    _, _, _, actual, flags, _ = struct.unpack_from("=BBHiII", reply, 16)
    check(kind == RTM_NEWLINK and actual == index, "unexpected kernel link")
    fields = attributes(reply[32:])
    check(attributes(fields[18])[1] == b"veth\0" and struct.unpack("=I", fields[4])[0] == 1500,
          "expected 1500-byte veth")
    identity = dict(index=index, peer=struct.unpack("=I", fields[5])[0], mac=fields[1].hex(":"),
                    name=fields[3].rstrip(b"\0").decode())
    check(fields[33] in (b"\0", b"\1"), "bad carrier")
    return identity, bool(flags & IFF_UP), fields[33] == b"\1"


def interfaces(net, host, boot):
    check(os.readlink(NET) == net != host and Path("/proc/sys/kernel/random/boot_id").read_text().strip() == boot,
          "namespace or boot mismatch")
    check(sorted(v.split() for v in Path("/proc/self/timens_offsets").read_text().splitlines()) ==
          [["boottime", "0", "0"], ["monotonic", "0", "0"]], "clock offset")
    check(set(name for _, name in socket.if_nameindex()) == {"lo", *ADDRESSES} and
          all(row.split()[1] != "00000000" for row in Path("/proc/net/route").read_text().splitlines()[1:]),
          "wrong router topology")
    result = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for name, expected in ADDRESSES.items():
            request = struct.pack("256s", name.encode())
            address = socket.inet_ntoa(fcntl.ioctl(sock, 0x8915, request)[20:24])  # SIOCGIFADDR
            link, up, carrier = query(socket.if_nametoindex(name))
            check(link["name"] == name and address == expected and up and carrier, "wrong router link")
            result[name] = link
    return result


def primary(target, up):
    check(target["name"] == "p0" and socket.if_nametoindex("p0") == target["index"], "wrong primary")
    link, admin, _ = query(target["index"])
    check(link == target, "primary replaced")
    if admin != up:
        query(target["index"], up)
    link, admin, carrier = query(target["index"])
    check(link == target and admin == up and carrier == up, "primary transition unconfirmed")


def schedule():
    check(select.select([0], [], [], 50)[0], "missing schedule")
    data = b""
    while not data.endswith(b"\n"):
        check(len(data) < 22 and select.select([0], [], [], 1)[0], "schedule timeout")
        byte = os.read(0, 1)
        check(byte, "closed schedule")
        data += byte
    if data == b"N\n":
        return None
    check(re.fullmatch(rb"[0-9]{8,20}\n", data), "bad schedule")
    cut = int(data)
    check(0 < cut - now() <= 10 * SECOND, "missed or distant schedule")
    return cut


def run(trial, net, host, boot, expected):
    check(re.fullmatch("[0-9a-f]{32}", trial), "trial identity")
    links = interfaces(net, host, boot)
    check(links == json.loads(expected), "unapproved interfaces")
    emit("ready", trial=trial, net=net, links=links, clock=clock())
    cut = schedule()
    if cut is None:
        check(interfaces(net, host, boot) == links, "control drift")
        emit("unchanged", clock=clock())
        return
    restore, expiry = cut + 20 * SECOND, cut + 22 * SECOND
    emit("armed", trial=trial, cut_ns=str(cut), restore_ns=str(restore), expiry_ns=str(expiry),
         inverse="p0 up", target=links["p0"])
    command, last = wait_for(cut, {b"G"}, now())
    check(command == "G", "no durable acknowledgment")
    command, last = wait_for(cut, set(), last)
    if command != "timer":
        emit("unused", cause=command)
        return
    check(interfaces(net, host, boot) == links and not timer.stopping and
          now() - cut < 100_000_000 and now() - last < 800_000_000, "late or unsafe cut")
    cause = "error"
    applied = clock()
    try:
        primary(links["p0"], False)
        confirmed = clock()
        check(int(confirmed["latest_ns"]) - int(applied["earliest_ns"]) <= 100_000_000, "slow link change")
        command, last = wait_for(expiry, {b"R"}, last)
        if command == "R":
            check(now() < restore, "late restoration request")
            command, last = wait_for(restore, set(), last)
            cause = "scheduled" if command == "timer" and now() < expiry else command
        else:
            cause = "expiry" if command == "timer" else command
    finally:
        # Logging must never delay the inverse. Only touch the original endpoint, even on error.
        removing = clock()
        primary(links["p0"], True)
        restored = clock()
    check(interfaces(net, host, boot) == links, "router changed")
    emit("restored", cause=cause, target=links["p0"], applied=applied, confirmed=confirmed,
         removing=removing, restored=restored)


if __name__ == "__main__":
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, timer.stop)
    run(*sys.argv[1:])
