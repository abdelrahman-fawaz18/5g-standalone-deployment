"""One-shot N3 guardian. Run only in a preverified, disposable gNB namespace."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time

GNB, UPF, AMF = "172.28.0.20", "172.28.0.19", "172.28.0.12"
SECOND = 1_000_000_000
now = time.monotonic_ns
NFT = ("/radio/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", "/radio", "/radio/nft")
stopping = False


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def stop(*_):
    global stopping
    stopping = True


def clock():
    start = now()
    wall = time.time_ns()
    boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return dict(earliest_ns=str(start), realtime_ns=str(wall), boottime_ns=str(boot), latest_ns=str(now()))


def emit(kind, **fields):
    print(json.dumps(dict(event=kind, **fields)), flush=True)


def nft(*args, script=None):
    result = subprocess.run([*NFT, *args], input=script or "", capture_output=True, text=True,
                            timeout=0.35, env={"LC_ALL": "C"})
    check(result.returncode == 0, "nft transaction failed")
    return json.loads(result.stdout)["nftables"][1:] if result.stdout else []


def endpoint(profile):
    """The isolated guard has no project imports. Only these two reviewed bindings exist."""
    check(profile in ("direct", "routed"), "unapproved gNB profile")
    return GNB if profile == "direct" else "10.64.0.2"


def network(net, host, boot, profile="direct"):
    gnb = endpoint(profile)
    check(os.readlink("/proc/self/ns/net") == net != host, "wrong namespace")
    check(Path("/proc/sys/kernel/random/boot_id").read_text().strip() == boot, "boot mismatch")
    offsets = Path("/proc/self/timens_offsets").read_text().splitlines()
    check(sorted(row.split() for row in offsets) == [["boottime", "0", "0"], ["monotonic", "0", "0"]],
          "time namespace offset")
    links = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for index, name in socket.if_nameindex():
            if name == "lo":
                continue
            buf = fcntl.ioctl(sock, 0x8915, struct.pack("256s", name.encode()))  # SIOCGIFADDR
            links[name] = (index, socket.inet_ntoa(buf[20:24]))
        sock.connect((UPF, 2152))
        check(sock.getsockname()[0] == gnb, "wrong source")
    check(sorted(v[1] for v in links.values()) in ([gnb], ["10.63.0.2", gnb]), "unapproved link")
    check(all(s.split()[1] != "00000000" for s in Path("/proc/net/route").read_text().splitlines()[1:]),
          "default route")
    return links


def association(profile="direct"):
    rows = Path("/proc/net/sctp/assocs").read_text().splitlines()[1:]
    check(len(rows) == 1, "expected one SCTP association")
    fields = rows[0].replace("::ffff:", "").replace("*", "").split()
    boundary = fields.index("<->")
    check(fields[4] == "3" and fields[12] == "38412" and endpoint(profile) in fields[13:boundary]
          and fields[boundary + 1] == AMF, "N2 not established")
    return dict(assoc=fields[6], inode=fields[10], local_port=fields[11], peer_port=fields[12])


def template(table, ttl, profile="direct"):
    gnb = endpoint(profile)
    check(re.fullmatch("sa_n3_[0-9a-f]{32}", table) and 5000 < ttl <= 6800, "unsafe change")
    return f"""create table ip {table}
add set ip {table} peer {{ type ipv4_addr; flags timeout; elements = {{ {UPF} timeout {ttl}ms }}; }}
add chain ip {table} output {{ type filter hook output priority -10; policy accept; }}
add chain ip {table} input {{ type filter hook input priority -10; policy accept; }}
add rule ip {table} output ip saddr {gnb} ip daddr @peer udp dport 2152 counter drop
add rule ip {table} input ip saddr @peer ip daddr {gnb} udp dport 2152 counter drop
"""


def inspect(rows, table, active, profile="direct"):
    """Validate the entire owned table, including match order, before using its handle."""
    gnb = endpoint(profile)

    def get(kind):
        return [x[kind] for x in rows if kind in x]

    owner, = get("table")
    peer, = get("set")
    check(len(rows) == 6 and owner["name"] == table and owner["family"] == "ip"
          and all(d["table"] == table and d["family"] == "ip" for d in get("set")+get("rule")+get("chain")),
          "object mismatch")
    check(peer["name"] == "peer" and peer["flags"] == ["timeout"] and peer["type"] == "ipv4_addr",
          "peer changed")
    if active or peer.get("elem"):
        item, = peer["elem"]
        check(item["elem"]["val"] == UPF and (not active or item["elem"]["expires"] >= 5),
              "timeout or address changed")
    counts, handles = {}, [owner["handle"], peer["handle"]]
    for name, src, dst in (("output", gnb, "@peer"), ("input", "@peer", gnb)):
        chain, = [x for x in get("chain") if x["name"] == name]
        rule, = [x for x in get("rule") if x["chain"] == name]
        check((chain["hook"], chain["prio"], chain["policy"], chain["type"]) ==
              (name, -10, "accept", "filter"), "unexpected hook")
        expected = [{"match": {"op": "==", "left": {"payload": {"protocol": p, "field": f}}, "right": v}}
                    for p, f, v in (("ip", "saddr", src), ("ip", "daddr", dst), ("udp", "dport", 2152))]
        expr = rule["expr"]
        check(len(expr) == 5 and expr[:3] == expected and expr[4] == {"drop": None}, "rule mismatch")
        counts[name] = expr[3]["counter"]["packets"]
        handles.extend((chain["handle"], rule["handle"]))
    return handles, counts


def owned(table):
    tables = nft("-j", "list", "tables")
    return any(x["table"]["family"] == "ip" and x["table"]["name"] == table for x in tables)


def wait_for(deadline, accepted, last):
    """The controller can shorten the lease, never extend it."""
    while True:
        t = now()
        if stopping or t - last > 800_000_000:
            return "lost", last
        if t >= deadline:
            return "timer", last
        if not select.select([0], [], [], min(0.05, (deadline-t)/SECOND))[0]:
            continue
        if stopping or now() - last > 800_000_000:
            return "lost", last
        if now() >= deadline:
            return "timer", last
        command = os.read(0, 1)
        if command == b"H":
            last = now()
        elif command and command in accepted:
            return command.decode(), now()
        else:
            return "cancel" if command == b"C" else "lost", last


def run(trial, net, host, boot, profile="direct"):
    check(re.fullmatch("[0-9a-f]{32}", trial), "trial identity")
    table = "sa_n3_" + trial
    links = network(net, host, boot, profile)
    sctp = association(profile)
    original = nft("-j", "-s", "list", "ruleset")
    check(any(x.get("table", {}).get("name") == "sa_radio" for x in original)
          and not any(x.get("table", {}).get("name", "").startswith("sa_n3_") for x in original),
          "missing base or unresolved inverse")
    route = Path("/proc/net/route").read_bytes()
    digest = hashlib.sha256(json.dumps(original).encode()).hexdigest()
    emit("ready", profile=profile, table=table, links=links, net=net, baseline=digest, sctp=sctp, clock=clock())
    check(select.select([0], [], [], 50)[0], "no schedule")
    schedule = b""
    while not schedule.endswith(b"\n"):
        check(len(schedule) < 22 and select.select([0], [], [], 1)[0], "bad schedule")
        byte = os.read(0, 1)
        check(byte, "controller closed")
        schedule += byte
    if schedule == b"N\n":
        check(association(profile) == sctp and nft("-j", "-s", "list", "ruleset") == original, "control drift")
        emit("unchanged", clock=clock(), sctp=sctp, baseline=digest)
        return
    check(re.fullmatch(rb"[0-9]{8,20}\n", schedule), "invalid schedule")
    cut = int(schedule)
    restore, expiry = cut + 5*SECOND, cut + 7*SECOND
    check(0 < cut - now() <= 10*SECOND, "missed or distant schedule")
    emit("armed", cut_ns=str(cut), restore_ns=str(restore), expiry_ns=str(expiry), inverse="delete " + table)
    command, last = wait_for(cut, {b"G"}, now())
    check(command == "G", "no durable intent acknowledgment")
    command, last = wait_for(cut, set(), last)
    if command != "timer":
        emit("unused", cause=command)
        return
    check(network(net, host, boot, profile) == links and association(profile) == sctp and
          nft("-j", "-s", "list", "ruleset") == original, "target drift")
    check(not stopping and now() - cut < 100_000_000 and now() - last < 800_000_000, "late activation")
    ttl = min(6800, (expiry - now()) // 1_000_000 - 200)
    script = template(table, ttl, profile)
    handles = current = None
    reason, continuity = "error", True
    applied = clock()
    try:
        nft("-f", "-", script=script)
        installed = nft("-j", "list", "table", "ip", table)
        handles, initial = inspect(installed, table, True, profile)
        confirmed = clock()
        check(int(confirmed["latest_ns"]) - int(applied["earliest_ns"]) <= 100_000_000, "slow activation")
        requested = False
        while True:
            limit = restore if requested else expiry
            command, last = wait_for(min(limit, now()+200_000_000), set() if requested else {b"R"}, last)
            if now() >= expiry:
                reason = "expiry"
                break
            if command == "R":
                requested = True
            elif command != "timer":
                reason = command
                break
            if now() >= limit:
                reason = "scheduled" if requested and now() < expiry else "expiry"
                break
            if association(profile) != sctp:
                continuity, reason = False, "context"
                break
    finally:
        # No log writes between activation and the verified inverse. Even a full
        # evidence writer cannot block rollback. Re-read after ambiguous commits.
        removing = clock()
        if owned(table):
            final = nft("-j", "list", "table", "ip", table)
            current, counts = inspect(final, table, False, profile)
            check(handles is None or handles == current, "replaced table")
            nft("delete", "table", "ip", "handle", str(current[0]))
        check(nft("-j", "-s", "list", "ruleset") == original, "policy not restored")
        restored = clock()
        check(Path("/proc/net/route").read_bytes() == route and network(net, host, boot, profile) == links,
              "routes changed")
    check(handles is not None and current == handles, "missing owned object")
    emit("restored", cause=reason, applied=applied, confirmed=confirmed, removing=removing, restored=restored,
         table=table, handles=handles, policy=installed, initial=initial, counts=counts, ttl_ms=ttl,
         baseline=digest, sctp_continuous=continuity and association(profile) == sctp)


def main():
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, stop)
    run(*sys.argv[1:])


if __name__ == "__main__":
    check(os.getpid() == 1, "expected isolated guardian container")
    main()
