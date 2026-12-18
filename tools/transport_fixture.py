"""Commission both static paths in disposable Linux namespaces. No Docker, OAI or host routing."""

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

from tools import transport_plan as plan
from tools.reference_config import private
from tools.reference_plan import require

NET = "/proc/self/ns/net"
SITE, CORE = plan.ROUTERS


def run(*argv, data=None):
    return subprocess.run(argv, input=data, text=True, check=True, timeout=4,
                          stdout=subprocess.PIPE).stdout.strip()


def ip(*args):
    return run("/usr/sbin/ip", *args)


def enter(fd):
    os.setns(fd, os.CLONE_NEWNET)
    require(os.stat(NET).st_ino == os.fstat(fd).st_ino, "namespace changed")


@contextmanager
def namespaces():
    """All namespace references are process-owned. No persistent ip-netns names."""
    require(os.geteuid() == 0 and Path("/proc/self/uid_map").read_text().split()[2:] == ["1"],
            "single mapping required")
    handles = {}
    with ExitStack() as stack:
        for name in ("gnb", SITE, CORE, "peers"):
            os.unshare(os.CLONE_NEWNET)
            fd = os.open(NET, os.O_RDONLY)
            stack.callback(os.close, fd)
            handles[name] = fd
            require(socket.if_nameindex() == [(1, "lo")], "nonempty namespace")
            Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
            ip("link", "set", "lo", "up")
        require(len({os.fstat(fd).st_ino for fd in handles.values()}) == 4, "shared namespace")
        yield handles


def pair(handles, a, dev, b, peer):
    enter(handles[a])
    # ip resolves this child-relative FD via /proc. The host namespace is never a target.
    fd = handles[b]
    subprocess.run(["/usr/sbin/ip", "link", "add", dev, "type", "veth", "peer", "name", peer,
                    "netns", f"/proc/self/fd/{fd}"], check=True, timeout=3, pass_fds=(fd,))
    ends = []
    for role, name in ((a, dev), (b, peer)):
        enter(handles[role])
        ip("link", "set", name, "mtu", "1500", "up")
        row, = json.loads(ip("-j", "-d", "link", "show", name))
        require(row["linkinfo"]["info_kind"] == "veth" and row["mtu"] == 1500, "wrong link")
        ends.append((row["ifindex"], row["link_index"]))
    require(ends[0] == ends[1][::-1], "veth peer mismatch")
    return ends


def route(operation, spec):
    prefix, gateway, dev = spec
    ip("route", operation, prefix, "via", gateway, *(["dev", dev] if dev else []))


def setup(handles, *, ospf=False):
    pairs = [pair(handles, "gnb", "site0", SITE, "lan0"), pair(handles, CORE, "lan0", "peers", "eth0")]
    pairs.extend(pair(handles, SITE, link, CORE, link) for link in plan.PATHS)
    for position, role in enumerate(plan.ROUTERS):
        enter(handles[role])
        ip("addr", "add", (plan.SITE, plan.CORE)[position] + "/24", "dev", "lan0")
        for name, spec in plan.PATHS.items():
            ip("addr", "add", spec[position] + "/30", "dev", name)
        run("/usr/sbin/nft", "-f", "-", data=plan.forwarding_policy(role, "lan0", ospf))
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    enter(handles["gnb"])
    ip("addr", "add", plan.GNB + "/24", "dev", "site0")
    for spec in plan.endpoint_routes("gnb"):
        route("add", spec)
    enter(handles["peers"])
    for addr in (plan.AMF, plan.UPF):
        ip("addr", "add", addr + "/24", "dev", "eth0")
    route("add", plan.endpoint_routes("amf")[0])
    for role, fd in handles.items():
        enter(fd)
        require(not ip("route", "show", "default") and
                int(Path("/proc/sys/net/ipv4/ip_forward").read_text()) == int(role in plan.ROUTERS),
                "default route or forwarding leak")
    return pairs


def lookups(handles, link):
    result = []
    for role in plan.ROUTERS:
        enter(handles[role])
        for peer in (plan.AMF, plan.UPF):
            src, dst = (plan.GNB, peer) if role == SITE else (peer, plan.GNB)
            rows = json.loads(ip("-j", "route", "get", dst, "from", src, "iif", "lan0"))
            plan.verify_lookup(rows, dst, plan.router_route(role, link)[1], link)
            result.extend(rows)
    return result


def exchange(handles, link):
    """Real SCTP and UDP, opaque synthetic markers. No NGAP or GTP-U claim."""
    with ExitStack() as stack:
        def endpoint(role, addr, port, proto):
            enter(handles[role])
            kind = socket.SOCK_STREAM if proto == socket.IPPROTO_SCTP else socket.SOCK_DGRAM
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind, proto))
            sock.settimeout(2)
            sock.bind((addr, port))
            return sock

        def marker():
            return secrets.token_bytes(24)

        enter(handles[SITE])
        # Only this disposable site router is visible. A per-device bind fails on a down veth.
        require({name for _, name in socket.if_nameindex()} == {"lo", "lan0", *plan.PATHS},
                "unexpected marker observer scope")
        tap = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
        tap.setblocking(False)
        amf = endpoint("peers", plan.AMF, 38412, socket.IPPROTO_SCTP)
        amf.listen(1)
        upf = endpoint("peers", plan.UPF, 2152, socket.IPPROTO_UDP)
        gnb = endpoint("gnb", plan.GNB, 0, socket.IPPROTO_SCTP)
        udp = endpoint("gnb", plan.GNB, 2152, socket.IPPROTO_UDP)
        gnb.connect(amf.getsockname())
        conn, peer = amf.accept()
        stack.enter_context(conn)
        conn.settimeout(2)
        require(peer == gnb.getsockname(), "SCTP source mismatch")
        expected = {}
        for src, dst, label in ((gnb, conn, "sctp-up"), (conn, gnb, "sctp-down"),
                                (udp, upf, "udp-up"), (upf, udp, "udp-down")):
            payload = marker()
            if src in (udp, upf):
                src.sendto(payload, dst.getsockname())
                received, origin = dst.recvfrom(64)
                require(origin == src.getsockname(), "UDP source mismatch")
            else:
                src.sendall(payload)
                received = dst.recv(64)
            require(received == payload, "payload mismatch")
            expected[payload] = label
        seen = {name: [] for name in plan.PATHS}
        while True:
            try:
                frame, address = tap.recvfrom(2048)
            except BlockingIOError:
                break
            name = address[0]
            if name in seen:
                for payload, label in expected.items():
                    if payload in frame:
                        seen[name].append(label)
        for name in seen:
            require(sorted(seen[name]) == (sorted(expected.values()) if name == link else []),
                    "unexpected transit markers")
        return seen


def commission():
    with namespaces() as handles:
        result = dict(links=setup(handles), paths={})
        for link in plan.PATHS:
            for role in plan.ROUTERS:
                enter(handles[role])
                route("add", plan.router_route(role, link))
            result["paths"][link] = dict(routes=lookups(handles, link), markers=exchange(handles, link))
            for role in plan.ROUTERS:
                enter(handles[role])
                route("del", plan.router_route(role, link))
                require(not ip("route", "show", "exact", plan.router_route(role, link)[0]),
                        "temporary router route survived")
        return result


def main():
    require(os.getuid() != 0, "run as the workstation user")
    os.umask(0o077)
    parent = Path(".private/runs")
    private(parent.parent)
    private(parent)
    root = Path(tempfile.mkdtemp(prefix="transport-", dir=parent))
    print("Private commissioning record", root.name, flush=True)
    files = [Path(__file__), Path(plan.__file__), Path("/usr/sbin/ip"), Path("/usr/sbin/nft")]
    (root / "inputs.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                for p in files}, indent=2))
    with (root / "result.json").open("x") as out, (root / "diagnostics.log").open("x") as err:
        subprocess.run(["unshare", "-Urn", sys.executable, "-B", "-m", "tools.transport_fixture", "--child"],
                       timeout=35, stdout=out, stderr=err, check=True)
    with (root / "seal.sha256").open("x") as out:
        for name in ("inputs.json", "result.json", "diagnostics.log"):
            print(hashlib.sha256((root / name).read_bytes()).hexdigest(), "", name, file=out)
    print("Static path markers verified separately on p0 and p1. Synthetic transport only.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        print(json.dumps(commission(), indent=2))
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("unexpected argument")
