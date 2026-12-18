"""Use two fresh user-owned Linux network namespaces. Never run this fixture as host root."""

import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tty

from tools import n3_guard as guard
from tools.n3_guard import AMF, UPF, SECOND, check, now
from tools.reference_config import private
from tools.rfsim import policy

CASES = {"cancel": "cancel", "hangup": "lost", "killed": "lost", "full": "cancel",
         "stalled": "lost", "scheduled": "scheduled", "expiry": "expiry", "kernel": "expiry"}
NET = "/proc/self/ns/net"


def ip(*args):
    subprocess.run(["/usr/sbin/ip", *args], check=True, timeout=3)


def bind(address, port, sctp=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if sctp else socket.SOCK_DGRAM,
                         socket.IPPROTO_SCTP if sctp else socket.IPPROTO_UDP)
    sock.settimeout(3)
    sock.bind((address, port))
    return sock


def serve(channel, profile):
    gnb = guard.endpoint(profile)
    os.unshare(os.CLONE_NEWNET)
    channel.send(b"N")
    check(channel.recv(1) == b"L", "no peer")
    ip("link", "set", "lo", "up")
    ip("link", "set", "peer", "up")
    for addr in (UPF, AMF):
        ip("addr", "add", addr + "/24", "dev", "peer")
    if profile == "routed":
        ip("route", "add", gnb + "/32", "dev", "peer", "src", UPF)
    with bind(AMF, 38412, True) as server, bind(UPF, 2152) as udp:
        server.listen(1)
        channel.send(b"S")
        client, _ = server.accept()
        with client:
            while True:
                ready = select.select([client, udp], [], [], 12)[0]
                if not ready:
                    return
                if client in ready:
                    data = client.recv(1)
                    if not data:
                        return
                    if data == b"D":
                        udp.sendto(data, (gnb, 2152))
                    client.sendall(data)
                if udp in ready:
                    data, sender = udp.recvfrom(32)
                    udp.sendto(data, sender)


def test_path(control, udp, denied):
    control.sendall(b"D")
    check(control.recv(1) == b"D", "signaling failed")
    try:
        udp.sendto(b"U", (UPF, 2152))
    except PermissionError:
        check(denied, "unexpected UDP denial")
    seen = []
    for _ in range(2):
        if not select.select([udp], [], [], 0.12)[0]:
            break
        data, addr = udp.recvfrom(16)
        check(addr == (UPF, 2152), "foreign marker")
        seen.append(data)
    check(sorted(seen) == ([] if denied else [b"D", b"U"]), "unexpected packet delivery")


def controller(fd):
    """Sacrificial controller with a real controlling terminal and a distinct process group."""
    tty.setraw(0)
    os.write(fd, b"G")
    while True:
        if not select.select([0], [], [], 0.1)[0]:
            os.write(fd, b"H")
            continue
        command = os.read(0, 1)
        if command == b"F":
            try:
                with open("/dev/full", "wb", buffering=0) as out:
                    out.write(b"evidence")
            except OSError as error:
                check(error.errno == errno.ENOSPC, "unexpected failure")
                os.write(fd, b"C")
                return 28
            return 1
        if command == b"R":
            os.write(fd, b"R")
        else:
            os.write(fd, b"C")
            return 0


def await_state(log, event, process, seconds=3):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for row in log.read_bytes().splitlines(keepends=True):
            if row.endswith(b"\n"):
                entry = json.loads(row)
                if entry["event"] == event:
                    return entry
        if process.poll() is not None:
            for row in log.read_text().splitlines():
                entry = json.loads(row)
                if entry["event"] == event:
                    return entry
            raise ValueError("guardian stopped before " + event)
        time.sleep(0.01)
    raise TimeoutError(event)


def case(root, name, host, control, udp, profile):
    test_path(control, udp, False)
    before = guard.association(profile)
    rules = guard.nft("-j", "-s", "list", "ruleset")
    trial = secrets.token_hex(16)
    table = "sa_n3_" + trial
    log = root / (name + ".jsonl")
    with log.open("xb") as stream, (root / (name + ".stderr")).open("xb") as err:
        child = subprocess.Popen([sys.executable, "-B", "-m", "tools.n3_rehearsal", "--guard",
                                  trial, os.readlink(NET), host,
                                  Path("/proc/sys/kernel/random/boot_id").read_text().strip(), profile],
                                 start_new_session=True, stdin=subprocess.PIPE, stdout=stream, stderr=err)
        pid = master = None
        try:
            ready = await_state(log, "ready", child)
            check(ready["profile"] == profile and ready["sctp"] == before, "unexpected N2 identity")
            cut = now() + 500_000_000
            child.stdin.write(f"{cut}\n".encode())
            child.stdin.flush()
            armed = await_state(log, "armed", child)
            check(armed["inverse"] == "delete " + table and int(armed["expiry_ns"]) == cut+7*SECOND,
                  "wrong inverse or expiry")
            os.fsync(stream.fileno())
            pid, master = pty.fork()
            if pid == 0:
                try:
                    code = controller(child.stdin.fileno())
                except BaseException:
                    code = 2
                os._exit(code)
            child.stdin.close()
            while not guard.owned(table):
                check(now() < cut + SECOND and child.poll() is None, "no installed policy")
                time.sleep(0.02)
            test_path(control, udp, True)
            trigger = now()
            if name == "hangup":
                os.close(master)
                master = None
            elif name == "killed":
                os.kill(pid, signal.SIGKILL)
            elif name == "stalled":
                os.kill(pid, signal.SIGSTOP)
            elif name == "kernel":
                # Stop the guardian itself. The timed set must fail open without user space.
                os.kill(child.pid, signal.SIGSTOP)
                time.sleep(max(0, (cut + 7*SECOND - now()) / SECOND))
                check(guard.owned(table), "missing kernel test object")
                test_path(control, udp, False)
                os.kill(child.pid, signal.SIGCONT)
                os.kill(pid, signal.SIGSTOP)
            elif name != "expiry":
                os.write(master, {"full": b"F", "cancel": b"C", "scheduled": b"R"}[name])
            check(child.wait(timeout=9) == 0, "guardian failure")
            result = await_state(log, "restored", child)
            check(result["cause"] == CASES[name]
                  and result["sctp_continuous"] and min(result["counts"].values()) >= 1,
                  "unexpected inverse or counters")
            done = int(result["restored"]["latest_ns"])
            if name in ("scheduled", "expiry"):
                target = cut + (5 if name == "scheduled" else 7)*SECOND
                check(target <= done <= target+100_000_000, "late inverse")
            elif name != "kernel":
                check(0 <= done-trigger < 1_200_000_000, "slow containment")
            check(guard.nft("-j", "-s", "list", "ruleset") == rules and guard.association(profile) == before,
                  "residual state")
            test_path(control, udp, False)
            if name in ("hangup", "killed", "cancel", "full"):
                status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
                pid = None
                check(status == {"hangup": -1, "killed": -9, "cancel": 0, "full": 28}[name],
                      "controller exit mismatch")
            return dict(case=name, cause=result["cause"], verified=True, counts=result["counts"],
                        duration_ns=str(done-cut), trigger_to_restored_ns=str(done-trigger))
        finally:
            if master is not None:
                os.close(master)
            if pid:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            if not child.stdin.closed:
                child.stdin.close()
            if child.poll() is None:
                os.kill(child.pid, signal.SIGCONT)
                child.wait(10)


def fixture(root, host, profile):
    gnb = guard.endpoint(profile)
    check(os.readlink(NET) != host and Path("/proc/self/uid_map").read_text().split()[2:] == ["1"]
          and socket.if_nameindex() == [(1, "lo")], "expected a fresh user and network namespace")
    guard.NFT = ("/usr/sbin/nft",)
    check(not guard.nft("-j", "list", "tables"), "existing objects")
    parent, channel = socket.socketpair()
    parent.settimeout(5)
    peer = os.fork()
    if not peer:
        parent.close()
        serve(channel, profile)
        os._exit(0)
    channel.close()
    try:
        check(parent.recv(1) == b"N", "no namespace")
        ip("link", "set", "lo", "up")
        ip("link", "add", "eth0", "type", "veth", "peer", "name", "peer", "netns", str(peer))
        ip("link", "set", "eth0", "up")
        ip("addr", "add", gnb + "/24", "dev", "eth0")
        if profile == "routed":
            # Only emulate the two N3 endpoints here. The live OSPF topology is a separate test.
            for target in (AMF, UPF):
                ip("route", "add", target + "/32", "dev", "eth0", "src", gnb)
        guard.nft("-f", "-", script=policy("gnb", profile))
        parent.send(b"L")
        check(parent.recv(1) == b"S", "no listener")
        with bind(gnb, 0, True) as control, bind(gnb, 2152) as udp:
            control.connect((AMF, 38412))
            with (root / "results.jsonl").open("x") as out:
                for name in CASES:
                    result = case(root, name, host, control, udp, profile)
                    print(json.dumps(result), file=out, flush=True)
                    print(name, result["cause"], round(int(result["trigger_to_restored_ns"])/1e6, 1), "ms",
                          flush=True)
    finally:
        parent.close()
        os.kill(peer, signal.SIGKILL)
        os.waitpid(peer, 0)


def rehearse(profile="direct"):
    guard.endpoint(profile)
    check(os.getuid() != 0, "start as the regular workstation user")
    parent = Path(".private/runs")
    private(parent.parent)
    private(parent)
    root = Path(tempfile.mkdtemp(prefix="rollback-", dir=parent))
    print("Private rehearsal", root.name, flush=True)
    sources = [Path(__file__), Path(guard.__file__), Path("tools/rfsim.py"), Path("/usr/sbin/nft")]
    inputs = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    inputs["profile"] = profile
    (root / "inputs.json").write_text(json.dumps(inputs))
    subprocess.run(["unshare", "-Urn", sys.executable, "-B", "-m", "tools.n3_rehearsal", "--fixture",
                    str(root), os.readlink(NET), profile], timeout=65, check=True)
    with (root / "seal.sha256").open("x") as out:
        for p in sorted(root.iterdir()):
            if p.name != "seal.sha256":
                print(hashlib.sha256(p.read_bytes()).hexdigest(), "", p.name, file=out)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:2] == ["--guard"]:
        check(Path("/proc/self/uid_map").read_text().split()[2:] == ["1"], "fixture outside user namespace")
        del sys.argv[1]
        guard.NFT = ("/usr/sbin/nft",)
        guard.main()
    elif sys.argv[1:2] == ["--fixture"]:
        fixture(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif sys.argv[1:] in ([], ["--routed"]):
        rehearse("routed" if sys.argv[1:] else "direct")
    else:
        raise SystemExit("Usage: python3 -B -m tools.n3_rehearsal [--routed]")
