"""Exercise the fixed site-link inverse on disposable veth pairs before connecting a radio."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

from tools import n3_guard, n3_rehearsal, transport_fixture as fixture, transport_guard as guard
from tools import transport_plan as plan
from tools.reference_config import private
from tools.reference_plan import require

SECOND = guard.SECOND
CASES = {"untouched": "unchanged", "stale": "rejected", "cancel": "cancel", "killed": "lost",
         "stalled": "lost", "signal": "lost", "full": "cancel", "scheduled": "scheduled", "expiry": "expiry"}
BOOT = Path("/proc/sys/kernel/random/boot_id")


def identity(rows):
    result = {}
    for name in guard.ADDRESSES:
        row = rows[name]
        require(row["ifname"] == name and row["linkinfo"]["info_kind"] == "veth" and row["mtu"] == 1500
                and {"UP", "LOWER_UP"} <= set(row["flags"]), "wrong rehearsal target")
        result[name] = dict(name=name, index=row["ifindex"], peer=row["link_index"], mac=row["address"])
    return result


def launch(root, name, handles, host):
    fixture.enter(handles[fixture.SITE])
    rows = {v["ifname"]: v for v in json.loads(fixture.ip("-j", "-d", "link", "show"))}
    expected = identity(rows)
    if name == "stale":
        expected["p0"]["index"] += 1000
    trial = secrets.token_hex(16)
    net = os.readlink(guard.NET)
    log = root / (name + ".jsonl")
    with log.open("xb") as out, (root / (name+".stderr")).open("xb") as err:
        child = subprocess.Popen(["setpriv", "--bounding-set=-all,+net_admin", "--no-new-privs",
                                  sys.executable, "-B", "-m", "tools.transport_guard",
                                  trial, net, host, BOOT.read_text().strip(), json.dumps(expected)],
                                 stdout=out, stderr=err, stdin=subprocess.PIPE, start_new_session=True)
    return child, log, trial, net, expected


def send(child, data):
    child.stdin.write(data)
    child.stdin.flush()


def arm(child, log, trial, net, expected, cut):
    ready = n3_rehearsal.await_state(log, "ready", child)
    require(ready["trial"] == trial and ready["net"] == net and ready["links"] == expected, "wrong target")
    send(child, f"{cut}\n".encode())
    armed = n3_rehearsal.await_state(log, "armed", child)
    require(armed["target"] == expected["p0"] and armed["trial"] == trial and armed["inverse"] == "p0 up"
            and [int(armed[k+"_ns"]) for k in ("cut", "restore", "expiry")] ==
            [cut, cut+20*SECOND, cut+22*SECOND], "bad inverse")
    for path in (log, log.parent):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    require(time.monotonic_ns() < cut-100_000_000, "arm margin")


def observe(handles, originals, up):
    result = {}
    for role in plan.ROUTERS:
        fixture.enter(handles[role])
        for name in plan.PATHS:
            link, admin, carrier = guard.query(socket.if_nametoindex(name))
            require(link == originals[role][name] and admin == (up or role == fixture.CORE or name == "p1")
                    and carrier == (up or name == "p1"), "wrong carrier, identity or administrative state")
            result[role+"-"+name] = [admin, carrier]
    return result


def original(handles):
    result = {}
    for role in plan.ROUTERS:
        fixture.enter(handles[role])
        result[role] = {name: guard.query(socket.if_nametoindex(name))[0] for name in plan.PATHS}
    for role, peer in (plan.ROUTERS, plan.ROUTERS[::-1]):
        for name in plan.PATHS:
            require(result[role][name]["peer"] == result[peer][name]["index"], "unpaired transit")
    observe(handles, result, True)
    return result


def exercise(root, name, host):
    with fixture.namespaces() as handles:
        fixture.setup(handles, ospf=True)
        before = original(handles)
        child, log, trial, net, target = launch(root, name, handles, host)
        pid = None
        try:
            if name == "stale":
                require(child.wait(timeout=3) != 0 and not log.stat().st_size and
                        "unapproved interfaces" in (root / (name+".stderr")).read_text(), "stale ID accepted")
                cause = "rejected"
            elif name == "untouched":
                n3_rehearsal.await_state(log, "ready", child)
                send(child, b"N\n")
                cause = n3_rehearsal.await_state(log, "unchanged", child)["event"]
            else:
                cut = time.monotonic_ns() + 450_000_000
                arm(child, log, trial, net, target, cut)
                pid = os.fork()
                if pid == 0:
                    # This child is the sole controller. A stopped process keeps its descriptor open.
                    try:
                        send(child, b"G")
                        while True:
                            if name in ("cancel", "full") and time.monotonic_ns() > cut+300_000_000:
                                if name == "full":
                                    try:
                                        with open("/dev/full", "wb", buffering=0) as file:
                                            file.write(b"record")
                                    except OSError as error:
                                        require(error.errno == 28, "unexpected storage error")
                                    else:
                                        os._exit(2)
                                send(child, b"C")
                                os._exit(0)
                            if name == "scheduled" and time.monotonic_ns() >= cut+19*SECOND:
                                send(child, b"R")
                                while True:
                                    time.sleep(0.1)
                                    send(child, b"H")
                            send(child, b"H")
                            time.sleep(0.075)
                    except BrokenPipeError:
                        os._exit(0)
                    except BaseException:
                        os._exit(2)
                child.stdin.close()
                time.sleep(max(0, (cut-time.monotonic_ns())/SECOND)+0.075)
                down = observe(handles, before, False)
                if name in ("killed", "stalled"):
                    os.kill(pid, signal.SIGKILL if name == "killed" else signal.SIGSTOP)
                if name == "signal":
                    child.terminate()
                restored = n3_rehearsal.await_state(log, "restored", child, 24)
                cause = restored["cause"]
                earliest = int(restored["applied"]["earliest_ns"])
                latest = int(restored["restored"]["latest_ns"])
                ref = cut + (22 if name == "expiry" else 20 if name == "scheduled" else 0)*SECOND
                require(cut <= earliest and int(restored["confirmed"]["latest_ns"]) <= cut+100_000_000
                        and ref <= int(restored["removing"]["earliest_ns"])
                        and latest <= ref+(100_000_000 if ref != cut else 1_200_000_000), "bad inverse bounds")
            require((name == "stale" or child.wait(timeout=3) == 0) and cause == CASES[name], "wrong outcome")
            result = dict(case=name, cause=cause, before=before, after=observe(handles, before, True))
            if cause not in ("rejected", "unchanged"):
                result.update(down=down, duration_ns=latest-earliest)
            return result
        finally:
            if pid:
                if not os.waitpid(pid, os.WNOHANG)[0]:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
            if not child.stdin.closed:
                child.stdin.close()
            if child.poll() is None:
                child.wait(timeout=3)


def inputs():
    paths = [Path(m.__file__) for m in (fixture, guard, n3_guard, n3_rehearsal, plan)] + [Path(__file__)]
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def verify(root):
    private(root)
    entries = {}
    for line in (root/"seal.sha256").read_text().splitlines():
        digest, name = line.split()
        require(Path(name).name == name and name not in entries and not (root/name).is_symlink()
                and hashlib.sha256((root/name).read_bytes()).hexdigest() == digest, "rehearsal seal")
        entries[name] = digest
    require({"inputs.json", "results.jsonl", *(name+".jsonl" for name in CASES)} <= entries.keys() and
            json.loads((root/"inputs.json").read_bytes()) == inputs(), "rehearsal source or files changed")
    rows = list(map(json.loads, (root/"results.jsonl").read_text().splitlines()))
    require([r["case"] for r in rows] == list(CASES) and all(r["cause"] == CASES[r["case"]] and
            len(r["after"]) == 4 and all(v == [True, True] for v in r["after"].values()) for r in rows),
            "rehearsal incomplete")
    return hashlib.sha256((root/"seal.sha256").read_bytes()).hexdigest()


def main():
    require(os.getuid() != 0, "start as the regular user")
    os.umask(0o077)
    for p in (Path(".private"), Path(".private/runs")):
        private(p)
    root = Path(tempfile.mkdtemp(prefix="link-", dir=".private/runs")).resolve()
    print("Private link rehearsal", root.name, flush=True)
    (root/"inputs.json").write_text(json.dumps(inputs(), indent=2))
    subprocess.run(["unshare", "-Urnmpf", "--propagation", "private", "--mount-proc", "--kill-child",
                    sys.executable, "-B", "-m", "tools.transport_rehearsal", "--child", root,
                    os.readlink(guard.NET)], check=True, timeout=80)
    with (root/"seal.sha256").open("x") as out:
        for path in sorted(root.iterdir()):
            if path.name != "seal.sha256":
                print(hashlib.sha256(path.read_bytes()).hexdigest(), "", path.name, file=out)
    verify(root)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        require(os.getpid() == 1 and os.getuid() == 0 and os.readlink(guard.NET) != sys.argv[3],
                "private PID and network required")
        directory = Path(sys.argv[2])
        with (directory/"results.jsonl").open("x") as output:
            for case in CASES:
                entry = exercise(directory, case, sys.argv[3])
                print(json.dumps(entry), file=output, flush=True)
                print(case, entry["cause"], "both links restored", flush=True)
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("unexpected arguments")
