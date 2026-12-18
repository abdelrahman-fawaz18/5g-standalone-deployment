"""Exercise the deployment FRR build and packet policy without Docker or the radio."""

from contextlib import ExitStack
import hashlib
import json
import os
import secrets
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from tools import transport_fixture as fixture, transport_ospf as ospf, transport_routing as routing
from tools.reference_config import private
from tools.reference_plan import require
from tools.transport_plan import ROUTERS

LIMIT = ["setpriv", "--bounding-set=-all,+net_admin,+net_raw", "--no-new-privs"]


def observers(root, handles, host, stack):
    from tools import n3_rehearsal
    children = {}
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    for role in ROUTERS:
        fixture.enter(handles[role])
        log = root / ("fib-" + role + ".jsonl")
        trial = secrets.token_hex(16)
        args = [trial, os.readlink(fixture.NET), host, boot, role, "lan0"]
        with log.open("xb") as out, log.with_suffix(".stderr").open("xb") as err:
            child = subprocess.Popen(["setpriv", "--bounding-set=-all", "--no-new-privs",
                                      sys.executable, "-B", "-u", "-m", "tools.transport_fib", *args],
                                     stdin=subprocess.PIPE, stdout=out, stderr=err)
        stack.callback(child.kill)
        ready = n3_rehearsal.await_state(log, "ready", child)
        require(ready["trial"] == trial and ready["net"] == args[1], "observer scope")
        children[role] = child
    return children


def finish(root, children):
    from tools import transport_plan as plan
    counts = {}
    for role, child in children.items():
        child.communicate(b"C", timeout=4)
        history = list(map(json.loads, (root / ("fib-" + role + ".jsonl")).read_text().splitlines()))
        require(child.returncode == 0 and history[-1]["event"] == "closed", "incomplete route observer")
        sequence = []
        for row in history[1:-1]:
            require(row["links"]["p1"] == [True, True], "backup down")
            for link in plan.PATHS:
                routes = [[link, plan.router_route(role, link)[1]]]*2
                if row["routes"] == routes and (not sequence or sequence[-1] != link):
                    sequence.append(link)
        require(sequence == ["p0", "p1", "p0"], "forwarding sequence")
        counts[role] = len(history)-2
    return counts


def child(root, parent_mount, parent_net, protect):
    require(os.getpid() == 1 and os.getuid() == 0 and
            Path("/proc/self/uid_map").read_text().split()[2:] == ["1"] and
            os.readlink("/proc/self/ns/mnt") != parent_mount and os.readlink(fixture.NET) != parent_net and
            fixture.run("findmnt", "-n", "-o", "PROPAGATION", "/") == "private", "isolated mount required")
    fixture.run("mount", "-t", "tmpfs", "-o", "size=8m,nosuid,noexec,nodev", "tmpfs", "/run")
    # One private mount namespace needs distinct socket directories for the two routers.
    Path("/run/routing").symlink_to(root / "routing")
    workers = {}

    def show(role, daemon, cmd):
        dest = "/run/" + role
        args = [*LIMIT, *["/run" + a if a.startswith("/routing") else a for a in routing.LAUNCH],
                "/run/routing/vtysh", "--config_dir", dest, "--vty_socket", dest, "-H", "/dev/null",
                "-d", daemon, "-c", cmd]
        result = subprocess.run(args, text=True, capture_output=True, check=True, timeout=4)
        require(not result.stderr, "routing CLI diagnostics")
        return json.loads(result.stdout)

    def stop(worker):
        if worker.poll() is None:
            worker.terminate()
            worker.wait(timeout=4)

    with fixture.namespaces() as handles, ExitStack() as stack:
        links = fixture.setup(handles, ospf=True)
        for role in ROUTERS:
            fixture.enter(handles[role])
            routing.verify_empty(role, json.loads(fixture.ip("-j", "-4", "route", "show")))
            dest = Path("/run") / role
            dest.mkdir()
            script = routing.script(role, "lan0").replace("/run/frr", str(dest)).replace("/routing", "/run/routing")
            with (root / (role + ".log")).open("xb") as log:
                worker = subprocess.Popen([*LIMIT, "sh", "-ec", script, "routing", os.readlink(fixture.NET)],
                                          stdout=log, stderr=subprocess.STDOUT)
            stack.callback(stop, worker)
            workers[role] = worker
            until = time.monotonic() + 8
            while not (dest / "ospfd.vty").is_socket():
                require(worker.poll() is None and time.monotonic() < until, "routing startup")
                time.sleep(0.1)
            for daemon in ("ospfd", "zebra"):
                pid = int((dest / (daemon + ".pid")).read_text())
                status = dict(row.split(":", 1) for row in Path(f"/proc/{pid}/status").read_text().splitlines())
                require(int(status["CapPrm"], 16) == int(status["CapBnd"], 16) == 0x3000
                        and int(status["NoNewPrivs"]) == 1, "daemon capabilities")
        until = time.monotonic() + 55
        with (root / "events.jsonl").open("x") as log:
            while True:
                require(time.monotonic() < until and all(p.poll() is None for p in workers.values()), "FRR timeout")
                state = {}
                for role in ROUTERS:
                    fixture.enter(handles[role])
                    state[role] = dict(neighbors=show(role, "ospfd", "show ip ospf neighbor json"),
                                       kernel=json.loads(fixture.ip("-j", "-4", "route", "show")))
                print(json.dumps(dict(time_ns=str(time.monotonic_ns()), state=state)), file=log, flush=True)
                if all(any(r["protocol"] == "ospf" for r in info["kernel"]) and
                       sum(n["converged"] == "Full" for rows in info["neighbors"]["neighbors"].values()
                           for n in rows) == 2 for info in state.values()):
                    break
                time.sleep(0.5)
        for role, data in state.items():
            fixture.enter(handles[role])
            data.update(interfaces=show(role, "ospfd", "show ip ospf interface json"),
                        rib=show(role, "zebra", "show ip route ospf json"))
            ospf.verify(role, data)
        if protect:
            from tools import transport_capture
            taps = transport_capture.start(root, handles, stack)
            readers = observers(root, handles, parent_net, stack)
        result = dict(routers=state, links=links, lookups=fixture.lookups(handles, "p0"),
                      markers=fixture.exchange(handles, "p0"))
        if protect:
            from tools import transport_protection
            result["transition"] = transport_protection.exercise(root, handles, parent_net, show)
            result["transit_markers"] = transport_capture.finish(taps)
            result["route_samples"] = finish(root, readers)
        (root / "observed.json").write_text(json.dumps(result, indent=2))


def main(rehearsal=None):
    require(os.getuid() != 0, "use an unprivileged account")
    os.umask(0o077)
    for path in (Path(".private"), Path(".private/runs")):
        private(path)
    if rehearsal:
        from tools import transport_rehearsal
        require(Path(rehearsal).name == rehearsal and rehearsal.startswith("link-"), "invalid fixture name")
        proof = transport_rehearsal.verify(Path(".private/runs") / rehearsal)
    root = Path(tempfile.mkdtemp(prefix="routing-", dir=".private/runs")).resolve()
    if rehearsal:
        (root / "rollback.json").write_text(json.dumps(dict(fixture=rehearsal, seal=proof)))
    print("Private routing record", root.name, flush=True)
    routing.prepare(root)
    files = [*Path("tools").glob("transport_*.py"), *Path("locks").glob("transport-*.sha256"),
             Path("tools/transport_build.sh"), Path("tools/n3_guard.py"), Path("tools/n3_rehearsal.py"), Path("/usr/bin/tcpdump")]
    (root / "inputs.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                 for p in files}, indent=2))
    with (root / "fixture.log").open("xb") as log:
        subprocess.run(["unshare", "-Urnmpf", "--propagation", "private", "--mount-proc", "--kill-child",
                        sys.executable, "-B", "-m", "tools.transport_lab", "--child", root,
                        os.readlink("/proc/self/ns/mnt"), os.readlink(fixture.NET), "protect" if rehearsal else "steady"],
                       stdout=log, stderr=subprocess.STDOUT, check=True, timeout=145 if rehearsal else 90)
    with (root / "seal.sha256").open("x") as out:
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.name != "seal.sha256":
                print(hashlib.sha256(p.read_bytes()).hexdigest(), "", p.relative_to(root), file=out)
    print("Limited FRR workers, OSPF selection and forwarded markers verified.")


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--child" and sys.argv[5] in {"steady", "protect"}:
        child(Path(sys.argv[2]), *sys.argv[3:5], sys.argv[5] == "protect")
    elif len(sys.argv) == 3 and sys.argv[1] == "--protect":
        main(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("unexpected argument")
