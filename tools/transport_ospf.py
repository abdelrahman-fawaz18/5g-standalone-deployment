"""Exercise FRR on owned Linux links, outside Docker. This fixture has no 5G subscriber."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from tools import transport_fixture as fixture, transport_plan as plan
from tools.reference_config import private
from tools.reference_plan import require

LOCK = Path("locks/transport-packages.sha256")
PACKAGES = Path(".private/build/transport")
IDS = dict(zip(plan.ROUTERS, (plan.SITE, plan.CORE), strict=True))


def configuration(role, lan="lan0"):
    require(role in IDS and re.fullmatch(r"lan0|eth[0-9]+", lan), "unknown router or LAN")
    lines = ["router ospf", f" ospf router-id {IDS[role]}", " timers throttle spf 100 500 5000",
             "!", f"interface {lan}", " ip ospf area 0", " ip ospf passive"]
    for name, (_, _, cost) in plan.PATHS.items():
        lines += ["!", f"interface {name}", " ip ospf area 0", " ip ospf network point-to-point",
                  f" ip ospf cost {cost}"]
    return "\n".join(lines) + "\n"


def extract(destination):
    """Verify both local packages before extraction. No package scripts or host installation."""
    files = {}
    for line in LOCK.read_text().splitlines():
        digest, name = line.split()
        require(re.fullmatch(r"(frr|libyang2t64)_[a-zA-Z0-9.+-]+_amd64.deb", name),
                "bad package name")
        local = PACKAGES / name
        require(not local.is_symlink() and hashlib.sha256(local.read_bytes()).hexdigest() == digest,
                "routing package changed")
        files[name.split("_")[0]] = local
    require(len(LOCK.read_text().splitlines()) == 2 and set(files) == {"frr", "libyang2t64"},
            "expected the pinned router packages")
    for path in files.values():
        fixture.run("/usr/bin/dpkg-deb", "--extract", str(path), str(destination))


def verify(role, data, lan="lan0"):
    """Check what the routing daemon learned and what Linux actually installed."""
    index = plan.ROUTERS.index(role)
    other = plan.ROUTERS[1-index]
    peers = data["neighbors"]["neighbors"]
    require(set(peers) == {IDS[other]}, "unexpected OSPF neighbor")
    adjacent = peers[IDS[other]]
    interfaces = data["interfaces"]["interfaces"]
    require(interfaces[lan]["timerPassiveIface"] and not interfaces[lan]["nbrCount"],
            "LAN is not passive")
    require(len(adjacent) == 2 and all(n["converged"] == "Full" for n in adjacent), "incomplete adjacency")
    for name, spec in plan.PATHS.items():
        item = interfaces[name]
        require(item["networkType"] == "POINTOPOINT" and item["cost"] == spec[2]
                and item["timerMsecs"] == 10000 and item["timerDeadSecs"] == 40
                and item["area"] == "0.0.0.0" and item["mtuBytes"] == 1500 and item["nbrAdjacentCount"] == 1
                and any(n["ifaceName"] == name + ":" + spec[index] and n["address"] == spec[1-index]
                        for n in adjacent), "transit mismatch")
    remote, gateway, _ = plan.router_route(role, "p0")
    selected = [r for r in data["rib"][remote] if r.get("selected") and r.get("installed")]
    require(len(selected) == 1 and selected[0]["protocol"] == "ospf", "missing OSPF route")
    hops = selected[0]["nexthops"]
    require(len(hops) == 1 and hops[0]["interfaceName"] == "p0" and hops[0]["ip"] == gateway
            and hops[0]["fib"] and hops[0]["active"], "wrong FRR next hop")
    local = plan.SITE_LAN if role == plan.ROUTERS[0] else plan.CORE_LAN
    require(all(r["dst"] == remote or
                (r["dst"] in {local, *plan.PREFIXES[-2:]} and r.get("protocol") == "kernel"
                 and "gateway" not in r) for r in data["kernel"]), "unexpected kernel route")
    routes = [r for r in data["kernel"] if r["dst"] == remote]
    plan.verify_lookup(routes, remote, gateway, "p0")
    require(routes[0]["protocol"] in ("ospf", "188", 188) and set(data["rib"]) <=
            {plan.SITE_LAN, plan.CORE_LAN, *plan.PREFIXES[-2:]}, "route source or scope mismatch")


def routers(root, runtime, handles):
    lib = runtime / "usr/lib/x86_64-linux-gnu"
    env = dict(PATH="/usr/bin:/usr/sbin:/bin", HOME="/run", LD_LIBRARY_PATH=f"{lib}:{lib}/frr")
    sockets = Path("/run/frr")
    sockets.mkdir()
    workers = []

    def show(role, daemon, command):
        dest = sockets / role
        output = subprocess.run([runtime / "usr/bin/vtysh", "--config_dir", dest, "--vty_socket", dest,
                                 "-H", "/dev/null", "-d", daemon, "-c", command],
                                env=env, text=True, capture_output=True, timeout=3, check=True)
        if output.stderr:
            print(output.stderr[:256], file=sys.stderr)
            raise RuntimeError("routing CLI diagnostics")
        return json.loads(output.stdout)

    def stop(worker):
        if worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=3)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()

    with ExitStack() as stack:
        for role in plan.ROUTERS:
            fixture.enter(handles[role])
            remote = plan.router_route(role, "p0")[0]
            require(not fixture.ip("route", "show", "exact", remote), "stale router route")
            dest = sockets / role
            dest.mkdir()
            (dest / "vtysh.conf").write_text("service integrated-vtysh-config\n")
            for daemon, config in (("zebra", "hostname " + role + "\n"), ("ospfd", configuration(role))):
                conf = root / f"{role}-{daemon}.conf"
                conf.write_text(config)
                with conf.with_suffix(".log").open("xb") as log:
                    worker = subprocess.Popen([runtime / "usr/lib/frr" / daemon, "-P", "0", "-u", "root",
                                               "-g", "root", "--vty_socket", dest, "-i", dest / (daemon + ".pid"),
                                               "-f", conf, "-z", dest / "zserv.api", "--log", "stdout"],
                                              env=env, stdout=log, stderr=subprocess.STDOUT)
                stack.callback(stop, worker)
                workers.append(worker)
                until = time.monotonic() + 6
                while not (dest / (daemon + ".vty")).exists():
                    require(worker.poll() is None and time.monotonic() < until, "FRR startup")
                    time.sleep(0.1)
        until = time.monotonic() + 55
        with (root / "events.jsonl").open("x") as log:
            while True:
                require(time.monotonic() < until and all(p.poll() is None for p in workers), "OSPF timeout")
                states = {}
                for role in plan.ROUTERS:
                    fixture.enter(handles[role])
                    states[role] = dict(neighbors=show(role, "ospfd", "show ip ospf neighbor json"),
                                        kernel=json.loads(fixture.ip("-j", "-4", "route", "show")))
                print(json.dumps(dict(time_ns=str(time.monotonic_ns()), state=states)), file=log, flush=True)
                if all(any(r["dst"] == plan.router_route(role, "p0")[0] and r.get("protocol") == "ospf"
                           for r in states[role]["kernel"]) and
                       sum(n["converged"] == "Full" for rows in states[role]["neighbors"]["neighbors"].values()
                           for n in rows) == 2 for role in plan.ROUTERS):
                    break
                time.sleep(0.5)
        for role, data in states.items():
            fixture.enter(handles[role])
            data.update(interfaces=show(role, "ospfd", "show ip ospf interface json"),
                        rib=show(role, "zebra", "show ip route ospf json"))
            verify(role, data)
        return dict(routers=states, lookups=fixture.lookups(handles, "p0"), markers=fixture.exchange(handles, "p0"))


def child(root, runtime, parent_mount, parent_net):
    require(os.getpid() == 1 and os.getuid() == 0 and
            Path("/proc/self/uid_map").read_text().split()[2:] == ["1"] and
            os.readlink("/proc/self/ns/mnt") != parent_mount and os.readlink(fixture.NET) != parent_net and
            fixture.run("/usr/bin/findmnt", "-n", "-o", "PROPAGATION", "/") == "private", "isolation required")
    # Only this process tree sees these mounts. Use the package's own vtysh defaults.
    fixture.run("/usr/bin/mount", "-t", "tmpfs", "-o", "size=8m,nosuid,noexec,nodev", "tmpfs", "/run")
    fixture.run("/usr/bin/mount", "--bind", str(root / "group"), "/etc/group")
    # Preserve Ubuntu's fallback account checks alongside the unmodified vendor file.
    pam = runtime / "etc/pam.d"
    for name in ("other", "common-auth", "common-account", "common-password", "common-session"):
        require(not (pam / name).exists(), "unexpected package PAM entry")
        shutil.copyfile(Path("/etc/pam.d") / name, pam / name)
    fixture.run("/usr/bin/mount", "--bind", str(pam), "/etc/pam.d")
    with fixture.namespaces() as handles:
        links = fixture.setup(handles)
        result = routers(root, runtime, handles)
        result["links"] = links
        with (root / "observed.json").open("x") as out:
            json.dump(result, out, indent=2)


def main():
    require(os.getuid() != 0, "start as the regular workstation account")
    os.umask(0o077)
    for path in (Path(".private"), Path(".private/runs"), Path(".private/build"), PACKAGES):
        private(path)
    root = Path(tempfile.mkdtemp(prefix="ospf-", dir=".private/runs")).resolve()
    print("Private routing record", root.name, flush=True)
    (root / "group").write_text("root:x:0:root\nfrrvty:x:0:root\n")
    sources = [Path(__file__), Path(fixture.__file__), Path(plan.__file__), LOCK]
    (root / "inputs.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                 for p in sources}, indent=2))
    with tempfile.TemporaryDirectory(dir=".private/build") as folder:
        runtime = Path(folder).resolve()
        extract(runtime)
        with (root / "fixture.log").open("xb") as log:
            subprocess.run(["/usr/bin/unshare", "-Urnmpf", "--propagation", "private", "--mount-proc",
                            "--kill-child", sys.executable, "-B", "-m", "tools.transport_ospf", "--child",
                            root, runtime, os.readlink("/proc/self/ns/mnt"), os.readlink(fixture.NET)],
                           stdout=log, stderr=subprocess.STDOUT, timeout=90, check=True)
    with (root / "seal.sha256").open("x") as out:
        for p in sorted(root.iterdir()):
            if p.name != "seal.sha256":
                print(hashlib.sha256(p.read_bytes()).hexdigest(), "", p.name, file=out)
    print("Dual OSPF adjacency, primary kernel routes and synthetic markers verified.")


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--child":
        child(Path(sys.argv[2]), Path(sys.argv[3]), *sys.argv[4:])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("unexpected argument")
