"""Bounded, unprivileged UDP workload for the two isolated access profiles."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from tools.reference_boundary import check_routes
from tools.reference_config import OWNER
from tools.reference_observe import execute, interface
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV, docker, headroom


def binaries(folder, tree, mtu=False):
    directory = Path.cwd() / ".private" / "reviews" / tree
    hashes = json.loads((directory / "binaries.json").read_text())
    names = ("sa-mtu",) if mtu else ("sa-probe", "sa-echo")
    for name in names:
        source = directory / "build" / name
        dest = folder / name
        require(source.is_file() and not source.is_symlink(), "missing release binary")
        shutil.copyfile(source, dest)
        dest.chmod(0o555)
        require(hashlib.sha256(dest.read_bytes()).hexdigest() == hashes[name], "binary changed")
    return {name: hashes[name] for name in names}


def anchor(run, kind, state):
    before = time.monotonic_ns()
    wall = time.time_ns()
    boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    event = dict(schema_version="1.0", record_type="event", run_id=run.name, source="controller",
                 clock_domain="monotonic", event_type=kind, earliest_ns=str(before), time_ns=str(time.monotonic_ns()),
                 realtime_ns=str(wall), boottime_ns=str(boot), evidence_ref="manifest.json", state=state)
    with (run / "events.jsonl").open("a") as out:
        print(json.dumps(event), file=out)


def verify_clock(boot, offsets):
    require(boot == Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "different boot")
    expected = [["boottime", "0", "0"], ["monotonic", "0", "0"]]
    for value in (Path("/proc/self/timens_offsets").read_text(), offsets):
        require(sorted(line.split() for line in value.splitlines()) == expected, "clock offset or coverage")


def launch(scope, run, image, role, local, remote, port, count):
    sender = role == "sender"
    target = "ue" if sender else "data-network"
    link = interface(scope, target, local)
    require(not sender or link == scope.tunnel, "wrong tunnel")
    identity = scope.container(target)
    name = scope.project + "-probe-" + role
    binary = scope.folder / ("sa-mtu" if scope.mtu else "sa-probe" if sender else "sa-echo")
    barrier = sender or scope.mtu
    cmd = [*DOCKER, "run", *(["-i"] if barrier else []), "--pull", "never", "--name", name,
           "--network", "container:" + identity, "--label", OWNER + "=" + scope.token,
           "--label", "sa.probe=" + role, "--user", "65532:65532", "--cap-drop", "ALL",
           "--security-opt=no-new-privileges:true", "--read-only", "--pids-limit", "24",
           "--memory", "96m", "--cpus", "0.5", "--log-driver", "none",
           "--mount", f"type=bind,src={binary},dst=/probe,readonly", "--entrypoint", "/probe",
           image, link, local, remote, str(port), run.name, str(count)]
    if scope.mtu:
        cmd.append("ue" if sender else "n6")
    log = run / (role + ".stream")
    with log.open("xb") as out, (run / (role + ".stderr")).open("xb") as err:
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE if barrier else subprocess.DEVNULL,
                                 stdout=out, stderr=err, env=ENV)
    try:
        until = time.monotonic() + 7
        while not log.read_bytes().endswith(b"\n"):
            require(child.poll() is None and time.monotonic() < until, role + " readiness")
            time.sleep(0.05)
        ready = json.loads(log.read_text())
        require(ready["run_id"] == run.name and 0 < ready["ready"] < 65536 and
                (sender or ready["ready"] == 46000), "incorrect UDP bind")
        cid = docker("container", "inspect", "--format", "{{.Id}}", name)
        actual, obj = scope.verify("container", cid)
        host = obj["HostConfig"]
        require(actual == "probe-" + role and host["NetworkMode"] == "container:" + identity
                and host["CapDrop"] == ["ALL"] and not host["CapAdd"] and not host["Privileged"]
                and not host["PortBindings"] and host["ReadonlyRootfs"] and obj["Config"]["User"] == "65532:65532"
                and obj["Config"]["Image"] == image and len(obj["Mounts"]) == 1
                and not obj["Mounts"][0]["RW"] and obj["Mounts"][0]["Source"] == str(binary),
                "unexpected probe grants")
        scope.save()
        net = docker("exec", cid, "readlink", "/proc/1/ns/net")
        require(net == execute(scope, target, "readlink", "/proc/self/ns/net") != os.readlink("/proc/self/ns/net"),
                "wrong probe network namespace")
        clock = docker("exec", cid, "readlink", "/proc/1/ns/time")
        offsets = docker("exec", cid, "cat", "/proc/1/timens_offsets")
        boot = docker("exec", cid, "cat", "/proc/sys/kernel/random/boot_id")
        verify_clock(boot, offsets)
        return child, dict(port=ready["ready"], id=cid, net=net, clock=clock, link=link, target=identity,
                           pid=obj["State"]["Pid"], offsets=offsets, boot=boot,
                           controller_clock=os.readlink("/proc/self/ns/time"))
    except BaseException:
        if child.stdin:
            child.stdin.close()
        raise


def thermal():
    package, = [p for p in Path("/sys/class/hwmon").glob("hwmon*/temp1_label")
                if p.read_text().strip() == "Package id 0"]
    sensor = package.parent
    counters = Path("/sys/devices/system/cpu/cpu0/thermal_throttle")
    return dict(package_mC=int((sensor/"temp1_input").read_text()),
                critical_mC=int((sensor/"temp1_crit").read_text()),
                alarm=int((sensor/"temp1_crit_alarm").read_text()),
                count=int((counters/"package_throttle_count").read_text()),
                total_ms=int((counters/"package_throttle_total_time_ms").read_text()))


def sample(run, pids, *, load=False):
    def values(filename):
        return Path("/proc", filename).read_text().splitlines()

    workers = {}
    for name, pid in pids.items():
        try:
            fields = values(f"{pid}/stat")[0].rsplit(") ", 1)[1].split()
            workers[name] = dict(cpu_ticks=int(fields[11]) + int(fields[12]), start_ticks=fields[19],
                                 rss_bytes=int(fields[21]) * os.sysconf("SC_PAGE_SIZE"))
        except FileNotFoundError:
            require(name.startswith(("probe-", "load-")), "worker disappeared")
    usage = {p.name: p.stat().st_size for p in run.iterdir() if p.is_file()}
    require(sum(usage.values()) < 800 * 1024**2 and headroom(run), "evidence budget")
    from tools.load_profile import limits
    require(all(n < limits(k[:-5], load)[1] * 1024**2 for k, n in usage.items() if k.endswith(".pcap")),
            "capture budget")
    available = next(int(x.split()[1]) * 1024 for x in values("meminfo") if x.startswith("MemAvailable:"))
    temperatures = {}
    for path in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
        try:
            temperatures[path.parent.name] = int(path.read_text())
        except (OSError, ValueError):
            continue
    return dict(time_ns=str(time.monotonic_ns()), available_bytes=available, cpu=values("stat")[0],
                swap=[v for v in values("vmstat") if v.startswith("pswp")], temperatures_mC=temperatures,
                disk_free_bytes=shutil.disk_usage(run).free, files=usage, workers=workers)


def confirm(scope, run, address, endpoint):
    routes = json.loads(execute(scope, "ue", "ip", "-j", "-4", "route", "show", "table", "all"))
    check_routes(routes, endpoint, scope.tunnel)
    reverse = execute(scope, "data-network", "ip", "route", "get", address)
    forward = execute(scope, "ue", "ip", "route", "get", endpoint, "from", address)
    require("via 10.62.0.2 " in reverse and f"dev {scope.tunnel}" in forward, "route changed")
    processes = json.loads((run / "boundary.json").read_text())["processes"]
    for role in ("gnb", "ue", "amf", "smf", "upf", "data-network"):
        original = processes[role]
        state = scope.verify("container", original["identity"])[1]["State"]
        require(state["Running"] and state["Pid"] == original["pid"] and state["StartedAt"] == original["start"],
                "session process changed")
    (run / "routes-after.json").write_text(json.dumps([routes, reverse, forward]))


def workload(scope, run, image, address, endpoint, writers):
    intent = json.loads((run / "intent.json").read_text())
    count = intent["count"]
    require(count == 33 if scope.mtu else count in (10, 900), "unsupported traffic profile")
    workers = {k: v["pid"] for k, v in json.loads((run / "boundary.json").read_text())["processes"].items()
               if v["pid"]}
    if scope.radio:
        for role in ("radio-gnb", "radio-ue"):
            workers[role] = scope.verify("container", scope.container(role))[1]["State"]["Pid"]
    if scope.profile == "routed":
        from tools.transport_plan import ROUTERS
        workers.update({role: scope.transport_ids[role]["pid"] for role in ROUTERS})
        if scope.ospf:
            from tools.reference_resources import ROUTING
            for role in ROUTING:
                workers[role] = scope.verify("container", scope.container(role))[1]["State"]["Pid"]
            for role in ROUTERS:
                workers["monitor-" + role] = scope.streams["monitor-" + role].pid
    workers["controller"] = os.getpid()
    for role in writers:
        workers["tap-" + role] = scope.verify("container", scope.container("tap-" + role))[1]["State"]["Pid"]
    children = {}
    guardian = None
    stream = None
    if scope.load_rate is not None:
        from tools import load_runtime
        if scope.load_rate:
            stream = load_runtime.Stream(scope, run, image, address)
    try:
        if scope.protection:
            from tools import transport_control
            guardian = transport_control.start(scope, run, workers)
        elif "assurance" in intent:
            from tools import n3_control
            guardian = n3_control.start(scope, run)
        children["sender"], tx = launch(scope, run, image, "sender", address, endpoint, 46000, count)
        children["echo"], rx = launch(scope, run, image, "echo", endpoint, address, tx["port"], count)
        require(tx["net"] != rx["net"], "shared service namespace")
        workers.update({"probe-sender": tx["pid"], "probe-echo": rx["pid"]})
        manifest = dict(schema_version="1.0", record_type="manifest", run_id=run.name, count=count,
                        candidate_id=intent["candidate_tree"], deployment_id=scope.project, profile=scope.profile,
                        access_stack="OAI" if scope.radio else "UERANSIM",
                        backend="RFsim" if scope.radio else "simulated", trial_kind=intent["trial_kind"],
                        case_id="QA-03" if count == 900 else "rehearsal", scenario="nominal", ue=address,
                        endpoint=endpoint, source_port=tx["port"], sender=tx, responder=rx,
                        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                        hz=os.sysconf("SC_CLK_TCK"), interval_ns="100000000", deadline_ns="2000000000",
                        drain_ns="5000000000", monitor_period_ns="1000000000", binaries=intent["binaries"],
                        intent_sha256=hashlib.sha256((run / "intent.json").read_bytes()).hexdigest())
        if scope.profile == "routed":
            manifest.update(case_id=intent["scenario"], scenario=intent["scenario"], static_path=intent["static_path"])
            if scope.ospf:
                manifest.update(expected_path=scope.path)
        if scope.load_rate is not None:
            manifest["load_rate"] = scope.load_rate
        if "uplink" in intent:
            manifest["uplink"] = intent["uplink"]
        if scope.mtu:
            manifest.update(trial_kind="size-sweep", deadline_ns=None, size_profile=intent["size_profile"])
        if scope.protection:
            manifest.update(trial_kind=intent["trial_kind"])
        elif guardian:
            manifest.update(case_id=intent["categories"][-1], scenario=intent["scenario"],
                            trial_kind=intent["trial_kind"])
        (run / "manifest.json").write_text(json.dumps(manifest, indent=2))
        listeners = execute(scope, "data-network", "cat", "/proc/net/udp", "/proc/net/udp6")
        (run / "listeners.txt").write_text(listeners)
        bound = [x.split()[1] for x in listeners.splitlines() if len(x.split()) > 1 and
                 x.split()[1].endswith(":B3B0")]
        require(bound == ["0A003E0A:B3B0"], "unexpected responder bind")
        swap_history = []
        with (run / "samples.jsonl").open("x") as out:
            def record():
                if stream:
                    for name in ("load-client", "load-server"):
                        workers.pop(name, None)
                    workers.update(stream.monitor(time.monotonic() - start))
                data = sample(run, workers, load=scope.load_rate is not None)
                if guardian or scope.profile == "routed":
                    data["thermal"] = thermal()
                if scope.profile == "routed":
                    data["radio_limits"] = {}
                    for role in ("radio-gnb", "radio-ue"):
                        membership = Path("/proc", str(workers[role]), "cgroup").read_text().strip()
                        require(membership.startswith("0::/") and scope.anchors[role]["id"] in membership,
                                "radio cgroup identity")
                        group = Path("/sys/fs/cgroup") / membership[4:]
                        data["radio_limits"][role] = {k: (group / k).read_text().strip() for k in
                                                      ("cpu.max", "cpu.stat", "memory.max", "memory.events")}
                        if scope.radio_cpus:
                            mask = (group / "cpuset.cpus.effective").read_text().strip()
                            require(mask == scope.radio_cpus[role[6:]], "unexpected radio CPU set")
                            data["radio_limits"][role]["cpus"] = mask
                try:
                    if scope.radio_cpus:
                        require(data["thermal"]["package_mC"] < data["thermal"]["critical_mC"],
                                "package thermal stop")
                    if scope.load_rate is not None:
                        load_runtime.monitor(run, workers, data)
                        load_runtime.swap_check(swap_history, data["swap"])
                finally:
                    print(json.dumps(data), file=out, flush=True)
                if guardian or scope.profile == "routed":
                    require(not data["thermal"]["alarm"], "CPU critical alarm")

            start = time.monotonic()
            record()
            anchor(run, "ready", f"two probe namespaces and {len(writers)} taps")
            for role in (("sender", "echo") if scope.mtu else ("sender",)):
                children[role].stdin.write(b"G")
                children[role].stdin.flush()
            start = time.monotonic()
            print("Size sweep started in both directions." if scope.mtu else
                  f"Probe started: {count} slots at 10 Hz.", flush=True)
            tick = 0
            while any(child.poll() is None for child in children.values()):
                require(all(child.poll() in (None, 0) for child in children.values()), "probe process error")
                require(all(w.poll() is None for w in writers.values()), "capture ended during probe")
                require(time.monotonic() < start + count / 10 + 15, "probe timeout")
                tick += 1
                time.sleep(max(0, start + tick - time.monotonic()))
                if stream and tick == 1:
                    # The first probe is scheduled 100 ms after the barrier. Cover the full final bin.
                    time.sleep(max(0, start + 1.1 - time.monotonic()))
                    stream.start("client")
                record()
                if guardian and tick == 26:
                    def alive():
                        return all(p.poll() is None for p in (*children.values(), *writers.values(),
                                   scope.streams["radio-gnb"], scope.streams["radio-ue"]))

                    def wait(seconds):
                        nonlocal tick
                        time.sleep(seconds)
                        if time.monotonic() >= start + tick + 1:
                            tick += 1
                            record()

                    require(alive(), "observer exited before authorization")
                    supervisor = transport_control if scope.protection else n3_control
                    supervisor.supervise(scope, run, manifest, guardian, wait, alive)
                if scope.protection:
                    transport_control.check_workers(scope)
        if stream:
            stream.close()
        if scope.protection:
            transport_control.close(scope)
        anchor(run, "closed", "processes exited")
        for role, child in children.items():
            require(child.wait(timeout=2) == 0, "probe exit")
            stream = (run / (role + ".stream")).read_bytes().split(b"\n", 1)[1]
            (run / ("probe.jsonl" if role == "sender" else "echo.jsonl")).write_bytes(stream)
        confirm(scope, run, address, endpoint)
    finally:
        if guardian and not guardian.stdin.closed:
            try:
                guardian.stdin.write(b"C")
                guardian.stdin.close()
            except BrokenPipeError:
                pass
        for child in children.values():
            if child.stdin:
                child.stdin.close()
