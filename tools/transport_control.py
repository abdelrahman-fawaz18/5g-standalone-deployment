"""Bound each site-link transition. Management, independent rollback and observations stay outside p0."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from tools import n3_control, n3_rehearsal, probe_trace, rfsim, transport_mtu
from tools import transport_plan as plan, transport_protection, transport_rehearsal, transport_routing
from tools.reference_config import OWNER, private
from tools.reference_observe import execute
from tools.reference_plan import DOCKER, inspect_image, require
from tools.reference_resources import ENV, PROTECTION, docker, headroom

IMAGE = n3_control.IMAGE
SECOND = 1_000_000_000
SITE, CORE = plan.ROUTERS
SOURCES = ("n3_guard", "transport_guard", "transport_fib")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_fixture(root, name):
    require(name and re.fullmatch("routing-[a-z0-9_]{8}", name), "missing protected rehearsal")
    folder = root/name
    private(folder)
    files = set()
    seal = folder/"seal.sha256"
    for line in seal.read_text().splitlines():
        value, entry = line.split()
        path = folder/entry
        require(path.resolve().is_relative_to(folder.resolve()) and not path.is_symlink() and
                entry not in files and digest(path) == value, "fixture evidence drift")
        files.add(entry)
    require({"rollback.json", "observed.json", "inputs.json", "transition.jsonl",
             "transition-samples.jsonl", *(r+"-"+p+".pcap" for r in plan.ROUTERS for p in plan.PATHS)}
            <= files, "fixture evidence missing")
    proof = json.loads((folder/"rollback.json").read_bytes())
    require(re.fullmatch("link-[a-z0-9_]{8}", proof["fixture"]) and
            transport_rehearsal.verify(root/proof["fixture"]) == proof["seal"], "missing rollback proof")
    inputs = json.loads((folder/"inputs.json").read_bytes())
    for name in ("lab", "capture", "fib", "guard", "rehearsal", "protection", "fixture", "plan", "routing", "ospf"):
        source = Path("tools")/("transport_"+name+".py")
        require(inputs[source.name] == digest(source), "fixture source changed")
    require(inputs["tcpdump"] == digest(Path("/usr/bin/tcpdump")) and
            inputs["transport-runtime.sha256"] == digest(transport_routing.LOCK), "runtime drift")
    result = json.loads((folder/"observed.json").read_bytes())
    require(all(result["route_samples"][role] > 100 for role in plan.ROUTERS), "missing route probes")
    transition = result["transition"]
    require(transition["edges"]["cause"] == "scheduled" and
            all(v == [True, True] for v in transition["carrier_up"].values()) and
            transition["carrier_down"] == {"site-router-p0": [False, False], "core-router-p0": [True, False],
                                           "site-router-p1": [True, True], "core-router-p1": [True, True]},
            "unproven inverse")
    for path in plan.PATHS:
        evidence = transition[path]
        require(len(result["transit_markers"][path]) == (4 if path == "p0" else 2)
                and len(evidence["markers"][path]) == 4 and len(evidence["lookups"]) == 4
                and all(transport_protection.selected(r, evidence["state"][r], path) for r in plan.ROUTERS),
                "unverified transition")
    return digest(seal)


def prerequisite(root, fixture, sweep, tree, control, mode, rehearsal=None):
    require(mode in {"control", "pilot", "trial"} and bool(rehearsal) == (mode == "trial"),
            "invalid link prerequisites")
    proof = check_fixture(root, fixture)
    require(IMAGE in inspect_image(IMAGE)["RepoDigests"], "missing guardian runtime")
    require(sweep and re.fullmatch("[a-f0-9]{32}", sweep) and not (root/sweep).is_symlink(), "invalid size proof")
    matrix, index = transport_mtu.analyze(root/sweep)
    require(index == list(map(json.loads, (root/sweep/"size-index.jsonl").read_text().splitlines())) and
            all(m[1456] == {"delivered": 3} and m[1457] == {"delivered with outer fragments": 3}
                for m in matrix.values()), "missing reviewed size baseline")
    if mode == "control":
        require(not control, "control cannot reference itself")
    else:
        from tools import transport_incident
        require(control and re.fullmatch("[a-f0-9]{32}", control) and not (root/control).is_symlink(),
                "missing protected control")
        prior = root/control
        intent = json.loads((prior/"intent.json").read_text())
        require(intent["candidate_tree"] == tree and intent["scenario"] == "link-control" and
                intent["size_run"] == sweep and intent["fixture_seal"] == proof, "incompatible control")
        report, slots = transport_incident.analyze(prior)
        require(report["passed"] and slots == list(map(json.loads, (prior/"link-index.jsonl").read_text().splitlines())),
                "missing independent control review")
    if mode == "trial":
        from tools.transport_series import reviewed_pilot
        reviewed_pilot(root, rehearsal, sweep, proof, intent["binaries"])
    return proof


def prepare_observers(deployment, intent):
    """Expose only the three immutable modules inside a read-only bind. Keep its parent private."""
    folder = (deployment/"observer"/"tools").absolute()
    folder.mkdir(parents=True)
    for module in SOURCES:
        path = Path("tools")/(module+".py")
        dest = folder/path.name
        shutil.copyfile(path, dest)
        require(digest(dest) == intent["inputs"][str(path)], "observer source drift")
        dest.chmod(0o444)
    # The helper has a different UID and no DAC_OVERRIDE. Both package levels need traversal.
    folder.chmod(0o555)
    folder.parent.chmod(0o555)
    return folder


def start(scope, run, workers):
    intent = json.loads((run/"intent.json").read_text())
    snapshot = json.loads((run/"transport-ready.json").read_text())
    folder = prepare_observers(scope.folder, intent)
    for name in PROTECTION:
        guard = name == "link-guard"
        role = SITE if guard else name.removeprefix("fib-")
        anchor = rfsim.identity(scope, role)
        require(anchor == scope.transport_ids[role] == snapshot[role]["identity"], "router changed")
        network = "container:" + anchor["id"]
        module = "tools.transport_guard" if guard else "tools.transport_fib"
        command = ("import runpy,sys;sys.path.insert(0,'/observer');"
                   f"runpy.run_module('{module}',run_name='__main__')")
        boot = transport_rehearsal.BOOT.read_text().strip()
        target = transport_rehearsal.identity(snapshot[SITE]["links"])
        args = ["-I", "-B", "-u", "-c", command, run.name, anchor["net"], os.readlink("/proc/self/ns/net"),
                boot, *([json.dumps(target)] if guard else [role, scope.lans[role]])]
        cid = docker("create", "-i", "--pull", "never", "--name", scope.project+"-"+name,
                     "--network", network, "--label", OWNER+"="+scope.token, "--label", "sa.transport="+name,
                     "--user", "0:0", "--cap-drop", "ALL", *(["--cap-add", "NET_ADMIN"] if guard else []),
                     "--security-opt=no-new-privileges:true", "--read-only", "--log-driver", "none",
                     "--pids-limit", "12", "--memory", "96m", "--ulimit", "core=0:0",
                     "--mount", f"type=bind,src={folder.parent},dst=/observer,readonly",
                     "--entrypoint", "/usr/local/bin/python3", IMAGE, *args)
        actual, obj = scope.verify("container", cid)
        scope.save()
        h, c = obj["HostConfig"], obj["Config"]
        require(actual == name and h["NetworkMode"] == network and not h["PidMode"] and not h["Privileged"]
                and h["ReadonlyRootfs"] and not h["PortBindings"] and not h["Devices"] and h["CapDrop"] == ["ALL"]
                and [v.removeprefix("CAP_") for v in h["CapAdd"] or []] == (["NET_ADMIN"] if guard else [])
                and h["SecurityOpt"] == ["no-new-privileges:true"] and c["User"] == "0:0" and c["Image"] == IMAGE
                and c["Cmd"] == args and c["Entrypoint"] == ["/usr/local/bin/python3"]
                and [(m["Destination"], m["Source"], m["RW"]) for m in obj["Mounts"]] ==
                [("/observer", str(folder.parent), False)], "unsafe observer grants")
        log = run/(name+".jsonl")
        with log.open("xb") as out, (run/(name+".stderr")).open("xb") as err:
            child = subprocess.Popen([*DOCKER, "start", "-ai", cid], stdin=subprocess.PIPE, stdout=out, stderr=err,
                                     start_new_session=True, env=ENV)
        scope.streams[name] = child
        ready = n3_rehearsal.await_state(log, "ready", child, 7)
        require(ready["net"] == anchor["net"] and ready["trial"] == run.name and
                (ready["links"] == target if guard else ready["role"] == role), "misplaced observer")
        status = docker("exec", cid, "/usr/local/bin/python3", "-I", "-B", "-c",
                        "print(open('/proc/1/status').read())")
        fields = dict(row.split(":", 1) for row in status.splitlines() if ":" in row)
        require(int(fields["CapEff"], 16) == int(fields["CapBnd"], 16) == (4096 if guard else 0)
                and int(fields["NoNewPrivs"]) == 1, "observer privilege")
        (run/(name+".scope")).write_text(json.dumps(dict(anchor=anchor, id=cid, boot=boot, status=status)))
        if not guard:
            workers[name] = scope.verify("container", cid)[1]["State"]["Pid"]
    return scope.streams["link-guard"]


def check_workers(scope):
    names = [*PROTECTION[1:], *("monitor-"+r for r in plan.ROUTERS), *("frr-"+r for r in plan.ROUTERS)]
    require(all(scope.streams[name].poll() is None for name in names), "lost route instrumentation")


def close(scope):
    for name in PROTECTION[1:]:
        worker = scope.streams[name]
        worker.communicate(b"C", timeout=4)
        require(worker.returncode == 0, "FIB observer lost")


def survey(scope, run, path, label):
    start = time.monotonic_ns()
    rows = {}
    for role in plan.ROUTERS:
        net = rfsim.identity(scope, role)
        require(net == scope.transport_ids[role], "router replaced")
        rows[role] = dict(timers=transport_routing.show(scope, role, "ospfd", "show ip ospf json"),
                          neighbors=transport_routing.show(scope, role, "ospfd", "show ip ospf neighbor json"),
                          rib=transport_routing.show(scope, role, "zebra", "show ip route ospf json"),
                          kernel=transport_routing.kernel(scope, role))
        require(transport_protection.selected(role, rows[role], path), "unexpected FRR route")
    assoc = execute(scope, "gnb", "cat", "/proc/net/sctp/assocs").splitlines()[1:]
    require(len(assoc) == 1, "association count")
    fields = assoc[0].replace("::ffff:", "").replace("*", "").split()
    require(fields[4] == "3" and fields[12] == "38412" and plan.GNB in fields[13:fields.index("<->")]
            and fields[fields.index("<->")+1] == plan.AMF, "N2 association lost")
    result = dict(earliest_ns=start, latest_ns=time.monotonic_ns(), routers=rows, path=path,
                  association=[fields[k] for k in (6, 10, 11, 12)])
    (run/("survey-"+label+".json")).write_text(json.dumps(result))
    return result["association"]


def healthy(run, manifest):
    snapshot = json.loads((run/"transport-ready.json").read_bytes())
    samples = []
    for role in probe_trace.TAPS:
        samples.append(n3_control.markers(run/(role+".pcap"), role, run.name, manifest["ue"],
                                          manifest["source_port"], gnb=plan.GNB))
    for role in plan.ROUTERS:
        for link in plan.PATHS:
            name = role+"-"+link
            markers = n3_control.markers(run/(name+".pcap"), name, run.name, manifest["ue"],
                                         manifest["source_port"], gnb=plan.GNB,
                                         transit_index=snapshot[role]["links"][link]["ifindex"])
            if link == "p0":
                samples.append(markers)
            else:
                require(not markers, "unexpected backup service before change")
    joined = set.intersection(*samples)
    now = time.monotonic_ns()
    require(len({s for s, _ in joined if 51 <= s <= 250}) >= 198 and
            len({s for s, w in joined if 0 <= now-w <= 3*SECOND}) >= 10, "unhealthy primary")
    return len(joined)


def supervise(scope, run, manifest, child, wait, alive):
    match = re.fullmatch(r"plan_ns=(\d+)\n", (run/"sender.stderr").read_text())
    require(match and scope.protection in {"control", "pilot", "trial"}, "missing link schedule")
    start_ns = int(match[1])
    cut = start_ns + 30*SECOND
    interrupt = scope.protection in {"pilot", "trial"}
    log = run/"link-guard.jsonl"
    ready = json.loads(log.read_text().splitlines()[0])
    baseline = json.loads((run/"transport-ready.json").read_bytes())
    expected = transport_rehearsal.identity(baseline[SITE]["links"])
    require(ready["links"] == expected and rfsim.identity(scope, "gnb") == scope.anchors["gnb"] and
            rfsim.identity(scope, "ue") == scope.anchors["ue"], "target changed")
    confirmed = healthy(run, manifest)

    def safe():
        check_workers(scope)
        require(alive() and headroom(run), "lost worker or evidence capacity")

    with ThreadPoolExecutor(max_workers=1) as pool:
        initial = pool.submit(survey, scope, run, "p0", "before")
        while not initial.done():
            safe()
            require(time.monotonic_ns() < cut-600_000_000, "late pre-cut checks")
            wait(0.05)
        association = initial.result()
        safe()
        require(cut-5*SECOND < time.monotonic_ns() < cut-500_000_000, "invalid readiness time")
        if interrupt:
            transport_rehearsal.arm(child, log, run.name, baseline[SITE]["identity"]["net"], expected, cut)
            armed = json.loads(log.read_text().splitlines()[-1])
        else:
            armed = None
        with (run/"authorization.json").open("x") as out:
            json.dump(dict(armed=armed, baseline_count=confirmed, start_ns=start_ns, trial=run.name), out)
            out.flush()
            os.fsync(out.fileno())
        fd = os.open(run, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        safe()
        require(time.monotonic_ns() < cut-400_000_000, "insufficient authorization margin")
        n3_control.send(child, b"G" if interrupt else b"N\n")
        if not interrupt:
            n3_rehearsal.await_state(log, "unchanged", child)
        during = None
        requested = False
        try:
            while time.monotonic_ns() < cut+20*SECOND:
                safe()
                now = time.monotonic_ns()
                if interrupt:
                    require(child.poll() is None, "premature inverse")
                    if not requested and now >= cut+19*SECOND:
                        n3_control.send(child, b"R")
                        requested = True
                    else:
                        n3_control.send(child, b"H")
                if during is None and now >= cut+9*SECOND:
                    during = pool.submit(survey, scope, run, "p1" if interrupt else "p0", "during")
                if during and during.done():
                    require(during.result() == association, "SCTP association changed")
                wait(0.075)
            if interrupt:
                inverse = n3_rehearsal.await_state(log, "restored", child, 3)
                require(requested and inverse["cause"] == "scheduled", "emergency link restoration")
            require(child.wait(timeout=4) == 0, "link guardian exit")
            child.stdin.close()
            require(during and during.result(timeout=1) == association, "missing transport survey")
        finally:
            if not child.stdin.closed:
                child.stdin.close()
        while time.monotonic_ns() < cut+51*SECOND:
            safe()
            wait(0.15)
        after = pool.submit(survey, scope, run, "p0", "after")
        while not after.done():
            safe()
            require(time.monotonic_ns() < cut+58*SECOND, "late final route survey")
            wait(0.05)
        require(after.result() == association, "association replaced")
    print("Both forwarding surveys and the original N2 association verified. Offline packet review pending.",
          flush=True)
