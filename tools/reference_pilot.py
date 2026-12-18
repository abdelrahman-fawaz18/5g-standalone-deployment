"""Run a bounded HTTP pilot or a predeclared reference trial. Verdicts require review."""

import argparse
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import time
from pathlib import Path

from tools import reference_boundary, reference_plan, reference_probe, transport_plan
from tools.reference_config import prepare, private
from tools.reference_observe import observe
from tools.reference_plan import DOCKER, ReviewError, read, require
from tools.reference_resources import ENV, Scope, docker, guard, headroom

ROOT = Path.cwd() / ".private"
LEASES = ROOT / "deployments"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def firewall(path):
    inventory = ROOT / "inventory"
    watch = path.parent.parent == inventory and path.parent.name.startswith("watch-")
    if watch:
        private(path.parent)
    require((path.parent == inventory or watch and path.name.startswith("idle-"))
            and not path.is_symlink(), "wrong inventory location")
    require(path.is_file() and path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0,
            "unsafe firewall file")
    checksum = path.with_suffix(".json.sha256" if watch else ".sha256")
    require(digest(path) == checksum.read_text().split()[0], "firewall digest")
    require(0 <= time.time() - path.stat().st_mtime < 900, "refresh preflight observation")
    data = json.loads(path.read_bytes())["nftables"]
    require(any("table" in item for item in data) and any("chain" in item for item in data),
            "insufficient firewall evidence")


def capture_inputs(folder):
    directory = folder / "collector"
    directory.mkdir()
    sources = [Path("/usr/bin/tcpdump")]
    for row in read("ldd", str(sources[0])).splitlines():
        if " => " in row:
            sources.append(Path(row.split()[2]))
    for source in sources:
        require(source.is_absolute() and source.resolve().is_relative_to("/usr")
                and source.stat().st_uid == 0, "unexpected collector library")
        target = directory / source.name
        shutil.copyfile(source, target)
        target.chmod(0o555 if source == sources[0] else 0o444)
        require(digest(source) == digest(target), "collector copy changed")
    directory.chmod(0o555)
    return directory


def call(args, log):
    with log.open("xb") as out:
        subprocess.run(args, stdout=out, stderr=subprocess.STDOUT, env=ENV, timeout=55, check=True)


def interrupted(*_):
    raise InterruptedError("supervisor interrupted")


def check_candidate(tree, snapshot):
    require(snapshot.parent.name.startswith("watch-") and snapshot.name.startswith("idle-"),
            "use a fresh idle watcher observation")
    require(read("git", "write-tree") == tree and not read("git", "diff", "--name-only")
            and not read("git", "ls-files", "--others", "--exclude-standard"), "candidate changed")
    require(Path("docs/verification/reference-qualification.md").is_file(), "missing test procedure")


def pilot(core, snapshot, tree=None, count=None, oai=None, assurance=None, fixture=None, control=None, rehearsal=None,
          static_path=None, ospf=False, protection=None, size_run=None, load_rate=None, load_rehearsal=False,
          registration=None):
    for path in (ROOT, LEASES, ROOT / "inventory", ROOT / "runs"):
        private(path)
    lock = (LEASES / "reference.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    marker, active = LEASES / "reference.pending", LEASES / "reference.active"
    require(not marker.exists() and not active.exists(), "reconcile the previous lease")
    firewall(snapshot)
    if tree:
        check_candidate(tree, snapshot)
    sweep = count == 33
    require(count is None or (tree and count in (10, 900)) or (sweep and ospf and tree and not rehearsal),
            "unsupported probe profile")
    routed = static_path is not None or ospf
    radio_cpus = {}
    if load_rehearsal or load_rate is not None:
        from tools import load_profile, load_prepare, load_runtime
        require(not load_rehearsal or (load_rate is None and count == 10 and ospf and oai
                and not any((assurance, protection, control, rehearsal, fixture, size_run))), "invalid load rehearsal")
        radio_cpus = load_profile.radio_cpus()
        temperature = reference_probe.thermal()
        require(not temperature["alarm"] and temperature["package_mC"] < 80000, "cool down before admission")
    if registration is not None:
        from tools import load_series
        load_series.validate_entry(registration, tree, rehearsal, control, load_rate, load_rehearsal)
    if load_rate is not None:
        # The final zero-load recovery also has a predecessor in a registered series.
        load_runtime.validate_mode(load_rate, ospf, count, assurance, protection,
                                   None if registration and not load_rate else control)
        require(oai and tree and not fixture and not size_run, "load requires frozen RFsim and no fault inputs")
        load_prepare.check_image()
        load_profile.budget()
        if load_rate and registration is None:
            load_runtime.prerequisite(ROOT / "runs", control, tree, load_rate)
    if protection:
        from tools import transport_control
        require(ospf and count == 900 and not assurance and protection in {"control", "pilot", "trial"}
                and bool(rehearsal) == (protection == "trial"),
                "protection requires an independent 900-slot OSPF lease")
        proof = transport_control.prerequisite(ROOT / "runs", fixture, size_run, tree, control, protection, rehearsal)
    if routed:
        require((static_path is None if ospf else static_path in transport_plan.PATHS)
                and oai and tree and (count == 10 or (ospf and count in (33, 900)))
                and (not assurance or (ospf and count == 900 and not protection)),
                "choose one OAI transport pilot, OSPF control or size sweep")
        if sweep:
            from tools import transport_mtu
            transport_mtu.prerequisite(ROOT / "runs", control)
        if count == 900 and not protection and not assurance:
            from tools.transport_trace import prerequisite
            prerequisite(ROOT / "runs", rehearsal, tree)
            if radio_cpus:
                prior = json.loads((ROOT / "runs" / rehearsal / "intent.json").read_text())
                require(prior.get("radio_cpus") == radio_cpus, "CPU profile differs from rehearsal")
    if assurance:
        from tools import n3_control
        from tools.reference_plan import inspect_image
        require(oai and count == 900 and fixture, "assurance requires frozen OAI and rollback proof")
        profile = "routed" if routed else "direct"
        require(assurance in ("control", "rehearsal", "recovery") and not size_run and
                bool(control) == (assurance != "control") and bool(rehearsal) == (assurance == "recovery"),
                "unexpected N3 prerequisites")
        proof = n3_control.verify_fixture(fixture, profile)
        require(n3_control.IMAGE in inspect_image(n3_control.IMAGE)["RepoDigests"], "missing guardian runtime")
        if assurance != "control":
            from tools.n3_trace import prerequisite
            prerequisite(ROOT / "runs", control, tree, "control", profile, proof)
            if assurance == "recovery":
                prerequisite(ROOT / "runs", rehearsal, tree, "rehearsal", profile, proof)
    if oai:
        from tools import rfsim, rfsim_config, rfsim_host
        require(count and tree, "radio requires frozen probes")
        ledger = ROOT / "reviews" / tree / "freeze.sha256"
        for line in ledger.read_text().splitlines():
            value, name = line.split()
            require(digest(ledger.parent / name) == value, "archive drift")
    project, token, trial = "sa-ref-" + secrets.token_hex(8), secrets.token_hex(16), secrets.token_hex(16)
    if registration is not None:
        trial = registration["run_id"]
    if routed:
        transport_plan.preflight(project, *reference_plan.inventory())
    folder, run = LEASES / project, ROOT / "runs" / trial
    folder.mkdir()
    run.mkdir()
    print("Private RFsim trial:" if oai else "Private reference trial:", project, trial, flush=True)
    scope = Scope(project, token, folder, radio=bool(oai), routed=routed)
    scope.ospf = ospf
    scope.load_rate = load_rate
    scope.radio_cpus = radio_cpus
    scope.mtu = sweep
    scope.protection = protection
    scope.path = "p0" if ospf else static_path
    scope.streams = {}
    config = prepare(core, project, token)
    if oai:
        config = rfsim_config.adapt(config, oai, token, scope.profile)
        for role in rfsim.PEERS:
            rules = config.parent / (role + ".nft")
            rules.write_text(rfsim.policy(role, scope.profile))
            rules.chmod(0o444)
    graph = json.loads(config.read_text())
    collector = capture_inputs(folder)
    compose = [*DOCKER, "compose", "--project-name", project, "--env-file", "/dev/null", "-f", str(config)]
    call([*compose, "config", "--quiet"], run / "render.log")
    inputs = [*config.parent.rglob("*"), *collector.iterdir(), *Path("tools").glob("reference_*.py")]
    if count:
        binaries = reference_probe.binaries(folder, tree, sweep)
        inputs.extend(folder / name for name in binaries)
    if oai:
        inputs.extend(Path("tools").glob("rfsim*.py"))
        inputs.append(rfsim_config.LOCK)
        inputs.extend(Path("tools").glob("transport_*.py"))
    if ospf:
        from tools import transport_routing
        inputs.extend(transport_routing.prepare(folder).iterdir())
        inputs.extend([transport_routing.LOCK, Path("locks/transport-build.sha256"), Path("tools/transport_build.sh")])
    if protection:
        inputs.extend([Path("tools/n3_guard.py"), Path("tools/n3_rehearsal.py"), Path("tools/n3_control.py"),
                       Path("tools/n3_trace.py"), Path("docs/verification/incidents.md")])
    if radio_cpus:
        inputs.extend(Path("tools").glob("load_*.py"))
        inputs.extend([load_profile.LOCK, Path("docs/verification/incidents.md")])
    if assurance:
        inputs.extend(Path("tools").glob("n3_*.py"))
    manifest = {str(p): digest(p) for p in inputs if p.is_file()}
    change = dict(project=project, owner=token, trial=trial, snapshot=digest(snapshot), inputs=manifest,
                  started=time.time(), seconds=240, categories=["reference", "pilot"], rollback="Scope.release",
                  plan=graph, control="local Docker socket", storage_reserve_gib=4, ram_reserve_gib=2)
    if tree:
        check_candidate(tree, snapshot)
        change.update(categories=["reference", "QA-00", "QA-01"], candidate_tree=tree,
                      procedure=digest(Path("docs/verification/reference-qualification.md")),
                      watcher=str(snapshot), start_monotonic_ns=time.monotonic_ns())
    if count:
        change.update(categories=["reference", "QA-00", "QA-03"] if count == 900 else ["reference", "pilot"],
                      trial_kind="scored" if count == 900 else "pilot", count=count, binaries=binaries,
                      procedure=digest(Path("docs/verification/probe-baseline.md")),
                      extra_roles=["probe-sender", "probe-echo"], aggregate_limit_mib=1024,
                      capture_limit_mib=32, capture_limit_frames=2000)
    if oai:
        change.update(seconds=420, access="OAI RFsim", oai_commit=rfsim_config.OAI,
                      categories=["radio", "QA-00", "QA-02", "QA-03"] if count == 900 else ["radio", "pilot"],
                      radio_procedure=digest(Path("docs/verification/rfsim.md")),
                      radio_args={r: rfsim.argv(r) for r in rfsim.PEERS},
                      radio_grants={"policy-gnb": ["NET_ADMIN"], "policy-ue": ["NET_ADMIN"],
                                    "radio-gnb": [], "radio-ue": ["NET_ADMIN", "/dev/net/tun:rw"]},
                      commissioning_limit_s=180)
        change["extra_roles"].extend(change["radio_grants"])
        if assurance:
            nominal = assurance == "control"
            pilot_run = assurance == "rehearsal"
            case = "pilot" if pilot_run else "QA-03" if nominal else "QA-04"
            change.update(assurance=assurance, fixture=fixture, fixture_seal=proof, control_run=control,
                          rehearsal=rehearsal, trial_kind="pilot" if pilot_run else "scored",
                          categories=["radio", "QA-00", "QA-02", case], guardian_image=n3_control.IMAGE,
                          scenario="nominal" if nominal else "n3-cut", thermal_before=reference_probe.thermal(),
                          incident=digest(Path("docs/verification/rollback.md")),
                          inverse="no change" if nominal else "delete verified ip sa_n3_" + trial,
                          cut_seconds=None if nominal else [30, 35, 37])
            require(not change["thermal_before"]["alarm"], "CPU critical alarm")
            change["radio_grants"]["n3-guard"] = ["NET_ADMIN"]
            change["extra_roles"].append("n3-guard")
        if routed:
            from tools.reference_resources import TRANSITS, SETUP, ROUTING
            change.update(profile="routed", static_path=static_path,
                          scenario=change["scenario"] if assurance else "static-commissioning",
                          thermal_before=reference_probe.thermal(),
                          transport_procedure=digest(Path("docs/verification/transport.md")),
                          transport_prefixes=transport_plan.PREFIXES,
                          transport_grants={k: ["NET_ADMIN"] for k in SETUP})
            change["extra_roles"].extend([*transport_plan.ROUTERS, *SETUP, *("tap-" + k for k in TRANSITS)])
            if ospf:
                change.update(expected_path="p0", route_observers=True,
                              transport_rehearsal=None if assurance else rehearsal)
                if not assurance:
                    change.update(scenario="ospf-preference" if count == 10 else "ospf-control")
                else:
                    change["categories"].insert(1, "transport")
                if sweep:
                    change.update(scenario="ospf-mtu", trial_kind="size-sweep", control_run=control,
                                  size_profile=transport_mtu.SIZES, categories=["radio", "transport", "size-sweep"])
                if protection:
                    from tools.reference_resources import PROTECTION
                    change.update(scenario="link-" + protection, fixture=fixture, fixture_seal=proof,
                                  size_run=size_run, control_run=control, guardian_image=transport_control.IMAGE,
                                  trial_kind="pilot" if protection == "pilot" else "scored",
                                  categories=["radio", "transport", "link-" + protection],
                                  cut_seconds=[30, 50, 52] if protection != "control" else None,
                                  inverse="restore original site p0 administrative state" if protection != "control"
                                  else "no change")
                    change["extra_roles"].extend(PROTECTION)
                    change["transport_grants"].update({k: ["NET_ADMIN"] if k == "link-guard" else []
                                                       for k in PROTECTION})
                change["extra_roles"].extend(ROUTING)
                change["transport_grants"].update({k: transport_routing.GRANTS for k in ROUTING})
            require(not change["thermal_before"]["alarm"], "CPU critical alarm")
        if radio_cpus:
            change["radio_cpus"] = radio_cpus
        if load_rate is not None:
            from tools.reference_resources import LOAD
            load_runtime.ready(run, change["thermal_before"])
            change.update(scenario="load-pilot" if load_rate else "load-control", trial_kind="pilot",
                          categories=["radio", "transport", "load-pilot"], load_rate=load_rate,
                          load_image=load_profile.IMAGE, control_run=control, load_seconds=load_profile.SECONDS,
                          load_payload=load_profile.SIZE, capture_plan=load_profile.budget(),
                          capture_limit_mib=load_profile.MAX_MIB, capture_limit_frames=load_profile.MAX_FRAMES,
                          load_grants={k: [] if k in LOAD[:2] else ["NET_ADMIN"] for k in LOAD} if load_rate else {})
            change["extra_roles"].extend(change["load_grants"])
        if registration is not None:
            change["uplink"] = registration
            if load_rate is not None:
                change.update(trial_kind="scored", scenario="uplink-" + registration["role"],
                              categories=["radio", "transport", "QA-00", "QA-08"])
        before = rfsim_host.inventory(run, "before")
    with (run / "intent.json").open("x") as out:
        json.dump(change, out, indent=2)
        out.flush()
        os.fsync(out.fileno())
    require(headroom(run) and not docker("ps", "-aq"), "busy host or insufficient resources")
    require(all(digest(Path(path)) == value for path, value in manifest.items()), "input changed")
    with marker.open("x") as stream:
        json.dump([project, token, trial], stream)
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.getpid()
    guardian = os.fork()
    if not guardian:
        os.setsid()
        guard(scope, parent, time.monotonic() + change["seconds"], marker)
        os._exit(0)
    writers = {}
    activated = False
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        call([*compose, "create", "--no-build", "--pull", "never", "--no-recreate"], run / "create.log")
        scope.discover(graph)
        active.write_text(project)
        activated = True
        if oai:
            rfsim_host.check_active(snapshot, scope, run)
        observe(scope, run, collector, graph["services"]["ue"]["image"], writers,
                reference_boundary.record if tree else None, reference_probe.workload if count else None)
    except BaseException as error:
        if radio_cpus:
            try:
                load_runtime.abort(scope, run, error)
            except (OSError, ValueError, subprocess.SubprocessError):
                print("Stop record incomplete. Check the lease and restoration evidence.", flush=True)
        raise
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        try:
            for role in ("ue", "gnb", "amf", "smf", "upf", "subscriber-init", "data-network"):
                if oai and role in ("ue", "gnb"):
                    continue
                if "container/" + role in scope.ids:
                    try:
                        call([*DOCKER, "logs", "--tail", "500", scope.container(role)], run / (role + ".log"))
                    except subprocess.SubprocessError:
                        print("Log unavailable for", role, flush=True)
        finally:
            scope.release()
            for writer in [*writers.values(), *scope.streams.values()]:
                writer.wait(timeout=8)
            released_ns = time.time_ns()
            active.unlink(missing_ok=True)
            marker.rename(folder / "released")
            _, status = os.waitpid(guardian, 0)
            require(status == 0, "guardian did not exit cleanly")
            if count:
                reference_probe.anchor(run, "released", "scoped objects removed")
            print("Owned runtime objects removed.", flush=True)
            if assurance or routed:
                (run / "thermal-after.json").write_text(json.dumps(reference_probe.thermal()))
            if oai and activated:
                rfsim_host.restored(snapshot, run, before, released_ns, settle=bool(radio_cpus))
                print("Host inventory reconciled and original firewall restored.", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("snapshot", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run-pilot", action="store_true")
    mode.add_argument("--qualify-tree", metavar="GIT_TREE")
    mode.add_argument("--rehearse-probe", metavar="GIT_TREE")
    mode.add_argument("--probe-tree", metavar="GIT_TREE")
    mode.add_argument("--measure-mtu", metavar="GIT_TREE")
    parser.add_argument("--rfsim", type=Path, metavar="OAI_CHECKOUT")
    parser.add_argument("--assurance", choices=("control", "rehearsal", "recovery"))
    routing = parser.add_mutually_exclusive_group()
    routing.add_argument("--static-path", choices=tuple(transport_plan.PATHS))
    routing.add_argument("--ospf", action="store_true")
    parser.add_argument("--protection", choices=("control", "pilot", "trial"))
    parser.add_argument("--load-rehearsal", action="store_true", help="rehearse the scoped radio CPU profile")
    parser.add_argument("--load-pilot", type=int, help="0 for a fresh pilot control, otherwise bit/s")
    parser.add_argument("--size-run", metavar="REVIEWED_SWEEP")
    parser.add_argument("--fixture", metavar="ROLLBACK_PROOF")
    parser.add_argument("--control", metavar="NOMINAL_RUN")
    parser.add_argument("--rehearsal", metavar="PILOT_RUN")
    args = parser.parse_args()
    try:
        tree = args.qualify_tree or args.rehearse_probe or args.probe_tree or args.measure_mtu
        require(args.run_pilot or tree, "missing candidate tree")
        count = 33 if args.measure_mtu else 10 if args.rehearse_probe else 900 if args.probe_tree else None
        pilot(args.core, args.snapshot.absolute(), tree, count, args.rfsim,
              args.assurance, args.fixture, args.control, args.rehearsal, args.static_path, args.ospf,
              args.protection, args.size_run, args.load_pilot, args.load_rehearsal)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, ReviewError) else type(exc).__name__
        parser.exit(1, f"Run stopped. {reason}. Check private artifacts and lease state.\n")
