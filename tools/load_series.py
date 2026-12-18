"""Register, execute and independently replay the capped single-UE uplink series."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
import time

from tools import load_profile, load_review, load_trace, load_watch, n3_trace
from tools import reference_pilot as pilot, rfsim_host, transport_trace
from tools.reference_config import private
from tools.reference_plan import ReviewError, read, require

ROOT = Path.cwd() / ".private"
RUNS = ROOT / "runs"
TERMS = Path("docs/verification/uplink.md")
LOW, MID, CAP = load_profile.LIVE_RATES
# Distinct roles prevent a second reading of a previous success counting as a repeat.
STEPS = (("rehearsal", None), ("baseline", 0), ("low", LOW), ("middle", MID), ("cap", CAP),
         ("repeat-a", CAP), ("repeat-b", CAP), ("repeat-c", CAP), ("recovery", 0))
ROLES = dict(STEPS)
load = load_trace.read_json


def write(path, data):
    with path.open("x") as out:
        json.dump(data, out, indent=2)
        out.flush()
        os.fsync(out.fileno())


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_id(value, length=32):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % length, value), "invalid series identity")
    return value


def terms(tree):
    return dict(tree=check_id(tree, 40), direction="uplink", cap_bps=CAP, rates=ROLES,
                rules=pilot.digest(TERMS), image=load_profile.IMAGE, payload=load_profile.SIZE,
                stream_seconds=load_profile.SECONDS, window=[15, 75], drain_seconds=5,
                slots=900, interval_ms=100, deadline_ms=2000, timely_required=594,
                rate_tolerance_percent=5, delivery_percent=99, critical_mC=100000,
                capture=load_profile.budget(), radio_cpus={"gnb": "16-19", "ue": "20-23"},
                external_fan=True, host_profile="performance", carrier_prbs=106)


def register(tree):
    require(read("git", "write-tree") == tree and not read("git", "diff", "--name-only")
            and not read("git", "ls-files", "--others", "--exclude-standard"), "unfrozen source")
    root = ROOT / "reviews" / check_id(tree, 40)
    private(root)
    for line in (root / "freeze.sha256").read_text().splitlines():
        expected, name = line.split()
        require(pilot.digest(root / name) == expected, "frozen input changed")
    key = secrets.token_hex(16)
    folder = root / ("uplink-" + key)
    folder.mkdir(mode=0o700)
    data = dict(series=key, registered_ns=time.monotonic_ns(), terms=terms(tree),
                boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                runs={role: secrets.token_hex(16) for role in ROLES},
                binaries=load(root / "binaries.json"), freeze=pilot.digest(root / "freeze.sha256"))
    write(folder / "contract.json", data)
    print(folder)


def contract(folder):
    private(folder)
    data = load(folder / "contract.json")
    tree = check_id(data["terms"]["tree"], 40)
    require(folder == ROOT / "reviews" / tree / ("uplink-" + check_id(data["series"]))
            and data["terms"] == terms(tree) and data["freeze"] == pilot.digest(folder.parent / "freeze.sha256")
            and data["binaries"] == load(folder.parent / "binaries.json")
            and set(data["runs"]) == ROLES.keys()
            and len(set(map(check_id, data["runs"].values()))) == len(STEPS), "series registration drift")
    return data


def entry(data, role):
    require(role in ROLES, "unknown series role")
    idx = list(ROLES).index(role)
    previous = STEPS[idx - 1][0] if idx > 1 else None
    return dict(series=data["series"], contract=fingerprint(data), tree=data["terms"]["tree"],
                run_id=data["runs"][role], role=role, rate=ROLES[role],
                rehearsal=data["runs"]["rehearsal"] if idx else None, previous_role=previous,
                previous=data["runs"].get(previous))


def validate_entry(item, tree, rehearsal, control, rate, is_rehearsal):
    role = item["role"]
    require(role in ROLES and item["tree"] == tree and item["rate"] == rate == ROLES[role]
            and (is_rehearsal == (role == "rehearsal")) and item["rehearsal"] == rehearsal
            and item["previous"] == control, "series run mismatch")
    idx = list(ROLES).index(role)
    require(item["previous_role"] == (STEPS[idx - 1][0] if idx > 1 else None)
            and (control is not None) == (idx > 1) and bool(rehearsal) == (idx > 0),
            "missing or unexpected predecessor")
    check_id(item["contract"], 64)
    names = [check_id(i) for i in (item["run_id"], item["series"], control, rehearsal) if i is not None]
    require(len(set(names)) == len(names) and item["run_id"] and item["series"], "reused identity")


def reviewed(folder, data, role, *, record=False):
    """Replay raw evidence without changing the scored identity or granting release credit."""
    slot = folder / role
    item = entry(data, role)
    run = RUNS / item["run_id"]
    private(run)
    intent, manifest = (load(run / name) for name in ("intent.json", "manifest.json"))
    require(item == intent["uplink"] == manifest["uplink"] and manifest["boot"] == data["boot"]
            and intent["start_monotonic_ns"] > data["registered_ns"]
            and intent["binaries"] == {k: data["binaries"][k] for k in ("sa-probe", "sa-echo")}
            and intent["radio_cpus"] == data["terms"]["radio_cpus"]
            and manifest["binaries"] == intent["binaries"] and manifest["run_id"] == run.name
            and (manifest["interval_ns"], manifest["deadline_ns"], manifest["drain_ns"]) ==
            ("100000000", "2000000000", "5000000000")
            and manifest["intent_sha256"] == pilot.digest(run / "intent.json"), "mixed scored inputs")
    require(not (run / "pilot-stop.json").exists() and (slot / "finished").is_file(),
            "interrupted or unconfirmed controller exit")
    events = n3_trace.records(run / "events.jsonl")
    end = int(events[-1]["time_ns"])
    monitor = load_watch.verify(n3_trace.records(slot / "sensors.jsonl"), intent["start_monotonic_ns"], end)
    restore = load(run / "restoration.json")
    before = load(run / "before-host.json")
    for point, key in (("after", "inventory_changes"), ("confirmed", "confirmed_changes")):
        changes = rfsim_host.compare(before, load(run / (point + "-host.json")))
        require(changes == restore[key] and set(changes.values()) <= {"timers", "order"}, "host changed")
    active = load(run / "active-firewall.json")
    rfsim_host.active_rules(load(Path(intent["watcher"]))["nftables"], load(Path(active["path"]))["nftables"],
                            active["bridges"])
    require(restore["firewall_equal"] and pilot.digest(Path(restore["path"])) == intent["snapshot"]
            == pilot.digest(Path(intent["watcher"])), "firewall mismatch")
    require((ROOT / "deployments" / intent["project"] / "released").is_file(), "missing release")
    if role == "rehearsal":
        result, index = transport_trace.analyze(run)
        if record:
            with (run / "correlation.jsonl").open("x") as out:
                for row in index:
                    print(json.dumps(row), file=out)
        transport_trace.prerequisite(RUNS, run.name, item["tree"])
        result = dict(pilot_only=True, timely=result["timely"], advance=True)
    else:
        result = load_review.review(run, registration=item)
    report = dict(entry=item, independent=monitor, review=result, released_ns=end,
                  sensors=pilot.digest(slot / "sensors.jsonl"), intent=pilot.digest(run / "intent.json"))
    if record:
        write(slot / "result.json", report)
    else:
        require(load(slot / "result.json") == report, "saved review differs from replay")
    return report


def history(folder, data, *, replay=False):
    reports = []
    previous_end = data["registered_ns"]
    seen = {key: set() for key in ("project", "owner", "watcher")}
    for role, _ in STEPS:
        slot = folder / role
        if not slot.exists():
            continue
        require(role == STEPS[len(reports)][0] and (slot / "result.json").is_file(),
                "series closed or incomplete, preserve this attempt")
        report = reviewed(folder, data, role) if replay else load(slot / "result.json")
        item = entry(data, role)
        run = RUNS / item["run_id"]
        intent = load(run / "intent.json")
        require(report["entry"] == item == intent["uplink"] and report["intent"] == pilot.digest(run / "intent.json")
                and report["sensors"] == pilot.digest(slot / "sensors.jsonl")
                and previous_end < intent["start_monotonic_ns"] < report["released_ns"],
                "wrong contract, changed record or overlapping run")
        for key, values in seen.items():
            require(intent[key] not in values, "reused trial resource")
            values.add(intent[key])
        previous_end = report["released_ns"]
        reports.append(report)
    return reports


def pressure_record(folder, report):
    """Check the original swap stop and bind a separate decision to the unmodified inputs."""
    from tools import load_runtime
    item = report["entry"]
    review = report["review"]
    require(item["role"] in ROLES and not review["pilot_only"] and review["advance"]
            and review["host"]["swap_changed"] and not review["host"]["network_changed"],
            "only isolated swap changes are eligible for review")
    run = RUNS / item["run_id"]
    path = run / "samples.jsonl"
    rows = n3_trace.records(path)
    counters = []
    totals = []
    for row in rows:
        fields = dict(line.split() for line in row["swap"])
        counters.append([int(fields[name]) for name in ("pswpin", "pswpout")])
        load_runtime.swap_check(totals, row["swap"])
        for worker in ("radio-gnb", "radio-ue"):
            events = dict(line.split() for line in row["radio_limits"][worker]["memory.events"].splitlines())
            require(all(int(events[key]) == 0 for key in ("high", "max", "oom", "oom_kill")),
                    "radio memory pressure")
    require(all(x >= 0 and y >= x for a, b in zip(counters, counters[1:]) for x, y in zip(a, b))
            and totals[-1] > totals[0], "swap counter reset or missing change")
    full = review["probe"]["full_record"]
    require(full["on_schedule"] == 900 and full["timely"] == full["complete_paths"] == 900
            and review["host"]["lowest_available_bytes"] > 2*1024**3, "investigate service or memory impact")
    deltas = [b-a for a, b in zip(totals, totals[1:])]
    return dict(entry=item, samples=pilot.digest(path), result=fingerprint(report),
                page_bytes=os.sysconf("SC_PAGE_SIZE"), samples_count=len(rows),
                swap_pages=[b-a for a,b in zip(counters[0], counters[-1])],
                max_interval_bytes=max(deltas), intervals_over_or_at_mib=sum(x >= 2**20 for x in deltas),
                sustained_stop=False, radio_memory_events=False, all_900_on_schedule=True)


def check_pressure(folder, report):
    path = folder / report["entry"]["role"] / "swap-review.json"
    require(path.is_file() and not path.is_symlink() and load(path) == pressure_record(folder, report),
            "review swap evidence before further load")


def next_role(reports, folder=None):
    require(len(reports) < len(STEPS), "series already complete")
    for i, report in enumerate(reports):
        result = report["review"]
        require(result["pilot_only"] == (i == 0) and result["advance"], "stop at first failed tier")
        if i:
            require(not result["host"]["network_changed"], "review packet counter changes before further load")
            if result["host"]["swap_changed"]:
                require(folder is not None, "review counter changes before further load")
                check_pressure(folder, report)
    return STEPS[len(reports)][0]


def watcher(snapshot):
    pilot.firewall(snapshot)
    pid, expiry = map(int, (snapshot.parent / "uplink-watch").read_text().split())
    require(pid > 1 and 450 < expiry - time.time() <= 2700, "refresh the uplink watcher")
    command = Path("/proc", str(pid), "cmdline").read_bytes().split(b"\0")
    require(command[-2:] == [b"--uplink", b""] and Path(os.fsdecode(command[-3])).name == "firewall_watch.sh",
            "inactive firewall watcher")


def run_next(folder, data, snapshot):
    tree = data["terms"]["tree"]
    watcher(snapshot)
    pilot.check_candidate(tree, snapshot)
    require(data["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "boot changed")
    reports = history(folder, data)
    role = next_role(reports, folder)
    if reports:
        prior = reports[-1]
        reviewed(folder, data, prior["entry"]["role"])
        require(str(snapshot) not in {load(RUNS / r["entry"]["run_id"] / "intent.json")["watcher"] for r in reports},
                "reused idle observation")
        require(Path(load(RUNS / prior["entry"]["run_id"] / "restoration.json")["path"]).read_bytes()
                == snapshot.read_bytes(), "series firewall drift")
    item = entry(data, role)
    require(shutil.disk_usage(ROOT).free > 5 * 1024**3 and not read("docker", "--context", "default", "ps", "-aq"),
            "insufficient storage or occupied host")
    require(not any((ROOT / "deployments" / ("reference." + k)).exists() for k in ("active", "pending")),
            "unresolved lease")
    slot = folder / role
    admission = Path(tempfile.mkdtemp(prefix="admission-", dir=folder))
    print("Checking", role, item["rate"], flush=True)
    before = rfsim_host.inventory(admission, "preflight")
    time.sleep(3)
    require("review" not in rfsim_host.compare(before, rfsim_host.inventory(admission, "stable")).values(),
            "unstable host")

    def launch():
        pilot.pilot(Path("../sa-upstream/core"), snapshot, tree, 10 if role == "rehearsal" else 900,
                    Path("../sa-upstream/oai"), ospf=True, load_rehearsal=role == "rehearsal",
                    rehearsal=item["rehearsal"], control=item["previous"], load_rate=item["rate"],
                    registration=item)

    def claim():
        # A rejected preflight has no lease and consumes no trial ID.
        watcher(snapshot)
        require(not slot.exists(), "slot already used")
        admission.rename(slot)
        return slot

    load_watch.supervise(admission, launch, claim)
    (slot / "finished").touch(exist_ok=False)
    result = reviewed(folder, data, role, record=True)
    summary = result["review"]
    print("Reviewed", role, "timely", summary.get("all_timely", summary.get("timely")),
          "independent peak mC", result["independent"]["peak_mC"], "criteria met", summary["advance"])


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("register").add_argument("tree")
    launch = commands.add_parser("run")
    launch.add_argument("folder", type=Path)
    launch.add_argument("snapshot", type=Path)
    commands.add_parser("replay").add_argument("folder", type=Path)
    review = commands.add_parser("review-swap", help="record a verified per-run swap investigation")
    review.add_argument("folder", type=Path)
    review.add_argument("role", choices=tuple(ROLES)[1:])
    args = parser.parse_args()
    try:
        if args.action == "register":
            register(args.tree)
            return
        folder = args.folder.absolute()
        data = contract(folder)
        with (folder / "series.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action == "run":
                run_next(folder, data, args.snapshot.absolute())
            elif args.action == "review-swap":
                report = reviewed(folder, data, args.role)
                record = pressure_record(folder, report)
                write(folder / args.role / "swap-review.json", record)
                print("Reviewed", args.role, "swap pages in/out", record["swap_pages"],
                      "maximum bytes per interval", record["max_interval_bytes"])
            else:
                for report in history(folder, data, replay=True):
                    if not report["review"]["pilot_only"] and report["review"]["host"]["swap_changed"]:
                        check_pressure(folder, report)
                    print(report["entry"]["role"], report["review"]["advance"])
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, ReviewError) else type(exc).__name__
        parser.exit(1, f"Series stopped. {reason}. Inspect private evidence and restoration.\n")


if __name__ == "__main__":
    main()
