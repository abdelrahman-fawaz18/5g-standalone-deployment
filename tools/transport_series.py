"""Reject mixed, repeated or unreviewed transport trials and preserve all per-run results."""

import argparse
import hashlib
import json
from pathlib import Path
import re

from tools import probe_trace, transport_incident as incident
from tools.reference_plan import require


def directory(root, name):
    require(isinstance(name, str) and re.fullmatch("[0-9a-f]{32}", name)
            and not (root/name).is_symlink() and (root/name).is_dir(), "unexpected trial directory")
    return root/name


def check_pilot_identity(root, name, sweep, proof, binaries, recorded=None):
    pilot = directory(root, name)
    data = incident.load(pilot/"intent.json")
    require(data["scenario"] == "link-pilot" and data["trial_kind"] == "pilot" and data["trial"] == name
            and data["size_run"] == sweep and data["fixture_seal"] == proof and data["binaries"] == binaries,
            "unrelated link rehearsal")
    for tool in ("transport_guard", "transport_fib", "transport_capture", "transport_plan",
                 "transport_routing", "transport_runtime", "transport_rehearsal", "transport_protection",
                 "transport_monitor", "n3_guard"):
        path = Path("tools")/(tool+".py")
        # Compare historical runs with their declared inputs. Live authorization checks the current files.
        expected = recorded[str(path)] if recorded is not None else hashlib.sha256(path.read_bytes()).hexdigest()
        require(data["inputs"][str(path)] == expected,
                "rehearsed guard, routing or observation path changed")
    return pilot


def reviewed_pilot(root, name, sweep, proof, binaries, recorded=None):
    pilot = check_pilot_identity(root, name, sweep, proof, binaries, recorded)
    report, index = incident.analyze(pilot)
    require(report["passed"] and index == incident.records(pilot/"link-index.jsonl"),
            "unreviewed or unsuccessful link pilot")


def membership(control, trials):
    """No substitution of the successful pilot or a second copy of one deployment."""
    require(len(trials) == 3 and control["scenario"] == "link-control" and
            control["trial_kind"] == "scored" and control["control_run"] is None, "series shape")
    all_runs = [control, *trials]
    for key in ("trial", "project", "owner", "watcher"):
        require(len({v[key] for v in all_runs}) == 4, "duplicate trial, lease or observation")
    for key in ("candidate_tree", "fixture_seal", "size_run", "binaries", "snapshot", "oai_commit",
                "guardian_image", "transport_procedure", "radio_procedure", "procedure"):
        require(all(v[key] == control[key] for v in trials), "mixed control and trials")
    pilot = trials[0]["transport_rehearsal"]
    require(pilot and pilot not in {v["trial"] for v in all_runs} and
            all(v["scenario"] == "link-trial" and v["trial_kind"] == "scored" and
                v["control_run"] == control["trial"] and v["transport_rehearsal"] == pilot for v in trials),
            "wrong control or pilot identity")


def outages(index, log):
    received = {v["seq"]: v["time_ns"] for v in log if v["event_type"] == "timely"}
    require([int(v["seq"]) for v in index] == list(range(1, 901)), "incomplete slot sequence")
    longest = current = 0
    failed = []
    for seq in range(1, 901):
        if seq in received:
            current = 0
        else:
            current += 1
            failed.append(seq)
        longest = max(longest, current)
    times = sorted(received.values())
    gaps = [b-a for a, b in zip(times, times[1:])]
    return dict(untimely_slots=failed, longest_failed_slots=longest,
                nominal_failed_span_ns=longest*100_000_000, maximum_timely_gap_ns=max(gaps, default=None))


def summarize(reports):
    require(len(reports) == 4 and reports[0]["mode"] == "link-control" and
            all(v["mode"] == "link-trial" for v in reports[1:]), "wrong report set")
    worst = {}
    for stage in ("backup", "return"):
        values = [v["service"][stage]["first_upper_ns"] for v in reports[1:]]
        worst[stage] = max(values) if None not in values else None
    return dict(technical_criteria_met=all(v["passed"] for v in reports),
                worst_first_reply_upper_ns=worst, control=reports[0], trials=reports[1:])


def analyze(root, control, trials):
    folders = [directory(root, name) for name in [control, *trials]]
    intents = [incident.load(p/"intent.json") for p in folders]
    membership(intents[0], intents[1:])
    first = intents[1]
    reviewed_pilot(root, first["transport_rehearsal"], first["size_run"], first["fixture_seal"],
                   first["binaries"], first["inputs"])
    boot = incident.load(folders[0]/"manifest.json")["boot"]
    previous_end = 0
    seen, reports = set(), []
    for folder, intent in zip(folders, intents, strict=True):
        require(intent["trial"] == folder.name and intent["start_monotonic_ns"] > previous_end,
                "overlapping, unordered or wrong trial")
        manifest = incident.load(folder/"manifest.json")
        require(manifest["boot"] == boot, "clock domain changed")
        previous_end = int(incident.records(folder/"events.jsonl")[-1]["time_ns"])
        require(previous_end > intent["start_monotonic_ns"], "invalid release time")
        routers = incident.load(folder/"transport-ready.json")
        identities = {routers[k]["identity"]["id"] for k in ("site-router", "core-router", "gnb", "amf", "upf")}
        require(len(identities) == 5 and not identities.intersection(seen), "runtime identity reused")
        seen.update(identities)
        report, slots = incident.analyze(folder)
        require(slots == incident.records(folder/"link-index.jsonl"), "per-run packet index changed")
        ledger = probe_trace.ledger(folder/"probe.jsonl", folder.name, "sender")
        report["outages"] = outages(slots, ledger)
        reports.append(report)
    return summarize(reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control")
    parser.add_argument("trials", nargs=3)
    args = parser.parse_args()
    print(json.dumps(analyze(Path(".private/runs"), args.control, args.trials), indent=2))
