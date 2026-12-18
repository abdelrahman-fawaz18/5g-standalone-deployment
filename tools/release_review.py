"""Replay the private routed software record. No deployment, regeneration or sign-off."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from tools import load_series, n3_trace, reference_trace, transport_series
from tools.reference_plan import require

ROOT = Path.cwd() / ".private"
RUNS = ROOT / "runs"
CANDIDATE = "dbb34ba2ffa75cbf6391669daec9a05d2c63e294"
UPLINK = "e2048712f6a175f2c5f186e13388d275250161a3"
REFERENCE = "514937f6f89cf3ef11aa5bb3bb84107130035c2a"
INDEX = "b068afc2de8178656f40f6041ee37d697db619a6f1d5ffa4f9de915676f51de9"
ORDER = ("n3-control-a", "n3-rehearsal", "n3-recovery-a", "n3-control-b", "n3-recovery-b",
         "link-control", "link-pilot", "link-a", "link-b", "link-c")


def load(path):
    return json.loads(path.read_bytes())


def verify_index(root, manifest, expected):
    """Pin the list itself before interpreting any member names."""
    require(root.resolve() == root and manifest.resolve() == manifest
            and manifest.is_relative_to(root), "unexpected archive location")
    data = manifest.read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, "unrecognized evidence index")
    paths = set()
    for line in data.decode().splitlines():
        digest, name = line.split("  ", 1)
        path = root / name
        require(not Path(name).is_absolute() and path.resolve() == path
                and path.is_relative_to(root) and path.is_file() and path not in paths,
                "unsafe, missing or duplicate archive member")
        with path.open("rb") as source:
            require(hashlib.file_digest(source, "sha256").hexdigest() == digest, "archive member changed")
        paths.add(path)
    require(paths, "empty archive")
    return paths


def one(paths):
    require(len(paths) == 1, "missing or ambiguous series")
    return next(iter(paths))


def reference(paths):
    run = one({p.parent for p in paths if p.parent.parent == RUNS and p.name == "decision.json"
               and load(p).get("tested_tree") == REFERENCE})
    decision = load(run / "decision.json")
    require(decision["QA_00"] == decision["QA_01"] == "PASS"
            and reference_trace.analyze(run) == load(run / "trace.json"), "reference replay differs")


def routed(review):
    require(tuple(load(review / "plan.json")["order"]) == ORDER, "unrecognized trial order")
    ids = [load(review / (role + ".accepted.json"))["trial"] for role in ORDER]
    require(len(set(ids)) == len(ORDER), "repeated deployment")
    # Each scored interruption references its own control and the common unscored pilot.
    for active, control in ((1, 0), (2, 0), (4, 3)):
        intent = load(RUNS / ids[active] / "intent.json")
        require(intent["control_run"] == ids[control] and
                (active == 1 or intent["rehearsal"] == ids[1]), "mismatched N3 control or pilot")
    for role, identity in zip(ORDER, ids, strict=True):
        run = transport_series.directory(RUNS, identity)
        intent = load(run / "intent.json")
        require(intent["candidate_tree"] == CANDIDATE and intent["profile"] == "routed"
                and intent["trial"] == identity, "wrong deployment")
        if role.startswith("n3-"):
            result, rows = n3_trace.analyze(run)
            require(result["criteria_met"] and result["mode"] == role.split("-")[1]
                    and rows == n3_trace.records(run / "correlation.jsonl")
                    and json.loads(json.dumps(result)) == load(review / (identity + ".review.json")),
                    "N3 replay differs")
    # The existing series reader verifies the pilot independently and excludes it from scoring.
    control, pilot, *trials = ids[5:]
    require(all(load(RUNS / name / "intent.json")["transport_rehearsal"] == pilot for name in trials),
            "wrong link pilot")
    series = transport_series.analyze(RUNS, control, trials)
    require(series["technical_criteria_met"] and json.loads(json.dumps(series)) == load(review / "link-series.json"),
            "transport replay differs")


def uplink(paths):
    parent = ROOT / "reviews" / UPLINK
    folder = one({p.parent for p in paths if p.name == "contract.json" and p.parent.parent == parent})
    reports = load_series.history(folder, load_series.contract(folder), replay=True)
    require([r["entry"]["role"] for r in reports] == list(load_series.ROLES), "incomplete load series")
    for row in reports:
        verdict = row["review"]
        require(verdict["advance"], "load decision unresolved")
        if not verdict["pilot_only"] and verdict["host"]["swap_changed"]:
            load_series.check_pressure(folder, row)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    review = ROOT / "reviews" / CANDIDATE
    label = "index"
    try:
        paths = verify_index(ROOT, review / "rehearsal-complete.sha256", INDEX)
        print(f"Verified {len(paths)} private evidence files.", flush=True)
        label = "reference"
        reference(paths)
        print("The reference HTTP exchange matches the original record.", flush=True)
        label = "routed"
        routed(review)
        print("Five N3 deployments and five link deployments match, including both pilots.", flush=True)
        label = "uplink"
        uplink(paths)
        print("The separate uplink pilot, eight scored deployments and swap reviews match.")
    except (OSError, ValueError, LookupError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Stopped at {label} ({type(error).__name__}). Check the private inputs and reader versions.")
    print("Archive replay complete. No live test or release approval.")


if __name__ == "__main__":
    main()
