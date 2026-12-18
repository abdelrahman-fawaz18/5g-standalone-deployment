"""Review RFsim controls or single N3 interruptions, retaining the selected transport profile."""

import argparse
from collections import Counter
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re

from tools import n3_guard, probe_trace, rfsim_trace
from tools.reference_plan import require
from tools.reference_trace import frames

S = 1_000_000_000


def load(path):
    return json.loads(path.read_text(), object_pairs_hook=probe_trace.unique)


def records(path):
    return [json.loads(line, object_pairs_hook=probe_trace.unique) for line in path.read_text().splitlines()]


def clocks(points):
    for field in ("boottime_ns", "realtime_ns"):
        offsets = []
        for p in points:
            lo, hi = int(p["earliest_ns"]), int(p.get("latest_ns", p.get("time_ns")))
            require(0 <= hi-lo <= 10_000_000, "unbounded clock sample")
            offsets.append(int(p[field])-lo)
        require(max(offsets)-min(offsets) <= 10_000_000, "clock step, excessive drift or suspend")


def edge(begin, end, target):
    lo, hi = int(begin["earliest_ns"]), int(end["latest_ns"])
    require(0 <= hi-lo <= 100_000_000 and target-250_000_000 <= lo <= hi <= target+250_000_000,
            "unbounded change or schedule drift")
    return lo, hi


def continuity(run):
    n2 = frames(run, "amf", ("sctp.chunk_type", "ngap.RAN_UE_NGAP_ID", "ngap.AMF_UE_NGAP_ID"))
    types = Counter(t for p in n2 for t in p["sctp.chunk_type"].split(","))
    ids = [set(v for p in n2 for v in p[key].split(",") if v)
           for key in ("ngap.RAN_UE_NGAP_ID", "ngap.AMF_UE_NGAP_ID")]
    procedures = Counter(v for p in n2 for v in p["ngap.procedureCode"].split(",") if v)
    pfcp = Counter(p["pfcp.msg_type"] for p in probe_trace.probe_frames(run, "upf") if p["pfcp.msg_type"])
    signaling = (all(types[k] == 1 for k in ("1", "2", "10", "11")) and
                 not types.keys() & {"6", "7", "8", "14"} and all(len(v) == 1 for v in ids)
                 and procedures["15"] == 1 and procedures["21"] == 2 and procedures["29"] == 2
                 and not procedures.keys() & {"20", "28", "41", "42"})
    session = (all(pfcp[str(k)] == 1 for k in (5, 6, 50, 51, 52, 53))
               and pfcp.keys() <= {"1", "2", "5", "6", "50", "51", "52", "53"})
    return dict(sctp_ngap=signaling, pfcp_session=session, chunks=dict(types),
                procedures=dict(procedures), pfcp=dict(pfcp))


def score(sent, replies, lanes, endpoint, cut, restore, drops):
    """Input times are host monotonic nanoseconds. Missing slots remain in each denominator."""
    pre = sum(i in replies for i in range(51, 251))
    post = sum(i in replies for i in range(451, 901))
    cohort = {s for s, t in sent.items() if cut[1]+S//2 <= t < restore[0]-S//2}
    observed = sorted(s for s in cohort if lanes[s][0])
    require(len(observed) >= 30 and drops > 0, "denial stimulus unproven")
    forwarded = {s for s in cohort if lanes[s][2]}
    require(forwarded == cohort.intersection(endpoint), "unexplained N6 observations")
    leaks = {s for s in forwarded if endpoint[s] < restore[0]}
    ambiguous = {s for s in forwarded if restore[0] <= endpoint[s] <= restore[1]}
    require(not ambiguous, "boundary-straddling N6 arrival")
    leaked_returns = {s for s in cohort if s in replies and replies[s] < restore[0]}
    streak = next((i for i in range(1, 892) if all(j in replies and sent[j] > restore[1]
                   for j in range(i, i+10))), None)
    first = replies[streak] - restore[0] if streak else None
    confirmed = max(replies[j] for j in range(streak, streak+10))-restore[0] if streak else None
    if first is not None:
        require(not first-(restore[1]-restore[0]) <= 5*S < first, "recovery budget straddled")
    return dict(stable_a=pre, stable_b=post, guarded_sends=len(cohort), guarded_ue=len(observed),
                uplink_drops=drops, denied_forwards=len(leaks), denied_timely_replies=len(leaked_returns),
                delayed_forwards=len(forwarded-leaks), streak_start=streak,
                first_upper_ns=str(first) if first is not None else None,
                confirmation_upper_ns=str(confirmed) if confirmed is not None else None,
                service_recovered=first is not None and first <= 5*S and post >= 446,
                denial_observed=not leaks and not leaked_returns, pre_healthy=pre >= 198)


def incident(run, events, index, history, start, profile="direct"):
    ready, armed, result = history
    require([v["event"] for v in history] == ["ready", "armed", "restored"] and
            ready["table"] == result["table"] == "sa_n3_"+run.name and result["cause"] == "scheduled"
            and result["baseline"] == ready["baseline"] and armed == load(run/"authorization.json")["armed"]
            and [int(armed[key+"_ns"]) for key in ("cut", "restore", "expiry")] ==
            [start+k*S for k in (30, 35, 37)], "invalid or emergency inverse")
    handles, initial = n3_guard.inspect(result["policy"], result["table"], True, profile)
    require(handles == result["handles"] and initial == result["initial"], "inconsistent policy evidence")
    cut = edge(result["applied"], result["confirmed"], start+30*S)
    restore = edge(result["removing"], result["restored"], start+35*S)
    sent = {e["seq"]: e["time_ns"] for e in events if e["event_type"] == "sent"}
    timely = {e["seq"]: e["time_ns"] for e in events if e["event_type"] == "timely"}
    lanes = {int(v["seq"]): v["frames"] for v in index}
    rx = probe_trace.ledger(run/"echo.jsonl", run.name, "echo")
    arrivals = {e["seq"]: e["time_ns"] for e in rx if e["event_type"] == "received"}
    evidence = score(sent, timely, lanes, arrivals, cut, restore, result["counts"]["output"]-initial["output"])
    guarded = {s for s, t in sent.items() if cut[1]+S//2 <= t < restore[0]-S//2}
    # Endpoint reads may lag the NIC. Bound N6 arrival independently with the capture clock.
    wall = int(result["removing"]["realtime_ns"])
    stamps = {int(p["frame.number"]): int(Decimal(p["frame.time_epoch"]) * S)
              for p in frames(run, "data-network", ("frame.time_epoch",), decode_as="udp.port==46000,data")}
    boundary = int(result["restored"]["realtime_ns"])
    n6 = [stamps[f] for s in guarded for f in lanes[s][2]]
    require(not any(wall-10_000_000 <= t <= boundary+10_000_000 for t in n6), "ambiguous N6 frame")
    responses = [e["time_ns"] for e in events if e["event_type"] in probe_trace.REPLIES and e["seq"] in guarded]
    require(not any(restore[0] <= t <= restore[1] for t in responses), "ambiguous return")
    evidence.update(denied_n6_frames=sum(t < wall for t in n6),
                    denied_valid_returns=sum(t < restore[0] for t in responses),
                    delayed_returns=sum(t > restore[1] for t in responses),
                    downlink_drops=result["counts"]["input"]-initial["input"],
                    cut_ns=[str(v-start) for v in cut], restore_ns=[str(v-start) for v in restore],
                    same_sctp=result["sctp_continuous"])
    return evidence


def analyze(run):
    m, intent = load(run/"manifest.json"), load(run/"intent.json")
    mode = intent["assurance"]
    profile = intent.get("profile", "direct")
    require(profile == m["profile"] and profile in ("direct", "routed") and
            intent["trial"] == m["run_id"] == run.name and m["access_stack"] == "OAI" and m["backend"] == "RFsim"
            and m["scenario"] == intent["scenario"] and m["trial_kind"] == intent["trial_kind"]
            and mode in ("control", "rehearsal", "recovery") and m["count"] == 900
            and m["candidate_id"] == intent["candidate_tree"] and m["deployment_id"] == intent["project"]
            and m["intent_sha256"] == hashlib.sha256((run/"intent.json").read_bytes()).hexdigest()
            and m["scenario"] == ("nominal" if mode == "control" else "n3-cut")
            and m["trial_kind"] == ("pilot" if mode == "rehearsal" else "scored"), "trial identity")
    host = load(run/"restoration.json")
    require(host["firewall_equal"] and set(host["inventory_changes"].values()) <= {"timers", "order"}
            and (run/"routes-after.json").exists(), "unresolved restoration")
    lease = run.parents[1]/"deployments"/intent["project"]
    require(load(lease/"released") == [intent["project"], intent["owner"], run.name] and
            len(load(lease/"identities.json")) == (44 if profile == "routed" else 31), "incomplete lease")
    summary, index = probe_trace.analyze(run)
    events = probe_trace.ledger(run/"probe.jsonl", run.name, "sender")
    start = events[0]["planned_ns"]
    require(summary["generator_valid"] and (run/"sender.stderr").read_text() == f"plan_ns={start}\n",
            "invalid offered load")
    history = records(run/"guardian.jsonl")
    require(history[0].get("profile", "direct") == profile and
            sorted(v[1] for v in history[0]["links"].values()) == ["10.63.0.2", n3_guard.endpoint(profile)],
            "wrong N3 guardian profile")
    anchors = records(run/"events.jsonl")
    require([v["event_type"] for v in anchors] == ["ready", "closed", "released"], "missing clock anchors")
    clocks([*anchors, history[0]["clock"], *(history[-1][key] for key in
            ("applied", "confirmed", "removing", "restored") if key in history[-1])])
    samples = records(run/"samples.jsonl")
    before, after = intent["thermal_before"], load(run/"thermal-after.json")
    temperatures = [v["thermal"]["package_mC"] for v in samples]
    result = dict(run=run.name, candidate=m["candidate_id"], mode=mode, deployment=intent["project"],
                  peak_sample_mC=max(temperatures), throttle_delta=after["count"]-before["count"],
                  throttle_ms=after["total_ms"]-before["total_ms"], probe=summary)
    valid = not summary["invalid"] and not summary["socket_error"]
    if mode == "control":
        require([v["event"] for v in history] == ["ready", "unchanged"]
                and history[0]["sctp"] == history[1]["sctp"] and history[0]["baseline"] == history[1]["baseline"],
                "unexpected control history")
        valid &= summary["timely_floor_met"]
    else:
        event = incident(run, events, index, history, start, profile)
        result["incident"] = event
        valid &= (event["same_sctp"] and event["denial_observed"] and event["pre_healthy"]
                  and event["service_recovered"] and not event["denied_n6_frames"]
                  and not event["denied_valid_returns"])
    result["continuity"] = continuity(run)
    result["radio"] = rfsim_trace.analyze(run)
    if profile == "routed":
        from tools import transport_monitor, transport_trace
        require(intent["route_observers"] is True and intent["static_path"] is m["static_path"] is None and
                intent["expected_path"] == m["expected_path"] == "p0" and intent["transport_rehearsal"] is None
                and m["case_id"] == {"control": "QA-03", "rehearsal": "pilot", "recovery": "QA-04"}[mode],
                "wrong routed N3 profile")
        before, after = (load(run/("transport-"+name+".json")) for name in ("ready", "after"))
        transport_trace.verify_state(before, after, "p0")
        transport_trace.verify_dynamic(run, before, after)
        updates = transport_monitor.verify(run, before)
        if mode == "control":
            transport_trace.validate_delivery(summary, True)
        positions, signaling, routing = transport_trace.transit(run, m, before, index, "p0", True)
        result["transport"] = dict(path="p0", transit_positions=sum(map(len, positions.values())),
                                   ngap_per_router=signaling, ospf_frames=routing, route_updates=updates)
        valid &= not result["radio"]["auth_failures"] and not summary["duplicate"]
        if mode != "control":
            cut_end = start+int(event["cut_ns"][1])
            restore_start = start+int(event["restore_ns"][0])
            guarded = {e["seq"] for e in events if e["event_type"] == "sent"
                       and cut_end+S//2 <= e["time_ns"] < restore_start-S//2}
            leaked = {seq for table in positions.values() for seq, _ in table if seq in guarded}
            result["transport"]["guarded_transit_sequences"] = len(leaked)
            valid &= not leaked
    result["criteria_met"] = valid and result["continuity"]["sctp_ngap"] and result["continuity"]["pfcp_session"]
    return result, index


def prerequisite(root, identity, tree, mode, profile="direct", proof=None):
    require(identity and re.fullmatch("[0-9a-f]{32}", identity), "missing prior trial")
    run = root / identity
    require(not run.is_symlink(), "unexpected N3 evidence directory")
    intent = load(run/"intent.json")
    require(intent.get("profile", "direct") == profile and intent["fixture_seal"] == proof,
            "unrelated N3 fixture or profile")
    result, index = analyze(run)
    require(result["mode"] == mode and result["candidate"] == tree and result["criteria_met"]
            and records(run/"correlation.jsonl") == index,
            "prior trial not qualified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--index", type=Path)
    args = parser.parse_args()
    result, index = analyze(args.run)
    if args.index:
        with args.index.open("x") as out:
            for row in index:
                print(json.dumps(row), file=out)
    print(json.dumps(result, indent=2))
