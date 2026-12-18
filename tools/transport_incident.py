"""Offline routed control and guarded link trials. Immutable slots, directional paths and clock bounds."""

import argparse
from collections import Counter
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re

from tools import n3_trace, probe_trace, rfsim_trace, transport_capture, transport_monitor
from tools import transport_plan as plan, transport_protection, transport_rehearsal, transport_runtime
from tools import transport_trace
from tools.reference_plan import require
from tools.reference_trace import frames, session

S = 1_000_000_000
load, records = n3_trace.load, n3_trace.records


def route_times(rows, role, start, edges):
    """Quote the end of the first matching sample as an upper bound, never the installation instant."""
    require(len(rows) > 2 and rows[0]["earliest_ns"] <= start and rows[-1]["latest_ns"] >= start+90*S,
            "insufficient FIB coverage")
    require(all(0 <= b["earliest_ns"]-a["latest_ns"] <= 150_000_000 for a, b in zip(rows, rows[1:])),
            "route observation gap")
    choices, down = [], []
    for row in rows:
        require(row["event"] == "sample" and 0 <= row["latest_ns"]-row["earliest_ns"] <= 50_000_000
                and row["links"]["p1"] == [True, True] and len(row["routes"]) == 2, "invalid sample")
        admin, carrier = row["links"]["p0"]
        require(admin == (carrier or role == plan.ROUTERS[1]), "unexpected administrative change")
        down.append(not carrier)
        choice = []
        for device, gateway in row["routes"]:
            if device != "unreachable":
                require(device in plan.PATHS and gateway == plan.router_route(role, device)[1], "unknown next hop")
            choice.append(device)
        choices.append(choice)
    if not edges:
        require(not any(down) and all(c == ["p0", "p0"] for c in choices), "disturbed control")
        return dict(samples=len(rows))
    cut, restore = edges
    require(any(down), "no carrier loss")
    first, last = down.index(True), len(down)-1-down[::-1].index(True)
    require(0 < first < last < len(rows)-1 and all(down[first:last+1]), "flapping or unresolved link")
    summary = dict(samples=len(rows))
    for tag, edge, i, path, budget in (("backup", cut, first, "p1", 5), ("return", restore, last+1, "p0", 30)):
        require(rows[i]["latest_ns"] >= edge[0] and rows[i-1]["earliest_ns"] <= edge[1] and
                rows[i]["latest_ns"]-edge[0] <= 200_000_000, "carrier event inconsistent with guardian")
        observed = next((r["latest_ns"] for r, choice in zip(rows, choices)
                         if r["earliest_ns"] > edge[1] and choice == [path, path]
                         and r["links"]["p0"][1] == (path == "p0")), None)
        require(observed is not None, "forwarding change missing")
        summary[tag] = dict(carrier_upper_ns=rows[i]["latest_ns"]-edge[0],
                            forwarded_by_ns=observed-edge[0], within_budget=observed-edge[0] <= budget*S)
    for r, choices_at in zip(rows, choices):
        early, late = r["earliest_ns"], r["latest_ns"]
        if late < cut[0] or early >= start+80*S:
            require(choices_at == ["p0", "p0"], "unstable primary route")
        if early >= start+38*S and late < restore[0]:
            require(choices_at == ["p1", "p1"], "unstable backup route")
    return summary


def route_evidence(run, before, after, start, edges, clocks):
    estimates = {}
    for role in plan.ROUTERS:
        history = records(run/("fib-"+role+".jsonl"))
        first, last = history[0], history[-1]
        require(first["event"] == "ready" and last["event"] == "closed" and first["role"] == role and
                first["trial"] == run.name and first["net"] == before[role]["identity"]["net"] and
                first["indices"] == {k: before[role]["links"][k]["ifindex"] for k in plan.PATHS},
                "observer target or closure")
        clocks.extend([first["clock"], last["clock"]])
        estimates[role] = route_times(history[1:-1], role, start, edges)
        status = (run/("monitor-"+role+".status")).read_text().splitlines()
        changes = (run/("monitor-"+role+".events")).read_text().splitlines()
        prefix = plan.router_route(role, "p0")[0]
        require(status[0] == "ready " + first["net"] and status[-1] == "closed"
                and any(prefix in row.split() for row in changes), "missing event stream")
        require(not any(re.search(r"\bp1:.*(NO-CARRIER|state DOWN)", row) for row in changes),
                "backup link disturbance")
        if edges:
            require(sum(prefix in row.split() for row in changes) >= 3, "route replacement events missing")
    if not edges:
        transport_monitor.verify(run, before)
    surveys = [load(run/("survey-"+name+".json")) for name in ("before", "during", "after")]
    require(len({tuple(s["association"]) for s in surveys}) == 1, "SCTP association changed")
    for survey, (lo, hi) in zip(surveys, ((25, 30), (38, 48), (80, 90)), strict=True):
        path = "p1" if edges and lo == 38 else "p0"
        require(start+lo*S <= survey["earliest_ns"] <= survey["latest_ns"] < start+hi*S and
                survey["path"] == path and all(transport_protection.selected(r, survey["routers"][r], path)
                                              for r in plan.ROUTERS), "route survey mismatch")
    for role in plan.ROUTERS:
        snapshots = [before[role]["ospf"], *(s["routers"][role] for s in surveys), after[role]["ospf"]]
        age = []
        for data in snapshots:
            peer, = [n for peers in data["neighbors"]["neighbors"].values() for n in peers
                     if n["ifaceName"].startswith("p1:") and n["converged"] == "Full"]
            age.append(peer["upTimeInMsec"])
        require(age == sorted(age) and age[-1]-age[0] >= 90_000, "backup adjacency reset")
    return estimates


def traffic(run, m, before, sent, index, edges, clocks):
    amf, upf = frames(run, "amf"), probe_trace.probe_frames(run, "upf")
    tunnels = session(amf, upf)
    transit, counts, first_wire = {}, {}, {}
    offset = min(int(c['realtime_ns'])-int(c.get('latest_ns', c.get('time_ns'))) for c in clocks)
    for role in plan.ROUTERS:
        paths = {}
        procedures = Counter()
        for link in plan.PATHS:
            name = role+"-"+link
            target, _, device, expr = load(run/(name+".scope"))
            number = before[role]["links"][link]["ifindex"]
            require(target == before[role]["identity"]["id"] and device == "any" and
                    expr == transport_capture.expression(number, transport_runtime.OSPF_FILTER), "tap scope")
            raw_count = sum(1 for _ in transport_capture.packets(run/(name+".pcap"), number))
            rows = frames(run, name, (*probe_trace.UDP, "sctp.chunk_type", "frame.time_epoch", *transport_trace.OSPF),
                          decode_as="udp.port==46000,data")
            require(raw_count == len(rows) < 2000, "capture count or limit")
            service = transport_trace.service_frames(rows, link, standby_idle=not edges)
            positions = transport_trace.check_index(service, m, tunnels, sent, set())
            for key, frame in positions.items():
                require(key not in paths, "duplicate transit copy on two links")
                paths[key] = [link, frame]
                if edges:
                    cut, restore = edges
                    stamp = int(Decimal(rows[frame-1]["frame.time_epoch"])*S)
                    # Bound realtime conversion by the clock checks. Near an edge, use sender time for eligibility.
                    upper = stamp-offset+10_000_000
                    eligible = sent[key[0]]["wire_ns"]
                    if link == "p1":
                        require(upper >= cut[0] and eligible < restore[0]+30*S, "unexpected backup payload")
                    edge = cut if link == "p1" else restore
                    if eligible > edge[1]:
                        label = name+("-up" if key[1] else "-down")
                        first_wire.setdefault(label, dict(sequence=key[0], frame=frame, upper_ns=upper-edge[0]))
            procedures.update((r["ip.src"], r["ip.dst"], r["ngap.procedureCode"])
                              for r in service if r["ngap.procedureCode"])
            if link == "p0":
                require(session(service, upf) == tunnels, "changed transit tunnel setup")
            counts[name] = dict(data=len(positions), ospf=len(rows)-len(service), sctp=len(service)-len(positions))
        require(procedures == Counter((r["ip.src"], r["ip.dst"], r["ngap.procedureCode"])
                                      for r in amf if r["ngap.procedureCode"]), "NGAP transit mismatch")
        transit[role] = paths
    for item in index:
        seq = int(item["seq"])
        item["transit"] = {role: [table.get((seq, up)) for up in (True, False)]
                           for role, table in transit.items()}
        for direction in (0, 1):
            a, b = (item["transit"][role][direction] for role in plan.ROUTERS)
            require(not (a and b) or a[0] == b[0], "invalid cross-link packet")
            if item["rtt_ns"] is not None:
                require(a and b, "missing transit evidence for reply")
    if edges:
        require(len(first_wire) == 8 and all(v["upper_ns"] > 0 for v in first_wire.values()),
                "directional selected-path payload missing")
    return counts, first_wire


def score(index, sent, timely, edges):
    """A recovered echo must take the intended link in both directions, at both observers."""
    def complete(item, path):
        return all(pair and pair[0] == path for role in plan.ROUTERS for pair in item["transit"][role])

    paths = {path: {int(row["seq"]) for row in index if complete(row, path)} & timely.keys()
             for path in plan.PATHS}
    def count(path, first, last):
        return len(paths[path].intersection(range(first, last+1)))

    a = count("p0", 51, 250)
    b = count("p1" if edges else "p0", 381, 480)
    c = count("p0", 801, 900)
    result = dict(primary=a, middle=b, final=c, stable=a >= 198 and b >= 99 and c >= 99)
    if not edges:
        return result
    cut, restore = edges
    for label, edge, path, budget in (("backup", cut, "p1", 5), ("return", restore, "p0", 30)):
        stop = restore[0] if path == "p1" else max(timely.values(), default=0)+1
        valid = {s for s in paths[path] if sent[s]["wire_ns"] > edge[1] and timely[s] < stop}
        first = next((s for s in sorted(valid) if set(range(s, s+10)) <= valid), None)
        delay = timely[first]-edge[0] if first else None
        confirmation = max(timely[s] for s in range(first, first+10))-edge[0] if first else None
        if first:
            require(not timely[first]-edge[1] <= budget*S < delay, "recovery budget straddled")
        result[label] = dict(first_sequence=first, first_upper_ns=delay, confirmation_upper_ns=confirmation,
                             within_budget=first is not None and delay <= budget*S)
    return result


def analyze(run):
    intent, m = load(run/"intent.json"), load(run/"manifest.json")
    mode = intent["scenario"]
    interrupt = mode in {"link-pilot", "link-trial"}
    require(re.fullmatch("[0-9a-f]{32}", run.name) and intent["trial"] == m["run_id"] == run.name
            and mode == m["scenario"] == m["case_id"] and mode in {"link-control", "link-pilot", "link-trial"}
            and intent["profile"] == m["profile"] == "routed" and m["access_stack"] == "OAI"
            and m["backend"] == "RFsim" and m["candidate_id"] == intent["candidate_tree"]
            and m["intent_sha256"] == hashlib.sha256((run/"intent.json").read_bytes()).hexdigest()
            and intent["count"] == m["count"] == 900 and intent["static_path"] is None
            and intent["trial_kind"] == m["trial_kind"] == ("pilot" if mode == "link-pilot" else "scored")
            and intent["cut_seconds"] == ([30, 50, 52] if interrupt else None)
            and intent["expected_path"] == m["expected_path"] == "p0" and intent["route_observers"] is True
            and m["binaries"] == intent["binaries"] and m["deployment_id"] == intent["project"],
            "link trial identity")
    if mode == "link-trial":
        from tools.transport_series import check_pilot_identity
        check_pilot_identity(run.parent, intent["transport_rehearsal"], intent["size_run"],
                             intent["fixture_seal"], intent["binaries"], intent["inputs"])
    else:
        require(intent["transport_rehearsal"] is None, "unexpected pilot reference")
    if interrupt:
        prior = intent["control_run"]
        require(re.fullmatch("[a-f0-9]{32}", prior) and prior != run.name, "invalid control ID")
        control = load(run.parent/prior/"intent.json")
        require(control["scenario"] == "link-control" and control["trial"] == prior and
                control["candidate_tree"] == intent["candidate_tree"] and control["fixture_seal"] == intent["fixture_seal"]
                and control["size_run"] == intent["size_run"] and control["binaries"] == intent["binaries"]
                and control["project"] != intent["project"] and control["owner"] != intent["owner"],
                "incompatible control")
    restoration = load(run/"restoration.json")
    require(restoration["firewall_equal"] and set(restoration["inventory_changes"].values()) <= {"timers", "order"},
            "host reconciliation required")
    events = records(run/"events.jsonl")
    require([v["event_type"] for v in events] == ["ready", "closed", "released"], "incomplete trial")
    before, after = (load(run/("transport-"+point+".json")) for point in ("ready", "after"))
    transport_trace.verify_state(before, after, "p0")
    transport_trace.verify_dynamic(run, before, after)
    continuity = n3_trace.continuity(run)
    require(not rfsim_trace.analyze(run)["auth_failures"] and continuity["sctp_ngap"] and
            continuity["pfcp_session"], "session discontinuity")
    ledger = probe_trace.ledger(run/"probe.jsonl", run.name, "sender")
    result, sent, _ = probe_trace.reduce_sender(ledger, 900)
    timely = {v["seq"]: v["time_ns"] for v in ledger if v["event_type"] == "timely"}
    start = ledger[0]["planned_ns"]
    proof = load(run/"authorization.json")
    history = records(run/"link-guard.jsonl")
    target = transport_rehearsal.identity(before[plan.ROUTERS[0]]["links"])
    require([v["event"] for v in history] == (["ready", "armed", "restored"] if interrupt else ["ready", "unchanged"])
            and history[0]["trial"] == run.name == proof["trial"] and proof["start_ns"] == start
            and proof["baseline_count"] >= 198 and history[0]["links"] == target
            and history[0]["net"] == before[plan.ROUTERS[0]]["identity"]["net"], "guardian records")
    clocks = [*events, history[0]["clock"]]
    edges = None
    if interrupt:
        armed, inverse = history[1:]
        require(armed == proof["armed"] and armed["trial"] == run.name and armed["inverse"] == "p0 up" and
                armed["target"] == inverse["target"] == target["p0"] and inverse["cause"] == "scheduled" and
                [int(armed[k+"_ns"]) for k in ("cut", "restore", "expiry")] == [start+k*S for k in (30, 50, 52)],
                "unscheduled or incomplete inverse")
        edges = [n3_trace.edge(inverse[a], inverse[b], start+t*S)
                 for a, b, t in (("applied", "confirmed", 30), ("removing", "restored", 50))]
        clocks.extend(inverse[k] for k in ("applied", "confirmed", "removing", "restored"))
    else:
        require(proof["armed"] is None and intent["control_run"] is None, "armed control")
        clocks.append(history[-1]["clock"])
    routes = route_evidence(run, before, after, start, edges, clocks)
    n3_trace.clocks(clocks)
    delivery, index = probe_trace.analyze(run)
    require(delivery["scheduled"] == len(sent) == 900 and result["generator_valid"] and
            not any(result[k] for k in ("socket_error", "invalid", "duplicate")), "unreliable workload")
    if not interrupt:
        transport_trace.validate_delivery(delivery, True)
    counts, first_wire = traffic(run, m, before, sent, index, edges, clocks)
    metrics = score(index, sent, timely, edges)
    passed = metrics["stable"] and (not interrupt or all(metrics[path]["within_budget"] and
               all(r[path]["within_budget"] for r in routes.values()) for path in ("backup", "return")))
    if interrupt:
        passed = passed and all(v["upper_ns"] <= 30*S for k, v in first_wire.items() if "-p0-" in k)
    summary = dict(mode=intent["scenario"], passed=passed, routes=routes, delivery=result, first_wire=first_wire,
                   service=metrics, counts=counts, endpoint_positions=sum(delivery["lane_frames"]),
                   edge_width_ns=[hi-lo for lo, hi in edges] if edges else [])
    return summary, index


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--index", type=Path, required=True)
    args = parser.parse_args()
    result, index = analyze(args.run)
    with args.index.open("x") as stream:
        for row in index:
            print(json.dumps(row), file=stream)
    print(json.dumps(result, indent=2))
