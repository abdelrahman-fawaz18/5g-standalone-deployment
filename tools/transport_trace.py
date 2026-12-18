"""Offline checks for static or OSPF RFsim pilots and the uninterrupted OSPF control. Keep sequence and frame indexes private."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct

from tools import n3_trace, probe_trace, rfsim_trace, transport_plan as plan, transport_runtime
from tools import transport_ospf, transport_routing
from tools.reference_plan import require
from tools.reference_trace import frames, session


def idle(run, name):
    """An empty pcap is admissible only on the independently observed unselected link."""
    log = (run / (name + ".capture")).read_text()
    raw = (run / (name + ".pcap")).read_bytes()
    require(len(raw) == 24 and raw[:4] == bytes.fromhex("d4c3b2a1") and
            struct.unpack_from("<I", raw, 20)[0] == 1 and
            re.search(r"^0 packets captured$", log, re.M) and
            re.search(r"^0 packets dropped by kernel$", log, re.M), "standby traffic or incomplete observer")


def check_index(rows, manifest, tunnels, sent, received):
    positions = {}
    for row in rows:
        src, dst = (row[k].split(",")[0] for k in ("ip.src", "ip.dst"))
        if row["sctp.chunk_type"]:
            require({src, dst} == {plan.GNB, plan.AMF}, "wrong N2 endpoints")
            continue
        seq, up = probe_trace.packet(row, manifest["ue"], manifest["source_port"], tunnels,
                                     manifest["run_id"], sent, "routed")
        key = seq, up
        require(key not in positions, "ambiguous transit copy")
        positions[key] = int(row["frame.number"])
    require(all((seq, up) in positions for seq in received for up in (True, False)), "missing transit payload")
    return positions


def verify_state(before, after, path):
    for state in (before, after):
        transport_runtime.check_links(state)
        for role in (*plan.ROUTERS, "gnb", "upf", "amf"):
            require(before[role]["identity"] == after[role]["identity"], "endpoint restarted")
            rows = state[role]["lookups"]
            if role in plan.ROUTERS:
                expected = (plan.AMF, plan.UPF) if role == plan.ROUTERS[0] else (plan.GNB, plan.GNB)
                require(len(rows) == 2, "incomplete forwarding checks")
                for dst, row in zip(expected, rows):
                    plan.verify_lookup([row], dst, plan.router_route(role, path)[1], path)
            else:
                specs = plan.endpoint_routes(role)
                require(len(rows) == len(specs), "endpoint routes")
                for (prefix, gateway, dev), row in zip(specs, rows):
                    plan.verify_lookup([row], prefix.split("/")[0], gateway, dev or row["dev"])
        gnb = state["gnb"]["addresses"]
        require(len(gnb) == 3 and gnb.get("site0") == [plan.GNB] and gnb.get("lo") == ["127.0.0.1"]
                and ["10.63.0.2"] in gnb.values(), "unexpected direct gNB attachment")


OSPF = ("ip.proto", "ip.ttl", "ospf.version", "ospf.msg", "ospf.srcrouter", "ospf.area_id")


def service_frames(rows, link, *, standby_idle=True):
    """Require observed two-way OSPF Hellos. Everything else must be accounted for as service."""
    left, right, _ = plan.PATHS[link]
    peers = {left: (right, plan.SITE), right: (left, plan.CORE)}
    hellos, service = set(), []
    for row in rows:
        if row["ip.proto"].split(",")[0] != "89":
            service.append(row)
            continue
        src = row["ip.src"]
        require(src in peers and row["ip.dst"] in {peers[src][0], "224.0.0.5", "224.0.0.6"}
                and row["ip.ttl"] == "1" and row["ospf.version"] == "2"
                and row["ospf.area_id"] == "0.0.0.0" and row["ospf.srcrouter"] == peers[src][1]
                and row["ospf.msg"] in {"1", "2", "3", "4", "5"}, "unexpected routing packet")
        if row["ospf.msg"] == "1":
            hellos.add(src)
    require(hellos == peers.keys(), "missing OSPF Hello direction")
    require(not standby_idle or link == "p0" or not service, "service on standby link")
    return service


def verify_dynamic(run, before, after):
    connected = n3_trace.load(run / "connected.json")
    for role in plan.ROUTERS:
        transport_routing.verify_empty(role, connected[role])
        for snapshot in (before, after):
            router = snapshot[role]
            data = router["ospf"]
            require(data["identity"]["net"] == router["identity"]["net"] and
                    all(data[k] == before[role]["ospf"][k] for k in ("identity", "workers")) and
                    set(data["workers"]) == {"zebra", "ospfd"}, "routing process changed")
            lan, = set(router["links"]) - {"lo", *plan.PATHS}
            transport_ospf.verify(role, data, lan)
            remote, gateway, device = plan.router_route(role, "p0")
            routes = [row for row in router["routes"] if row.get("dst") == remote]
            plan.verify_lookup(routes, remote, gateway, device)
            require(routes[0]["protocol"] in ("ospf", "188", 188), "kernel route source changed")


def prerequisite(root, trial, tree):
    require(trial and re.fullmatch("[0-9a-f]{32}", trial), "missing OSPF rehearsal")
    run = root / trial
    intent = n3_trace.load(run / "intent.json")
    require(intent["candidate_tree"] == tree and intent["scenario"] == "ospf-preference"
            and intent["route_observers"] is True and not run.is_symlink(), "wrong rehearsal")
    report, index = analyze(run)
    require(report["mode"] == "ospf-pilot" and report["timely"] == 10
            and index == n3_trace.records(run / "correlation.jsonl"), "unreviewed OSPF rehearsal")
    require(180 * sum(f.stat().st_size for f in run.iterdir() if f.is_file()) < 1024**3, "evidence margin")


def validate_delivery(result, scored):
    if scored:
        require(result["scheduled"] == 900 and result["generator_valid"] and result["timely_floor_met"]
                and not result["invalid"] and result["complete_paths"] == result["timely"] + result["late"],
                "routed control delivery or attribution")
    else:
        require(result["timely"] == result["on_schedule"] == 10 and result["lane_frames"] == [10]*6 and
                not any(result[k] for k in ("invalid", "socket_error", "duplicate", "reordered", "late")),
                "incomplete transport pilot")


def transit(run, m, before, index, path, dynamic):
    """Join four independent link observations to the endpoint index for an unchanged route."""
    load = n3_trace.load
    received = {int(row["seq"]) for row in index if row["rtt_ns"] is not None}
    sent = {e["seq"]: e for e in probe_trace.ledger(run / "probe.jsonl", run.name, "sender")
            if e["event_type"] == "sent"}
    n2, upf = frames(run, "amf"), probe_trace.probe_frames(run, "upf")
    tunnels = session(n2, upf)
    positions, signaling, routing_frames = {}, {}, {}
    for role in plan.ROUTERS:
        for link in plan.PATHS:
            name = role + "-" + link
            anchor, _, dev, expression = load(run / (name + ".scope"))
            require(anchor == before[role]["identity"]["id"] and dev == link and
                    expression == (transport_runtime.OSPF_FILTER if dynamic else transport_runtime.TRANSIT_FILTER),
                    "wrong observation scope")
            if link != path and not dynamic:
                idle(run, name)
                continue
            extra = (*probe_trace.UDP, "sctp.chunk_type", *(OSPF if dynamic else ()))
            rows = frames(run, name, extra, decode_as="udp.port==46000,data")
            if dynamic:
                service = service_frames(rows, link)
                routing_frames[name] = len(rows) - len(service)
                rows = service
                if link != path:
                    continue
            positions[role] = check_index(rows, m, tunnels, sent, received)
            require(session(rows, upf) == tunnels, "wrong session on selected link")
            procedures = Counter((r["ip.src"], r["ip.dst"], r["ngap.procedureCode"]) for r in rows
                                 if r["ngap.procedureCode"])
            require(procedures == Counter((r["ip.src"], r["ip.dst"], r["ngap.procedureCode"])
                                          for r in n2 if r["ngap.procedureCode"]), "N2 path mismatch")
            signaling[role] = sum(procedures.values())
    first, second = plan.ROUTERS
    require(positions[first].keys() == positions[second].keys(), "different selected transit packets")
    for record in index:
        record["transit"] = {role: [table.get((int(record["seq"]), up)) for up in (True, False)]
                             for role, table in positions.items()}
    return positions, signaling, routing_frames


def analyze(run):
    load = n3_trace.load
    m, intent = (load(run / f) for f in ("manifest.json", "intent.json"))
    scored = intent["scenario"] == "ospf-control"
    dynamic = scored or intent["scenario"] == "ospf-preference"
    if scored:
        require(intent["route_observers"] is True and intent["transport_rehearsal"] != run.name,
                "missing route observers or independent rehearsal")
        prior = intent["transport_rehearsal"]
        require(prior and re.fullmatch("[0-9a-f]{32}", prior), "invalid rehearsal identity")
        predecessor = load(run.parent / prior / "intent.json")
        require(predecessor["candidate_tree"] == intent["candidate_tree"] and
                predecessor["scenario"] == "ospf-preference" and predecessor["trial"] == prior and
                predecessor["project"] != intent["project"] and predecessor["owner"] != intent["owner"],
                "rehearsal identity mismatch")
    path = "p0" if dynamic else intent["static_path"]
    require(intent["scenario"] == m["scenario"] == m["case_id"] and
            intent["static_path"] == m["static_path"] and
            (intent["static_path"] is None and m["expected_path"] == intent["expected_path"] == "p0"
             if dynamic else intent["scenario"] == "static-commissioning"), "routing mode changed")
    require(path in plan.PATHS and intent["profile"] == m["profile"] == "routed"
            and m["access_stack"] == "OAI" and m["backend"] == "RFsim" and
            m["trial_kind"] == intent["trial_kind"] == ("scored" if scored else "pilot") and
            m["count"] == intent["count"] == (900 if scored else 10)
            and intent["trial"] == m["run_id"] == run.name and m["candidate_id"] == intent["candidate_tree"]
            and m["intent_sha256"] == hashlib.sha256((run / "intent.json").read_bytes()).hexdigest(),
            "transport pilot identity")
    restoration = load(run / "restoration.json")
    require(restoration["firewall_equal"] and set(restoration["inventory_changes"].values()) <= {"timers", "order"},
            "host reconciliation required")
    events = n3_trace.records(run / "events.jsonl")
    require([v["event_type"] for v in events] == ["ready", "closed", "released"], "incomplete pilot")
    n3_trace.clocks(events)
    before, after = (load(run / ("transport-" + point + ".json")) for point in ("ready", "after"))
    verify_state(before, after, path)
    if dynamic:
        verify_dynamic(run, before, after)
    extra_report = {}
    if intent.get("route_observers"):
        from tools import transport_monitor
        extra_report["observed_route_updates"] = transport_monitor.verify(run, before)
    radio = rfsim_trace.analyze(run)
    continuity = n3_trace.continuity(run)
    require(not radio["auth_failures"] and continuity["sctp_ngap"] and continuity["pfcp_session"],
            "signaling or session discontinuity")
    result, index = probe_trace.analyze(run)
    validate_delivery(result, scored)
    if scored:
        extra_report["delivery"] = {k: v for k, v in result.items() if k != "run_id"}
    positions, signaling, routing_frames = transit(run, m, before, index, path, dynamic)
    mode = "ospf-control" if scored else "ospf-pilot" if dynamic else "static-pilot"
    return dict(profile="routed", mode=mode, link=path, access=radio, timely=result["timely"],
                **extra_report, **({"ospf_frames": routing_frames} if dynamic else {}),
                six_point_positions=sum(result["lane_frames"]), transit_positions=sum(map(len, positions.values())),
                ngap_per_router=signaling, rtt_ns=result["rtt_ns"], inactive_service_frames=0), index


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--index", type=Path)
    args = parser.parse_args()
    summary, index = analyze(args.run)
    if args.index:
        with args.index.open("x") as out:
            for item in index:
                print(json.dumps(item), file=out)
    print(json.dumps(summary, indent=2))
