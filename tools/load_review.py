"""Reconcile a routed load run. Only an explicit series can request a scored review."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from tools import load_profile as profile, load_trace as trace, n3_trace, probe_trace, reference_trace
from tools import rfsim_trace, transport_monitor, transport_trace
from tools.reference_plan import require
from tools.transport_mtu import LANES

S = trace.S


def probe_window(events, index):
    start = events[0]["planned_ns"]
    cohort = [r for r in index if 151 <= int(r["seq"]) <= 750 and r["rtt_ns"] is not None]
    times = sorted(int(r["rtt_ns"]) for r in cohort)
    timely = sum(v <= 2*S for v in times)
    bins = {(v["time_ns"]-start)//S for v in events if v["event_type"] in ("timely", "late")}
    gaps = [i for i in range(89) if i not in bins and i+1 not in bins]
    return dict(opportunities=600, timely=timely, rtt_samples=len(times),
                p95_ns=times[(len(times)*95+99)//100-1] if times else None,
                empty_pairs=gaps, service_met=timely >= 594 and not gaps)


def health(records, start, rate):
    times = [int(v["time_ns"]) for v in records]
    require(times[0] <= start and times[-1] >= start+94*S and
            all(0 < b-a < 2*S for a, b in zip(times, times[1:])), "insufficient sample coverage")
    require(all(not v["thermal"]["alarm"] and v["thermal"]["package_mC"] < v["thermal"]["critical_mC"]
                and v["available_bytes"] > 2*1024**3 and v["disk_free_bytes"] > 4*1024**3
                and set(v["network"]) == {"ue", "data-network", "upf"} for v in records), "health stop")
    require(records[-1]["frame_lines"] > records[0]["frame_lines"], "no observed radio progress")
    scored = [v for v in records if start+15*S <= int(v["time_ns"]) < start+75*S]
    expected = {"radio-gnb", "radio-ue", "probe-sender", "probe-echo"}
    if rate:
        expected.update({"load-client", "load-server"})
    for worker in expected:
        require(len({v["workers"][worker]["start_ticks"] for v in scored}) == 1, "worker identity changed")
    thermal = [v["thermal"] for v in records]
    return dict(samples=len(records), peak_mC=max(v["package_mC"] for v in thermal),
                throttle_ms=thermal[-1]["total_ms"]-thermal[0]["total_ms"],
                lowest_available_bytes=min(v["available_bytes"] for v in records),
                max_sample_gap_ns=max(b-a for a, b in zip(times, times[1:])),
                frame_reports=records[-1]["frame_lines"]-records[0]["frame_lines"])


def identity(run, m, intent, *, interrupted=False, registration=None):
    rate = intent["load_rate"]
    scored = registration is not None
    if scored:
        from tools import load_series
        load_series.validate_entry(registration, intent["candidate_tree"], intent["transport_rehearsal"],
                                   intent["control_run"], rate, False)
        require(registration == m["uplink"] == intent["uplink"] and registration["run_id"] == run.name,
                "unregistered trial")
    else:
        require("uplink" not in m and "uplink" not in intent, "use registered review")
    case = "uplink-" + registration["role"] if scored else ("load-pilot" if rate else "load-control")
    require(type(rate) is int and rate in (0, *profile.RATES) and m["load_rate"] == rate
            and intent["load_image"] == profile.IMAGE and intent["load_seconds"] == profile.SECONDS
            and intent["load_payload"] == profile.SIZE and intent["capture_plan"] == profile.budget()
            and m["scenario"] == m["case_id"] == intent["scenario"] == case
            and intent["trial_kind"] == m["trial_kind"] == ("scored" if scored else "pilot") and m["count"] == intent["count"] == 900
            and m["profile"] == intent["profile"] == "routed" and m["access_stack"] == "OAI"
            and m["backend"] == "RFsim" and m["expected_path"] == intent["expected_path"] == "p0"
            and m["run_id"] == intent["trial"] == run.name and m["candidate_id"] == intent["candidate_tree"]
            and m["deployment_id"] == intent["project"] and m["endpoint"] == profile.ENDPOINT
            and m["intent_sha256"] == hashlib.sha256((run / "intent.json").read_bytes()).hexdigest(),
            "unrecognized load pilot")
    profile.ue_address(m["ue"])
    require(intent["radio_cpus"] == {"gnb": "16-19", "ue": "20-23"}, "unexpected CPU experiment")
    for role, mask in intent["radio_cpus"].items():
        for point in (("ready",) if interrupted else ("ready", "after")):
            status = trace.read_json(run / f"radio-{role}-{point}.json")["status"]
            profile.check_mask(status, mask)
    predecessors = ["transport_rehearsal"]
    if rate or (scored and intent["control_run"]):
        predecessors.append("control_run")
    for key in predecessors:
        prior = intent[key]
        require(isinstance(prior, str) and re.fullmatch("[a-f0-9]{32}", prior) and prior != run.name
                and not (run.parent / prior).is_symlink(), "missing predecessor")
        other = trace.read_json(run.parent / prior / "intent.json")
        require(other["candidate_tree"] == intent["candidate_tree"] and other["trial"] == prior and other["radio_cpus"] == intent["radio_cpus"]
                and all(other[k] != intent[k] for k in ("project", "owner", "watcher"))
                and other["start_monotonic_ns"] < intent["start_monotonic_ns"], "mixed or reused lease")
        if key == "control_run":
            if scored:
                require(other["trial_kind"] == "scored" and other["uplink"]["series"] == registration["series"]
                        and other["uplink"]["contract"] == registration["contract"]
                        and other["uplink"]["role"] == registration["previous_role"], "scored order")
            else:
                require(other["trial_kind"] == "pilot" and
                        other["load_rate"] == (0, *profile.RATES)[profile.RATES.index(rate)], "pilot order")
        else:
            require(other["scenario"] == "ospf-preference", "wrong rehearsal")
    return rate


def background(run, m, rate, start, anchors):
    # Decode both tunnel IDs from N2 first. The independent service reader cross-checks N4 below.
    n2 = reference_trace.frames(run, "amf")
    ids = [int(row["ngap.gTP_TEID"], 16) for row in n2
           if row["ngap.procedureCode"] == "29" and row["ngap.gTP_TEID"]]
    require(len(ids) == 2 and all(ids), "ambiguous tunnel IDs")
    flows = {role: trace.scan(run, role, m["ue"], ids if role in LANES[1:-1] else None) for role in LANES}
    sent, received = trace.summaries(run, m["ue"], rate, next(iter(flows["ue"].ports)))
    trace.compare(list(flows.values()), sent, received)
    helpers = trace.read_json(run / "load-workers.json")
    for name, item in helpers.items():
        target = "ue" if name == "client" else "data-network"
        original, _, device, bpf = trace.read_json(run / (target + ".scope"))
        require(item["target"] == target and original == m["sender" if name == "client" else "responder"]["target"]
                and bpf == profile.packet_filter(m["ue"]), "changed capture or target")
        require(name in ("client", "server") and item["net"] == m["sender" if name == "client" else "responder"]["net"]
                and item["command"] == profile.arguments(name, m["ue"], device, rate),
                "load worker binding")
    require(set(helpers) == {"client", "server"} and
            trace.read_json(run / "load-closed.json")["listener"] is False, "incomplete stream teardown")
    offsets = [int(v["realtime_ns"]) - int(v[k]) for v in anchors[:2] for k in ("earliest_ns", "time_ns")]
    stats = [trace.score(flows["ue"], flows["data-network"], start, rate, delta) for delta in offsets]
    require(all(row == stats[0] for row in stats), "ambiguous arrival at drain boundary")
    return flows, dict(**stats[0], all_sent=sent, all_received=received, control_port=next(iter(flows["ue"].ports)),
                       distinct_by_tap={k: len(v.packets) for k, v in flows.items()})


def review(run, *, registration=None):
    m, intent = (trace.read_json(run / name) for name in ("manifest.json", "intent.json"))
    rate = identity(run, m, intent, registration=registration)
    restored = trace.read_json(run / "restoration.json")
    require(restored["firewall_equal"] and restored["settle_seconds"] == 6 and restored["confirmation_seconds"] == 3
            and set(restored["inventory_changes"].values()) <= {"timers", "order"}
            and set(restored["confirmed_changes"].values()) <= {"timers", "order"},
            "load restoration review required")
    anchors = n3_trace.records(run / "events.jsonl")
    require([v["event_type"] for v in anchors] == ["ready", "closed", "released"], "pilot lifecycle")
    n3_trace.clocks(anchors)
    before, after = [trace.read_json(run / ("transport-" + step + ".json")) for step in ("ready", "after")]
    transport_trace.verify_state(before, after, "p0")
    transport_trace.verify_dynamic(run, before, after)
    transport_monitor.verify(run, before)
    events = probe_trace.ledger(run / "probe.jsonl", run.name, "sender")
    start = events[0]["planned_ns"]
    host = health(n3_trace.records(run / "samples.jsonl"), start, rate)
    flows, load = background(run, m, rate, start, anchors) if rate else ({}, None)
    with reference_trace.service_only(run, flows):
        radio = rfsim_trace.analyze(run)
        state = n3_trace.continuity(run)
        require(not radio["auth_failures"] and state["sctp_ngap"] and state["pfcp_session"], "session changed")
        summary, index = probe_trace.analyze(run)
        require(summary["generator_valid"] and not summary["invalid"], "invalid service generator")
        transport_trace.transit(run, m, before, index, "p0", True)
    window = probe_window(events, index)
    advance = window["service_met"] and (load["rate_valid"] and load["delivery_met"] if rate
                                         else summary["timely_floor_met"])
    if registration is not None:
        # Keep the raw comparison independent of the series' decision to advance.
        host.update(scored_health(n3_trace.records(run / "samples.jsonl"), intent, m["hz"]))
        window["full_record"] = {key: summary[key] for key in (
            "scheduled", "on_schedule", "timely", "late", "missing", "duplicate",
            "socket_error", "reordered", "complete_paths", "rtt_ns", "max_dispatch_gap_ns")}
        require(summary["complete_paths"] == summary["timely"] + summary["late"], "missing probe path")
    return dict(run_id=run.name, pilot_only=registration is None, rate=rate, host=host, probe=window,
                all_timely=summary["timely"], load=load, advance=advance)


def scored_health(rows, intent, hz):
    """Expose scheduling, memory and packet counter evidence on each scored run."""
    require(type(hz) is int and hz > 0, "invalid clock frequency")
    elapsed = (int(rows[-1]["time_ns"]) - int(rows[0]["time_ns"])) / S
    for row in rows:
        for name, mask in intent["radio_cpus"].items():
            require(row["radio_limits"]["radio-" + name]["cpus"] == mask, "CPU set drift")
    peaks, usage = {}, {}
    for worker in sorted(set().union(*(row["workers"] for row in rows))):
        records = [row["workers"][worker] for row in rows if worker in row["workers"]]
        require(len({r["start_ticks"] for r in records}) == 1, "replaced worker")
        peaks[worker] = max(r["rss_bytes"] for r in records)
        usage[worker] = (records[-1]["cpu_ticks"] - records[0]["cpu_ticks"]) / hz
    return dict(elapsed_s=elapsed, peak_rss=peaks, worker_cpu_s=usage,
                min_disk_bytes=min(row["disk_free_bytes"] for row in rows),
                network_changed=any(row["network"] != rows[0]["network"] for row in rows),
                swap_changed=any(row["swap"] != rows[0]["swap"] for row in rows))


def diagnose_stop(run):
    """Diagnose an incomplete thermal pilot, including in-flight data. No score or promotion."""
    m, intent = (trace.read_json(run / name) for name in ("manifest.json", "intent.json"))
    rate = identity(run, m, intent, interrupted=True)
    samples = n3_trace.records(run / "samples.jsonl")
    last = samples[-1]
    require(rate and last["thermal"]["package_mC"] >= last["thermal"]["critical_mC"]
            and not (run / "probe.jsonl").exists(), "expected a stopped, incomplete load pilot")
    n2 = reference_trace.frames(run, "amf")
    ids = [int(row["ngap.gTP_TEID"], 16) for row in n2
           if row["ngap.procedureCode"] == "29" and row["ngap.gTP_TEID"]]
    require(len(ids) == 2 and all(ids), "missing tunnel identity")
    flows = {role: trace.scan(run, role, m["ue"], ids if role in LANES[1:-1] else None) for role in LANES}
    tx = trace.read_json(run / "client.json")
    rx = json.loads((run / "server.json").read_text(), object_pairs_hook=trace.server_fields)
    require(tx.get("error") and rx.get("error") and tx["start"]["cookie"] == rx["start"]["cookie"],
            "expected an interrupted iperf pair")
    sent, received = tx["end"]["sum_sent"]["bytes"], rx["end"]["sum_received"]["bytes"]
    require(sent % profile.SIZE == received % profile.SIZE == 0, "invalid stopped counts")
    trace.compare(list(flows.values()), sent // profile.SIZE, received // profile.SIZE)
    with reference_trace.service_only(run, flows):
        require(tuple(ids) == reference_trace.session(n2, probe_trace.probe_frames(run, "upf")),
                "N2 and N4 disagree")
        # The interrupted sender never flushed its ledger. Inspect captured bytes only.
        common = None
        for role in LANES:
            seen = set()
            for row in probe_trace.probe_frames(run, role):
                if row["pfcp.msg_type"] or not row["udp.payload"]:
                    continue
                raw = bytes.fromhex(row["udp.payload"].split(",")[-1].replace(":", ""))
                require(len(raw) == 128, "unexpected service payload")
                seq, wire = probe_trace.HEADER.unpack_from(raw)[5:7]
                key = probe_trace.packet(row, m["ue"], m["source_port"], ids if role in LANES[1:-1] else None,
                                         run.name, {seq: {"wire_ns": wire}}, "routed")
                seen.add((*key, wire))
            common = seen if common is None else common & seen
        echoes = {seq for seq, up, wire in common if up and (seq, False, wire) in common}
    stop = int(last["time_ns"])
    stamps = [data[0][0] for data in flows["ue"].packets.values()]
    return dict(diagnostic_only=True, advance=False, samples=len(samples),
                stop_elapsed_ns=stop-int(samples[0]["time_ns"]), peak_mC=last["thermal"]["package_mC"],
                captured_echo_chains=len(echoes), captured_sends=len(stamps),
                captured_through_n6=len(flows["data-network"].packets), sends_after_sample=sum(t > stop for t in stamps),
                final_send_minus_sample_ns=max(stamps)-stop)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true")
    mode.add_argument("--diagnose-stop", action="store_true")
    args = parser.parse_args()
    report = diagnose_stop(args.run) if args.diagnose_stop else review(args.run)
    if args.record:
        with (args.run / "load-review.json").open("x") as out:
            json.dump(report, out, indent=2)
    report.pop("run_id", None)
    print(json.dumps(report, indent=2))
