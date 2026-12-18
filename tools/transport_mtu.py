"""Attribute an independent DF size sweep. Never count these packets as service echoes."""

import argparse
from collections import Counter
import errno
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import struct

from tools import n3_trace, probe_trace, rfsim_trace, transport_monitor, transport_plan as plan
from tools import transport_runtime, transport_trace
from tools.reference_plan import require
from tools.reference_trace import frames, session

SIZES = [156, 1399, 1400, 1401, 1455, 1456, 1457, 1499, 1500, 1501, 156] * 3
LANES = ("ue", "site-router-p0", "core-router-p0", "upf", "data-network")


def prerequisite(root, control):
    require(control and re.fullmatch("[a-f0-9]{32}", control), "specify the reviewed routed control")
    run = root / control
    require(not run.is_symlink(), "control path")
    result, index = transport_trace.analyze(run)
    require(result["mode"] == "ospf-control" and result["delivery"]["timely_floor_met"]
            and index == n3_trace.records(run / "correlation.jsonl"), "unverified prior control")


def payload(rid, seq, direction):
    require(1 <= seq <= len(SIZES) and direction in ("U", "D"), "invalid size probe")
    size = SIZES[seq-1]
    return (b"SA-MTU1" + direction.encode() + bytes.fromhex(rid) + struct.pack("!BBH", seq, 0, size)
            + bytes((pos+seq) % 256 for pos in range(28, size-28)))


def records(run, label, source):
    log = probe_trace.ledger(run / label, run.name, source)
    sends, arrivals = {}, set()
    for row in log[:-1]:
        seq = row["seq"]
        require(1 <= seq <= len(SIZES), "invalid ledger sequence")
        kind = row["event_type"]
        if kind == "received":
            require(not row["errno"] and seq not in arrivals, "ambiguous receipt")
            arrivals.add(seq)
            continue
        require(seq == len(sends)+1 and ((kind == "sent" and not row["errno"]) or
                (kind == "send_error" and row["errno"] == errno.EMSGSIZE)), "unexpected send or socket error")
        if seq == 1:
            start = row["planned_ns"]
        require(row["planned_ns"] == start+(seq-1)*probe_trace.PERIOD and
                row["planned_ns"] <= row["wire_ns"] <= row["time_ns"] and
                row["wire_ns"] < row["planned_ns"]+probe_trace.PERIOD, "stale size attempt")
        sends[seq] = row
    require(len(sends) == len(SIZES) and log[-1]["time_ns"] >= sends[len(SIZES)]["time_ns"]+5_000_000_000,
            "incomplete sweep or drain")
    return sends, arrivals


def ip(packet):
    require(len(packet) >= 20 and packet[0] == 0x45, "unexpected IPv4 options or version")
    total, ident, flags = struct.unpack_from("!HHH", packet, 2)
    return str(IPv4Address(packet[12:16])), str(IPv4Address(packet[16:20])), total, ident, flags


def first(data, outer, manifest, tunnels):
    """Decode even a first fragment. Compare every available byte of the application pattern."""
    a, b, total, ident, flags = ip(data)
    require(data[9] == 17 and not flags & 0x1fff and len(data) == total, "invalid first fragment")
    src, dst, udp_size = struct.unpack_from("!HHH", data, 20)
    inner = data
    if outer:
        require(dst == 2152 and len(data) >= 36, "unexpected outer port")
        tag, kind, length, tunnel = struct.unpack_from("!BBHI", data, 28)
        require(tag >> 4 == 3 and kind == 255 and length+16 == udp_size, "GTP-U header")
        cursor = 40 if tag & 7 else 36
        extension = data[39] if tag & 4 else 0
        while extension:
            require(cursor < len(data) and 0 < data[cursor]*4 <= len(data)-cursor, "extension bound")
            cursor += data[cursor] * 4
            extension = data[cursor-1]
        inner = data[cursor:]
    left, right, length, _, inner_flags = ip(inner)
    require(inner[9] == 17 and inner_flags == 0x4000 and len(inner) >= 56, "expected inner IPv4 DF")
    sp, dp, size = struct.unpack_from("!HHH", inner, 20)
    down = sp == 46000
    peers = ((manifest["ue"], manifest["source_port"]), (manifest["endpoint"], 46000))
    require(((left, sp), (right, dp)) == (peers[::-1] if down else peers) and size+20 == length,
            "wrong service tuple")
    if outer:
        pair = (plan.GNB, plan.UPF)
        require((a, b) == (pair[::-1] if down else pair) and tunnel == tunnels[int(down)]
                and length+cursor == udp_size+20, "tunnel or length changed")
    key = ("D" if down else "U", inner[52])
    expected = payload(manifest["run_id"], key[1], key[0])
    require(len(expected) == size-8 and expected.startswith(inner[28:]), "payload mismatch")
    more = bool(flags & 0x2000)
    require(more == (total < udp_size+20) and total <= udp_size+20, "first fragment extent")
    if more:
        require(outer and not flags & 0x4000 and (total-20) % 8 == 0, "illegal fragmentation")
    return key, dict(expected_ip=udp_size+20, first_length=total, complete=not more,
                     fragmented=more, frames=[]), expected[len(inner)-28:]


def inspect(run, name, manifest, tunnels, count):
    """Parse the tcpdump Ethernet or raw IPv4 records independently of IP reassembly."""
    outer = name not in ("ue", "data-network")
    found, pending = {}, {}
    with (run / (name + ".pcap")).open("rb") as stream:
        header = stream.read(24)
        require(header[:4] == bytes.fromhex("d4c3b2a1"), "capture format")
        link, = struct.unpack_from("<I", header, 20)
        require(link in (1, 101), "unsupported capture link")
        for frame in range(1, count+1):
            _, _, cap, length = struct.unpack("<IIII", stream.read(16))
            require(0 < cap == length <= 65535, "capture record")
            packet = stream.read(cap)
            require(len(packet) == cap, "truncated frame")
            if link == 1:
                require(packet[12:14] == b"\x08\x00", "non-IPv4 frame")
                packet = packet[14:]
            if packet[9] != 17:
                require(outer and packet[9] in (89, 132), "unexpected protocol")
                continue
            a, b, length, ident, flags = ip(packet)
            require(len(packet) == length or length < len(packet) == 46, "IP length")
            packet = packet[:length]
            offset = 8*(flags & 0x1fff)
            ref = a, b, ident
            if offset:
                require(ref in pending and not flags & 0x6000, "unknown or unexpected follow-on fragment")
                key, start, remaining = pending.pop(ref)
                require(offset == start and packet[20:] == remaining, "fragment gap or changed bytes")
                found[key]["complete"] = True
                found[key]["frames"].append(frame)
                continue
            if name == "upf" and {a, b} == {plan.UPF, "172.28.0.18"}:
                require(struct.unpack_from("!HH", packet, 20) == (8805, 8805), "wrong PFCP scope")
                continue
            key, info, remaining = first(packet, outer, manifest, tunnels)
            require(key not in found and ref not in pending, "duplicate or ambiguous IP datagram")
            info["frames"].append(frame)
            found[key] = info
            if remaining:
                pending[ref] = key, length-20, remaining
        require(not stream.read(1), "capture count mismatch")
    return found


def analyze(run):
    load = n3_trace.load
    m, intent = load(run / "manifest.json"), load(run / "intent.json")
    require(m["run_id"] == run.name == intent["trial"] and m["size_profile"] == intent["size_profile"] == SIZES
            and m["backend"] == "RFsim" and m["access_stack"] == "OAI" and m["endpoint"] == "10.62.0.10"
            and m["ue"] == load(run / "session.json")["address"] and m["binaries"] == intent["binaries"]
            and set(m["binaries"]) == {"sa-mtu"} and intent["static_path"] is None
            and m["trial_kind"] == intent["trial_kind"] and intent["expected_path"] == "p0"
            and m["scenario"] == intent["scenario"] == "ospf-mtu" and m["trial_kind"] == "size-sweep"
            and m["profile"] == "routed" and m["count"] == intent["count"] == len(SIZES)
            and m["candidate_id"] == intent["candidate_tree"] and m["expected_path"] == "p0"
            and m["intent_sha256"] == hashlib.sha256((run / "intent.json").read_bytes()).hexdigest(),
            "sweep identity")
    require(re.fullmatch("[a-f0-9]{32}", intent["control_run"]) and intent["control_run"] != run.name,
            "invalid control reference")
    control = load(run.parent / intent["control_run"] / "intent.json")
    require(control["scenario"] == "ospf-control" and control["trial"] == intent["control_run"]
            and control["project"] != intent["project"] and control["owner"] != intent["owner"],
            "control not independent")
    restore = load(run / "restoration.json")
    require(restore["firewall_equal"] and set(restore["inventory_changes"].values()) <= {"timers", "order"},
            "host review required")
    events = n3_trace.records(run / "events.jsonl")
    require([e["event_type"] for e in events] == ["ready", "closed", "released"], "sweep incomplete")
    n3_trace.clocks(events)
    before, after = (load(run / ("transport-" + p + ".json")) for p in ("ready", "after"))
    transport_trace.verify_state(before, after, "p0")
    transport_trace.verify_dynamic(run, before, after)
    transport_monitor.verify(run, before)
    continuity = n3_trace.continuity(run)
    require(not rfsim_trace.analyze(run)["auth_failures"] and continuity["pfcp_session"]
            and continuity["sctp_ngap"], "session changed")
    upf = probe_trace.probe_frames(run, "upf")
    tunnels = session(frames(run, "amf"), upf)
    taps = {}
    for name in (*LANES, "site-router-p1", "core-router-p1"):
        rows = frames(run, name, (*transport_trace.OSPF, "sctp.chunk_type"), decode_as="udp.port==46000,data")
        if "-router-" in name:
            role, link = name.rsplit("-", 1)
            cid, _, dev, expression = load(run / (name + ".scope"))
            require(cid == before[role]["identity"]["id"] and dev == link and
                    expression == transport_runtime.MTU_FILTER, "unexpected transit observer")
            service = transport_trace.service_frames(rows, link)
            if link == "p1":
                continue
            require(session(service, upf) == tunnels, "wrong transit session")
        taps[name] = inspect(run, name, m, tunnels, len(rows))
    uplink, received_down = records(run, "probe.jsonl", "mtu-ue")
    downlink, received_up = records(run, "echo.jsonl", "mtu-n6")
    matrix, index = {}, []
    for direction, sends, received in (("U", uplink, received_up), ("D", downlink, received_down)):
        order = LANES if direction == "U" else LANES[::-1]
        counts = {}
        for seq, event in sends.items():
            positions = {role: taps[role].get((direction, seq)) for role in order}
            present = [role for role in order if positions[role]]
            require(present == list(order[:len(present)]), "missing middle observation")
            arrived = seq in received
            require(arrived == bool(positions[order[-1]]), "endpoint and capture disagree")
            fragmented = any(v and v["fragmented"] for v in positions.values())
            if event["errno"]:
                require(not present, "locally rejected packet on wire")
                outcome = "local EMSGSIZE"
            else:
                require(present, "unobserved successful send")
                outcome = ("delivered" if arrived else "last at " + present[-1])
                if fragmented:
                    outcome += " with outer fragments"
            if arrived:
                require(all(v["complete"] for v in positions.values()), "incomplete delivered datagram")
            size = SIZES[seq-1]
            counts.setdefault(size, Counter())[outcome] += 1
            index.append(dict(direction=direction, sequence=seq, inner_ip=size, outcome=outcome, positions=positions))
        matrix[direction] = counts
    return matrix, index


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--index", type=Path, required=True)
    args = parser.parse_args()
    matrix, index = analyze(args.run)
    with args.index.open("x") as out:
        for entry in index:
            print(json.dumps(entry), file=out)
    print(json.dumps(matrix, indent=2))
