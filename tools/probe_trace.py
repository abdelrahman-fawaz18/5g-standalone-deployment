"""Offline nominal UDP reducer. Never authorizes deployment or assigns a release verdict."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import zlib

from tools.reference_plan import require
from tools.transport_plan import gnb_address, UPF
from tools.reference_trace import frames, session

PERIOD = 100_000_000
HEADER = struct.Struct("!4sBBH16sQQHHI")
UDP = ("udp.srcport", "udp.dstport", "udp.length", "udp.payload", "gtp.message")
TAPS = ("ue", "upf", "data-network")
SLOTS = {"sent", "send_error", "miss"}
REPLIES = {"timely", "late", "duplicate"}


def probe_frames(run, role):
    # Keep N3, NGAP and PFCP dissection. The application owns UDP 46000, including CLTP-like bytes.
    return frames(run, role, UDP, decode_as="udp.port==46000,data")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def ledger(path, run_id, source):
    def number(value):
        require(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value)
                and int(value) < 2**64, "invalid integer")
        return int(value)

    records = []
    for line in path.read_text().splitlines():
        e = json.loads(line, object_pairs_hook=unique)
        require(e["schema_version"] == "1.0" and e["record_type"] == "probe" and e["source"] == source
                and e["run_id"] == run_id and e["clock_domain"] == "monotonic", "wrong ledger identity")
        for key in ("event_index", "seq", "time_ns", "planned_ns", "wire_ns"):
            e[key] = number(e[key])
        require(e["event_index"] == len(records) + 1 and type(e["reordered"]) is bool and
                type(e["errno"]) is int and e["errno"] >= 0, "event index or type")
        require(not records or records[-1]["time_ns"] <= e["time_ns"], "clock reversed")
        records.append(e)
    require(records and records[-1]["event_type"] == "complete" and len(records) <= 8192,
            "incomplete ledger")
    return records


def reduce_sender(events, count):
    sent, first, stats = {}, {}, Counter()
    previous, highest, start, last_attempt = None, 0, None, 0
    maximum_gap = 0
    for e in events[:-1]:
        kind, seq, at, wire = (e[k] for k in ("event_type", "seq", "time_ns", "wire_ns"))
        require((e["errno"] > 0) == (kind in {"socket_error", "send_error"}), "error status")
        require(not e["reordered"] or kind in {"timely", "late"}, "unexpected reordering flag")
        if kind in SLOTS:
            plan = e["planned_ns"]
            if start is None:
                start = plan
            require(seq == stats["scheduled"] + 1 and plan == start + (seq - 1) * PERIOD and
                    plan <= at and (plan <= wire <= at if kind != "miss" else wire == 0), "schedule")
            if previous is not None:
                maximum_gap = max(maximum_gap, at - previous)
            previous = at
            stats["scheduled"] += 1
            if kind != "miss":
                require(not last_attempt or at - last_attempt >= PERIOD // 2, "catch-up burst")
                last_attempt = at
                stats["on_schedule"] += at - plan <= PERIOD // 2
            if kind == "sent":
                sent[seq] = e
        elif kind in REPLIES:
            require(seq in sent and sent[seq]["wire_ns"] == wire, "unmatched reply")
            rtt = at - sent[seq]["time_ns"]
            expected = "duplicate" if seq in first else "timely" if rtt <= 2_000_000_000 else "late"
            require(rtt >= 0 and kind == expected, "invalid reply disposition")
            if seq not in first:
                require(e["reordered"] == (seq < highest), "reorder mismatch")
                highest = max(highest, seq)
                stats["reordered"] += e["reordered"]
                first[seq] = rtt
        else:
            require(kind in {"invalid", "socket_error"} and seq == 0, "unknown sender event")
        stats[kind] += 1
    require(stats["scheduled"] == count and 1 <= count <= 900, "missing opportunity")
    cutoff = max(start + (count - 1) * PERIOD, last_attempt) + 5_000_000_000
    require(events[-1]["time_ns"] >= cutoff and
            all(e["time_ns"] <= cutoff for e in events[:-1] if e["event_type"] in REPLIES),
            "incorrect drain window")
    stats["missing"] = len(sent) - len(first)
    values = sorted(first.values())
    summary = {k: stats[k] for k in sorted(SLOTS | REPLIES | {
        "scheduled", "missing", "invalid", "socket_error", "reordered", "on_schedule"})}
    summary.update(max_dispatch_gap_ns=str(maximum_gap), rtt_samples=len(values),
                   rtt_ns={str(p): str(values[(len(values)*p + 99)//100 - 1]) if values else None
                           for p in (50, 95, 99, 100)},
                   generator_valid=stats["on_schedule"]*100 >= count*99 and maximum_gap <= 250_000_000,
                   timely_floor_met=stats["timely"]*100 >= count*99)
    return summary, sent, first


def payload(run_id, seq, wire):
    header = HEADER.pack(b"5GSA", 1, 1, 0, bytes.fromhex(run_id), seq, wire, 80, 0, 0)
    data = bytearray(header + bytes((seq+i) % 256 for i in range(80)))
    struct.pack_into("!I", data, 44, zlib.crc32(data))
    return bytes(data)


def packet(row, ue, port, tunnels, run_id, sent, profile="direct"):
    src, dst, sp, dp, length = [row[k].split(",") for k in
                                ("ip.src", "ip.dst", "udp.srcport", "udp.dstport", "udp.length")]
    depth = 2 if tunnels else 1
    require(all(len(v) == depth for v in (src, dst, sp, dp, length)), "encapsulation depth")
    up = src[-1] == ue
    pair = ((ue, str(port)), ("10.62.0.10", "46000"))
    require(((src[-1], sp[-1]), (dst[-1], dp[-1])) == (pair if up else pair[::-1])
            and length[-1] == "136", "wrong inner UDP tuple or length")
    if tunnels:
        peers = (gnb_address(profile), UPF)
        require((src[0], dst[0]) == (peers if up else peers[::-1]) and dp[0] == "2152" and
                int(row["gtp.message"], 0) == 255 and int(row["gtp.teid"], 16) == tunnels[0 if up else 1],
                "wrong GTP-U tunnel")
    else:
        require(not row["gtp.teid"], "unexpected tunnel")
    raw = bytes.fromhex(row["udp.payload"].split(",")[-1].replace(":", ""))
    require(len(raw) == 128, "wrong UDP payload length")
    seq = HEADER.unpack_from(raw)[5]
    require(seq in sent and raw == payload(run_id, seq, sent[seq]["wire_ns"]), "unmatched payload")
    return seq, up


def correlate(taps, ue, port, tunnels, run_id, sent, first, echo, profile="direct"):
    chains = {seq: [[] for _ in range(6)] for seq in sent}
    for i, name in enumerate(TAPS):
        require(taps.get(name), "missing observation point")
        for row in taps[name]:
            if name == "upf" and row["pfcp.msg_type"]:
                continue
            seq, up = packet(row, ue, port, tunnels if i == 1 else None, run_id, sent, profile)
            chains[seq][i if up else 5-i].append(int(row["frame.number"]))
    requests, replies, pending = Counter(), Counter(), None
    for e in echo[:-1]:
        seq, kind = e["seq"], e["event_type"]
        require(seq in sent and e["wire_ns"] == sent[seq]["wire_ns"] and not e["errno"],
                "unmatched responder event")
        if kind in {"received", "repeat"}:
            require(pending is None and (kind == "repeat") == bool(requests[seq]), "responder order")
            pending = seq
            requests[seq] += 1
        else:
            require(kind == "echoed" and seq == pending, "responder disposition")
            pending = None
            replies[seq] += 1
    require(pending is None, "unfinished echo")
    for seq, lanes in chains.items():
        require(len(lanes[2]) == requests[seq] and len(lanes[3]) == replies[seq], "endpoint mismatch")
        if seq in first:
            require(all(lanes), "incomplete six-point path")
    return chains


def analyze(run):
    m = json.loads((run / "manifest.json").read_text(), object_pairs_hook=unique)
    rid, count, port = m["run_id"], m["count"], m["source_port"]
    require(re.fullmatch("[0-9a-f]{32}", rid) and int(rid, 16) and run.name == rid and
            m["schema_version"] == "1.0" and 0 < port < 65536, "manifest mismatch")
    summary, sent, first = reduce_sender(ledger(run / "probe.jsonl", rid, "sender"), count)
    echo = ledger(run / "echo.jsonl", rid, "echo")
    taps = {k: probe_frames(run, k) for k in (*TAPS, "amf")}
    tunnels = session(taps["amf"], taps["upf"])
    ue = (run / "routes.txt").read_text().splitlines()[0]
    require(ue == m["ue"], "changed UE")
    chains = correlate(taps, ue, port, tunnels, rid, sent, first, echo, m.get("profile", "direct"))
    copies = Counter(e["seq"] for e in ledger(run / "probe.jsonl", rid, "sender")
                     if e["event_type"] in REPLIES)
    require(all(len(chains[s][5]) >= n for s, n in copies.items()), "unobserved reply copy")
    summary.update(frames={k: len(v) for k, v in taps.items()}, complete_paths=len(first),
                   lane_frames=[sum(len(v[i]) for v in chains.values()) for i in range(6)],
                   trial_kind=m["trial_kind"], run_id=rid, schema_version="1.0")
    index = [dict(seq=str(s), frames=chains[s], rtt_ns=str(first[s]) if s in first else None)
             for s in sent]
    return summary, index


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--index", type=Path)
    args = parser.parse_args()
    result, index = analyze(args.run)
    if args.index:
        with args.index.open("x") as out:
            for record in index:
                print(json.dumps(record), file=out)
    print(json.dumps(result, indent=2))
