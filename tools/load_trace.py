"""Stream closed, scoped captures. Keep load identity independent of iperf's aggregate loss."""

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import socket
import struct

from tools import load_profile as profile, transport_plan as plan
from tools.probe_trace import unique
from tools.reference_plan import require

S = 1_000_000_000


def read_json(path):
    return json.loads(path.read_text(), object_pairs_hook=unique)


def decode(data):
    # Pinned --udp-counters-64bit wire format. UDP setup messages are only four bytes.
    require(len(data) == profile.SIZE, "wrong background payload length")
    sec, usec, seq = struct.unpack_from("!IIQ", data)
    require(usec < 1_000_000 and 1 <= seq < profile.MAX_FRAMES, "invalid timestamp or sequence")
    return seq, sec*S + usec*1000, hashlib.sha256(data).digest()


def ipv4(packet):
    require(len(packet) >= 20 and packet[0] == 0x45 and
            struct.unpack_from("!H", packet, 2)[0] == len(packet) and
            not struct.unpack_from("!H", packet, 6)[0] & 0x3fff, "IPv4 length, options or fragmentation")
    return socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20]), packet[9], packet[20:]


def inner(packet, ue, tunnels):
    src, dst, proto, data = ipv4(packet)
    if tunnels:
        if proto in (89, 132):  # OSPF and SCTP remain with the original service reader.
            return
        require(proto == 17 and len(data) >= 8, "unexpected outer protocol")
        sp, dp, length = struct.unpack_from("!HHH", data)
        if 8805 in (sp, dp):
            return
        require(dp == 2152 and length == len(data) and len(data) >= 16, "unexpected N3 datagram")
        flags, msg, n, teid = struct.unpack_from("!BBHI", data, 8)
        require(flags in (0x30, 0x34) and msg == 255 and n + 16 == len(data), "unknown GTP-U packet")
        if flags == 0x34:
            require(len(data) >= 24 and data[19:21] == b"\x85\x01" and data[23] == 0,
                    "unexpected GTP-U extension")
        outer = src, dst
        src, dst, proto, data = ipv4(data[24 if flags == 0x34 else 16:])
        up = src == ue
        require(outer == ((plan.GNB, plan.UPF) if up else (plan.UPF, plan.GNB))
                and teid == tunnels[0 if up else 1], "tunnel or direction mismatch")
    up = src == ue
    peers = (ue, profile.ENDPOINT)
    require((src, dst) == (peers if up else peers[::-1]) and proto in (6, 17)
            and len(data) >= 8, "wrong inner endpoints")
    sp, dp = struct.unpack_from("!HH", data)
    local, remote = (sp, dp) if up else (dp, sp)
    if remote == 46000 and proto == 17:
        return
    require(remote == profile.PORT and local > 0, "foreign flow")
    if proto == 6:
        require(len(data) >= 20 and 20 <= (data[12] >> 4)*4 <= len(data), "short TCP header")
        return "tcp", up, local, data
    require(local == profile.SOURCE and struct.unpack_from("!H", data, 4)[0] == len(data), "wrong UDP tuple")
    payload = data[8:]
    if len(payload) == 4:
        require(payload == (b"9876" if up else b"6789"), "unknown UDP setup")
        return "setup", up, local, payload
    require(up, "reverse data not supported")
    return "data", True, local, payload


@dataclass
class Flow:
    packets: dict = field(default_factory=dict)
    setup: Counter = field(default_factory=Counter)
    control: set = field(default_factory=set)
    ports: set = field(default_factory=set)
    excluded: set = field(default_factory=set)
    total: int = 0

    def add(self, number, wall, item):
        kind, up, port, data = item
        self.excluded.add(number)
        if kind == "tcp":
            self.ports.add(port)
            # Fingerprint SYN/SYN-ACK by tuple, direction and initial sequence.
            if data[13] & 2:
                self.control.add((up, data[4:8], data[13] & 0x12))
        elif kind == "setup":
            self.setup[up] += 1
        else:
            seq, stamp, digest = decode(data)
            self.packets.setdefault(seq, []).append((stamp, digest, wall, number))

    def validate(self):
        require(len(self.ports) == 1 and len(self.control) == 2
                and {(up, flags) for up, _, flags in self.control} == {(True, 2), (False, 18)},
                "missing or ambiguous control connection")
        require(self.setup == {True: 1, False: 1} and self.packets, "missing setup or data")


def scan(root, role, ue, tunnels=None, *, fixture=False):
    profile.ue_address(ue)
    result = Flow()
    path = root / (role + ".pcap")
    limit, mib = profile.limits(role, True)
    require(path.stat().st_size < mib * 1024**2, "oversized capture")
    with path.open("rb") as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:8] == bytes.fromhex("d4c3b2a102000400"), "pcap header")
        link = struct.unpack_from("<I", header, 20)[0]
        require(link == (101 if role == "ue" and not fixture else 1), "wrong capture format")
        while row := stream.read(16):
            require(len(row) == 16, "partial pcap record")
            sec, us, n, wire = struct.unpack("<IIII", row)
            require(us < 1_000_000 and 20 <= n == wire <= 65535, "truncated frame")
            data = stream.read(n)
            require(len(data) == n and (link == 101 or data[12:14] == b"\x08\x00"), "incomplete IPv4 frame")
            result.total += 1
            require(result.total < limit, "observer reached its frame cap")
            packet = data if link == 101 else data[14:]
            if link == 1 and len(packet) == 46:  # Ethernet minimum with explicit padding.
                packet = packet[:struct.unpack_from("!H", packet, 2)[0]]
            item = inner(packet, ue, tunnels)
            if item is not None:
                result.add(result.total, sec*S + us*1000, item)
    log = (root / (role + ".capture")).read_text()
    require(re.findall(r"^(\d+) packets captured$", log, re.M) == [str(result.total)]
            and re.findall(r"^(\d+) packets dropped by kernel$", log, re.M) == ["0"], "observer loss or count")
    result.validate()
    return result


def server_fields(pairs):
    # The pinned server may write the same target twice in the server start object.
    if any(k == "accepted_connection" for k, _ in pairs):
        targets = [v for k, v in pairs if k == "target_bitrate"]
        if len(targets) == 2 and type(targets[0]) is type(targets[1]) is int and targets[0] == targets[1]:
            pairs = list(pairs)
            pairs.remove(("target_bitrate", targets[0]))
    return unique(pairs)


def summaries(root, ue, rate, control_port=None):
    ends = []
    for name in ("client", "server"):
        data = json.loads((root / (name + ".json")).read_text(),
                          object_pairs_hook=server_fields if name == "server" else unique)
        start = data["start"]
        rows = start["connected"]
        expect = [(ue, profile.SOURCE), (profile.ENDPOINT, profile.PORT)]
        if name == "server":
            expect.reverse()
        require("error" not in data and start["version"] == "iperf 3.19.1" and len(rows) == 1
                and [(rows[0][side + "_host"], rows[0][side + "_port"]) for side in ("local", "remote")] == expect,
                "load endpoint or version mismatch")
        target = dict(protocol="UDP", num_streams=1, blksize=profile.SIZE, duration=profile.SECONDS,
                      omit=0, reverse=0, bidir=0, target_bitrate=rate)
        require(start["target_bitrate"] == rate and target.items() <= start["test_start"].items(),
                "wrong stream configuration")
        ends.append(data)
    client, server = ends
    require(client["start"]["cookie"] == server["start"]["cookie"] != "", "different control sessions")
    if control_port is not None:
        require(server["start"]["accepted_connection"] == {"host": ue, "port": control_port},
                "control tuple disagrees with capture")
    tx = client["end"]["sum_sent"]
    rx = server["end"]["sum_received"]
    require(tx["sender"] is True and rx["sender"] is False and tx["bytes"] == tx["packets"]*profile.SIZE
            and abs(tx["seconds"] - profile.SECONDS) < 0.5 and rx["bytes"] % profile.SIZE == 0
            and client["end"]["sum_received"]["bytes"] == rx["bytes"], "endpoint accounting")
    return tx["packets"], rx["bytes"] // profile.SIZE


def compare(flows, sent, received):
    """Ordered UE, optional two transit taps and UPF, then N6. Never invent a lost packet's path."""
    source = flows[0]
    require(len(source.packets) == sent and set(source.packets) == set(range(1, sent+1))
            and all(len(v) == 1 for v in source.packets.values()), "sender count or reused sequence")
    require(sum(map(len, flows[-1].packets.values())) == received, "N6/application disagreement")
    previous = source
    for flow in flows[1:]:
        require(flow.control == source.control and flow.ports == source.ports, "control path changed")
        require(flow.packets.keys() <= previous.packets.keys(), "packet missing upstream")
        for seq, arrivals in flow.packets.items():
            require(all(copy[:2] == source.packets[seq][0][:2] for copy in arrivals), "changed load bytes")
        previous = flow


def score(source, endpoint, start, rate, offset):
    """Select by embedded monotonic send time. Use the capture clock only for the drain boundary."""
    begin, end = start + 15*S, start + 75*S
    stamps = [source.packets[i][0][0] for i in range(1, len(source.packets)+1)]
    require(stamps[0] < begin and stamps[-1] >= end - 50_000_000
            and stamps[-1] <= end + S and all(0 <= b-a <= 250_000_000 for a, b in zip(stamps, stamps[1:])),
            "incomplete background coverage")
    require(all(abs(entries[0][2]-offset-entries[0][0]) < 100_000_000 for entries in source.packets.values()),
            "load clock domain mismatch")
    cohort = {seq for seq, items in source.packets.items() if begin <= items[0][0] < end}
    require(cohort, "empty scored window")
    arrivals = [sorted(x[2]-offset for x in endpoint.packets.get(seq, ())) for seq in cohort]
    unique_count = sum(bool(times) and times[0] <= end+5*S for times in arrivals)
    late = sum(bool(times) and times[0] > end+5*S for times in arrivals)
    duplicates = sum(max(0, len(times)-1) for times in arrivals)
    offered = len(cohort)*profile.SIZE*8/60
    return dict(sent=len(cohort), received=unique_count, duplicates=duplicates, late=late,
                absent=len(cohort)-unique_count-late, offered_bps=offered,
                delivered_bps=unique_count*profile.SIZE*8/60,
                rate_valid=abs(offered-rate) <= rate*0.05, delivery_met=100*unique_count >= 99*len(cohort))


def fixture(root):
    info = read_json(root / "observation.json")
    rate, ue = info["rate"], info["ue"]
    flows = [scan(root, role, ue, fixture=True) for role in ("ue", "data-network")]
    sent, received = summaries(root, ue, rate, next(iter(flows[0].ports)))
    compare(flows, sent, received)
    first = flows[0].packets[1][0]
    start = first[0] - S
    require(info["start_ns"] <= first[0] < info["stop_ns"], "fixture clock mismatch")
    result = score(*flows, start, rate, first[2]-first[0])
    return dict(kind="veth-only", frames=[f.total for f in flows], sent=sent, received=received,
                maximum_mC=max(x[1]["package_mC"] for x in info["samples"]), window=result)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    print(json.dumps(fixture(args.fixture), indent=2))
