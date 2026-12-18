"""Read closed reference captures locally. Expose frame references and counts only."""

import argparse
import json
import re
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from tools.reference_plan import read, require

FIELDS = """frame.number frame.len frame.cap_len _ws.malformed ip.src ip.dst ngap.procedureCode
ngap.successfulOutcome_element ngap.pDUSessionID ngap.gTP_TEID pfcp.msg_type pfcp.seqno pfcp.cause
pfcp.apn_dnn pfcp.f_teid.teid pfcp.outer_hdr_creation.teid gtp.teid tcp.srcport tcp.dstport
tcp.seq_raw tcp.ack_raw tcp.flags tcp.payload http.request.method http.request.uri
http.response.code http.file_data icmp.type icmp.ident icmp.seq""".split()


_load_frames = ContextVar("load_frames", default={})


@contextmanager
def service_only(run, flows):
    """Use only within the load reader, after its independent packet-by-packet split."""
    token = _load_frames.set({(run, role): flow for role, flow in flows.items()})
    try:
        yield
    finally:
        _load_frames.reset(token)


def frames(run, role, extra=(), *, decode_as=None):
    log = (run / (role + ".capture")).read_text()
    require(re.search(r"^0 packets dropped by kernel$", log, re.M), "capture loss or unknown drops")
    names = [*FIELDS, *extra]
    fields = [arg for key in names for arg in ("-e", key)]
    binding = ["-d", decode_as] if decode_as else []
    flow = _load_frames.get().get((run, role))
    select = ["-Y", "!(udp.port == 5201 || tcp.port == 5201)"] if flow else []
    raw = read("tshark", "-n", "-r", str(run / (role + ".pcap")), "-T", "fields",
               "-E", "separator=|", *select, *binding, *fields)
    rows = [dict(zip(names, line.split("|"), strict=True)) for line in raw.splitlines()]
    count = len(rows)
    if flow:
        require([int(row["frame.number"]) for row in rows] ==
                [i for i in range(1, flow.total + 1) if i not in flow.excluded], "background split disagrees")
        count += len(flow.excluded)
    require(rows and re.search(rf"^{count} packets captured$", log, re.M), "capture count")
    require(all(r["frame.len"] == r["frame.cap_len"] and not r["_ws.malformed"] for r in rows),
            "truncated or malformed frame")
    return rows


def single(rows, **fields):
    matches = [r for r in rows if all(r[k] == v for k, v in fields.items())]
    require(len(matches) == 1, "ambiguous or absent " + ", ".join(fields))
    return matches[0]


def session(n2, core):
    single(n2, **{"ngap.procedureCode": "21", "ngap.successfulOutcome_element": "1"})
    setup = [r for r in n2 if r["ngap.procedureCode"] == "29" and r["ngap.gTP_TEID"]]
    require(len(setup) == 2 and not setup[0]["ngap.successfulOutcome_element"]
            and setup[1]["ngap.successfulOutcome_element"] == "1", "NGAP session setup")
    require(setup[0]["ngap.pDUSessionID"] and
            setup[0]["ngap.pDUSessionID"] == setup[1]["ngap.pDUSessionID"], "session mismatch")
    up, down = (int(r["ngap.gTP_TEID"], 16) for r in setup)
    creation, accepted, change, changed = [single(core, **{"pfcp.msg_type": str(t)}) for t in range(50, 54)]
    for request, reply in ((creation, accepted), (change, changed)):
        require(request["pfcp.seqno"] and request["pfcp.seqno"] == reply["pfcp.seqno"]
                and reply["pfcp.cause"] == "1", "PFCP transaction failed")
    require(creation["pfcp.apn_dnn"] == "internet", "unexpected DNN")
    require(up in {int(v, 16) for v in accepted["pfcp.f_teid.teid"].split(",")}
            and down == int(change["pfcp.outer_hdr_creation.teid"], 16), "N2/N4 tunnel mismatch")
    return up, down


def flow(rows, ue, tunnels=None):
    packets = Counter()
    for row in rows:
        if not (row["tcp.srcport"] or row["icmp.type"]):
            continue
        src, dst = (row[f"ip.{key}"].split(",") for key in ("src", "dst"))
        uplink = src[-1] == ue
        pair = (ue, "10.62.0.10")
        require((src[-1], dst[-1]) == (pair if uplink else pair[::-1]), "inner address changed")
        if tunnels:
            peers = ("172.28.0.20", "172.28.0.19")
            require(len(src) == len(dst) == 2 and (src[0], dst[0]) == (peers if uplink else peers[::-1])
                    and int(row["gtp.teid"], 16) == tunnels[0 if uplink else 1], "wrong N3 tunnel")
        else:
            require(len(src) == len(dst) == 1 and not row["gtp.teid"], "unexpected encapsulation")
        packets[(uplink, *(row[k] for k in FIELDS if k.startswith(("tcp.", "icmp."))))] += 1
    request = single(rows, **{"http.request.method": "GET", "http.request.uri": "/healthz"})
    reply = single(rows, **{"http.response.code": "200"})
    require(bytes.fromhex(reply["http.file_data"]) == b"cn5g-data-network-ok\n", "HTTP body changed")
    require(request["ip.src"].split(",")[-1] == ue and request["tcp.dstport"] == "8080"
            and reply["tcp.srcport"] == "8080" and reply["tcp.dstport"] == request["tcp.srcport"],
            "HTTP connection mismatch")
    return packets, [int(r["frame.number"]) for r in (request, reply)]


def analyze(run):
    ue = (run / "routes.txt").read_text().splitlines()[0]
    taps = {k: frames(run, k) for k in ("amf", "upf", "ue", "data-network")}
    up, down = session(taps["amf"], taps["upf"])
    paths, locations = {}, {}
    for k in ("ue", "upf", "data-network"):
        paths[k], locations[k] = flow(taps[k], ue, (up, down) if k == "upf" else None)
    require(paths["ue"] == paths["upf"] == paths["data-network"], "packet signatures differ")
    return {"frames": {k: len(v) for k, v in taps.items()}, "get_and_200": locations,
            "matched_packets": paths["ue"].total(), "tunnel_checks": "NGAP/PFCP/GTP-U agree"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    print(json.dumps(analyze(parser.parse_args().run), indent=2))
