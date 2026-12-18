"""Direct or routed RFsim. Inspect an isolated guardian, then authorize one bounded operation."""

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time

from tools import n3_guard, n3_rehearsal, probe_trace, rfsim, transport_plan
from tools.reference_config import OWNER, private
from tools.reference_observe import execute
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV, docker, headroom

IMAGE = "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
SECOND = 1_000_000_000


def verify_fixture(name, profile="direct"):
    require(n3_guard.endpoint(profile) == transport_plan.gnb_address(profile), "guard address mismatch")
    require(re.fullmatch(r"rollback-[a-z0-9_]{8}", name), "rehearsal identifier")
    root = Path(".private/runs") / name
    private(root)
    seal = root / "seal.sha256"
    names = set()
    for row in seal.read_text().splitlines():
        digest, filename = row.split()
        require(Path(filename).name == filename and filename not in names and
                hashlib.sha256((root/filename).read_bytes()).hexdigest() == digest, "fixture evidence changed")
        names.add(filename)
    require({"results.jsonl", "inputs.json", *(v+".jsonl" for v in n3_rehearsal.CASES)} <= names,
            "incomplete rehearsal seal")
    sources = [Path(module.__file__) for module in (n3_guard, n3_rehearsal, rfsim)] + [Path("/usr/sbin/nft")]
    expected = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    expected["profile"] = profile
    require(json.loads((root/"inputs.json").read_text()) == expected, "rehearsal source or profile drift")
    results = [json.loads(line) for line in (root/"results.jsonl").read_text().splitlines()]
    require([v["case"] for v in results] == list(n3_rehearsal.CASES) and
            all(v["verified"] and v["cause"] == n3_rehearsal.CASES[v["case"]]
                and min(v["counts"].values()) > 0 for v in results), "rollback not proven")
    return hashlib.sha256(seal.read_bytes()).hexdigest()


def markers(path, role, run_id, ue, port, *, gnb=n3_guard.GNB, transit_index=None):
    """Read complete tcpdump records only. Full TEID, drop and ledger checks follow closure."""
    raw = path.read_bytes()
    offset = 20 if transit_index is not None else 0 if role == "ue" else 14
    require(raw[:4] == bytes.fromhex("d4c3b2a1") and struct.unpack_from("<I", raw, 20)[0] ==
            (276 if transit_index is not None else 101 if not offset else 1), "unexpected capture format")
    records, cursor = set(), 24
    while cursor + 16 <= len(raw):
        length, original = struct.unpack_from("<II", raw, cursor + 8)
        cursor += 16
        if cursor + length > len(raw):
            break
        packet = raw[cursor:cursor+length]
        cursor += length
        require(length == original, "truncated live capture")
        if transit_index is not None:
            require(struct.unpack_from("!I", packet, 4)[0] == transit_index, "live capture scope changed")
        data = packet[-128:]
        if data[:4] != b"5GSA":
            continue
        seq, wire = probe_trace.HEADER.unpack_from(data)[5:7]
        require(data == probe_trace.payload(run_id, seq, wire), "unexpected live payload")
        inner = packet[-156:]
        require(inner[0] == 69 and inner[9] == 17 and inner[24:26] == b"\x00\x88", "inner header")
        pair = ((ue, port), ("10.62.0.10", 46000))
        endpoints = tuple((socket.inet_ntoa(inner[12+i*4:16+i*4]), struct.unpack_from("!H", inner, 20+i*2)[0])
                          for i in range(2))
        up = endpoints == pair
        require(up or endpoints == pair[::-1], "inner direction")
        if role == "upf" or transit_index is not None:
            peers = (gnb, n3_guard.UPF)
            outer = packet[offset:]
            require(outer[0] == 69 and outer[9] == 17 and outer[22:24] == struct.pack("!H", 2152)
                    and (socket.inet_ntoa(outer[12:16]), socket.inet_ntoa(outer[16:20])) ==
                    (peers if up else peers[::-1]) and outer[29] == 255, "outer direction")
        records.add((seq, wire, up))
    return {(s, w) for s, w, up in records if up and (s, w, False) in records}


def healthy(run, manifest, at):
    gnb = transport_plan.gnb_address(manifest["profile"])
    def seen(role, layer):
        return markers(run/(role+".pcap"), layer, run.name, manifest["ue"], manifest["source_port"], gnb=gnb)
    sets = [seen(role, role) for role in probe_trace.TAPS]
    if manifest["profile"] == "routed":
        for role in transport_plan.ROUTERS:
            # The transit and UPF captures are both Ethernet and carry the same outer IP pair.
            sets.append(seen(role+"-p0", "upf"))
            require(not seen(role+"-p1", "upf"), "unexpected backup service before N3 test")
    joined = set.intersection(*sets)
    recent = sorted(s for s, w in joined if 0 <= at-w <= 3*SECOND)
    require(len(recent) >= 10 and len({s for s, _ in joined if 51 <= s <= 250}) >= 198,
            "pre-cut delivery not established")
    return recent


def start(scope, run):
    anchor = rfsim.identity(scope, "gnb")
    require(anchor == scope.anchors["gnb"] and rfsim.identity(scope, "radio-gnb") == scope.anchors["radio-gnb"],
            "stale radio anchor")
    name = "n3-guard"
    runtime = Path.cwd() / ".private/keys" / scope.project / "runtime"
    script = Path(n3_guard.__file__).resolve()
    intent = json.loads((run/"intent.json").read_text())
    require(hashlib.sha256(script.read_bytes()).hexdigest() == intent["inputs"]["tools/n3_guard.py"],
            "guardian source changed")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    args = ["-I", "-B", "-u", "/guard.py", run.name, anchor["net"], os.readlink("/proc/self/ns/net"), boot, scope.profile]
    cid = docker("create", "-i", "--pull", "never", "--name", scope.project+"-"+name,
                 "--network", "container:"+anchor["id"], "--label", OWNER+"="+scope.token,
                 "--label", "sa.radio="+name, "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                 "--read-only", "--security-opt=no-new-privileges:true", "--pids-limit", "12",
                 "--memory", "96m", "--log-driver", "none", "--ulimit", "core=0:0",
                 "--mount", f"type=bind,src={runtime},dst=/radio,readonly",
                 "--mount", f"type=bind,src={script},dst=/guard.py,readonly",
                 "--entrypoint", "/usr/local/bin/python3", IMAGE, *args)
    actual, obj = scope.verify("container", cid)
    scope.save()
    h, c = obj["HostConfig"], obj["Config"]
    require(actual == name and h["NetworkMode"] == "container:"+anchor["id"] and not h["Privileged"]
            and h["ReadonlyRootfs"] and not h["PortBindings"] and h["CapDrop"] == ["ALL"]
            and [s.removeprefix("CAP_") for s in h["CapAdd"]] == ["NET_ADMIN"] and not h["Devices"]
            and c["User"] == "0:0" and c["Image"] == IMAGE and c["Cmd"] == args
            and c["Entrypoint"] == ["/usr/local/bin/python3"] and h["LogConfig"]["Type"] == "none"
            and {m["Destination"]: (m["Source"], m["RW"]) for m in obj["Mounts"]} ==
            {"/radio": (str(runtime), False), "/guard.py": (str(script), False)}, "guardian grants")
    log = run / "guardian.jsonl"
    with log.open("xb") as out, (run/"guardian.stderr").open("xb") as err:
        child = subprocess.Popen([*DOCKER, "start", "-ai", cid], env=ENV, stdin=subprocess.PIPE,
                                 stdout=out, stderr=err, start_new_session=True)
    scope.streams[name] = child
    ready = n3_rehearsal.await_state(log, "ready", child, 7)
    require(ready["net"] == anchor["net"] and ready["table"] == "sa_n3_"+run.name
            and ready["profile"] == scope.profile
            and sorted(v for _, v in ready["links"].values()) == ["10.63.0.2", transport_plan.gnb_address(scope.profile)],
            "wrong guardian target")
    status = docker("exec", cid, "/usr/local/bin/python3", "-I", "-B", "-c",
                    "print(open('/proc/1/status').read())")
    fields = dict(row.split(":", 1) for row in status.splitlines() if ":" in row)
    require(int(fields["CapEff"], 16) == int(fields["CapBnd"], 16) == 1 << 12 and
            int(fields["NoNewPrivs"]) == 1, "guardian effective grants")
    (run/"guardian-scope.json").write_text(json.dumps(dict(anchor=anchor, id=cid, boot=boot, status=status)))
    return child


def send(child, instruction):
    child.stdin.write(instruction)
    child.stdin.flush()


def authorize(scope, run, manifest, child):
    require(rfsim.identity(scope, "gnb") == scope.anchors["gnb"] and
            rfsim.identity(scope, "radio-gnb") == scope.anchors["radio-gnb"] and
            rfsim.identity(scope, "ue") == scope.anchors["ue"], "anchor replacement")
    route = execute(scope, "gnb", "ip", "-j", "-4", "route", "get", n3_guard.UPF)
    selected, = json.loads(route)
    require(selected["prefsrc"] == transport_plan.gnb_address(scope.profile), "wrong UPF route")
    if scope.profile == "routed":
        require(selected["dev"] == "site0" and selected["gateway"] == transport_plan.SITE, "wrong N3 next hop")
    match = re.fullmatch(r"plan_ns=(\d+)\n", (run/"sender.stderr").read_text())
    require(match, "no sender schedule")
    start_ns = int(match[1])
    recent = healthy(run, manifest, time.monotonic_ns())
    require(headroom(run) and 25*SECOND < time.monotonic_ns()-start_ns < 29*SECOND, "late readiness")
    if manifest["scenario"] == "nominal":
        send(child, b"N\n")
        n3_rehearsal.await_state(run/"guardian.jsonl", "unchanged", child)
        return None
    cut = start_ns + 30*SECOND
    send(child, f"{cut}\n".encode())
    log = run/"guardian.jsonl"
    receipt = n3_rehearsal.await_state(log, "armed", child)
    require(receipt["inverse"] == "delete sa_n3_"+run.name and int(receipt["cut_ns"]) == cut and
            int(receipt["restore_ns"]) == cut+5*SECOND and int(receipt["expiry_ns"]) == cut+7*SECOND,
            "unsafe lease")
    with (run/"authorization.json").open("x") as out:
        json.dump(dict(armed=receipt, recent=recent, route=route, start_ns=str(start_ns)), out)
        out.flush()
        os.fsync(out.fileno())
    for path in (log, run):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    require(time.monotonic_ns() < cut-500_000_000, "insufficient arm margin")
    send(child, b"G")
    return cut


def supervise(scope, run, manifest, child, until, alive):
    require(alive(), "unavailable workload")
    cut = authorize(scope, run, manifest, child)
    if cut is not None:
        requested = False
        while child.poll() is None:
            t = time.monotonic_ns()
            require(t < cut + 8*SECOND and headroom(run) and alive(), "control path interrupted")
            if t >= cut + 5*SECOND:
                break
            if t >= cut + 4*SECOND and not requested:
                send(child, b"R")
                requested = True
            else:
                send(child, b"H")
            until(0.1)
        result = n3_rehearsal.await_state(run/"guardian.jsonl", "restored", child, 3)
        require(result["cause"] == "scheduled", "emergency inverse")
        print("Scheduled N3 policy removed and original rules verified.", flush=True)
    require(child.wait(timeout=4) == 0, "guardian exit")
    child.stdin.close()
