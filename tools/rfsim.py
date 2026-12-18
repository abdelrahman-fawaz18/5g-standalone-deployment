"""Run only host-built RFsim workloads in verified project network namespaces."""

import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path

from tools import transport_plan as plan
from tools.reference_config import OWNER
from tools.reference_observe import execute
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV, docker, headroom
from tools.rfsim_config import LOADER, TUN

PEERS = {"gnb": "10.63.0.2", "ue": "10.63.0.3"}
N2, N3 = plan.AMF, plan.UPF
SERVICE = "10.62.0.10"


def policy(role, profile="direct"):
    local = plan.gnb_address(profile)
    require(role in PEERS, "unknown namespace")
    # Explicit address pairs also constrain the simulator's wildcard TCP listener.
    if role == "gnb":
        incoming = ["ip saddr 10.63.0.3 ip daddr 10.63.0.2 tcp dport 4043",
                    f"ip saddr {N2} ip daddr {local} sctp sport 38412",
                    f"ip saddr {N3} ip daddr {local} udp dport 2152"]
        outgoing = ["ip saddr 10.63.0.2 ip daddr 10.63.0.3 tcp sport 4043",
                    f"ip saddr {local} ip daddr {N2} sctp dport 38412",
                    f"ip saddr {local} ip daddr {N3} udp dport 2152"]
    else:
        incoming = ["ip saddr 10.63.0.2 ip daddr 10.63.0.3 tcp sport 4043",
                    f'iifname "{TUN}" ip saddr {SERVICE} ip daddr 10.60.0.0/24 udp sport 46000']
        outgoing = ["ip saddr 10.63.0.3 ip daddr 10.63.0.2 tcp dport 4043",
                    f'oifname "{TUN}" ip saddr 10.60.0.0/24 ip daddr {SERVICE} udp dport 46000']
    rows = ["table inet sa_radio {"]
    for hook, rules in (("input", ['iifname "lo"', *incoming]), ("forward", []),
                        ("output", ['oifname "lo"', *outgoing])):
        rows.extend([f" chain {hook} {{", f"  type filter hook {hook} priority 0; policy drop;"])
        rows.extend("  " + rule + " counter accept" for rule in rules)
        rows.append(" }")
    return "\n".join([*rows, "}", ""])


def argv(role):
    require(role in PEERS, "unknown radio")
    exe = "nr-softmodem" if role == "gnb" else "nr-uesoftmodem"
    options = [] if role == "gnb" else ["-r", "106", "--numerology", "1", "-C", "3319680000"]
    return ["--inhibit-cache", "--library-path", "/radio", "/radio/" + exe, "-O", "/config.yaml",
            "-E", "--rfsim", *options, "--log_config.global_log_options", "level,nocolor,time"]


def discover(links):
    pool = ipaddress.ip_network("10.60.0.0/24")
    matches = [(link["ifname"], a["local"], link["mtu"]) for link in links for a in link["addr_info"]
               if ipaddress.ip_address(a["local"]) in pool]
    if not matches:
        return None
    require(len(matches) == 1 and matches[0][0] == TUN and 1 < int(matches[0][1].split(".")[-1]) < 255,
            "unexpected UE tunnel or address")
    return matches[0]


def identity(scope, role):
    cid = scope.container(role)
    _, obj = scope.verify("container", cid)
    state = obj["State"]
    require(state["Running"] and not obj["RestartCount"] and state["Pid"] > 0, role + " stopped")
    inode = docker("exec", cid, "readlink", "/proc/1/ns/net")
    require(inode.startswith("net:[") and inode != os.readlink("/proc/self/ns/net"), "host network")
    return dict(id=cid, pid=state["Pid"], start=state["StartedAt"], net=inode)


def create(scope, image, role, setup):
    anchor = scope.container(role)
    name = ("policy-" if setup else "radio-") + role
    bundle = Path.cwd() / ".private/keys" / scope.project
    user = "0:0" if setup or role == "ue" else "65532:65532"
    caps = ["NET_ADMIN"] if user == "0:0" else []
    device = not setup and role == "ue"
    source = bundle / (role + (".nft" if setup else ".yaml"))
    target = "/policy.nft" if setup else "/config.yaml"
    arguments = (["--inhibit-cache", "--library-path", "/radio", "/radio/nft", "-f", target]
                 if setup else argv(role))
    limit = "64m" if setup else "4096m" if role == "gnb" else "3072m"
    cpus = None if setup else scope.radio_cpus.get(role)
    cid = docker("create", "--pull", "never", "--name", scope.project + "-" + name,
                 "--network", "container:" + anchor, "--label", OWNER + "=" + scope.token,
                 "--label", "sa.radio=" + name, "--user", user, "--cap-drop", "ALL",
                 *(["--cap-add", "NET_ADMIN"] if caps else []),
                 *(["--device", "/dev/net/tun:/dev/net/tun:rw"] if device else []),
                 "--read-only", "--log-driver", "none", "--security-opt=no-new-privileges:true",
                 "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777", "--workdir", "/tmp",
                 *(["--cpuset-cpus", cpus] if cpus else []),
                 "--pids-limit", "192", "--memory", limit, "--ulimit", "core=0:0",
                 "--mount", f"type=bind,src={bundle / 'runtime'},dst=/radio,readonly",
                 "--mount", f"type=bind,src={source},dst={target},readonly",
                 "--entrypoint", "/radio/" + LOADER, image, *arguments)
    actual, obj = scope.verify("container", cid)
    h, c = obj["HostConfig"], obj["Config"]
    require(actual == name and h["NetworkMode"] == "container:" + anchor and not h["Privileged"]
            and h["CpusetCpus"] == (cpus or "") and h["ReadonlyRootfs"] and not h["PortBindings"] and h["CapDrop"] == ["ALL"]
            and [s.removeprefix("CAP_") for s in h["CapAdd"] or []] == caps
            and [d["PathOnHost"] for d in h["Devices"] or []] == (["/dev/net/tun"] if device else [])
            and c["User"] == user and c["Image"] == image and c["Cmd"] == arguments
            and c["Entrypoint"] == ["/radio/" + LOADER] and h["LogConfig"]["Type"] == "none"
            and {m["Destination"]: (m["Source"], m["RW"]) for m in obj["Mounts"] if m["Type"] == "bind"}
            == {"/radio": (str(bundle / "runtime"), False), target: (str(source), False)}, "radio grants")
    scope.save()
    return cid


def start(scope, run, image, role, setup=False):
    cid = create(scope, image, role, setup)
    name = ("policy-" if setup else "radio-") + role
    with (run / (name + ".private")).open("xb") as stream:
        process = subprocess.Popen([*DOCKER, "start", "-a", cid], env=ENV, stdout=stream,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    scope.streams[name] = process
    if setup:
        require(process.wait(timeout=10) == 0 and scope.verify("container", cid)[1]["State"]["ExitCode"] == 0,
                "namespace filter installation failed")
        return
    until = time.monotonic() + 8
    while not scope.verify("container", cid)[1]["State"]["Running"]:
        require(process.poll() is None and time.monotonic() < until, name + " startup failed")
        time.sleep(0.1)
    info = identity(scope, name)
    require(info["net"] == scope.anchors[role]["net"], "radio namespace mismatch")
    scope.anchors[name] = info
    (run / "anchors.json").write_text(json.dumps(scope.anchors, indent=2))


def peer(lines, role):
    """Accept only the paired IPv4 endpoints, including mapped IPv6 on the server."""
    matches = []
    for row in lines.replace("[::ffff:", "").replace("]", "").splitlines():
        fields = row.split()
        if len(fields) >= 4 and any(s.endswith(":4043") for s in fields[-2:]):
            matches.append(fields[-2:])
    if not matches:
        return False
    require(len(matches) == 1, "ambiguous RFsim socket")
    server, client = matches[0] if role == "gnb" else reversed(matches[0])
    require(server == "10.63.0.2:4043" and client.startswith("10.63.0.3:"), "wrong RFsim peer")
    return True


def check_process(role, status, modules):
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    uid = 65532 if role == "gnb" else 0
    expected = 0 if role == "gnb" else 1 << 12  # CAP_NET_ADMIN
    require(role in PEERS and int(fields["NoNewPrivs"]) == 1
            and int(fields["CapEff"], 16) == int(fields["CapBnd"], 16) == expected
            and [int(v) for v in fields["Uid"].split()] == [uid] * 4, "unexpected radio credentials")
    exe = "nr-softmodem" if role == "gnb" else "nr-uesoftmodem"
    require({"/radio/" + name for name in (exe, LOADER, "librfsimulator.so", "libparams_yaml.so")} <= set(modules)
            and all(f.startswith("/radio/") for f in modules if ".so" in f)
            and not any("uhd" in f.lower() for f in modules), "unexpected radio library")


def evidence(scope, run, role, suffix):
    name = "radio-" + role
    info = identity(scope, name)
    require(info == scope.anchors[name] and identity(scope, role) == scope.anchors[role], "anchor changed")
    maps = execute(scope, name, "cat", "/proc/1/maps")
    modules = sorted({line.split()[-1] for line in maps.splitlines() if "/" in line})
    sockets = execute(scope, role, "ss", "-Htn", "state", "established")
    status = execute(scope, name, "cat", "/proc/1/status")
    (run / (name + suffix + ".json")).write_text(json.dumps(
        dict(identity=info, modules=modules, sockets=sockets, status=status), indent=2))
    check_process(role, status, modules)
    if scope.radio_cpus:
        from tools.load_profile import check_mask
        check_mask(status, scope.radio_cpus[role])
    require(peer(sockets, role), "missing RFsim peer")


def connect(scope, run, image):
    scope.anchors = {}
    local = plan.gnb_address(scope.profile)
    for role, ip in PEERS.items():
        if role != "gnb" or scope.profile == "direct":
            docker("start", scope.container(role))
        scope.anchors[role] = identity(scope, role)
        links = json.loads(execute(scope, role, "ip", "-j", "-4", "addr", "show"))
        expected = {"127.0.0.1", ip} | ({local} if role == "gnb" else set())
        require({a["local"] for link in links for a in link["addr_info"]} == expected, "radio addressing")
        require(execute(scope, role, "cat", "/proc/sys/net/ipv4/ip_forward") == "0", "RAN forwarding")
        require(not execute(scope, role, "ip", "-4", "route", "show", "default"), "default route")
        destinations = [N2, N3, PEERS["ue"]] if role == "gnb" else [PEERS["gnb"]]
        routes = {dst: execute(scope, role, "ip", "route", "get", dst) for dst in destinations}
        for dst, route in routes.items():
            src = local if dst in (N2, N3) else ip
            require("src " + src in route, "radio source selection")
        (run / (role + "-preflight.json")).write_text(json.dumps([links, routes]))
        start(scope, run, image, role, setup=True)
    require(scope.anchors["gnb"]["net"] != scope.anchors["ue"]["net"], "shared radio namespace")
    before = time.monotonic_ns()
    (run / "gnb-start.ns").write_text(str(before))
    start(scope, run, image, "gnb")

    def check():
        require(time.monotonic_ns() - before < 180_000_000_000, "radio commissioning timeout")
        require(headroom(run), "radio headroom")
        for name, proc in scope.streams.items():
            if name.startswith("radio-"):
                require(proc.poll() is None, name + " exited")
                require((run / (name + ".private")).stat().st_size < 32 * 1024**2, "radio log budget")
        time.sleep(0.3)

    while not execute(scope, "gnb", "ss", "-Hltn", "sport = :4043"):
        check()
    print("RFsim listener present. Starting the UE.", flush=True)
    start(scope, run, image, "ue")
    while True:
        check()
        links = json.loads(execute(scope, "ue", "ip", "-j", "-4", "addr", "show"))
        tunnel = discover(links)
        if tunnel:
            routes = json.loads(execute(scope, "ue", "ip", "-j", "-4", "route", "show", "table", "all"))
            if any(r.get("dev") == TUN and r.get("dst") == "default" for r in routes):
                break
    scope.tunnel, address, mtu = tunnel
    for role in PEERS:
        evidence(scope, run, role, "-ready")
    elapsed = time.monotonic_ns() - before
    require(elapsed <= 180_000_000_000, "radio commissioning timeout")
    (run / "session.json").write_text(json.dumps(dict(tunnel=scope.tunnel, address=address, mtu=mtu,
                                                     elapsed_ns=str(elapsed))))
    print("Both RFsim mappings, TCP peer and session interface verified.", flush=True)


def continuity(scope, run):
    for role in PEERS:
        evidence(scope, run, role, "-after")
