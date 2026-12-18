"""Commission static or OSPF backhaul on owned, disposable OAI network namespaces."""

import json
from pathlib import Path
import re
import subprocess

from tools import transport_plan as plan
from tools.reference_config import OWNER
from tools.reference_observe import execute, interface, tap
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV, docker
from tools.rfsim import identity
from tools.rfsim_config import LOADER

SITE, CORE = plan.ROUTERS
PEERS = {"amf": plan.AMF, "upf": plan.UPF}
TRANSIT_FILTER = (f"host {plan.GNB} and ((host {plan.AMF} and sctp port 38412) or "
                  f"(host {plan.UPF} and udp port 2152))")


OSPF_FILTER = f"({TRANSIT_FILTER}) or (ip proto 89)"
# Non-initial IPv4 fragments have no UDP port. Retain the exact gNB and UPF pair.
MTU_FILTER = OSPF_FILTER.replace("udp port 2152", "ip proto 17")


def anchor(scope, image, role):
    require(role in plan.ROUTERS and scope.profile == "routed", "unexpected router")
    network = scope.ids["network/core"][0] if role == CORE else "none"
    if role == CORE:
        scope.verify("network", network)
    cid = docker("create", "--pull", "never", "--name", scope.project + "-" + role,
                 "--label", OWNER + "=" + scope.token, "--label", "sa.transport=" + role,
                 "--network", network, *(["--ip", plan.CORE] if role == CORE else []),
                 "--user", "65532:65532", "--cap-drop", "ALL", "--read-only", "--log-driver", "none",
                 "--security-opt=no-new-privileges:true", "--sysctl", "net.ipv4.ip_forward=1",
                 "--pids-limit", "24", "--memory", "64m", "--ulimit", "core=0:0",
                 "--entrypoint", "/bin/sleep", image, "infinity")
    key, obj = scope.verify("container", cid)
    host = obj["HostConfig"]
    require(key == role and host["NetworkMode"] == network and not host["Privileged"]
            and host["ReadonlyRootfs"] and not host["PortBindings"] and host["CapDrop"] == ["ALL"]
            and not host["CapAdd"] and not obj["Mounts"] and obj["Config"]["Image"] == image
            and obj["Config"]["User"] == "65532:65532", "router grants or attachment")
    scope.save()
    docker("start", cid)
    return identity(scope, role)


def commands(role, link, lan, ospf=False):
    """Only constants and previously validated interface names enter this script."""
    require(link in plan.PATHS and role in ("gnb", SITE, CORE, *PEERS), "unknown route target")
    require(re.fullmatch(r"site0|lan0|eth[0-9]+", lan), "unsafe device")
    script = ['test "$(readlink /proc/self/ns/net)" = "$1"']
    if role == "gnb":
        script.extend(["ip link add site0 type veth peer name lan0 netns 1",
                       f"ip addr add {plan.GNB}/24 dev site0", "ip link set site0 mtu 1500 up"])
    if role in plan.ROUTERS:
        # PID 1 is the paired sleep anchor, visible only inside its private PID namespace.
        if role == SITE:
            script += [f"ip addr add {plan.SITE}/24 dev lan0", "ip link set lan0 mtu 1500 up"]
            script += [f"ip link add {p} type veth peer name {p} netns 1" for p in plan.PATHS]
        script += [f"/radio/{LOADER} --inhibit-cache --library-path /radio /radio/nft -f - <<'NFT'",
                   plan.forwarding_policy(role, lan, ospf).rstrip(), "NFT"]
        for name, values in plan.PATHS.items():
            addr = values[plan.ROUTERS.index(role)]
            script += [f"ip addr add {addr}/30 dev {name}", f"ip link set {name} mtu 1500 up"]
        routes = [] if ospf else [plan.router_route(role, link)]
    else:
        routes = plan.endpoint_routes(role)
    for prefix, gateway, name in routes:
        script.append(f"ip route add {prefix} via {gateway} dev {name or lan}")
    return "\n".join(script)


def configure(scope, run, image, role):
    name = "route-" + role
    target = scope.transport_ids[role]
    other = {"gnb": SITE, SITE: CORE}.get(role)
    runtime = Path.cwd() / ".private/keys" / scope.project / "runtime"
    pid = "container:" + scope.transport_ids[other]["id"] if other else ""
    network = "container:" + target["id"]
    script = commands(role, scope.path, scope.lans[role], scope.ospf)
    args = ["-ec", script, "transport", target["net"]]
    mounts = ["--mount", f"type=bind,src={runtime},dst=/radio,readonly"] if role in plan.ROUTERS else []
    cid = docker("create", "--pull", "never", "--name", scope.project + "-" + name, "--network", network,
                 *(["--pid", pid] if pid else []), "--label", OWNER + "=" + scope.token,
                 "--label", "sa.transport=" + name, "--user", "0:0", "--cap-drop", "ALL",
                 "--cap-add", "NET_ADMIN", "--read-only", "--security-opt=no-new-privileges:true",
                 "--pids-limit", "16", "--memory", "64m", "--log-driver", "none", "--ulimit", "core=0:0",
                 *mounts, "--entrypoint", "/bin/sh", image, *args)
    key, obj = scope.verify("container", cid)
    h, c = obj["HostConfig"], obj["Config"]
    require(key == name and h["NetworkMode"] == network and h["PidMode"] == pid and
            h["CapDrop"] == ["ALL"] and [cap.removeprefix("CAP_") for cap in h["CapAdd"]] == ["NET_ADMIN"]
            and h["ReadonlyRootfs"] and not h["PortBindings"] and not h["Privileged"] and not h["Devices"]
            and c["Cmd"] == args and c["Image"] == image and c["Entrypoint"] == ["/bin/sh"]
            and [(m["Destination"], m["Source"], m["RW"]) for m in obj["Mounts"]] ==
            ([("/radio", str(runtime), False)] if mounts else []), "transport helper grants")
    scope.save()
    for endpoint in (role, other) if other else (role,):
        require(identity(scope, endpoint) == scope.transport_ids[endpoint], "target changed")
    with (run / (name + ".log")).open("xb") as out:
        subprocess.run([*DOCKER, "start", "-a", cid], stdout=out, stderr=subprocess.STDOUT, check=True,
                       env=ENV, timeout=12)
    require(scope.verify("container", cid)[1]["State"]["ExitCode"] == 0, "route installation")


def check_links(state):
    for a, first, b, second in [("gnb", "site0", SITE, "lan0"), *((SITE, p, CORE, p) for p in plan.PATHS)]:
        left, right = state[a]["links"][first], state[b]["links"][second]
        require(all(row["linkinfo"]["info_kind"] == "veth" and row["mtu"] == 1500
                    and "LOWER_UP" in row["flags"] for row in (left, right)) and
                left["link_index"] == right["ifindex"] and right["link_index"] == left["ifindex"],
                "veth peer or carrier")


def snapshot(scope, run, point):
    state = {}
    for role, initial in scope.transport_ids.items():
        require(identity(scope, role) == initial, "router or endpoint replaced")
        def query(*args):
            return json.loads(execute(scope, role, "ip", "-j", *args))
        links = {v["ifname"]: v for v in query("-d", "link", "show")}
        routes = query("-4", "route", "show", "table", "all")
        addresses = {v["ifname"]: [a["local"] for a in v["addr_info"]] for v in query("-4", "addr", "show")}
        lan = scope.lans[role]
        require(not any(v.get("dst", "default") == "default" for v in routes), "unplanned default route")
        if role in PEERS:
            require(addresses.get(lan) == [PEERS[role]], "wrong endpoint LAN")
        lookups = []
        if role in plan.ROUTERS:
            require(execute(scope, role, "cat", "/proc/sys/net/ipv4/ip_forward") == "1", "router forwarding")
            require(set(links) == {"lo", lan, *plan.PATHS} and addresses[lan] ==
                    [plan.SITE if role == SITE else plan.CORE], "router LAN or topology")
            for path, spec in plan.PATHS.items():
                require(addresses[path] == [spec[plan.ROUTERS.index(role)]], "transit address")
            remote, gateway, device = plan.router_route(role, scope.path)
            require([v.get("dev") for v in routes if v.get("dst") == remote] == [device], "router route")
            for addr in PEERS.values():
                src, dst = (plan.GNB, addr) if role == SITE else (addr, plan.GNB)
                rows = query("-4", "route", "get", dst, "from", src, "iif", lan)
                plan.verify_lookup(rows, dst, gateway, device)
                lookups.extend(rows)
        else:
            for prefix, gateway, dev in plan.endpoint_routes(role):
                dst = prefix.split("/")[0]
                rows = query("-4", "route", "get", dst)
                plan.verify_lookup(rows, dst, gateway, dev or lan)
                require(rows[0].get("prefsrc") == (plan.GNB if role == "gnb" else PEERS[role]),
                        "wrong endpoint source address")
                lookups.extend(rows)
        rp = {name: execute(scope, role, "cat", f"/proc/sys/net/ipv4/conf/{name}/rp_filter")
              for name in ("all", lan, *(plan.PATHS if role in plan.ROUTERS else []))}
        state[role] = dict(identity=initial, links=links, addresses=addresses, routes=routes,
                           lookups=lookups, rp_filter=rp)
        if scope.ospf and role in plan.ROUTERS:
            from tools import transport_routing
            state[role]["ospf"] = transport_routing.state(scope, role)
    check_links(state)
    with (run / ("transport-" + point + ".json")).open("x") as out:
        json.dump(state, out, indent=2)


def connect(scope, run, collector, image, writers):
    require(scope.profile == "routed" and scope.path in plan.PATHS, "wrong profile")
    docker("start", scope.container("gnb"))
    scope.transport_ids = {r: identity(scope, r) for r in ("gnb", *PEERS)}
    for router in plan.ROUTERS:
        scope.transport_ids[router] = anchor(scope, image, router)
    require(len({v["net"] for v in scope.transport_ids.values()}) == 5, "unexpected namespace sharing")
    scope.lans = {"gnb": "site0", SITE: "lan0", CORE: interface(scope, CORE, plan.CORE),
                  **{role: interface(scope, role, addr) for role, addr in PEERS.items()}}
    for role in ("gnb", SITE, CORE, *PEERS):
        configure(scope, run, image, role)
    expression = TRANSIT_FILTER
    if scope.ospf:
        expression = MTU_FILTER if scope.mtu else OSPF_FILTER
    else:
        snapshot(scope, run, "ready")
    for role in plan.ROUTERS:
        for link in plan.PATHS:
            tap(scope, run, collector, image, role, None, expression, writers, transit=link)
    if scope.ospf:
        from tools import transport_routing
        transport_routing.converge(scope, run, image)
        snapshot(scope, run, "ready")
        print("Both OSPF adjacencies FULL at each router. Primary routes installed.", flush=True)
    print("Routed links and bidirectional kernel lookups verified. Four transit observers ready.", flush=True)
