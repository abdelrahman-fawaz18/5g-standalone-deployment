"""Read-only checks inside an owned reference deployment, before the HTTP request."""

import json
from ipaddress import ip_address, ip_network

from tools.reference_plan import SERVICES, require
from tools.reference_resources import docker


def check_routes(routes, endpoint, tunnel="uesimtun0"):
    """Refuse any matching IPv4 route outside the UE tunnel, even in another table."""
    matches = []
    for route in routes:
        dst = route.get("dst", "default")
        if dst == "default" or ip_address(endpoint) in ip_network(dst, strict=False):
            matches.append(route)
    require(tunnel in {"uesimtun0", "oaitun_ue1"} and matches
            and all(r.get("dev") == tunnel for r in matches), "possible UE bypass")


def check_listener(tcp, links, endpoint):
    addresses = {a["local"] for link in links for a in link["addr_info"]}
    require(len(links) == 2 and addresses == {"127.0.0.1", endpoint}, "extra endpoint interface")
    require(any(len(row) >= 4 and row[1].endswith(":1F90") and row[3] == "0A"
                for row in map(str.split, tcp.splitlines())), "no endpoint TCP listener")


def record(scope, run, address, endpoint):
    def query(role, *args):
        return docker("exec", scope.container(role), *args)

    def ipv4(role, *args):
        return json.loads(query(role, "ip", "-j", "-4", *args))

    evidence = {
        "ue_routes": ipv4("ue", "route", "show", "table", "all"),
        "ue_rules": ipv4("ue", "rule", "show"),
        "ue_links": ipv4("ue", "address", "show"),
        "endpoint_links": ipv4("data-network", "address", "show"),
        "endpoint_routes": ipv4("data-network", "route", "show"),
        "listeners": query("data-network", "cat", "/proc/net/tcp", "/proc/net/tcp6"),
        "subscribers": query("mongodb", "mongosh", "--quiet", "open5gs", "--eval",
                             "db.subscribers.countDocuments({})"),
    }
    processes = {}
    graph = json.loads((run / "intent.json").read_text())["plan"]
    for role in sorted(SERVICES):
        identity = scope.container(role)
        obj = scope.verify("container", identity)[1]
        host, net, state = obj["HostConfig"], obj["NetworkSettings"], obj["State"]
        devices = [(d["PathOnHost"], d["PathInContainer"]) for d in host["Devices"] or []]
        caps = {c.removeprefix("CAP_") for c in host["CapAdd"] or []}
        allowed = graph["services"][role]
        require(caps == set(allowed.get("cap_add", [])) and host["CapDrop"] == ["ALL"]
                and not host["Privileged"] and not host["PortBindings"], "runtime grants changed")
        require(devices == [(d["source"], d["target"]) for d in allowed.get("devices", [])],
                "unexpected runtime device")
        if role == "subscriber-init":
            require(state["Status"] == "exited" and state["ExitCode"] == 0, "initializer state")
        else:
            require(state["Running"] and state["Pid"] > 0 and net["SandboxKey"], "missing namespace")
        processes[role] = dict(identity=identity, pid=state["Pid"], start=state["StartedAt"],
                               sandbox=net["SandboxKey"], networks=sorted(net["Networks"]),
                               devices=devices, capabilities=sorted(caps))
    evidence["processes"] = processes
    (run / "boundary.json").write_text(json.dumps(evidence, indent=2))
    require(evidence["subscribers"] == "1", "expected exactly one subscriber")
    require(len({p["sandbox"] for p in processes.values() if p["pid"]}) == len(SERVICES) - 1,
            "unexpected shared namespace")
    require(any(r.get("src", "").split("/")[0] == address for r in evidence["ue_rules"]),
            "missing UE source policy")
    require(not any(r.get("dst", "default") == "default" for r in evidence["endpoint_routes"]),
            "endpoint has a default route")
    check_routes(evidence["ue_routes"], endpoint, scope.tunnel)
    check_listener(evidence["listeners"], evidence["endpoint_links"], endpoint)
