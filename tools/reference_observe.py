"""Observe scoped access and core namespaces for one explicitly selected workload."""

import ipaddress
import json
import os
import re
import subprocess
import time

from tools.reference_config import OWNER
from tools.transport_plan import gnb_address, PATHS, ROUTERS
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV, docker


def execute(scope, role, *args):
    return docker("exec", scope.container(role), *args)


def interface(scope, role, local):
    links = json.loads(execute(scope, role, "ip", "-j", "-4", "addr", "show"))
    found = [i["ifname"] for i in links if any(a["local"] == local for a in i["addr_info"])]
    require(len(found) == 1 and (re.fullmatch(r"eth\d+", found[0]) or found[0] == scope.tunnel), "ambiguous interface")
    return found[0]


def start(scope, *roles):
    docker("start", *(scope.container(role) for role in roles))
    pending = set(roles)
    until = time.monotonic() + 65
    while pending:
        require(time.monotonic() < until, "readiness timeout for " + ",".join(sorted(pending)))
        for role in tuple(pending):
            identity = scope.ids["container/" + role][0]
            _, obj = scope.verify("container", identity)
            state = obj["State"]
            if role == "subscriber-init" and state["Status"] == "exited":
                require(state["ExitCode"] == 0, "subscriber initialization failed")
            else:
                require(state["Running"], role + " exited")
                if state.get("Health", {}).get("Status") != "healthy":
                    continue
            (scope.folder / (role + ".state")).write_text(json.dumps(state))
            pending.remove(role)
        if pending:
            time.sleep(1)
    print("Ready:", ", ".join(roles), flush=True)


def tap(scope, run, collector, image, role, local, expression, writers, *, transit=None):
    anchor = scope.container(role)
    if transit is None:
        link = interface(scope, role, local)
    else:
        require(scope.profile == "routed" and role in ROUTERS and transit in PATHS, "unsupported transit tap")
        link = transit
        if scope.protection:
            from tools.transport_capture import expression as select_link
            row, = json.loads(execute(scope, role, "ip", "-j", "-d", "link", "show", transit))
            require(row["ifname"] == transit and row["linkinfo"]["info_kind"] == "veth"
                    and "LOWER_UP" in row["flags"], "unstable transit capture")
            link = "any"
            expression = select_link(row["ifindex"], expression)
        role = role + "-" + transit
    target = scope.verify("container", anchor)[1]
    namespace = target["NetworkSettings"]["SandboxKey"]
    require(namespace and namespace.startswith("/var/run/docker/netns/"), "unknown network namespace")
    name = scope.project + "-tap-" + role
    from tools import load_profile
    frames, _ = load_profile.limits(role, scope.load_rate is not None)
    command = [*DOCKER, "run", "--pull", "never", "--name", name, "--network", "container:" + anchor,
               "--label", OWNER + "=" + scope.token, "--label", "sa.tap=" + role, "--user", "0:0",
               "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--log-driver", "none",
               "--security-opt=no-new-privileges:true", "--pids-limit", "24", "--memory", "96m",
               "--cpus", "0.5", "--mount", f"type=bind,src={collector},dst=/capture,readonly",
               "--entrypoint", "/bin/sh", image, "-ec",
               'readlink /proc/self/ns/net >&2; LD_LIBRARY_PATH=/capture exec /capture/tcpdump "$@"',
               "tap", "-p", "-nn", "-i", link, *(["-y", "LINUX_SLL2"] if link == "any" else []),
               *(["--immediate-mode"] if scope.load_rate is not None else []),
               "-U", "-s", "0", "-Z", "root", "-c", str(frames),
               "-w", "-", expression]
    log = run / (role + ".capture")
    (run / (role + ".scope")).write_text(json.dumps([anchor, namespace, link, expression]))
    with (run / (role + ".pcap")).open("xb") as out, log.open("xb") as err:
        writer = subprocess.Popen(command, env=ENV, stdout=out, stderr=err)
    writers[role] = writer
    deadline = time.monotonic() + 10
    while "listening on " + link + "," not in log.read_text():
        require(writer.poll() is None and time.monotonic() < deadline, role + " observer not ready")
        time.sleep(0.1)
    identity = docker("container", "inspect", "--format", "{{.Id}}", name)
    _, observer = scope.verify("container", identity)
    require(observer["HostConfig"]["NetworkMode"] == "container:" + anchor, "observer moved")
    net = docker("exec", anchor, "readlink", "/proc/self/ns/net")
    require(net != os.readlink("/proc/self/ns/net") and net == log.read_text().splitlines()[0],
            "observer namespace mismatch")
    scope.save()


def observe(scope, run, collector, image, writers, boundary=None, workload=None):
    def watch(role, local, expression):
        tap(scope, run, collector, image, role, local, expression, writers)

    gnb = gnb_address(scope.profile)
    start(scope, "mongodb", "nrf", "upf")
    outer = "ip proto 17" if scope.mtu else "udp port 2152"
    watch("upf", "172.28.0.19", "host 172.28.0.19 and ((host 172.28.0.18 and udp port 8805)"
          f" or (host {gnb} and {outer}))")
    start(scope, "subscriber-init", "scp", "data-network")
    start(scope, "ausf", "nssf", "pcf", "smf", "udm", "udr")
    start(scope, "amf")
    watch("amf", "172.28.0.12", f"host 172.28.0.12 and host {gnb} and sctp port 38412")
    records = execute(scope, "mongodb", "mongosh", "--quiet", "open5gs", "--eval",
                      "db.subscribers.countDocuments({'slice.session.name':'internet'})")
    require(records == "1", "subscriber count or DNN")
    if scope.radio:
        from tools import rfsim
        if scope.profile == "routed":
            from tools import transport_runtime
            transport_runtime.connect(scope, run, collector, image, writers)
        rfsim.connect(scope, run, image)
    else:
        start(scope, "gnb")
        start(scope, "ue")
    ue = json.loads(execute(scope, "ue", "ip", "-j", "-4", "addr", "show", "dev", scope.tunnel))
    address = ue[0]["addr_info"][0]["local"]
    require(ipaddress.ip_address(address) in ipaddress.ip_network("10.60.0.0/24").hosts(), "UE address")
    endpoint = "10.62.0.10"
    forward = execute(scope, "ue", "ip", "route", "get", endpoint, "from", address)
    reverse = execute(scope, "data-network", "ip", "route", "get", address)
    routes = execute(scope, "ue", "ip", "-4", "route", "show", "table", "main")
    (run / "routes.txt").write_text("\n".join((address, forward, reverse, routes)))
    require(f"dev {scope.tunnel}" in forward and "via 10.62.0.2 " in reverse, "unexpected service path")
    require("default" not in routes and "10.62." not in routes, "alternate UE route")
    for role in ("ue", "gnb"):
        require(execute(scope, role, "cat", "/proc/sys/net/ipv4/ip_forward") == "0", "RAN forwarding")
    if boundary is not None:
        boundary(scope, run, address, endpoint)
    protocol = "ip proto 17" if scope.mtu else "udp port 46000" if workload else "(tcp port 8080 or icmp)"
    packet_filter = f"host {address} and host {endpoint} and {protocol}"
    if scope.load_rate is not None:
        from tools import load_profile
        packet_filter = load_profile.packet_filter(address)
    watch("ue", address, packet_filter)
    watch("data-network", endpoint, packet_filter)
    if workload:
        workload(scope, run, image, address, endpoint, writers)
    else:
        http(scope, run, endpoint)
    if scope.radio:
        rfsim.continuity(scope, run)
        if scope.profile == "routed":
            transport_runtime.snapshot(scope, run, "after")
            if scope.ospf:
                from tools import transport_monitor
                transport_monitor.close(scope)
    time.sleep(2)
    for role, writer in writers.items():
        require(writer.poll() is None, "capture stopped early")
        docker("kill", "--signal", "INT", scope.container("tap-" + role))
        require(writer.wait(timeout=8) == 0, "capture close")
        log = (run / (role + ".capture")).read_text()
        require(re.search(r"^0 packets dropped by kernel$", log, re.M), "missing or nonzero drops")
    print("Scoped captures closed with zero reported kernel drops.", flush=True)


def http(scope, run, endpoint):
    def counters():
        base = "/sys/class/net/ogstun/statistics/"
        return list(map(int, execute(scope, "upf", "cat", base + "rx_packets", base + "tx_packets").split()))

    before = counters()
    body = execute(scope, "ue", "curl", "--fail", "--silent", "--noproxy", "*", "--interface",
                   "uesimtun0", "--max-time", "10", "http://10.62.0.10:8080/healthz")
    require(body == "cn5g-data-network-ok", "unexpected HTTP response")
    after = counters()
    ping = execute(scope, "ue", "ping", "-n", "-I", "uesimtun0", "-c", "3", "-W", "2", endpoint)
    (run / "transaction.json").write_text(json.dumps(dict(before=before, after=after, body=body, ping=ping)))
    require(len(before) == len(after) == 2 and all(b > a for a, b in zip(before, after)), "UPF counters")
    require("3 received" in ping, "ICMP loss")
    print("HTTP body, return route, UPF increments and three ICMP replies verified.")
