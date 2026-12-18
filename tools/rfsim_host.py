"""Private host observations and exact firewall deltas for one isolated radio lease."""

import hashlib
import json
import os
from pathlib import Path
import time

from tools.reference_plan import read, require
from tools.reference_resources import docker


def inventory(run, point):
    commands = {
        "addresses": ["ip", "-j", "addr", "show"], "links": ["ip", "-j", "-d", "link", "show"],
        "namespaces": ["lsns", "-n", "-t", "net", "-o", "NS"],
        "listeners": ["ss", "-H", "-lntu"], "packages": ["dpkg-query", "-W"],
        "forwarding": ["cat", "/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"],
        "boot": ["cat", "/proc/sys/kernel/random/boot_id"],
        "services": ["systemctl", "show", "--no-pager", "-p", "Id,ActiveState,SubState,MainPID,InvocationID",
                     "docker.service", "containerd.service", "mongod.service", "open5gs-*.service",
                     "lxc*.service"],
    }
    for family in ("-4", "-6"):
        commands["routes" + family] = ["ip", "-j", family, "route", "show", "table", "all"]
        commands["rules" + family] = ["ip", "-j", family, "rule", "show"]
    result = {name: read(*args) for name, args in commands.items()}
    for kind in ("network", "volume", "container", "image"):
        opts = ["--no-trunc"] if kind != "volume" else []
        if kind in ("container", "image"):
            opts.append("--all")
        result[kind] = sorted(docker(kind, "ls", "-q", *opts).splitlines())
    result["ipam"] = [docker("network", "inspect", n, "--format", "{{json .IPAM}}") for n in result["network"]]
    result["netns"] = sorted(os.listdir("/run/netns")) if Path("/run/netns").is_dir() else []
    result["observed_ns"] = time.time_ns()
    with (run / (point + "-host.json")).open("x") as out:
        json.dump(result, out, indent=2)
    return result


def compare(before, after):
    require(before.keys() == after.keys(), "inventory coverage changed")
    def strip(obj):
        if isinstance(obj, dict):
            return {k: strip(v) for k, v in obj.items()
                    if k not in {"valid_life_time", "preferred_life_time", "expires", "hello_timer",
                                 "tcn_timer", "topology_change_timer", "gc_timer"}}
        if isinstance(obj, list):
            return [strip(v) for v in obj]
        return obj

    changed = {}
    for key in before.keys() - {"observed_ns"}:
        a, b = before[key], after[key]
        if a == b:
            continue
        if key in {"addresses", "links", "routes-4", "routes-6"} and strip(json.loads(a)) == strip(json.loads(b)):
            changed[key] = "timers"
        elif key in {"listeners", "services", "namespaces"} and sorted(a.splitlines()) == sorted(b.splitlines()):
            changed[key] = "order"
        else:
            changed[key] = "review"
    return changed


def observation(snapshot, state, since):
    until = time.monotonic() + 9
    while time.monotonic() < until:
        files = [p for p in snapshot.parent.glob(state + "-*.json")
                 if p.stat().st_mtime_ns >= since and p.with_suffix(".json.sha256").is_file()]
        if files:
            require(len(files) == 1, "ambiguous firewall observation")
            path = files[0]
            require(not path.is_symlink() and path.stat().st_uid == os.getuid()
                    and path.stat().st_mode & 0o077 == 0, "unsafe observation")
            require(hashlib.sha256(path.read_bytes()).hexdigest() == path.with_suffix(".json.sha256")
                    .read_text().split()[0], "firewall observation digest")
            return path
        time.sleep(0.2)
    raise TimeoutError("missing firewall observation")


def active_rules(original, active, subnets):
    """Permit exactly Docker's same-bridge forwarding and two isolation rules per bridge."""
    extra = []
    for item in active:
        if item in original:
            continue
        require(item.keys() == {"rule"}, "unplanned firewall object")
        rule = item["rule"].copy()
        rule.pop("handle", None)
        extra.append(rule)
    require([r for r in active if r in original] == original, "host policy changed")

    def match(key, right):
        return {"match": {"op": "==", "left": {"meta": {"key": key}}, "right": right}}

    for bridge, subnet in subnets.items():
        src, dst = match("iifname", bridge), match("oifname", bridge)
        def deny(field):
            return {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": field}},
                              "right": {"prefix": {"addr": subnet, "len": 24}}}}
        for chain, left, right, verdict in (("FORWARD", src, dst, "accept"), ("INTERNAL", deny("saddr"), dst, "drop"),
                                            ("INTERNAL", deny("daddr"), src, "drop")):
            expected = dict(family="ip", table="filter", chain="DOCKER-" + chain,
                            expr=[left, right, {"counter": None}, {verdict: None}])
            require(expected in extra, "missing expected bridge rule")
            extra.remove(expected)
    require(not extra, "additional firewall rules")


def check_active(snapshot, scope, run):
    path = observation(snapshot, "active", snapshot.stat().st_mtime_ns + 1)
    subnets = {"br-" + scope.ids["network/" + key][0][:12]: addr for key, addr in
               (("core", "172.28.0.0"), ("data", "10.62.0.0"), ("radio", "10.63.0.0"))}
    (run / "active-firewall.json").write_text(json.dumps(dict(path=str(path), bridges=subnets)))
    active_rules(json.loads(snapshot.read_bytes())["nftables"], json.loads(path.read_bytes())["nftables"], subnets)


def restored(snapshot, run, before, since, *, settle=False):
    if settle:
        # Observe the firewall immediately. Keep a fixed post-teardown interval, never retry until a match.
        path = observation(snapshot, "idle", since)
        time.sleep(6)
    after = inventory(run, "after")
    changes = compare(before, after)
    if settle:
        time.sleep(3)
        repeated = compare(before, inventory(run, "confirmed"))
    else:
        path = observation(snapshot, "idle", since)
        repeated = {}
    same = path.read_bytes() == snapshot.read_bytes()
    report = dict(path=str(path), firewall_equal=same, inventory_changes=changes)
    if settle:
        report.update(confirmed_changes=repeated, settle_seconds=6, confirmation_seconds=3)
    (run / "restoration.json").write_text(json.dumps(report, indent=2))
    require(same and "review" not in changes.values() and "review" not in repeated.values(),
            "review host restoration")
