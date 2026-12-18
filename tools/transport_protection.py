"""Exercise the scheduled inverse with FRR and synthetic endpoint traffic, without a radio."""

import json
import time

from tools import n3_rehearsal, transport_fixture as fixture, transport_ospf as ospf
from tools import transport_plan as plan, transport_rehearsal as rehearsal
from tools.reference_plan import require

SECOND = rehearsal.SECOND


def selected(role, data, path):
    """Only accept a single installed FIB next hop, confirmed by Zebra and Linux."""
    remote, gateway, _ = plan.router_route(role, path)
    index = plan.ROUTERS.index(role)
    peers = data["neighbors"]["neighbors"]
    peer = ospf.IDS[plan.ROUTERS[1-index]]
    require(set(peers) == {peer}, "unexpected neighbor ID")
    backup = [v for v in peers[peer] if v["ifaceName"] == "p1:" + plan.PATHS["p1"][index]]
    require(len(backup) == 1 and backup[0]["converged"] == "Full" and
            backup[0]["address"] == plan.PATHS["p1"][1-index], "backup adjacency lost")
    rows = [v for v in data["kernel"] if v["dst"] == remote]
    routes = [v for v in data["rib"].get(remote, []) if v.get("selected") and v.get("installed")]
    if len(rows) != 1 or len(routes) != 1 or len(routes[0]["nexthops"]) != 1:
        return False
    row, hop = rows[0], routes[0]["nexthops"][0]
    return (row.get("protocol") in ("ospf", 188, "188") and row.get("dev") == path and
            row.get("gateway") == gateway and not row.get("multipath") and routes[0]["protocol"] == "ospf"
            and hop.get("interfaceName") == path and hop.get("ip") == gateway and hop.get("fib")
            and hop.get("active") and any(n["converged"] == "Full" and n["ifaceName"] == path + ":" +
                                         plan.PATHS[path][index] for n in peers[peer]))


def exercise(root, handles, host, show):
    before = rehearsal.original(handles)
    child, log, trial, net, target = rehearsal.launch(root, "transition", handles, host)
    cut = time.monotonic_ns() + SECOND
    result = {}
    try:
        rehearsal.arm(child, log, trial, net, target, cut)
        rehearsal.send(child, b"G")
        requested = False
        with (root/"transition-samples.jsonl").open("x") as stream:
            def sample(path):
                nonlocal requested
                start = time.monotonic_ns()
                if start < cut + 20*SECOND and not requested:
                    requested = start >= cut + 19*SECOND
                    rehearsal.send(child, b"R" if requested else b"H")
                elif requested and start < cut + 19_850_000_000:
                    rehearsal.send(child, b"H")
                state = {}
                for role in plan.ROUTERS:
                    fixture.enter(handles[role])
                    state[role] = dict(neighbors=show(role, "ospfd", "show ip ospf neighbor json"),
                                       rib=show(role, "zebra", "show ip route ospf json"),
                                       kernel=json.loads(fixture.ip("-j", "-4", "route", "show")))
                end = time.monotonic_ns()
                choices = [selected(role, data, path) for role, data in state.items()]
                print(json.dumps(dict(earliest_ns=start, latest_ns=end, state=state, path=path,
                                      correct=choices)), file=stream, flush=True)
                return all(choices), state, end

            while time.monotonic_ns() < cut + 50_000_000:
                rehearsal.send(child, b"H")
                time.sleep(0.05)
            result["carrier_down"] = rehearsal.observe(handles, before, False)
            for path, limit in (("p1", cut+18*SECOND), ("p0", cut+50*SECOND)):
                while time.monotonic_ns() < limit:
                    matched, state, end = sample(path)
                    if matched:
                        break
                    time.sleep(0.1)
                else:
                    raise TimeoutError("path did not converge on " + path)
                require(end < limit, "late routing observation")
                if path == "p0":
                    for role in plan.ROUTERS:
                        fixture.enter(handles[role])
                        state[role]["interfaces"] = show(role, "ospfd", "show ip ospf interface json")
                        ospf.verify(role, state[role])
                result[path] = dict(selected_by_ns=end, state=state, lookups=fixture.lookups(handles, path),
                                    markers=fixture.exchange(handles, path), markers_by_ns=time.monotonic_ns())
                if path == "p1":
                    while time.monotonic_ns() < cut+19_900_000_000:
                        require(sample(path)[0], "backup path changed")
                        time.sleep(0.12)
                    restored = n3_rehearsal.await_state(log, "restored", child, 3)
                    require(child.wait(timeout=2) == 0 and restored["cause"] == "scheduled", "unplanned inverse")
                    result["carrier_up"] = rehearsal.observe(handles, before, True)
                    result["edges"] = restored
        return result
    finally:
        if child.poll() is None:
            child.stdin.close()
            child.wait(timeout=3)
        elif not child.stdin.closed:
            child.stdin.close()
