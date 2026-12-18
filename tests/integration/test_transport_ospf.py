"""Synthetic route selection and negative controls for the isolated FRR pilot."""

from copy import deepcopy
import unittest

from tools import transport_ospf as ospf, transport_plan as plan
from tools import transport_runtime, transport_routing, transport_trace
from tools.reference_plan import ReviewError


def observed():
    neighbors, interfaces = [], {"lan0": dict(timerPassiveIface=True, nbrCount=0)}
    for link, (left, right, cost) in plan.PATHS.items():
        neighbors.append(dict(ifaceName=f"{link}:{left}", address=right, converged="Full"))
        interfaces[link] = dict(networkType="POINTOPOINT", cost=cost, area="0.0.0.0", mtuBytes=1500,
                                nbrAdjacentCount=1, timerMsecs=10000, timerDeadSecs=40)
    hop = dict(interfaceName="p0", ip="10.65.0.2", fib=True, active=True)
    route = dict(selected=True, installed=True, protocol="ospf", nexthops=[hop])
    kernel = dict(dst=plan.CORE_LAN, gateway="10.65.0.2", dev="p0", protocol="ospf")
    return dict(neighbors={"neighbors": {plan.CORE: neighbors}}, interfaces={"interfaces": interfaces},
                rib={plan.CORE_LAN: [route]}, kernel=[kernel])


class RoutingTests(unittest.TestCase):
    def test_config(self):
        for role, address in ospf.IDS.items():
            text = ospf.configuration(role)
            self.assertIn("router-id " + address + "\n", text)
            self.assertEqual(text.count("network point-to-point"), 2)
            self.assertIn("interface lan0\n ip ospf area 0\n ip ospf passive", text)
            self.assertNotIn("redistribute", text)
        with self.assertRaises(ReviewError):
            ospf.configuration("host")

    def test_route_agreement(self):
        data = observed()
        ospf.verify(plan.ROUTERS[0], data)
        for change in (dict(protocol="static"), dict(dev="p1"), dict(gateway="10.65.0.6")):
            wrong = deepcopy(data)
            wrong["kernel"][0].update(change)
            with self.assertRaises(ReviewError):
                ospf.verify(plan.ROUTERS[0], wrong)

    def test_incomplete_or_ambiguous_state(self):
        for field in ("partial", "passive", "ecmp", "cost", "leak", "missing"):
            data = observed()
            if field == "partial":
                data["neighbors"]["neighbors"][plan.CORE][1]["converged"] = "Init"
            elif field == "passive":
                data["interfaces"]["interfaces"]["lan0"]["timerPassiveIface"] = False
            elif field == "ecmp":
                data["rib"][plan.CORE_LAN][0]["nexthops"].append({"interfaceName": "p1"})
            elif field == "cost":
                data["interfaces"]["interfaces"]["p1"]["cost"] = 10
            elif field == "leak":
                data["rib"]["10.60.0.0/24"] = []
            else:
                data["rib"][plan.CORE_LAN][0]["installed"] = False
            with self.subTest(field=field), self.assertRaises(ReviewError):
                ospf.verify(plan.ROUTERS[0], data)

    def test_connected_only_before_launch(self):
        rows = [dict(dst=net, protocol="kernel") for net in (plan.SITE_LAN, *plan.PREFIXES[-2:])]
        transport_routing.verify_empty(plan.ROUTERS[0], rows)
        with self.assertRaises(ReviewError):
            transport_routing.verify_empty(plan.ROUTERS[0], rows + [dict(dst=plan.CORE_LAN, protocol="static")])
        with self.assertRaises(ReviewError):
            transport_routing.verify_empty(plan.ROUTERS[1], rows)

    def test_dynamic_has_no_router_static(self):
        for role, lan in zip(plan.ROUTERS, ("lan0", "eth0")):
            script = transport_runtime.commands(role, "p0", lan, True)
            self.assertNotIn("ip route add", script)
            self.assertEqual(script.count("ip protocol 89"), 4)
            self.assertEqual(script.count("ip ttl 1"), 4)
            self.assertIn("interface " + lan + "\n ip ospf area 0\n ip ospf passive", ospf.configuration(role, lan))
            self.assertIn("ip route add", transport_runtime.commands(role, "p0", lan))
        command = transport_runtime.commands("gnb", "p0", "site0", True)
        self.assertEqual(command.count("ip route add"), 2)
        self.assertNotIn("ip protocol 89", command)
        with self.assertRaises(ReviewError):
            transport_routing.script(plan.ROUTERS[1], "eth0\nrouter ospf")

    def test_timers_and_route_leak(self):
        data = observed()
        data["interfaces"]["interfaces"]["p1"]["timerDeadSecs"] = 4
        with self.assertRaises(ReviewError):
            ospf.verify(plan.ROUTERS[0], data)
        data = observed()
        data["kernel"].append(dict(dst="default", dev="p1"))
        with self.assertRaises(ReviewError):
            ospf.verify(plan.ROUTERS[0], data)

    def test_hello_and_service_demultiplexing(self):
        for link, spec in plan.PATHS.items():
            hellos = [{"ip.proto": "89", "ip.ttl": "1", "ip.src": addr, "ip.dst": "224.0.0.5",
                       "ospf.srcrouter": rid, "ospf.area_id": "0.0.0.0", "ospf.msg": "1", "ospf.version": "2"}
                      for addr, rid in zip(spec[:2], (plan.SITE, plan.CORE))]
            self.assertEqual(transport_trace.service_frames(hellos, link), [])
            service = {"ip.proto": "17,17"}
            if link == "p0":
                self.assertEqual(transport_trace.service_frames([*hellos, service], link), [service])
            else:
                with self.assertRaises(ReviewError):
                    transport_trace.service_frames([*hellos, service], link)
            for change in ({"ip.ttl": "64"}, {"ip.src": plan.GNB}, {"ospf.srcrouter": plan.CORE},
                           {"ospf.area_id": "0.0.0.1"}, {"ospf.msg": "2"}, {"ip.dst": plan.AMF}):
                with self.subTest(change=change), self.assertRaises(ReviewError):
                    transport_trace.service_frames([{**hellos[0], **change}, hellos[1]], link)

    def test_least_privilege_runtime(self):
        self.assertEqual(set(transport_routing.GRANTS), {"NET_ADMIN", "NET_RAW"})
        script = transport_routing.script(plan.ROUTERS[1], "eth0")
        self.assertIn("-P 0", script)
        self.assertIn("--vty_socket /run/frr", script)
        self.assertNotIn("ip route add", script)
        self.assertIn("readlink /proc/self/ns/net", script)

    def test_monitor_requires_route_install_and_no_withdrawal(self):
        from pathlib import Path
        import tempfile
        from tools import transport_monitor
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            state = {}
            for role in plan.ROUTERS:
                state[role] = {"identity": {"net": "net:[1]"}}
                (base / f"monitor-{role}.status").write_text("ready net:[1]\nTerminated\nclosed\n")
                remote, peer, _ = plan.router_route(role, "p0")
                path = base / f"monitor-{role}.events"
                event = f"[time] {remote} via {peer} dev p0 proto ospf\n"
                path.write_text(event)
            self.assertEqual(sum(transport_monitor.verify(base, state).values()), 2)
            for change in ("", event + "Deleted " + event, event.replace("dev p0", "dev p1"),
                           event.replace("ospf", "static"), event + "3: p0: state DOWN\n"):
                path.write_text(change)
                with self.assertRaises(ReviewError):
                    transport_monitor.verify(base, state)

    def test_nominal_boundaries(self):
        data = dict(scheduled=900, generator_valid=True, timely_floor_met=True, invalid=0,
                    timely=891, late=1, complete_paths=892)
        transport_trace.validate_delivery(data, True)
        for change in (dict(scheduled=899), dict(generator_valid=False), dict(invalid=1),
                       dict(timely_floor_met=False), dict(complete_paths=891)):
            with self.assertRaises(ReviewError):
                transport_trace.validate_delivery({**data, **change}, True)

    def test_control_requires_separate_rehearsal(self):
        from pathlib import Path
        for invalid in (None, "", "../control", "x"*32):
            with self.assertRaises(ReviewError):
                transport_trace.prerequisite(Path("."), invalid, "tree")
