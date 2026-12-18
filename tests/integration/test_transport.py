"""No Docker or privileges. Synthetic transport, ownership and evidence tests."""

from ipaddress import ip_network
from pathlib import Path
import struct
import tempfile
import unittest

from tools import probe_trace, reference_resources, rfsim, rfsim_config
from tools import transport_plan as plan, transport_runtime as runtime, transport_trace as trace
from tools.reference_config import OWNER
from tools.reference_plan import ReviewError


class TransportTests(unittest.TestCase):
    def test_no_overlap(self):
        for prefix in plan.PREFIXES:
            with self.assertRaises(ReviewError):
                plan.preflight("sa-ref-" + "a"*16, [ip_network(prefix)], [])
        plan.preflight("sa-ref-" + "a"*16, [], [])

    def test_explicit_profile(self):
        graph = {"name": "test", "networks": {}, "services": {r: {"image": "pin"} for r in ("gnb", "ue")}}
        rfsim_config.anchors(graph, "owner", "routed")
        for service in graph["services"].values():
            self.assertEqual(set(service["networks"]), {"radio"})
        self.assertNotIn(plan.DIRECT, rfsim.policy("gnb", "routed"))
        self.assertEqual(rfsim.policy("gnb", "routed").count(plan.GNB), 4)
        self.assertEqual(rfsim.policy("gnb").count(plan.DIRECT), 4)
        with self.assertRaises(ReviewError):
            rfsim.policy("gnb", "unknown")

    def test_routers_choose_opposite_peers(self):
        for link, (left, right, _) in plan.PATHS.items():
            self.assertEqual(plan.router_route(runtime.SITE, link), (plan.CORE_LAN, right, link))
            self.assertEqual(plan.router_route(runtime.CORE, link), (plan.SITE_LAN, left, link))
        self.assertEqual(plan.endpoint_routes("amf"), plan.endpoint_routes("upf"))
        self.assertEqual(len(plan.endpoint_routes("gnb")), 2)

    def test_reject_wrong_lookup(self):
        row = dict(dst=plan.GNB, gateway=plan.CORE, dev="eth0")
        plan.verify_lookup([row], plan.GNB, plan.CORE, "eth0")
        for delta in (dict(dst=plan.DIRECT), dict(gateway=plan.SITE), dict(dev="p1"),
                      dict(type="blackhole"), dict(multipath=[])):
            with self.assertRaises(ReviewError):
                plan.verify_lookup([{**row, **delta}], plan.GNB, plan.CORE, "eth0")
        with self.assertRaises(ReviewError):
            plan.verify_lookup([row, row], plan.GNB, plan.CORE, "eth0")

    def test_no_shell_override(self):
        for values in (("gnb", "p2", "site0"), (runtime.SITE, "p0", "eth0; echo"),
                       ("host", "p0", "eth0"), (runtime.CORE, "x", "eth1")):
            with self.assertRaises(ReviewError):
                runtime.commands(*values)
        for role in ("amf", "upf"):
            cmd = runtime.commands(role, "p0", "eth1")
            self.assertIn("ip route add 10.64.0.2/32 via 172.28.0.30 dev eth1", cmd)
            self.assertNotIn("default", cmd)

    def test_directional_policy(self):
        for role in plan.ROUTERS:
            rules = plan.forwarding_policy(role, "lan0")
            self.assertIn("policy drop", rules)
            self.assertEqual(rules.count("sctp dport 38412"), 2)
            self.assertEqual(rules.count("udp dport 2152"), 4)
            self.assertNotIn("10.60.", rules)
            self.assertNotIn("10.63.", rules)
            pair = ('"lan0" oifname "p0"' if role == runtime.SITE else '"p0" oifname "lan0"')
            self.assertIn(pair + " ip saddr " + plan.GNB, rules)

    def test_ownership(self):
        labels = {OWNER: "owner", "sa.transport": runtime.CORE}
        obj = {"Config": {"Labels": labels}, "Name": "/test-core-router"}
        owned = reference_resources.owned
        self.assertEqual(owned("container", obj, "test", "owner", True, True), runtime.CORE)
        with self.assertRaises(ReviewError):
            owned("container", obj, "test", "owner", True)
        for extra in ({"sa.tap": "ue"}, {"sa.transport": "host"}, {OWNER: "other"}):
            with self.assertRaises(ReviewError):
                owned("container", {**obj, "Config": {"Labels": {**labels, **extra}}},
                      "test", "owner", True, True)

    def test_no_credit_for_standby_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log, pcap = root / "alt.capture", root / "alt.pcap"
            header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
            log.write_text("0 packets captured\n0 packets dropped by kernel\n")
            pcap.write_bytes(header)
            trace.idle(root, "alt")
            for invalid in (header + b"\x00", header[:12], bytes(24)):
                pcap.write_bytes(invalid)
                with self.assertRaises(ReviewError):
                    trace.idle(root, "alt")
            pcap.write_bytes(header)
            log.write_text("0 packets captured\n1 packets dropped by kernel\n")
            with self.assertRaises(ReviewError):
                trace.idle(root, "alt")

    def test_both_transit_directions_and_tunnels(self):
        rid, ue = bytes(range(16)).hex(), "10.60.0.8"
        m = dict(run_id=rid, ue=ue, source_port=50000)
        sent = {1: {"wire_ns": 55}}
        data = probe_trace.payload(rid, 1, 55).hex()
        up = {"ip.src": plan.GNB + "," + ue, "ip.dst": plan.UPF + ",10.62.0.10",
              "udp.srcport": "2152,50000", "udp.dstport": "2152,46000", "udp.length": "160,136",
              "gtp.message": "255", "gtp.teid": "0x01", "udp.payload": data, "sctp.chunk_type": "",
              "frame.number": "1"}
        down = {**up, "ip.src": up["ip.dst"], "ip.dst": up["ip.src"], "udp.srcport": up["udp.dstport"],
                "udp.dstport": up["udp.srcport"], "gtp.teid": "0x02", "frame.number": "2"}
        self.assertEqual(trace.check_index([up, down], m, (1, 2), sent, {1}), {(1, True): 1, (1, False): 2})
        for bad in ([up], [up, down, down], [up, {**down, "gtp.teid": "0x01"}],
                    [{**up, "ip.src": plan.DIRECT + "," + ue}, down], [up, {**down, "udp.payload": "00"}]):
            with self.assertRaises(ReviewError):
                trace.check_index(bad, m, (1, 2), sent, {1})
