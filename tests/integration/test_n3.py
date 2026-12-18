"""Offline boundary cases. Real namespaces are exercised by tools.n3_rehearsal only."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import n3_control, n3_guard, n3_trace
from tools.n3_trace import S
from tools.reference_config import OWNER
from tools.reference_resources import owned


class Scope(unittest.TestCase):
    def test_guard_ownership(self):
        obj = {"Name": "/sa-test-n3-guard", "Config": {"Labels": {OWNER: "lease", "sa.radio": "n3-guard"}}}
        self.assertEqual(owned("container", obj, "sa-test", "lease", True), "n3-guard")
        for project, token, radio in [("sa-test", "other", True), ("other", "lease", True),
                                      ("sa-test", "lease", False)]:
            with self.assertRaises(ValueError):
                owned("container", obj, project, token, radio)

    def test_fixed_operation(self):
        name = "sa_n3_"+"a"*32
        body = n3_guard.template(name, 6800)
        self.assertEqual(body.count("udp dport 2152 counter drop"), 2)
        self.assertEqual(body.count("priority -10"), 2)
        self.assertNotIn("flush", body)
        for table, ttl in [(name+" x", 6800), ("sa_radio", 6800), (name, 6801), (name, 5000)]:
            with self.assertRaises(ValueError):
                n3_guard.template(table, ttl)

    def test_no_host_or_stale_target(self):
        with patch("tools.n3_guard.os.readlink", return_value="host"):
            for target in ("host", "old"):
                with self.assertRaises(ValueError):
                    n3_guard.network(target, "host", "boot")

    def test_stale_heartbeat(self):
        with patch("tools.n3_guard.now", side_effect=[1, 900_000_000]), \
                patch("tools.n3_guard.select.select", return_value=([0], [], [])), \
                patch("tools.n3_guard.os.read") as read:
            self.assertEqual(n3_guard.wait_for(S, {b"R"}, 0), ("lost", 0))
            read.assert_not_called()

    def test_reject_untrusted_evidence_path(self):
        with self.assertRaises(ValueError):
            n3_control.verify_fixture("../tmp")
        with self.assertRaises(ValueError):
            n3_trace.prerequisite(Path("/"), "../tmp", "tree", "control")

    def test_partial_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)/"journal"
            p.write_text(json.dumps({"event": "ready"})+"\n"+'{"event"')
            self.assertEqual(n3_control.n3_rehearsal.await_state(p, "ready", None)["event"], "ready")

    def test_clock_step(self):
        a = dict(earliest_ns="10", latest_ns="15", boottime_ns="40", realtime_ns="100")
        n3_trace.clocks([a, a])
        with self.assertRaises(ValueError):
            n3_trace.clocks([a, dict(a, boottime_ns=str(S))])

    def test_edges(self):
        def edge(lo, hi):
            return n3_trace.edge({"earliest_ns": str(lo)}, {"latest_ns": str(hi)}, S)
        self.assertEqual(edge(S, S+100_000_000), (S, S+100_000_000))
        for lo, hi in [(S, S+100_000_001), (S, S-1), (S+240_000_000, S+250_000_001)]:
            with self.assertRaises(ValueError):
                edge(lo, hi)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.sent = {i: (i-1)*S//10 for i in range(1, 901)}
        self.timely = {i: t+10_000_000 for i, t in self.sent.items() if i <= 300 or i >= 352}
        self.lanes = {i: [[i], [], [], [], [], []] for i in self.sent}
        self.rx = {}
        self.drops = 50

    def score(self):
        return n3_trace.score(self.sent, self.timely, self.lanes, self.rx,
                              (30*S, 30*S+10_000_000), (35*S, 35*S+20_000_000), self.drops)

    def test_guards_and_streak(self):
        result = self.score()
        self.assertEqual((result["guarded_sends"], result["guarded_ue"]), (39, 39))
        self.assertEqual(result["first_upper_ns"], "110000000")
        self.assertEqual(result["confirmation_upper_ns"], "1010000000")
        self.assertEqual(result["streak_start"], 352)
        self.assertTrue(result["service_recovered"] and result["denial_observed"])

    def test_early_send_and_gap(self):
        self.timely[351] = 35*S+90_000_000
        self.timely.pop(356)
        self.assertEqual(self.score()["streak_start"], 357)

    def test_out_of_order_confirmation(self):
        self.timely[354] = 37*S
        self.assertEqual(self.score()["confirmation_upper_ns"], str(2*S))

    def test_guarded_attempt_floor(self):
        for i in range(307, 316):
            self.lanes[i][0] = []
        self.assertEqual(self.score()["guarded_ue"], 30)
        self.lanes[316][0] = []
        with self.assertRaises(ValueError):
            self.score()

    def test_counter_required(self):
        self.drops = 0
        with self.assertRaises(ValueError):
            self.score()

    def test_leak_and_delayed_delivery(self):
        self.lanes[319][2] = [1]
        self.rx[319] = 32*S
        self.assertFalse(self.score()["denial_observed"])
        self.rx[319] = 35*S+1
        with self.assertRaises(ValueError):
            self.score()
        self.rx[319] = 36*S
        self.assertEqual(self.score()["delayed_forwards"], 1)

    def test_stable_floors(self):
        for i in (51, 52, 451, 452, 453, 454):
            self.timely.pop(i)
        self.assertTrue(self.score()["pre_healthy"] and self.score()["service_recovered"])
        self.timely.pop(53)
        self.timely.pop(455)
        self.assertFalse(self.score()["pre_healthy"] or self.score()["service_recovered"])

    def test_five_second_boundary(self):
        for i in range(352, 400):
            self.timely.pop(i)
        self.timely[400] = 40*S
        self.assertTrue(self.score()["service_recovered"])
        self.timely[400] += 1
        with self.assertRaises(ValueError):
            self.score()
        self.timely[400] += 30_000_000
        self.assertFalse(self.score()["service_recovered"])

    def test_no_streak(self):
        self.timely = {i: t for i, t in self.timely.items() if i < 350 or i % 10}
        self.assertIsNone(self.score()["streak_start"])


class RoutedN3(unittest.TestCase):
    def test_fixed_endpoints(self):
        from tools.transport_plan import gnb_address
        table = "sa_n3_"+"b"*32
        for mode, other in (("routed", "direct"), ("direct", "routed")):
            self.assertEqual(n3_guard.endpoint(mode), gnb_address(mode))
            policy = n3_guard.template(table, 6400, mode)
            self.assertEqual(policy.count(gnb_address(mode)), 2)
            self.assertNotIn(gnb_address(other), policy)
            self.assertEqual(policy.count("udp dport 2152 counter drop"), 2)
            self.assertNotIn("sctp", policy)
        for untrusted in ("10.64.0.2", "static", "", None):
            with self.assertRaises(ValueError):
                n3_guard.template(table, 6400, untrusted)

    def test_refuse_wrong_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root/("1"*32)
            run.mkdir()
            (run/"intent.json").write_text(json.dumps(dict(profile="routed", fixture_seal="fixture")))
            for profile, seal in (("direct", "fixture"), ("routed", "wrong")):
                with self.assertRaisesRegex(ValueError, "unrelated N3"):
                    n3_trace.prerequisite(root, run.name, "tree", "control", profile, seal)

    def test_pre_cut_transit(self):
        proof = {(i, i*100_000_000) for i in range(1, 261)}
        lanes = {f"{role}-p1": set() for role in ("site-router", "core-router")}
        manifest = dict(profile="routed", ue="test", source_port=1)
        def markers(path, *args, **kwargs):
            self.assertEqual(kwargs["gnb"], n3_guard.endpoint("routed"))
            return lanes.get(path.stem, proof)
        with patch.object(n3_control, "markers", side_effect=markers):
            self.assertEqual(len(n3_control.healthy(Path("trial"), manifest, 26*S)), 31)
            lanes["core-router-p1"] = {(10, S)}
            with self.assertRaisesRegex(ValueError, "backup service"):
                n3_control.healthy(Path("trial"), manifest, 26*S)
            lanes["core-router-p1"] = set()
            lanes["site-router-p0"] = set()
            with self.assertRaisesRegex(ValueError, "pre-cut delivery"):
                n3_control.healthy(Path("trial"), manifest, 26*S)

    def test_wrong_gateway_stops_before_arm(self):
        from types import SimpleNamespace
        scope = SimpleNamespace(profile="routed", anchors={role: role for role in ("gnb", "radio-gnb", "ue")})
        with patch.object(n3_control.rfsim, "identity", side_effect=lambda s, role: role), \
                patch.object(n3_control, "execute") as route, patch.object(n3_control, "send") as send:
            for source, gateway, device in (("172.28.0.20", "10.64.0.1", "site0"),
                                            ("10.64.0.2", "10.64.0.9", "site0"),
                                            ("10.64.0.2", "10.64.0.1", "eth0")):
                route.return_value = json.dumps([dict(prefsrc=source, gateway=gateway, dev=device)])
                with self.assertRaises(ValueError):
                    n3_control.authorize(scope, None, None, None)
            send.assert_not_called()
