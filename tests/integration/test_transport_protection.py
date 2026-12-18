"""Regression tests for guarded link identity, route evidence and directional recovery."""

from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from tools import transport_capture as capture, transport_guard as guard, transport_incident as incident
from tools import transport_plan as plan, transport_protection as protection, transport_rehearsal as rehearsal
from tools.reference_config import OWNER
from tools.reference_resources import owned

S = incident.S


def marker(seq, path):
    return dict(seq=str(seq), transit={role: [[path, seq], [path, seq+1]] for role in plan.ROUTERS})


class GuardTests(unittest.TestCase):
    def test_observer_bind(self):
        from tools import transport_control as control
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = [Path("tools")/(name+".py") for name in control.SOURCES]
            inputs = {str(f): control.digest(f) for f in files}
            folder = control.prepare_observers(root, {"inputs": inputs})
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            for p in (folder, folder.parent):
                self.assertEqual(p.stat().st_mode & 0o777, 0o555)
            self.assertEqual({p.name for p in folder.iterdir()}, {f.name for f in files})
            for f in files:
                dest = folder/f.name
                self.assertEqual(dest.stat().st_mode & 0o777, 0o444)
                self.assertEqual(control.digest(dest), inputs[str(f)])
            for p in (folder, folder.parent):
                p.chmod(0o700)

    def test_target_identity(self):
        link = dict(name="p0", index=3, peer=3, mac="00:00:00:00:00:01")
        with patch.object(guard.socket, "if_nametoindex", return_value=3), \
                patch.object(guard, "query", return_value=({**link, "peer": 7}, True, True)) as query:
            with self.assertRaises(ValueError):
                guard.primary(link, False)
            query.assert_called_once_with(3)
            with self.assertRaises(ValueError):
                guard.primary({**link, "name": "p1"}, False)
        with self.assertRaises(ValueError):
            guard.query(1, False)

    def test_bad_netlink_size(self):
        for value in (b"\0", b"\0"*4, struct.pack("=HH", 7, 3)+b"abc"):
            with self.assertRaises(ValueError):
                guard.attributes(value)

    def test_routed_owner_only(self):
        for name in ("link-guard", "fib-core-router", "fib-site-router"):
            obj = {"Name": "/test-"+name, "Config": {"Labels": {OWNER: "owner", "sa.transport": name}}}
            self.assertEqual(owned("container", obj, "test", "owner", True, True), name)
            for a, b in ((False, True), (True, False)):
                with self.assertRaises(ValueError):
                    owned("container", obj, "test", "owner", a, b)

    def test_guard_requires_carrier(self):
        links = {n: dict(ifname=n, ifindex=i, link_index=i, mtu=1500, linkinfo=dict(info_kind="veth"),
                         flags=["UP", "LOWER_UP"], address="00:00:00:00:00:01")
                 for i, n in enumerate(guard.ADDRESSES, 2)}
        self.assertEqual(rehearsal.identity(links)["p0"]["index"], 3)
        links["p1"]["flags"] = ["UP"]
        with self.assertRaises(ValueError):
            rehearsal.identity(links)

    def test_cooked_capture_index(self):
        header = bytes.fromhex("d4c3b2a1")+bytes(16)+struct.pack("<I", 276)
        record = struct.pack("<IIII", 0, 0, 40, 40)+bytes.fromhex("0800000000000003")+bytes(32)
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder)/"capture"
            f.write_bytes(header+record)
            self.assertEqual(list(capture.packets(f, 3)), [bytes(20)])
            with self.assertRaises(ValueError):
                list(capture.packets(f, 4))
            f.write_bytes(header+record[:-1])
            with self.assertRaises(ValueError):
                list(capture.packets(f, 3))

    def test_backup_must_be_full(self):
        info = dict(neighbors={"neighbors": {plan.CORE: [
            dict(ifaceName="p1:10.65.0.5", address="10.65.0.6", converged="Init")]}})
        with self.assertRaisesRegex(ValueError, "backup adjacency"):
            protection.selected(plan.ROUTERS[0], info, "p1")


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.index = [marker(s, "p1" if 302 <= s <= 501 else "p0") for s in range(1, 901)]
        self.sent = {s: {"wire_ns": (s-1)*S//10} for s in range(1, 901)}
        self.replies = {s: r["wire_ns"]+5_000_000 for s, r in self.sent.items()}
        self.edges = [(t*S, t*S+250_000) for t in (30, 50)]

    def score(self):
        return incident.score(self.index, self.sent, self.replies, self.edges)

    def test_both_directions_and_both_taps(self):
        self.assertEqual(self.score()["backup"]["first_sequence"], 302)
        self.index[301]["transit"]["core-router"][1][0] = "p0"
        self.assertEqual(self.score()["backup"]["first_sequence"], 303)
        self.index[302]["transit"]["site-router"][0] = None
        self.assertEqual(self.score()["backup"]["first_sequence"], 304)
        self.assertEqual(self.score()["return"]["first_sequence"], 502)

    def test_gap_and_stable_window(self):
        for s in range(310, 501, 9):
            del self.replies[s]
        result = self.score()
        self.assertFalse(result["stable"])
        self.assertFalse(result["backup"]["within_budget"])
        self.assertTrue(result["return"]["within_budget"])

    def test_budget_ambiguity(self):
        for s in range(302, 351):
            del self.replies[s]
        self.replies[351] = 35*S+100_000
        with self.assertRaisesRegex(ValueError, "straddled"):
            self.score()

    def test_route_observer(self):
        rows = []
        for t in range(901):
            down = 301 <= t <= 500
            link = "p1" if down else "p0"
            rows.append(dict(event="sample", earliest_ns=t*S//10, latest_ns=t*S//10+100,
                             links=dict(p0=[not down]*2, p1=[True, True]),
                             routes=[[link, plan.PATHS[link][1]]]*2))
        site = plan.ROUTERS[0]
        self.assertTrue(incident.route_times(rows, site, 0, self.edges)["backup"]["within_budget"])
        with self.assertRaises(ValueError):
            incident.route_times(rows, site, 0, None)
        rows[305]["links"]["p1"][1] = False
        with self.assertRaises(ValueError):
            incident.route_times(rows, site, 0, self.edges)

    def test_missing_slots_keep_denominator(self):
        for s in (381, 801, 51, 52):
            del self.replies[s]
        result = self.score()
        self.assertEqual([result[k] for k in ("primary", "middle", "final")], [198, 99, 99])
        self.assertTrue(result["stable"])
        del self.replies[802]
        self.assertFalse(self.score()["stable"])
