"""Bounded synthetic checks. No Docker, live interface, subscriber or real deployment required."""

import hashlib
from pathlib import Path
import socket
import struct
import tempfile
import unittest

from tools import load_profile as p, load_review as review, load_runtime, load_trace as trace
from tools import reference_trace, transport_plan as plan
from tools.reference_resources import owned
from tools.reference_config import OWNER

UE, N6, S = "10.60.0.2", p.ENDPOINT, trace.S


def ip(src, dst, data, proto=17):
    return struct.pack("!BBHHHBBH4s4s", 69, 0, len(data)+20, 1, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + data


def udp(src, dst, data):
    return struct.pack("!HHHH", src, dst, 8+len(data), 0) + data


def payload(seq):
    return struct.pack("!IIQ", 123, 456, seq) + bytes(984)


def tunnel(packet):
    gtp = struct.pack("!BBHI", 0x34, 255, len(packet)+8, 7) + bytes.fromhex("0000008501100100")
    return ip(plan.GNB, plan.UPF, udp(2152, 2152, gtp + packet))


def flow():
    f = trace.Flow()
    f.add(1, 0, ("tcp", True, 34000, bytes(13)+b"\x02"))
    f.add(2, 0, ("tcp", False, 34000, bytes(13)+b"\x12"))
    for up in (True, False):
        f.add(3+int(up), 0, ("setup", up, p.SOURCE, b""))
    f.add(5, 0, ("data", True, p.SOURCE, payload(1)))
    return f


class LoadTests(unittest.TestCase):
    def test_bound_workload(self):
        cmd = p.arguments("client", UE, p.TUN, 250000)
        self.assertIn("--udp-counters-64bit", cmd)
        self.assertIn("--dont-fragment", cmd)
        self.assertIn("-1", p.arguments("server", UE, "eth0", 250000))
        self.assertIn("oaitun_ue1", cmd)
        for role, ipaddr, dev, rate in (("client", UE, "eth0", 250000), ("server", UE, "lo", 250000),
                                        ("client", "10.60.0.1", p.TUN, 250000), ("server", UE, "eth0", 0),
                                        ("client", "127.0.0.1", p.TUN, 250000), ("client", UE, p.TUN, 4000001)):
            with self.assertRaises(ValueError):
                p.arguments(role, ipaddr, dev, rate)

    def test_capture_budget_is_scoped(self):
        self.assertEqual(p.limits("upf", False), (2000, 32))
        self.assertEqual(p.limits("amf", True), (2000, 32))
        self.assertEqual(p.limits("site-router-p1", True), (2000, 32))
        self.assertEqual(p.limits("core-router-p0", True), (48000, 64))
        self.assertLess(p.budget()["capture_ceiling_mib"], 800)
        self.assertEqual(p.budget()["nominal_packets"], 37000)

    def test_pilot_order_and_no_fault_mix(self):
        load_runtime.validate_mode(0, True, 900, None, None, None)
        load_runtime.validate_mode(250000, True, 900, None, None, "prior")
        for args in [(0, True, 900, None, None, "prior"), (250000, True, 900, None, None, None),
                     (250000, True, 900, "recovery", None, "prior"), (0, True, 900, None, "pilot", None),
                     (0, True, 10, None, None, None), (0, False, 900, None, None, None)]:
            with self.assertRaises(ValueError):
                load_runtime.validate_mode(*args)

    def test_helper_scope(self):
        obj = dict(Name="/test-load-client", Config={"Labels": {OWNER: "token", "sa.load": "load-client"}})
        self.assertEqual(owned("container", obj, "test", "token", True, True), "load-client")
        for token, routed in [("test", True), ("token", False)]:
            with self.assertRaises(ValueError):
                owned("container", obj, "test", token, True, routed)
        obj["Config"]["Labels"]["sa.tap"] = "ue"
        with self.assertRaises(ValueError):
            owned("container", obj, "test", "token", True, True)

    def test_filter_and_inverse(self):
        for role in ("ue", "data-network"):
            active = p.rules(UE, "eth0", role, True)
            self.assertIn(UE, active)
            self.assertIn(N6, active)
            self.assertIn("tcp dport 5201", active)
            self.assertIn("udp dport 5201 udp sport 45201", active)
            self.assertNotIn("5201", p.rules(UE, "eth0", role, False))
        self.assertIn("46000", p.rules(UE, "eth0", "ue", False))
        self.assertNotIn("0.0.0.0/0", p.packet_filter(UE))

    def test_decode_and_tunnel(self):
        raw = payload(1)
        self.assertEqual(trace.decode(raw), (1, 123*S+456000, hashlib.sha256(raw).digest()))
        packet = ip(UE, N6, udp(p.SOURCE, p.PORT, raw))
        self.assertEqual(trace.inner(packet, UE, None), trace.inner(tunnel(packet), UE, (7, 9)))
        with self.assertRaises(ValueError):
            trace.inner(tunnel(packet), UE, (8, 9))
        with self.assertRaises(ValueError):
            trace.inner(packet[:6]+b"\x20\x00"+packet[8:], UE, None)
        for bad in [raw[:-1], payload(0), payload(2**32+1), struct.pack("!IIQ", 123, 1000000, 1)+raw[16:]]:
            with self.assertRaises(ValueError):
                trace.decode(bad)

    def test_exclude_handshake_and_probe(self):
        for src, dst, a, b, raw in [(UE, N6, p.SOURCE, p.PORT, b"9876"), (N6, UE, p.PORT, p.SOURCE, b"6789")]:
            self.assertEqual(trace.inner(ip(src, dst, udp(a, b, raw)), UE, None)[0], "setup")
        self.assertIsNone(trace.inner(ip(UE, N6, udp(44212, 46000, bytes(128))), UE, None))
        for a, b, raw in [(p.SOURCE, p.PORT, b"6789"), (4000, p.PORT, payload(1)), (p.SOURCE, 123, b"9876")]:
            with self.assertRaises(ValueError):
                trace.inner(ip(UE, N6, udp(a, b, raw)), UE, None)

    def test_missing_transit_changed_bytes_reused_sequence(self):
        a, b, c = flow(), flow(), flow()
        a.validate()
        trace.compare([a, b, c], 1, 1)
        for wrong in ((2, 1), (1, 2)):
            with self.assertRaises(ValueError):
                trace.compare([a, b, c], *wrong)
        b.packets.clear()
        with self.assertRaises(ValueError):
            trace.compare([a, b, c], 1, 1)
        c.packets[1][0] = (0, b"corrupt", 0, 0)
        with self.assertRaises(ValueError):
            trace.compare([a, c], 1, 1)
        a.packets[1].append(a.packets[1][0])
        with self.assertRaises(ValueError):
            trace.compare([a, flow()], 1, 1)

    def test_closed_capture_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "ue.pcap"
            for data in (b"", bytes(24), bytes.fromhex("d4c3b2a102000400")+bytes(12)+struct.pack("<I",101)+b"x"):
                f.write_bytes(data)
                with self.assertRaises(ValueError):
                    trace.scan(root, "ue", UE)

    def test_only_equal_repeated_server_rate(self):
        fields = [("accepted_connection", {}), ("target_bitrate", 250000)]
        self.assertEqual(trace.server_fields(fields + fields[1:]), dict(fields))
        for extra in [[("target_bitrate", 500000)], fields[:1], fields[1:]*2]:
            with self.assertRaises(ValueError):
                trace.server_fields(fields + extra)

    def test_cohort_duplicates_drain_and_shortfall(self):
        a, b = trace.Flow(), trace.Flow()
        # One 1,000-byte datagram per 32 ms = 250,000 bit/s.
        for i in range(2313):
            t = S + 32_000_000*i
            a.packets[i+1] = [(t, b"x", t+5*S, i)]
            b.packets[i+1] = [(t, b"x", t+5*S+1, i)]
        b.packets[500].append(b.packets[500][0])
        b.packets[501] = [(0, b"x", 85*S+1, 0)]
        del b.packets[502]
        r = trace.score(a, b, 0, 250000, 5*S)
        self.assertEqual([r[k] for k in ("sent", "received", "duplicates", "late", "absent")],
                         [1875, 1873, 1, 1, 1])
        self.assertTrue(r["delivery_met"] and r["rate_valid"])
        self.assertFalse(trace.score(a, b, 0, 500000, 5*S)["rate_valid"])
        with self.assertRaises(ValueError):
            trace.score(a, b, S, 250000, 5*S)

    def test_probe_threshold_and_two_empty_bins(self):
        events = [dict(event_type="sent", planned_ns=0)] + [
            dict(event_type="timely", time_ns=i*S) for i in range(90)]
        idx = [dict(seq=str(i), rtt_ns="100") for i in range(151, 745)]
        self.assertTrue(review.probe_window(events, idx)["service_met"])
        self.assertFalse(review.probe_window(events, idx[:-1])["service_met"])
        self.assertFalse(review.probe_window(events[:-2], idx)["service_met"])

    def test_scoped_filter_is_reset_on_error(self):
        with self.assertRaises(RuntimeError), reference_trace.service_only(Path("here"), {"ue": flow()}):
            raise RuntimeError()
        self.assertFalse(reference_trace._load_frames.get())

    def test_sustained_swap_and_thermal_stop(self):
        history = []
        for n in (0, 1024, 2048):
            load_runtime.swap_check(history, ["pswpin 0", f"pswpout {n}"])
        with self.assertRaisesRegex(ValueError, "swap"):
            load_runtime.swap_check(history, ["pswpin 0", "pswpout 3072"])
        with self.assertRaises(ValueError):
            load_runtime.ready(None, {"alarm": 0, "package_mC": 100000, "critical_mC": 100000})

    def test_mixed_capture_at_tunnel_and_server(self):
        # Construct closed captures from scratch. Both readers must retain the same original frame numbers.
        def tcp(up):
            ports = (34000, 5201) if up else (5201, 34000)
            return ip(UE if up else N6, N6 if up else UE,
                      struct.pack("!HHIIBBHHH", *ports, 1, 0, 80, 2 if up else 18, 128, 0, 0), 6)

        service = ip(UE, N6, udp(40000, 46000, bytes(128)))
        packets = [tcp(True), tcp(False), service, ip(UE, N6, udp(p.SOURCE, p.PORT, b"9876")),
                   ip(N6, UE, udp(p.PORT, p.SOURCE, b"6789")), ip(UE, N6, udp(p.SOURCE, p.PORT, payload(1)))]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for role, link in (("ue", 101), ("data-network", 1)):
                with (root / (role + ".pcap")).open("wb") as out:
                    out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link))
                    for raw in packets:
                        frame = raw if link == 101 else bytes(12)+b"\x08\x00"+raw
                        out.write(struct.pack("<IIII", 123, 456, len(frame), len(frame))+frame)
                log = root / (role + ".capture")
                log.write_text("6 packets captured\n0 packets dropped by kernel\n")
                result = trace.scan(root, role, UE)
                with reference_trace.service_only(root, {role: result}):
                    rows = reference_trace.frames(root, role, decode_as="udp.port==46000,data")
                    self.assertEqual([r["frame.number"] for r in rows], ["3"])
                log.write_text("6 packets captured\n1 packets dropped by kernel\n")
                with self.assertRaises(ValueError):
                    trace.scan(root, role, UE)

    def test_missing_worker_or_frame_progress(self):
        records = [dict(time_ns=str(i*S), thermal=dict(alarm=0, package_mC=70000, critical_mC=100000,
                        total_ms=0), available_bytes=3*1024**3, disk_free_bytes=6*1024**3,
                        network=dict(ue={}, upf={}, **{"data-network": {}}), frame_lines=i,
                        workers={k: dict(start_ticks=1) for k in ("radio-gnb", "radio-ue", "probe-sender",
                                 "probe-echo", "load-server", "load-client")}) for i in range(96)]
        self.assertEqual(review.health(records, 0, 250000)["samples"], 96)
        records[-1]["frame_lines"] = 0
        with self.assertRaises(ValueError):
            review.health(records, 0, 250000)
        records[-1]["frame_lines"] = 95
        records[22]["workers"]["load-client"]["start_ticks"] += 1
        with self.assertRaises(ValueError):
            review.health(records, 0, 250000)

    def test_radio_cpu_mask(self):
        p.check_mask("Name:\tgNB\nCpus_allowed_list:\t16-19\n", "16-19")
        for status in ("", "Cpus_allowed_list:\t0-23\n", "Cpus_allowed_list:\t20-23\n"):
            with self.assertRaises(ValueError):
                p.check_mask(status, "16-19")

    def test_both_post_teardown_checks_required(self):
        from unittest.mock import patch
        from tools import rfsim_host
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "policy"
            snapshot.write_bytes(b"same")
            initial = {"listeners": "steady"}
            extra = {"listeners": "steady\nother"}
            for first, second in [(initial, initial), (initial, extra), (extra, initial)]:
                with patch.object(rfsim_host, "inventory", side_effect=[first, second]) as inventory, \
                     patch.object(rfsim_host, "observation", return_value=snapshot), \
                     patch.object(rfsim_host.time, "sleep") as delay:
                    if first == second:
                        rfsim_host.restored(snapshot, root, initial, 0, settle=True)
                    else:
                        with self.assertRaises(ValueError):
                            rfsim_host.restored(snapshot, root, initial, 0, settle=True)
                    self.assertEqual(inventory.call_count, 2)
                    self.assertEqual([a.args[0] for a in delay.call_args_list], [6, 3])

    def test_abort_signals_only_owned_workers_and_preserves_cause(self):
        from unittest.mock import Mock, patch
        from tools.reference_plan import ReviewError
        scope = Mock(radio_cpus={"ue": "20-23"}, ids={"container/load-client": ["a"],
                     "container/probe-sender": ["b"], "container/radio-ue": ["c"], "container/amf": ["d"]})
        scope.verify.side_effect = [("load-client", {"Id": "a", "State": {"Running": True}}),
                                    ("foreign", {"Id": "b", "State": {"Running": True}}),
                                    ("radio-ue", {"Id": "c", "State": {"Running": False}})]
        with tempfile.TemporaryDirectory() as temp, patch("tools.load_runtime.subprocess.run") as send, \
                patch("builtins.print"):
            load_runtime.abort(scope, Path(temp), ReviewError("package thermal stop"))
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.args[0][-4:], ["kill", "--signal", "TERM", "a"])
            report = trace.read_json(Path(temp) / "pilot-stop.json")
            self.assertEqual(report["reason"], "package thermal stop")
            self.assertEqual(report["requests"]["probe-sender"]["action"], "ReviewError")
            self.assertEqual(report["requests"]["radio-ue"]["action"], "inactive")
            self.assertNotIn("amf", report["requests"])

    def test_abort_does_not_intervene_on_other_profiles(self):
        from unittest.mock import Mock, patch
        with patch("tools.load_runtime.subprocess.run") as send:
            load_runtime.abort(Mock(radio_cpus={}), None, ValueError())
            send.assert_not_called()
