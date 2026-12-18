"""Synthetic metrology controls. No recorded subscriber or deployment data."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import probe_trace as trace
from tools.reference_plan import ReviewError
from tools.reference_resources import owned
from tools.reference_config import OWNER
from tools.reference_probe import verify_clock

RID = "01"*16
UE = "10.60.0.7"
PORT = 54321
BASE = 100_000_000_000


def event(kind, seq, at, plan=0, wire=0, error=0, reorder=False):
    return dict(event_type=kind, seq=seq, time_ns=at, planned_ns=plan, wire_ns=wire,
                errno=error, reordered=reorder)


def slots(n):
    return [event("sent", i+1, t, t, t) for i in range(n) if (t := BASE + i*trace.PERIOD)]


def end():
    return event("complete", 0, BASE + 6_000_000_000)


class Reduction(unittest.TestCase):
    def test_clock_alignment(self):
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        zero = "monotonic 0 0\nboottime 0 0"
        verify_clock(boot, zero)
        for identity, values in [("other", zero), (boot, zero[:-1]+"1"), (boot, "monotonic 0 0"),
                                 (boot, zero.replace("monotonic 0", "monotonic -1"))]:
            with self.assertRaises(ReviewError):
                verify_clock(identity, values)

    def test_gap_hidden_by_duplicate(self):
        records = slots(5)
        for n, seq in enumerate([1, 2, 2, 4, 3]):
            records.append(event("duplicate" if n == 2 else "timely", seq, BASE+500_000_000+n,
                                 wire=records[seq-1]["wire_ns"], reorder=seq == 3))
        summary, _, _ = trace.reduce_sender([*records, end()], 5)
        self.assertEqual([summary[k] for k in ("timely", "duplicate", "reordered", "missing")], [4, 1, 1, 1])
        self.assertFalse(summary["timely_floor_met"])
        self.assertEqual(summary["rtt_ns"]["100"], "500000000")

    def test_inclusive_deadline_and_drain(self):
        events = slots(2) + [event("timely", 1, BASE+2_000_000_000, wire=BASE),
                             event("late", 2, BASE+2_100_000_001, wire=BASE+trace.PERIOD), end()]
        summary, _, _ = trace.reduce_sender(events, 2)
        self.assertEqual((summary["timely"], summary["late"], summary["missing"]), (1, 1, 0))
        events[-1]["time_ns"] = BASE + 5_099_999_999
        with self.assertRaises(ReviewError):
            trace.reduce_sender(events, 2)
        events[-1] = end()
        events[-2]["event_type"] = "timely"
        with self.assertRaises(ReviewError):
            trace.reduce_sender(events, 2)

    def test_account_errors_and_misses(self):
        records = slots(3)
        records[1].update(event_type="send_error", errno=101)
        records[2].update(event_type="miss", wire_ns=0)
        summary, _, _ = trace.reduce_sender([*records, end()], 3)
        self.assertEqual([summary[k] for k in ("sent", "send_error", "miss", "missing")], [1]*4)
        self.assertFalse(summary["generator_valid"])
        self.assertIsNone(summary["rtt_ns"]["95"])
        with self.assertRaises(ReviewError):
            trace.reduce_sender([*records[1:], end()], 3)

    def test_ledger_identity_and_integrity(self):
        e = end()
        e.update(schema_version="1.0", source="echo", event_index="1", record_type="probe",
                 run_id=RID, clock_domain="monotonic")
        for key in ("time_ns", "seq", "wire_ns", "planned_ns"):
            e[key] = str(e[key])
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "ledger"
            file.write_text(json.dumps(e))
            self.assertEqual(len(trace.ledger(file, RID, "echo")), 1)
            for change in [dict(run_id="ab"*16), dict(event_index="2"), dict(seq="01"),
                           dict(schema_version="2.0"), dict(event_type="echoed"), dict(time_ns=str(2**64))]:
                file.write_text(json.dumps(e | change))
                with self.assertRaises(ReviewError):
                    trace.ledger(file, RID, "echo")
            file.write_text('{"seq":"1",' + json.dumps(e)[1:])
            with self.assertRaises(ReviewError):
                trace.ledger(file, RID, "echo")


class Attribution(unittest.TestCase):
    def setUp(self):
        self.raw = trace.payload(RID, 1, BASE)
        self.taps = {}
        for name in trace.TAPS:
            rows = []
            for down in (False, True):
                outer = name == "upf"
                src, dst = (UE, "10.62.0.10")
                sp, dp = (str(PORT), "46000")
                if outer:
                    src, dst = "172.28.0.20,"+src, "172.28.0.19,"+dst
                    sp, dp = "2152,"+sp, "2152,"+dp
                rows.append({"frame.number": str(1+down), "ip.src": dst if down else src,
                             "ip.dst": src if down else dst, "udp.srcport": dp if down else sp,
                             "udp.dstport": sp if down else dp, "udp.length": "180,136" if outer else "136",
                             "udp.payload": self.raw.hex(), "gtp.teid": ("0xb" if down else "0xa") if outer else "",
                             "gtp.message": "0xff" if outer else "", "pfcp.msg_type": ""})
            self.taps[name] = rows

    def check(self):
        echo = [event(k, 1, BASE, wire=BASE) for k in ("received", "echoed")] + [end()]
        return trace.correlate(self.taps, UE, PORT, (10, 11), RID, {1: slots(1)[0]}, {1: 500}, echo)

    def test_complete_and_absent(self):
        self.assertEqual(self.check()[1], [[1], [1], [1], [2], [2], [2]])
        self.taps["upf"].pop()
        with self.assertRaises(ReviewError):
            self.check()
        del self.taps["upf"]
        with self.assertRaises(ReviewError):
            self.check()

    def test_corruption_stale_run_wrong_tunnel(self):
        row = self.taps["upf"][0]
        for key, value in [("gtp.teid", "0xb"), ("ip.src", "172.28.0.21,"+UE),
                           ("udp.payload", self.raw[:20].hex()),
                           ("udp.payload", trace.payload("02"*16, 1, BASE).hex()),
                           ("udp.payload", (self.raw[:-1]+b"\xff").hex()), ("udp.dstport", "2152,46001")]:
            with self.subTest(key=key), patch.dict(row, {key: value}), self.assertRaises(ReviewError):
                self.check()

    def test_ownership_rejects_alias(self):
        obj = {"Name": "/lab-probe-echo", "Config": {"Labels": {OWNER: RID, "sa.probe": "echo"}}}
        self.assertEqual(owned("container", obj, "lab", RID), "probe-echo")
        obj["Config"]["Labels"]["sa.probe"] = "sender"
        with self.assertRaises(ReviewError):
            owned("container", obj, "lab", RID)
