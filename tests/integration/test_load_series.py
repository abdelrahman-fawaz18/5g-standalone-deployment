"""Offline contract, stop and evidence checks for the capped uplink profile."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import load_profile, load_review, load_runtime, load_series as series, load_watch as watch
from tools.reference_plan import ReviewError


def registration():
    return dict(series="f"*32, terms={"tree": "b"*40},
                runs={key: f"{i+1:032x}" for i, key in enumerate(series.ROLES)})


def check(item):
    series.validate_entry(item, "b"*40, item["rehearsal"], item["previous"], item["rate"],
                          item["role"] == "rehearsal")


def readings():
    return [dict(time_ns=i*10**9, thermal=dict(package_mC=61000, alarm=0, critical_mC=100000, total_ms=0),
                 core_mC={str(j): 60000 for j in range(16)}, fan_rpm=[1200, 1400],
                 ac="1", power="performance") for i in range(15)]


class TestRegistration(unittest.TestCase):
    def test_fresh_rehearsal_baseline_repeats_and_recovery(self):
        data = registration()
        items = [series.entry(data, name) for name in series.ROLES]
        self.assertEqual([r["rate"] for r in items], [None, 0, 250000, 500000, *([1000000]*4), 0])
        self.assertEqual(len({r["run_id"] for r in items}), 9)
        for i, item in enumerate(items):
            check(item)
            self.assertEqual(item["previous"], items[i-1]["run_id"] if i > 1 else None)
            self.assertEqual(item["rehearsal"], items[0]["run_id"] if i else None)
        self.assertEqual(items[-1]["previous_role"], "repeat-c")

    def test_live_cap_does_not_break_archived_decoder(self):
        for rate in load_profile.LIVE_RATES:
            load_runtime.validate_mode(rate, True, 900, None, None, "previous")
        for rate in (2000000, 4000000):
            with self.assertRaises(ReviewError):
                load_runtime.validate_mode(rate, True, 900, None, None, "previous")
            self.assertIn(str(rate), load_profile.arguments("client", "10.60.0.2", load_profile.TUN, rate))

    def test_drift_wrong_order_and_reused_runs(self):
        data = registration()
        item = series.entry(data, "repeat-b")
        for change in [dict(rate=2000000), dict(previous_role="cap"), dict(previous=None),
                       dict(tree="0"*40), dict(run_id=item["rehearsal"]), dict(previous=item["run_id"]),
                       dict(series="invalid"), dict(contract="0"*32)]:
            with self.subTest(change=change), self.assertRaises(ReviewError):
                check({**item, **change})
        data["runs"]["recovery"] = "7"*32
        self.assertNotEqual(series.entry(data, "repeat-b")["contract"], item["contract"])

    def test_stop_cannot_be_skipped(self):
        first = dict(review=dict(pilot_only=True, advance=True))
        good = dict(review=dict(pilot_only=False, advance=True, host=dict(network_changed=False, swap_changed=False)))
        self.assertEqual(series.next_role([first]), "baseline")
        self.assertEqual(series.next_role([first, good]), "low")
        for bad in (dict(pilot_only=True), dict(advance=False),
                    dict(host=dict(network_changed=True)), dict(host=dict(network_changed=False, swap_changed=True))):
            with self.assertRaises(ReviewError):
                series.next_role([first, dict(review={**good["review"], **bad})])
        with self.assertRaises(ReviewError):
            series.next_role([first] + [good]*8)

    def test_incomplete_or_out_of_order_history_cannot_advance(self):
        with tempfile.TemporaryDirectory() as tmp:
            for role in ("recovery", "rehearsal"):
                directory = Path(tmp) / role
                directory.mkdir()
                with self.assertRaises(ReviewError):
                    series.history(Path(tmp), dict(registered_ns=1))

    def test_scored_record_cannot_be_read_as_a_pilot(self):
        with self.assertRaisesRegex(ReviewError, "registered review"):
            load_review.identity(Path("."), {"uplink": {}}, {"load_rate": 0})
        item = series.entry(registration(), "low")
        intent = dict(load_rate=item["rate"], transport_rehearsal=item["rehearsal"],
                      control_run=item["previous"], candidate_tree=item["tree"], uplink=item)
        with self.assertRaisesRegex(ReviewError, "unregistered trial"):
            load_review.identity(Path("0"*32), {"uplink": item}, intent, registration=item)

    def test_worker_identity_and_recorded_clock(self):
        rows = [dict(time_ns=i*10**9, workers={"radio-ue": dict(cpu_ticks=i*125, rss_bytes=i+10, start_ticks=4)},
                     radio_limits={"radio-ue": {"cpus": "20-23"}}, network={}, swap=[], disk_free_bytes=10)
                for i in (1, 2)]
        intent = {"radio_cpus": {"ue": "20-23"}}
        stats = load_review.scored_health(rows, intent, 250)
        self.assertEqual(stats["worker_cpu_s"]["radio-ue"], 0.5)
        self.assertEqual(stats["peak_rss"]["radio-ue"], 12)
        rows[-1]["workers"]["radio-ue"]["start_ticks"] += 1
        with self.assertRaises(ReviewError):
            load_review.scored_health(rows, intent, 250)


class TestIndependentMonitor(unittest.TestCase):
    def test_cool_admission(self):
        for change in (dict(package_mC=80000), dict(total_ms=1), dict(alarm=1)):
            rows = readings()[:10]
            rows[-1]["thermal"].update(change)
            with self.assertRaises(ReviewError):
                watch.admit(rows)

    def test_exclusion_before_claim_or_launch(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(watch, "observe") as observe, \
                patch.object(watch.time, "sleep"), patch.object(watch.os, "fork") as fork:
            data = readings()
            data[4]["ac"] = "0"
            observe.side_effect = data
            with self.assertRaises(ReviewError):
                watch.supervise(Path(tmp), self.fail, self.fail)
            fork.assert_not_called()

    def test_coverage_and_thermal_stop(self):
        data = readings()
        self.assertEqual(watch.verify(data, 10**10, 14*10**9)["samples"], 15)
        for change in ("alarm", "core", "power", "gap", "early", "package", "counter"):
            rows = deepcopy(data)
            if change == "alarm":
                rows[11]["thermal"]["alarm"] = 1
            if change == "core":
                rows[11]["core_mC"]["0"] = 100000
            if change == "power":
                rows[11]["power"] = "balanced"
            if change == "gap":
                del rows[11]
            if change == "early":
                rows.pop()
            if change == "package":
                rows[11]["thermal"]["package_mC"] = 100000
            if change == "counter":
                rows[11]["thermal"]["total_ms"] = 5
            with self.subTest(change=change), self.assertRaises(ReviewError):
                watch.verify(rows, 10**10, 14*10**9)

    def test_supervisor_stops_only_its_child_and_waits(self):
        data = readings()
        data[10]["thermal"]["package_mC"] = 100000
        with tempfile.TemporaryDirectory() as tmp, patch.object(watch, "observe", side_effect=data), \
                patch.object(watch.time, "sleep"), patch.object(watch.os, "fork", return_value=887), \
                patch.object(watch.os, "kill") as kill, patch.object(watch.os, "waitpid") as wait:
            wait.side_effect = [(0, 0), (887, 0)]
            with self.assertRaises(ReviewError):
                watch.supervise(Path(tmp), self.fail, lambda: Path(tmp))
            kill.assert_called_once_with(887, watch.signal.SIGTERM)
            self.assertEqual(wait.call_count, 2)


class TestPressureReview(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.slot = self.folder / "middle"
        self.slot.mkdir()
        item = series.entry(registration(), "middle")
        self.run = self.folder / item["run_id"]
        self.run.mkdir()
        self.report = dict(entry=item, review=dict(pilot_only=False, advance=True,
                           host=dict(swap_changed=True, network_changed=False, lowest_available_bytes=4*1024**3),
                           probe=dict(full_record=dict(on_schedule=900, timely=900, complete_paths=900))))
        self.first = dict(review=dict(pilot_only=True, advance=True))
        self.stable = dict(review=dict(pilot_only=False, advance=True,
                           host=dict(swap_changed=False, network_changed=False)))
        self.reports = [self.first, self.stable, self.stable, self.report]
        patcher = patch.object(series, "RUNS", self.folder)
        patcher.start()
        self.addCleanup(patcher.stop)

    def samples(self, pages, *, high=0):
        import json
        limits = {"memory.events": f"high {high}\nmax 0\noom 0\noom_kill 0"}
        with (self.run / "samples.jsonl").open("w") as out:
            for n in pages:
                row = dict(swap=["pswpin 0", f"pswpout {n}"],
                           radio_limits={"radio-gnb": limits, "radio-ue": limits})
                print(json.dumps(row), file=out)

    def test_independent_review_required_and_bound_to_raw_rows(self):
        self.samples([0, 300, 300, 300, 600])
        with self.assertRaises(ReviewError):
            series.next_role(self.reports, self.folder)
        note = series.pressure_record(self.folder, self.report)
        self.assertEqual(note["swap_pages"], [0, 600])
        series.write(self.slot / "swap-review.json", note)
        self.assertEqual(series.next_role(self.reports, self.folder), "cap")
        self.samples([0, 300, 300, 600, 600])
        with self.assertRaises(ReviewError):
            series.next_role(self.reports, self.folder)

    def test_pressure_counter_reset_or_oom_risk_cannot_be_acknowledged(self):
        for pages, high in (([0, 512, 1024, 1536], 0), ([0, 1, 2, 1], 0), ([0, 1], 1)):
            self.samples(pages, high=high)
            with self.assertRaises(ReviewError):
                series.pressure_record(self.folder, self.report)

    def test_network_changes_and_timing_impact_stay_on_hold(self):
        self.samples([0, 300, 300, 300])
        self.report["review"]["host"]["network_changed"] = True
        with self.assertRaises(ReviewError):
            series.pressure_record(self.folder, self.report)
        self.report["review"]["host"]["network_changed"] = False
        self.report["review"]["probe"]["full_record"]["on_schedule"] = 899
        with self.assertRaises(ReviewError):
            series.pressure_record(self.folder, self.report)
