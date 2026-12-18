"""Synthetic identity, chronology and censoring controls. Never start a real lease or read nftables."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import transport_control as control, transport_series as series


def intents():
    common = dict(inputs={}, candidate_tree="one", fixture_seal="fixture", size_run="sweep", binaries={"echo": "digest"},
                  snapshot="policy", oai_commit="oai", guardian_image="guard", transport_procedure="routing",
                  radio_procedure="radio", procedure="traffic", trial_kind="scored")
    return [dict(common, trial=f"{i:032x}", project=f"project-{i}", owner=f"owner-{i}", watcher=f"idle-{i}",
                 control_run=f"{0:032x}" if i else None, transport_rehearsal="f"*32 if i else None,
                 start_monotonic_ns=100*i+1, scenario="link-trial" if i else "link-control") for i in range(4)]


def results():
    return [dict(mode=v["scenario"], passed=True, service={"backup": {"first_upper_ns": i},
                 "return": {"first_upper_ns": 10-i}}) for i, v in enumerate(intents())]


class SeriesTests(unittest.TestCase):
    def test_distinct_members(self):
        base, *runs = intents()
        series.membership(base, runs)
        for key in ("trial", "project", "owner", "watcher"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                series.membership(base, [*runs[:2], {**runs[2], key: runs[1][key]}])
        for group in (runs[:2], [*runs, runs[0]]):
            with self.assertRaises(ValueError):
                series.membership(base, group)

    def test_wrong_evidence(self):
        base, *runs = intents()
        for key, value in dict(scenario="link-pilot", trial_kind="pilot", candidate_tree="new",
                               control_run="wrong", transport_rehearsal=base["trial"], binaries={},
                               snapshot="changed", fixture_seal="other", size_run="other").items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                series.membership(base, [*runs[:2], {**runs[2], key: value}])

    def test_prerequisites_before_io(self):
        for mode, rehearsal in (("trial", None), ("control", "pilot"), ("pilot", "pilot"), ("invalid", None)):
            with self.assertRaisesRegex(ValueError, "invalid link prerequisites"):
                control.prerequisite(None, None, None, None, None, mode, rehearsal)

    def test_trial_location(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/("a"*32)).symlink_to(root)
            for name in ("../runs", "a"*32, "b"*32, None):
                with self.assertRaises(ValueError):
                    series.directory(root, name)

    def test_clock_and_runtime_independence(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(series, "reviewed_pilot"), \
                patch.object(series.incident, "analyze") as analyze, patch.object(series.probe_trace, "ledger"):
            root = Path(folder)
            roles = ("site-router", "core-router", "gnb", "amf", "upf")
            ids = [v["trial"] for v in intents()]
            index = [dict(seq=i) for i in range(1, 901)]
            def put(i, name, obj):
                (root/ids[i]/name).write_text(json.dumps(obj))
            for i, intent in enumerate(intents()):
                run = root/ids[i]
                run.mkdir()
                put(i, "intent.json", intent)
                put(i, "manifest.json", {"boot": "host"})
                put(i, "events.jsonl", {"time_ns": 100*i+90})
                put(i, "transport-ready.json", {k: {"identity": {"id": k+str(i)}} for k in roles})
                (run/"link-index.jsonl").write_text("\n".join(map(json.dumps, index)))
            analyze.side_effect = lambda run: (results()[ids.index(run.name)], index)
            self.assertTrue(series.analyze(root, ids[0], ids[1:])["technical_criteria_met"])
            with self.assertRaisesRegex(ValueError, "unordered"):
                series.analyze(root, ids[0], ids[1:][::-1])
            put(3, "manifest.json", {"boot": "other"})
            with self.assertRaisesRegex(ValueError, "clock domain"):
                series.analyze(root, ids[0], ids[1:])
            put(3, "manifest.json", {"boot": "host"})
            put(3, "transport-ready.json", {k: {"identity": {"id": k+"0"}} for k in roles})
            with self.assertRaisesRegex(ValueError, "identity reused"):
                series.analyze(root, ids[0], ids[1:])

    def test_keep_failures(self):
        reports = results()
        result = series.summarize(reports)
        self.assertEqual(result["worst_first_reply_upper_ns"], {"backup": 3, "return": 9})
        reports[1]["passed"] = False
        reports[1]["service"]["backup"]["first_upper_ns"] = None
        failed = series.summarize(reports)
        self.assertFalse(failed["technical_criteria_met"])
        self.assertIsNone(failed["worst_first_reply_upper_ns"]["backup"])
        self.assertEqual(failed["trials"], reports[1:])

    def test_missing_slots_and_observed_gap(self):
        index = [dict(seq=str(i)) for i in range(1, 901)]
        rows = [dict(seq=i, event_type="late" if i in (1, 301, 302, 900) else "timely",
                     time_ns=i*100_000_000+(7 if i == 303 else 0)) for i in range(1, 901)]
        report = series.outages(index, rows)
        self.assertEqual(report, dict(untimely_slots=[1, 301, 302, 900], longest_failed_slots=2,
                                      nominal_failed_span_ns=200_000_000, maximum_timely_gap_ns=300_000_007))
        self.assertIsNone(series.outages(index, [])["maximum_timely_gap_ns"])
        with self.assertRaises(ValueError):
            series.outages(index[1:], rows)

    def test_watcher_modes(self):
        # Replace the privileged read and advance Bash's clock in a disposable checkout.
        script = Path("tools/firewall_watch.sh").read_text()
        mock = r'''
sudo() { printf '%s\n' '{"nftables":[]}'; }
step=0
sleep() {
  step=$((step+1))
  if (( step % 2 )); then touch .private/deployments/reference.active
  else rm .private/deployments/reference.active; fi
  SECONDS=$((step*220))
}
'''
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("tools", ".private", ".private/inventory", ".private/deployments"):
                (root/name).mkdir(mode=0o700)
            watcher = root/"tools"/"firewall_watch.sh"
            watcher.write_text(mock+script)
            for flags, code, observations in (([], 0, 3), (["--retries"], 0, 4), (["--series"], 0, 7),
                                               (["--unknown"], 2, 0), (["--series", "extra"], 1, 0)):
                (root/".private/deployments/reference.active").unlink(missing_ok=True)
                result = subprocess.run(["bash", str(watcher), *flags], cwd=root, capture_output=True,
                                        text=True, timeout=10, env={"PATH": "/usr/bin:/bin"})
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stdout.count("Saved "), observations)
