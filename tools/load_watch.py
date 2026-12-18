"""Independent host observations around one owned 5G deployment, including teardown."""

import json
import os
from pathlib import Path
import signal
import sys
import time

from tools.reference_plan import require
from tools.reference_probe import thermal


def observe():
    start = time.monotonic_ns()
    package = thermal()
    sensors = Path("/sys/class/hwmon")
    cores = {key.read_text().strip(): int(key.with_name(key.name.replace("label", "input")).read_text())
             for key in sensors.glob("hwmon*/temp*_label") if key.read_text().startswith("Core ")}
    fans = [int(p.read_text()) for p in sorted(sensors.glob("hwmon*/fan?_input"))]
    return dict(time_ns=start, wall_ns=time.time_ns(), thermal=package, core_mC=cores, fan_rpm=fans,
                cpu=Path("/proc/stat").read_text().splitlines()[0],
                ac=Path("/sys/class/power_supply/ACAD/online").read_text().strip(),
                power=Path("/sys/firmware/acpi/platform_profile").read_text().strip())


def safe(row):
    s = row["thermal"]
    return (not s["alarm"] and 0 < s["package_mC"] < s["critical_mC"] == 100_000
            and len(row["core_mC"]) == 16 and all(0 < c < s["critical_mC"] for c in row["core_mC"].values())
            and len(row["fan_rpm"]) == 2
            and row["ac"] == "1" and row["power"] == "performance")


def admit(rows):
    require(len(rows) == 10 and all(safe(r) for r in rows)
            and max(r["thermal"]["package_mC"] for r in rows) < 80_000
            and rows[-1]["thermal"]["total_ms"] == rows[0]["thermal"]["total_ms"],
            "wait for stable cooling and power")


def verify(rows, start, end):
    """Require continuous independent coverage including the controller release event."""
    admit(rows[:10])
    require(rows[9]["time_ns"] <= start < end <= rows[-1]["time_ns"] and all(map(safe, rows))
            and all(0 < b["time_ns"] - a["time_ns"] < 2_000_000_000
                    and b["thermal"]["total_ms"] >= a["thermal"]["total_ms"] for a, b in zip(rows, rows[1:])),
            "independent observer coverage or stop")
    return dict(samples=len(rows), peak_mC=max(r["thermal"]["package_mC"] for r in rows),
                throttle_ms=rows[-1]["thermal"]["total_ms"] - rows[0]["thermal"]["total_ms"])


def supervise(folder, launch, claim):
    """Monitor the direct child only. The child's lease guardian remains independent."""
    with (folder / "sensors.jsonl").open("x") as out:
        def record():
            row = observe()
            print(json.dumps(row), file=out, flush=True)
            return row

        initial = []
        for _ in range(10):
            initial.append(record())
            if len(initial) < 10:
                time.sleep(1)
        admit(initial)
        folder = claim()
        print("Cooling admission passed. Starting owned controller.", flush=True)
        sys.stdout.flush()
        child = os.fork()
        if child == 0:
            try:
                with (folder / "controller.log").open("x") as log:
                    os.dup2(log.fileno(), 1)
                    os.dup2(log.fileno(), 2)
                launch()
            except BaseException as error:
                from tools.reference_plan import ReviewError
                print("Stopped.", str(error) if isinstance(error, ReviewError) else type(error).__name__, flush=True)
                os._exit(1)
            os._exit(0)

        status = None
        stopped = False
        try:
            last = initial[-1]["time_ns"]
            while status is None:
                row = record()
                if not stopped and (not safe(row) or row["time_ns"] - last >= 2_000_000_000):
                    stopped = True
                    print("Independent host stop. Waiting for scoped cleanup.", flush=True)
                    os.kill(child, signal.SIGTERM)
                last = row["time_ns"]
                done, code = os.waitpid(child, os.WNOHANG)
                if done:
                    status = code
                else:
                    time.sleep(1)
        finally:
            if status is None:
                if not stopped:
                    os.kill(child, signal.SIGTERM)
                os.waitpid(child, 0)
        require(not stopped and status == 0, "deployment interrupted, review cleanup before continuing")
