"""Run the frozen 900-slot pair on Linux loopback. No Docker, capture or network verdict."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

from tools.probe_trace import ledger, reduce_sender
from tools.reference_config import private
from tools.reference_plan import read, require
from tools.reference_probe import anchor, sample


def trial(root):
    private(root)
    run = root / "local" / secrets.token_hex(16)
    run.mkdir(parents=True)
    hashes = json.loads((root / "binaries.json").read_text())
    manifest = dict(run_id=run.name, scope="127.0.0.1 loopback only", trial_kind="local", count=900,
                    tree=root.name, binaries=hashes)
    (run / "manifest.json").write_text(json.dumps(manifest))
    tasks = {}

    def launch(role, port):
        name = "sa-probe" if role == "sender" else "sa-echo"
        binary = root / "build" / name
        require(hashlib.sha256(binary.read_bytes()).hexdigest() == hashes[name], "local binary changed")
        cmd = [binary, "lo", "127.0.0.1", "127.0.0.1", str(port), run.name, "900"]
        stream = run / (role + ".stream")
        with stream.open("xb") as out, (run / (role + ".stderr")).open("xb") as err:
            child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=out, stderr=err)
        tasks[role] = child
        deadline = time.monotonic() + 4
        while not stream.read_bytes().endswith(b"\n"):
            require(child.poll() is None and time.monotonic() < deadline, "loopback readiness")
            time.sleep(0.01)
        ready = json.loads(stream.read_text())
        require(ready["run_id"] == run.name, "incorrect run")
        return ready["ready"]

    try:
        port = launch("sender", 46000)
        require(launch("echo", port) == 46000, "loopback bind")
        anchor(run, "ready", "loopback")
        start = time.monotonic()
        tasks["sender"].stdin.write(b"G")
        tasks["sender"].stdin.flush()
        with (run / "samples.jsonl").open("x") as out:
            for n in range(108):
                if all(t.poll() is not None for t in tasks.values()):
                    break
                require(all(t.poll() in (None, 0) for t in tasks.values()), "local process failed")
                workers = {"probe-"+k: t.pid for k, t in tasks.items() if t.poll() is None}
                print(json.dumps(sample(run, workers)), file=out, flush=True)
                time.sleep(max(0, start + n + 1 - time.monotonic()))
        anchor(run, "closed", "loopback")
        for role, child in tasks.items():
            require(child.wait(timeout=2) == 0, "loopback exit")
            data = (run / (role + ".stream")).read_bytes().split(b"\n", 1)[1]
            (run / (role + ".jsonl")).write_bytes(data)
    finally:
        for child in tasks.values():
            child.stdin.close()
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=3)
    tx = ledger(run / "sender.jsonl", run.name, "sender")
    rx = ledger(run / "echo.jsonl", run.name, "echo")
    summary, sent, first = reduce_sender(tx, 900)
    for kind in ("received", "echoed"):
        ids = [(e["seq"], e["wire_ns"]) for e in rx if e["event_type"] == kind]
        require(ids == [(seq, e["wire_ns"]) for seq, e in sent.items()], "local responder mismatch")
    summary.update(local_only=True, received_at_echo=len(sent), echoed=len(sent))
    (run / "summary.json").write_text(json.dumps(summary, indent=2))
    with (run / "checksums.sha256").open("x") as out:
        for path in sorted(run.iterdir()):
            if path.name != "checksums.sha256":
                print(hashlib.sha256(path.read_bytes()).hexdigest(), "", path.name, file=out)
    print(json.dumps(summary, indent=2))
    require(len(first) == 900 and summary["timely"] == 900 and summary["generator_valid"]
            and len(rx) == 1801 and len(tx) == 1801, "imperfect loopback rehearsal")


if __name__ == "__main__":
    os.umask(0o077)
    trial(Path.cwd() / ".private" / "reviews" / read("git", "write-tree"))
