"""Rehearse the real iperf3 and capture pair on disposable veth endpoints only."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from tools import load_profile as profile, transport_fixture as ns
from tools.reference_config import private
from tools.reference_pilot import capture_inputs
from tools.reference_plan import require
from tools.reference_probe import thermal
from tools.reference_resources import headroom
from tools.rfsim import policy

UE = "10.60.0.2"


def child(root, rate):
    require(os.geteuid() == 0 and root.parent == Path(".private/runs").absolute()
            and root.name.startswith("load-fixture-"), "private fixture only")
    with ns.namespaces() as handles, ExitStack() as stack:
        def launch(name, args, cap=False):
            out = stack.enter_context((root / (name + (".pcap" if cap else ".json"))).open("xb"))
            err = stack.enter_context((root / (name + (".capture" if cap else ".stderr"))).open("xb"))
            bounds = "-all,+net_raw" if cap else "-all"
            cmd = ["setpriv", "--bounding-set=" + bounds, "--no-new-privs", *args]
            process = subprocess.Popen(cmd, stdout=out, stderr=err, stdin=subprocess.DEVNULL)
            stack.callback(process.wait, timeout=3)
            stack.callback(process.kill)
            return process

        def iperf(role, dev):
            rt = root / "load"
            return launch(role, [rt / profile.LOADER, "--library-path", rt, rt / "iperf3",
                                 *profile.arguments(role, UE, dev, rate)])

        ns.pair(handles, "gnb", profile.TUN, "peers", "eth0")
        taps = {}
        for name, role, dev, ip, peer in (("ue", "gnb", profile.TUN, UE, profile.ENDPOINT),
                                          ("data-network", "peers", "eth0", profile.ENDPOINT, UE)):
            ns.enter(handles[role])
            ns.ip("addr", "add", ip + "/32", "dev", dev)
            ns.ip("route", "add", peer + "/32", "dev", dev)
            require(not ns.ip("route", "show", "default") and
                    f"dev {dev}" in ns.ip("route", "get", peer, "from", ip), "unexpected fixture route")
            if name == "ue":
                ns.run("nft", "-f", "-", data=policy("ue", "routed"))
            ns.run("nft", "-f", "-", data=profile.rules(UE, "eth0", name, True))
            taps[name] = launch(name, [root / "collector/tcpdump", "-p", "-nn", "-i", dev, "--immediate-mode", "-U", "-s", "0",
                                       "-Z", "root", "-c", str(profile.MAX_FRAMES), "-w", "-",
                                       profile.packet_filter(UE)], cap=True)
        server = iperf("server", "eth0")
        deadline = time.monotonic() + 5
        while not (all("listening on " in (root / (name + ".capture")).read_text() for name in taps)
                   and ns.run("ss", "-H", "-ltn", "sport = :5201")):
            require(server.poll() is None and time.monotonic() < deadline, "fixture startup")
            time.sleep(0.05)
        ns.enter(handles["gnb"])
        start = time.monotonic_ns()
        client = iperf("client", profile.TUN)
        samples = []
        while client.poll() is None:
            th = thermal()
            sizes = [(root / (role + ".pcap")).stat().st_size for role in taps]
            samples.append([time.monotonic_ns(), th, sizes])
            require(not th["alarm"] and headroom(root) and max(sizes) < profile.MAX_MIB * 1024**2
                    and all(w.poll() is None for w in taps.values()) and
                    time.monotonic_ns() - start < (profile.SECONDS + 8)*10**9, "fixture safety stop")
            time.sleep(0.5)
        require(client.returncode == server.wait(timeout=4) == 0, "generator failed")
        time.sleep(2)
        for tap in taps.values():
            tap.send_signal(signal.SIGINT)
            require(tap.wait(timeout=4) == 0, "fixture capture closure")
        for role, target in (("gnb", "ue"), ("peers", "data-network")):
            ns.enter(handles[role])
            ns.run("nft", "-f", "-", data=profile.rules(UE, "eth0", target, False))
            state = ns.run("nft", "list", "ruleset")
            require("5201" not in state and ("46000" in state) == (target == "ue"), "policy restoration")
        return dict(start_ns=start, stop_ns=time.monotonic_ns(), samples=samples, rate=rate, ue=UE)


def main(rate):
    require(os.getuid() != 0 and rate in profile.RATES, "workstation user and approved rate required")
    os.umask(0o077)
    base = Path(".private/runs")
    for path in (base.parent, base):
        private(path)
    require(headroom(base) and not thermal()["alarm"], "insufficient fixture headroom")
    root = Path(tempfile.mkdtemp(prefix="load-fixture-", dir=base)).absolute()
    print("Private veth fixture", root.name, flush=True)
    profile.prepare(root)
    capture_inputs(root)
    files = [Path(__file__), Path(profile.__file__), Path(ns.__file__), profile.LOCK,
             *sorted((root / "collector").iterdir())]
    (root / "inputs.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                  for p in files}, indent=2))
    with (root / "observation.json").open("xb") as out, (root / "diagnostics.log").open("xb") as err:
        subprocess.run(["unshare", "-Urn", "--pid", "--fork", "--kill-child", sys.executable, "-B", "-m",
                        "tools.load_fixture", "--child", str(root), str(rate)], stdout=out, stderr=err,
                       check=True, timeout=profile.SECONDS + 26)
    with (root / "seal.sha256").open("x") as out:
        for p in sorted(root.iterdir()):
            if p.is_file() and p.name != "seal.sha256":
                with p.open("rb") as stream:
                    print(hashlib.file_digest(stream, "sha256").hexdigest(), "", p.name, file=out)
    print("Both endpoints and observers closed. Fixture only, no 5G verdict.")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        print(json.dumps(child(Path(sys.argv[2]), int(sys.argv[3]))))
    elif len(sys.argv) == 2:
        main(int(sys.argv[1]))
    else:
        raise SystemExit("Specify one authorized bit rate.")
