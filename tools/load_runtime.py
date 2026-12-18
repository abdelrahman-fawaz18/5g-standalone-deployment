"""Single-stream routed load on a freshly admitted routed radio session."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from tools import load_profile as profile
from tools.reference_config import OWNER
from tools.reference_observe import execute, interface
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV, docker
from tools.rfsim import identity
from tools.rfsim_config import LOADER


def validate_mode(rate, ospf, count, assurance, protection, control):
    require(type(rate) is int and rate in (0, *profile.LIVE_RATES) and ospf and count == 900
            and not assurance and not protection and (bool(control) == bool(rate)),
            "unsupported routed workload or missing predecessor")


def prerequisite(root, previous, tree, rate):
    """Require the successful uninterrupted pilot, then the preceding level in order."""
    from tools import load_review
    require(isinstance(previous, str) and re.fullmatch("[a-f0-9]{32}", previous), "invalid prior pilot")
    run = root / previous
    require(run.is_dir() and not run.is_symlink(), "prior pilot location")
    intent = json.loads((run / "intent.json").read_text())
    expected = (0, *profile.RATES)[profile.RATES.index(rate)]
    require(intent["candidate_tree"] == tree and intent["load_rate"] == expected and
            intent["trial"] == previous and intent["trial_kind"] == "pilot", "unmatched prior pilot")
    report = load_review.review(run)
    require(report["advance"] and report == json.loads((run / "load-review.json").read_text()),
            "preceding pilot not reviewed or not sustainable")


def create(scope, role, target, image, entry, args, *, setup=False):
    from tools.reference_resources import LOAD
    require(role in LOAD and setup == (role not in LOAD[:2]) and scope.load_rate in profile.LIVE_RATES
            and scope.ospf and scope.profile == "routed" and not scope.protection and not scope.mtu,
            "wrong workload lease")
    anchor = identity(scope, target)
    require(anchor == scope.load_anchors[target], "load namespace changed")
    caps = ["NET_ADMIN"] if setup else []
    user = "0:0" if setup else "65532:65532"
    files = Path.cwd() / ".private/keys" / scope.project / "runtime"
    grants = (["-i", "--cap-add", "NET_ADMIN", "--mount", f"type=bind,src={files},dst=/radio,readonly"]
              if setup else ["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=4m,mode=1777"])
    network = "container:" + anchor["id"]
    cid = docker("create", "--pull", "never", "--name", scope.project + "-" + role,
                 "--network", network, "--label", OWNER + "=" + scope.token, "--label", "sa.load=" + role,
                 "--cap-drop", "ALL", "--user", user, "--security-opt=no-new-privileges:true",
                 "--read-only", "--log-driver", "none", "--ulimit", "core=0:0", "--pids-limit", "16",
                 "--cpus", "0.5", "--memory", "64m", *grants, "--entrypoint", entry, image, *args)
    actual, obj = scope.verify("container", cid)
    h, c = obj["HostConfig"], obj["Config"]
    require(actual == role and h["NetworkMode"] == network and not h["Privileged"] and not h["PidMode"]
            and h["ReadonlyRootfs"] and not h["PortBindings"] and not h["Devices"] and h["CapDrop"] == ["ALL"]
            and [x.removeprefix("CAP_") for x in h["CapAdd"] or []] == caps
            and h["SecurityOpt"] == ["no-new-privileges:true"] and h["LogConfig"]["Type"] == "none"
            and h["NanoCpus"] == 500_000_000 and h["Memory"] == 64*1024**2
            and c["User"] == user and c["Image"] == image and c["Cmd"] == args and c["Entrypoint"] == [entry]
            and [(m["Destination"], m["Source"], m["RW"]) for m in obj["Mounts"] if m["Type"] != "tmpfs"]
            == ([("/radio", str(files), False)] if setup else []), "unexpected load helper grants")
    scope.save()
    return cid


def policy(scope, run, image, ue, device, opening):
    for target in ("data-network", "ue"):
        role = "load-" + ("open-" if opening else "close-") + target
        script = profile.rules(ue, device, target, opening)
        (run / (role + ".nft")).write_text(script)
        cid = create(scope, role, target, image, "/radio/" + LOADER,
                     ["--inhibit-cache", "--library-path", "/radio", "/radio/nft", "-f", "-"], setup=True)
        with (run / (role + ".log")).open("xb") as log:
            subprocess.run([*DOCKER, "start", "-ai", cid], env=ENV, stdout=log, stderr=log,
                           input=script.encode(), check=True, timeout=6)
        state = scope.verify("container", cid)[1]["State"]
        require(state["Status"] == "exited" and state["ExitCode"] == 0, "load policy update failed")


def listening(scope):
    rows = execute(scope, "data-network", "cat", "/proc/net/tcp", "/proc/net/tcp6")
    return [r[1] for r in map(str.split, rows.splitlines()) if len(r) > 3 and r[3] == "0A"
            and r[1].endswith(":1451")]


class Stream:
    def __init__(self, scope, run, image, ue):
        self.scope, self.run, self.image, self.ue = scope, run, image, profile.ue_address(ue)
        self.device = interface(scope, "data-network", profile.ENDPOINT)
        require(interface(scope, "ue", ue) == profile.TUN and not listening(scope), "unavailable endpoint")
        scope.load_anchors = {k: identity(scope, k) for k in ("ue", "data-network")}
        require(scope.load_anchors["ue"] == scope.anchors["ue"] and
                scope.load_anchors["ue"]["net"] != scope.load_anchors["data-network"]["net"],
                "unexpected load anchors")
        policy(scope, run, image, ue, self.device, True)
        self.helpers = {}
        self.processes = {}
        for name, dev, target in (("server", self.device, "data-network"), ("client", profile.TUN, "ue")):
            cmd = profile.arguments(name, ue, dev, scope.load_rate)
            cid = create(scope, "load-" + name, target, profile.IMAGE, "/usr/bin/iperf3", cmd)
            self.helpers[name] = dict(id=cid, target=target, command=cmd)
        self.start("server")
        deadline = time.monotonic() + 5
        while listening(scope) != ["0A003E0A:1451"]:
            require(self.processes["server"].poll() is None and time.monotonic() < deadline, "load listener bind")
            time.sleep(0.05)

    def start(self, name):
        info = self.helpers[name]
        role = "load-" + name
        require(self.scope.container(role) == info["id"], "replaced load worker")
        info["launched_ns"] = time.monotonic_ns()
        with (self.run / (name + ".json")).open("xb") as out, (self.run / (name + ".stderr")).open("xb") as err:
            worker = subprocess.Popen([*DOCKER, "start", "-a", info["id"]], env=ENV,
                                      stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        self.scope.streams[role] = self.processes[name] = worker
        until = time.monotonic() + 4
        while not self.scope.verify("container", info["id"])[1]["State"]["Running"]:
            require(worker.poll() is None and time.monotonic() < until, "load worker startup")
            time.sleep(0.05)
        actual = identity(self.scope, role)
        require(actual["net"] == self.scope.load_anchors[info["target"]]["net"]
                != os.readlink("/proc/self/ns/net"), "unverified load namespace")
        info.update(actual)
        (self.run / "load-workers.json").write_text(json.dumps(self.helpers, indent=2))

    def monitor(self, elapsed):
        for name, worker in self.processes.items():
            code = worker.poll()
            require(code is None or (code == 0 and elapsed >= profile.SECONDS), "early load exit")
            require(elapsed < 80 or code == 0, "load overran recovery window")
            if code is None:
                yield "load-" + name, self.helpers[name]["pid"]

    def close(self):
        require(set(self.processes) == {"client", "server"} and
                all(p.wait(timeout=2) == 0 for p in self.processes.values()) and not listening(self.scope),
                "load shutdown failed")
        policy(self.scope, self.run, self.image, self.ue, self.device, False)
        (self.run / "load-closed.json").write_text(json.dumps(dict(closed_ns=time.monotonic_ns(), listener=False)))


def counters(pid):
    """Read only the already identified endpoint namespace, without starting per-tick commands."""
    folder = Path("/proc", str(pid), "net")
    udp = [x.split()[1:] for x in (folder / "snmp").read_text().splitlines() if x.startswith("Udp:")]
    require(len(udp) == 2, "missing UDP counters")
    fields = dict(zip(udp[0], map(int, udp[1]), strict=True))
    drops = {}
    for line in (folder / "dev").read_text().splitlines()[2:]:
        device, raw = line.split(":", 1)
        data = list(map(int, raw.split()))
        drops[device.strip()] = [data[i] for i in (2, 3, 10, 11)]
    return dict(interfaces=drops, udp={k: fields[k] for k in ("InErrors", "RcvbufErrors", "SndbufErrors")})


def monitor(run, workers, data):
    data["network"] = {name: counters(workers[name]) for name in ("ue", "data-network", "upf")}
    data["wall_ns"] = time.time_ns()
    data["frame_lines"] = len(re.findall(rb"Frame\.Slot [0-9]+[.][0-9]+", (run / "radio-gnb.private").read_bytes()))
    for role in ("radio-ue", "radio-gnb"):
        require(data["files"][role + ".private"] < 32*1024**2, "radio log budget")
    require(data["thermal"]["package_mC"] < data["thermal"]["critical_mC"] and not data["thermal"]["alarm"],
            "package thermal stop")
    require(sum(w["rss_bytes"] for name, w in data["workers"].items()
                if name.startswith(("tap-", "monitor-")) or name == "controller") < 512*1024**2,
            "observer RSS limit")


def ready(run, reading):
    require(not reading["alarm"] and reading["package_mC"] < reading["critical_mC"]
            and shutil.disk_usage(run).free > 5 * 1024**3, "load preflight headroom")


def swap_check(history, rows):
    counters = dict(line.split() for line in rows)
    history.append(sum(int(counters[key]) for key in ("pswpin", "pswpout")) * os.sysconf("SC_PAGE_SIZE"))
    # Hold on three successive polling intervals with at least 1 MiB swapped per interval.
    if len(history) >= 4:
        require(not all(b-a >= 1024**2 for a, b in zip(history[-4:], history[-3:])), "sustained swap pressure")


def abort(scope, run, error):
    """Signal only verified workers before harvesting logs. The ordinary inverse still runs."""
    from tools.reference_plan import ReviewError
    if not scope.radio_cpus:
        return
    known = {"package thermal stop", "CPU critical alarm", "sustained swap pressure",
             "observer RSS limit", "capture budget", "evidence budget"}
    reason = str(error) if isinstance(error, ReviewError) and str(error) in known else type(error).__name__
    report = dict(reason=reason, detected_ns=time.monotonic_ns(), requests={})
    print("Load run interrupted.", reason, flush=True)
    for role in ("load-client", "probe-sender", "radio-ue", "radio-gnb"):
        if "container/" + role not in scope.ids:
            continue
        try:
            cid = scope.ids["container/" + role][0]
            actual, obj = scope.verify("container", cid)
            require(actual == role and obj["Id"] == cid, "abort target changed")
            action = "inactive"
            if obj["State"]["Running"]:
                subprocess.run([*DOCKER, "kill", "--signal", "TERM", cid], env=ENV, check=True,
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=2)
                action = "TERM requested"
        except (KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
            action = type(exc).__name__
        report["requests"][role] = dict(action=action, completed_ns=time.monotonic_ns())
    with (run / "pilot-stop.json").open("x") as out:
        json.dump(report, out, indent=2)
