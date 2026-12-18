"""Run a limited FRR pair in each already verified router network namespace."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from tools import transport_ospf as ospf, transport_plan as plan
from tools.reference_config import OWNER
from tools.reference_observe import execute
from tools.reference_plan import DOCKER, read, require
from tools.reference_resources import ENV, docker
from tools.rfsim import identity
from tools.rfsim_config import LOADER

LOCK = Path("locks/transport-runtime.sha256")
BUILD = Path(".private/build/transport/limited/runtime")
GRANTS = ("NET_ADMIN", "NET_RAW")
LAUNCH = ["/routing/" + LOADER, "--inhibit-cache", "--library-path", "/routing"]


def prepare(folder):
    """Copy exactly the reviewed loader, binaries and libraries into the lease."""
    dest = (folder / "routing").absolute()
    dest.mkdir()
    for line in LOCK.read_text().splitlines():
        digest, name = line.split()
        require(re.fullmatch(r"[A-Za-z0-9_.-]+", name) and name not in {".", ".."}, "unsafe router file")
        source = BUILD / name
        require(not source.is_symlink() and source.is_file(), "missing router file")
        with (dest / name).open("xb") as out, source.open("rb") as src:
            shutil.copyfileobj(src, out)
        require(hashlib.sha256((dest / name).read_bytes()).hexdigest() == digest, "routing runtime drift")
        (dest / name).chmod(0o555 if name in (LOADER, "zebra", "ospfd", "vtysh") else 0o444)
    for name in ("zebra", "ospfd", "vtysh"):
        result = read(str(dest / LOADER), "--inhibit-cache", "--library-path", str(dest), "--list", str(dest / name))
        for line in result.splitlines():
            if " => " in line:
                require(Path(line.split()[2]).parent == dest, "foreign router dependency")
    dest.chmod(0o555)
    return dest


def script(role, lan):
    config = ospf.configuration(role, lan)
    return f"""test "$(readlink /proc/self/ns/net)" = "$1"
umask 077
cd /run/frr
echo 'service integrated-vtysh-config' > vtysh.conf
echo 'hostname {role}' > zebra.conf
cat > ospfd.conf <<'OSPF'
{config}OSPF
for daemon in zebra ospfd; do
    {' '.join(LAUNCH)} /routing/"$daemon" -P 0 -u root -g root --vty_socket /run/frr \
-i /run/frr/"$daemon".pid -z /run/frr/zserv.api -f /run/frr/"$daemon".conf --log stdout &
    pid=$!
    while ! test -S "$daemon.vty"; do kill -0 "$pid"; sleep 0.1; done
    test "$(cat "$daemon.pid")" = "$pid"
done
trap 'kill -TERM "$ospf" "$zebra" 2>/dev/null || true; wait; exit 0' TERM INT
zebra=$(cat zebra.pid)
ospf=$(cat ospfd.pid)
while kill -0 "$zebra" && kill -0 "$ospf"; do sleep 0.5; done
exit 1"""


def start(scope, run, image, role):
    name = "frr-" + role
    anchor = scope.transport_ids[role]
    network = "container:" + anchor["id"]
    files = (scope.folder / "routing").absolute()
    args = ["-ec", script(role, scope.lans[role]), "routing", anchor["net"]]
    cid = docker("create", "--pull", "never", "--name", scope.project + "-" + name,
                 "--network", network, "--label", OWNER + "=" + scope.token, "--label", "sa.transport=" + name,
                 "--cap-drop", "ALL", "--cap-add", GRANTS[0], "--cap-add", GRANTS[1], "--user", "0:0",
                 "--security-opt=no-new-privileges:true", "--read-only", "--log-driver", "none",
                 "--tmpfs", "/run/frr:rw,noexec,nosuid,nodev,size=4m,mode=0700", "--ulimit", "core=0:0",
                 "--pids-limit", "32", "--memory", "128m", "--mount", f"type=bind,src={files},dst=/routing,readonly",
                 "--entrypoint", "/bin/sh", image, *args)
    key, obj = scope.verify("container", cid)
    h, c = obj["HostConfig"], obj["Config"]
    require(key == name and h["NetworkMode"] == network and not h["PidMode"] and not h["Privileged"]
            and h["ReadonlyRootfs"] and not h["PortBindings"] and not h["Devices"] and h["CapDrop"] == ["ALL"]
            and {cap.removeprefix("CAP_") for cap in h["CapAdd"]} == set(GRANTS)
            and h["SecurityOpt"] == ["no-new-privileges:true"] and set(h["Tmpfs"]) == {"/run/frr"}
            and c["Image"] == image and c["User"] == "0:0" and c["Entrypoint"] == ["/bin/sh"] and c["Cmd"] == args
            and [(m["Destination"], m["Source"], m["RW"]) for m in obj["Mounts"] if m["Type"] != "tmpfs"] ==
            [("/routing", str(files), False)], "routing helper grants")
    scope.save()
    require(identity(scope, role) == anchor, "router namespace changed")
    with (run / (name + ".log")).open("xb") as log:
        scope.streams[name] = subprocess.Popen([*DOCKER, "start", "-a", cid], stdout=log, stderr=subprocess.STDOUT,
                                               env=ENV)
    until = time.monotonic() + 10
    while True:
        require(scope.streams[name].poll() is None and time.monotonic() < until, "FRR startup")
        if scope.verify("container", cid)[1]["State"]["Running"]:
            if execute(scope, name, "sh", "-c", "test ! -S /run/frr/ospfd.vty || echo ready") == "ready":
                break
        time.sleep(0.15)
    require(identity(scope, name)["net"] == anchor["net"], "FRR namespace mismatch")


def show(scope, role, daemon, command):
    cid = scope.container("frr-" + role)
    result = subprocess.run([*DOCKER, "exec", cid, *LAUNCH, "/routing/vtysh", "--config_dir", "/run/frr",
                             "--vty_socket", "/run/frr", "-H", "/dev/null", "-d", daemon, "-c", command],
                            env=ENV, capture_output=True, check=True, timeout=5)
    require(not result.stderr, "routing CLI diagnostics")
    return json.loads(result.stdout)


def kernel(scope, role):
    return json.loads(execute(scope, role, "ip", "-j", "-4", "route", "show"))


def verify_empty(role, rows):
    lan = plan.SITE_LAN if role == plan.ROUTERS[0] else plan.CORE_LAN
    require(len(rows) == 3 and {r["dst"] for r in rows} == {lan, *plan.PREFIXES[-2:]}
            and all(r.get("protocol") == "kernel" and "gateway" not in r for r in rows),
            "unexpected route before OSPF")


def converge(scope, run, image):
    initial = {role: kernel(scope, role) for role in plan.ROUTERS}
    (run / "connected.json").write_text(json.dumps(initial, indent=2))
    for role, rows in initial.items():
        verify_empty(role, rows)
    from tools import transport_monitor
    transport_monitor.start(scope, run)
    for role in plan.ROUTERS:
        start(scope, run, image, role)
    until = time.monotonic() + 55
    with (run / "adjacency.jsonl").open("x") as log:
        while time.monotonic() < until:
            state = {role: dict(neighbors=show(scope, role, "ospfd", "show ip ospf neighbor json"),
                                kernel=kernel(scope, role)) for role in plan.ROUTERS}
            print(json.dumps(dict(time_ns=str(time.monotonic_ns()), state=state)), file=log, flush=True)
            if all(any(r.get("protocol") in ("ospf", "188", 188) and r["dst"] == plan.router_route(role, "p0")[0]
                       for r in v["kernel"]) and sum(n["converged"] == "Full"
                       for rows in v["neighbors"]["neighbors"].values() for n in rows) == 2
                   for role, v in state.items()):
                return
            time.sleep(0.5)
    raise TimeoutError("OSPF convergence")


def state(scope, role):
    name = "frr-" + role
    current = identity(scope, name)
    require(current["net"] == scope.transport_ids[role]["net"] and scope.streams[name].poll() is None, "FRR moved or exited")
    processes = execute(scope, name, "sh", "-ec", """
        for d in zebra ospfd; do
            pid=$(cat /run/frr/$d.pid)
            cat /proc/$pid/stat
            grep -E '^(CapPrm|CapBnd|NoNewPrivs):' /proc/$pid/status
        done""").splitlines()
    require(len(processes) == 8, "routing daemon status")
    workers = {}
    for i, daemon in enumerate(("zebra", "ospfd")):
        status = dict(s.split() for s in processes[4*i+1:4*i+4])
        require(int(status["CapPrm:"], 16) == int(status["CapBnd:"], 16) == 0x3000 and
                status["NoNewPrivs:"] == "1", "unexpected routing capabilities")
        fields = processes[4*i].split()
        workers[daemon] = [fields[0], fields[21]]
    data = dict(identity=current, workers=workers, neighbors=show(scope, role, "ospfd", "show ip ospf neighbor json"),
                interfaces=show(scope, role, "ospfd", "show ip ospf interface json"),
                rib=show(scope, role, "zebra", "show ip route ospf json"), kernel=kernel(scope, role))
    ospf.verify(role, data, scope.lans[role])
    return data
