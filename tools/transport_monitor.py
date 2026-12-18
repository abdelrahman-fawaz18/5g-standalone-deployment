"""Read link and route notifications inside the two owned, unprivileged router anchors."""

import re
import subprocess
import time

from tools import transport_plan as plan
from tools.reference_plan import DOCKER, require
from tools.reference_resources import ENV
from tools.rfsim import identity

# A private stdin controls only this shell's child. The deployment guardian owns the anchor.
SCRIPT = """test "$(readlink /proc/self/ns/net)" = "$1"
ip -4 -o -ts monitor link route &
pid=$!
sleep 0.1
kill -0 "$pid"
echo "ready $1" >&2
read -r command
test "$command" = stop
kill -TERM "$pid"
wait "$pid" || test "$?" = 143
echo closed >&2"""


def start(scope, run):
    for role in plan.ROUTERS:
        target = identity(scope, role)
        require(target == scope.transport_ids[role], "monitor target changed")
        name = "monitor-" + role
        log = run / (name + ".status")
        with log.open("xb") as err, (run / (name + ".events")).open("xb") as out:
            worker = subprocess.Popen([*DOCKER, "exec", "-i", target["id"], "/bin/sh", "-ec", SCRIPT,
                                       "monitor", target["net"]], env=ENV, stdin=subprocess.PIPE,
                                      stdout=out, stderr=err)
        scope.streams[name] = worker
        until = time.monotonic() + 5
        while not log.read_text().endswith("\n"):
            require(time.monotonic() < until and worker.poll() is None, "monitor startup")
            time.sleep(0.05)
        require(log.read_text().splitlines() == ["ready " + target["net"]], "monitor namespace")


def close(scope):
    for role in plan.ROUTERS:
        worker = scope.streams["monitor-" + role]
        require(worker.poll() is None, "route observer lost")
        worker.communicate(b"stop\n", timeout=5)
        require(worker.returncode == 0, "route observer closure")


def verify(run, before):
    result = {}
    for role in plan.ROUTERS:
        name = "monitor-" + role
        status = (run / (name + ".status")).read_text().splitlines()
        require(status[0] == "ready " + before[role]["identity"]["net"] and status[-1] == "closed"
                and status[1:-1] in ([], ["Terminated"]), "incomplete route observation")
        remote, _, _ = plan.router_route(role, "p0")
        rows = (run / (name + ".events")).read_text().splitlines()
        route = [row for row in rows if remote in row.split()]
        # Linux may report only a nexthop object ID here. Full FIB lookups verify the gateway.
        require(route and all("Deleted" not in r and "dev p1" not in r and
                              re.search(r"\bproto (ospf|188)\b", r) for r in route), "route missing or changed")
        require(not any(re.search(r"\bp[01]:.*(NO-CARRIER|state DOWN)", r) for r in rows), "link disturbance")
        result[role] = len(route)
    return result
