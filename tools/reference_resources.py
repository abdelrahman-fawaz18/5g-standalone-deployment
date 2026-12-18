"""Resource ownership and release for the local reference pilot."""

import json
import os
import shutil
import signal
import time
from pathlib import Path

from tools.reference_config import MODE, OWNER
from tools.transport_plan import ROUTERS, PATHS
from tools.reference_plan import DOCKER, SERVICES, read, require

PREFIX = "com.docker.compose."
NETWORKS = {"core", "data"}
VOLUMES = {"mongodb-config", "mongodb-data"}
TAPS = {"upf", "amf", "ue", "data-network"}
TRANSITS = tuple(f"{r}-{link}" for r in ROUTERS for link in PATHS)
ROUTING = tuple("frr-" + r for r in ROUTERS)
PROTECTION = ("link-guard", *("fib-" + role for role in ROUTERS))
LOAD = ("load-client", "load-server", "load-open-ue", "load-open-data-network",
        "load-close-ue", "load-close-data-network")
SETUP = tuple("route-" + r for r in ("gnb", *ROUTERS, "amf", "upf"))
ENV = {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"}


def docker(*args):
    return read(*DOCKER, *args)


def inspect(kind, identity):
    return json.loads(docker(kind, "inspect", identity))[0]


def owned(kind, obj, project, token, radio=False, routed=False):
    labels = obj["Config"]["Labels"] if kind == "container" else obj["Labels"]
    require(labels.get(OWNER) == token, "ownership label changed")
    name = obj["Name"].lstrip("/")
    if kind == "container" and "sa.load" in labels:
        role = labels["sa.load"]
        require(radio and routed and role in LOAD and name == project + "-" + role
                and not {"sa.radio", "sa.transport", "sa.probe", "sa.tap"} & labels.keys(), "wrong load helper")
        return role
    if kind == "container" and "sa.transport" in labels:
        role = labels["sa.transport"]
        require(routed and radio and role in (*ROUTERS, *SETUP, *ROUTING, *PROTECTION) and name == project + "-" + role
                and not {"sa.radio", "sa.probe", "sa.tap"} & labels.keys(), "unexpected transport helper")
        return role
    if kind == "container" and "sa.radio" in labels:
        role = labels["sa.radio"]
        require(radio and role in {"policy-ue", "policy-gnb", "radio-ue", "radio-gnb", "n3-guard"}
                and name == project + "-" + role and not {"sa.probe", "sa.tap"} & labels.keys(),
                "unexpected radio helper")
        return role
    if kind == "container" and "sa.probe" in labels:
        role = labels["sa.probe"]
        require(role in {"sender", "echo"} and name == project + "-probe-" + role
                and "sa.tap" not in labels, "wrong probe")
        return "probe-" + role
    if kind == "container" and labels.get("sa.tap") in TAPS | (set(TRANSITS) if routed else set()):
        role = labels["sa.tap"]
        require(name == project + "-tap-" + role, "wrong observer")
        return "tap-" + role
    require(labels.get(PREFIX + "project") == project, "foreign Compose object")
    if kind == "container":
        role = labels[PREFIX + "service"]
        require(role in SERVICES and name == f"{project}-{role}-1", "wrong container")
    else:
        role = labels[PREFIX + kind]
        expected = (NETWORKS | ({"radio"} if radio else set())) if kind == "network" else VOLUMES
        require(role in expected and name == f"{project}_{role}", "wrong storage or network")
    return role


class Scope:
    def __init__(self, project, token, folder, radio=False, routed=False):
        require(not routed or radio, "routed profile requires OAI")
        self.profile = "routed" if routed else "direct"
        self.project, self.token, self.folder = project, token, folder
        self.ids = {}
        self.radio = radio
        self.ospf = False
        self.mtu = False
        self.protection = None
        self.load_rate = None
        self.radio_cpus = {}
        self.tunnel = None if radio else "uesimtun0"

    def objects(self, kind):
        opts = ["-a"] if kind == "container" else []
        if kind != "volume":
            opts.append("--no-trunc")
        return docker(kind, "ls", *opts, "-q", "--filter", f"label={OWNER}={self.token}").splitlines()

    def verify(self, kind, identity):
        obj = inspect(kind, identity)
        role = owned(kind, obj, self.project, self.token, self.radio, self.profile == "routed")
        key = kind + "/" + role
        fingerprint = [identity, obj.get("CreatedAt") if kind == "volume" else obj.get("Id")]
        require(self.ids.setdefault(key, fingerprint) == fingerprint, "resource was replaced")
        return role, obj

    def save(self):
        temp = self.folder / "identities.tmp"
        temp.write_text(json.dumps(self.ids, indent=2))
        temp.replace(self.folder / "identities.json")

    def discover(self, graph):
        networks = NETWORKS | ({"radio"} if self.radio else set())
        for kind, roles in (("network", networks), ("volume", VOLUMES), ("container", SERVICES)):
            found = set()
            for identity in self.objects(kind):
                role, obj = self.verify(kind, identity)
                found.add(role)
                if kind == "network":
                    require(obj["Internal"] and obj["Options"][MODE] == "isolated", "host gateway")
                    bridge = "br-" + identity[:12]
                    links = json.loads(read("ip", "-j", "-4", "addr", "show", "dev", bridge))
                    require(not any(link["addr_info"] for link in links), "host bridge has IPv4")
                if kind == "container":
                    wanted = graph["services"][role]
                    host = obj["HostConfig"]
                    require(obj["State"]["Status"] == "created" and not host["Privileged"]
                            and not host["PortBindings"] and host["ReadonlyRootfs"], "unsafe container")
                    require(obj["Config"]["Image"] == wanted["image"], "different image")
                    require(set(obj["NetworkSettings"]["Networks"]) ==
                            {self.project + "_" + n for n in wanted["networks"]}, "network mismatch")
                    bundle = Path.cwd() / ".private" / "keys" / self.project
                    binds = {str((bundle / m["source"]).resolve()): m["target"]
                             for m in wanted.get("volumes", []) if m["type"] == "bind"}
                    actual = {m["Source"]: m["Destination"] for m in obj["Mounts"] if m["Type"] == "bind"}
                    require(actual == binds and all(not m["RW"] for m in obj["Mounts"]
                                                    if m["Type"] == "bind"), "bind mismatch")
                    volumes = {m["Name"] for m in obj["Mounts"] if m["Type"] == "volume"}
                    expected = {self.project + "_" + v for v in VOLUMES} if role == "mongodb" else set()
                    require(volumes == expected, "unplanned volume")
            require(found == roles, "incomplete resource set")
            self.save()

    def container(self, role):
        identity = self.ids["container/" + role][0]
        self.verify("container", identity)
        return identity

    def release(self):
        order = (*LOAD, *PROTECTION, "n3-guard", "probe-sender", "probe-echo", "tap-ue", "tap-data-network", "tap-amf", "tap-upf",
                 *("tap-" + t for t in TRANSITS), "radio-ue", "radio-gnb", "policy-ue", "policy-gnb",
                 *ROUTING, *SETUP, *ROUTERS, "ue", "gnb", "data-network",
                 "amf", "smf", "upf", "pcf", "nssf", "ausf", "udm", "udr", "scp", "nrf",
                 "subscriber-init", "mongodb")
        for kind in ("container", "network", "volume"):
            items = [(self.verify(kind, identity)[0], identity) for identity in self.objects(kind)]
            if kind == "container":
                items.sort(key=lambda item: order.index(item[0]))
            for role, identity in items:
                _, obj = self.verify(kind, identity)
                if kind == "container" and obj["State"]["Running"]:
                    docker("stop", "--time", "4", identity)
                    self.verify(kind, identity)
                if kind == "network":
                    require(not obj["Containers"], "network still occupied")
                docker(kind, "rm", identity)
            require(not self.objects(kind), "objects remain")


def headroom(path):
    available = int(next(row for row in Path("/proc/meminfo").read_text().splitlines()
                         if row.startswith("MemAvailable:")).split()[1])
    return available > 2 * 1024**2 and shutil.disk_usage(path).free > 4 * 1024**3


def guard(scope, parent, deadline, marker):
    """Independent process. A dead supervisor or exhausted budget triggers scoped teardown."""
    while marker.exists() and os.getppid() == parent and time.monotonic() < deadline and headroom(marker):
        time.sleep(1)
    if not marker.exists():
        return
    if os.getppid() == parent:
        os.kill(parent, signal.SIGTERM)
        for _ in range(90):
            if not marker.exists() or os.getppid() != parent:
                break
            time.sleep(1)
    if marker.exists() and os.getppid() != parent:
        saved = scope.folder / "identities.json"
        if saved.exists():
            scope.ids = json.loads(saved.read_text())
        scope.release()
        active = marker.with_name("reference.active")
        if active.exists() and active.read_text() == scope.project:
            active.unlink()
        marker.rename(marker.with_name("guard-recovered"))
