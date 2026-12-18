"""Prepare one private, digest-locked UERANSIM pilot. No Docker mutations."""

import json
import os
import re
import secrets
import stat
from pathlib import Path

from tools import reference_plan as plan

OWNER = "sa.reference"
MODE = "com.docker.network.bridge.gateway_mode_ipv4"


def private(path):
    info = path.lstat()
    plan.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                 and stat.S_IMODE(info.st_mode) == 0o700, "unsafe private directory")


def subscriber(ue, database):
    """Change only the synthetic IMSI and two authentication fields on each side."""
    fields = (("supi", "imsi", "imsi-", r"99970[0-9]{10}", f"99970{secrets.randbelow(10**10):010d}"),
              ("key", "k", "", r"[0-9A-Fa-f]{32}", secrets.token_hex(16)),
              ("op", "opc", "", r"[0-9A-Fa-f]{32}", secrets.token_hex(16)))
    plan.require("\nopType: 'OPC'\n" in ue and "name: 'internet'" in database, "wrong profile")
    for name, field, prefix, pattern, fresh in fields:
        left = rf"^{name}: '{prefix}({pattern})'$"
        right = rf"^ +{field}: '({pattern})',$"
        old = re.findall(left, ue, re.M)
        plan.require(len(old) == 1 and old == re.findall(right, database, re.M)
                     and old[0].lower() != fresh, "unexpected subscriber template")
        ue = re.sub(left, f"{name}: '{prefix}{fresh}'", ue, flags=re.M)
        database = database.replace(f"{field}: '{old[0]}'", f"{field}: '{fresh}'")
    return ue, database


def constrain(graph, token):
    for kind in ("networks", "volumes", "services"):
        for item in graph[kind].values():
            item["labels"] = {OWNER: token}
    for network in graph["networks"].values():
        network.update(driver="bridge", driver_opts={MODE: "isolated"})
    for name, service in graph["services"].items():
        service.update(pids_limit=192, mem_limit="1024m" if name == "mongodb" else "256m",
                       ulimits={"core": {"soft": 0, "hard": 0}},
                       logging={"driver": "local", "options": {"max-size": "4m", "max-file": "1",
                                                              "compress": "false"}})
        if name in ("gnb", "ue"):
            service["sysctls"] = {"net.ipv4.ip_forward": "0"}
    return {k: graph[k] for k in ("name", "networks", "volumes", "services")}


def prepare(core, project, token):
    plan.require(re.fullmatch("[a-f0-9]{32}", token), "invalid ownership token")
    root = Path.cwd() / ".private"
    private(root)
    private(root / "keys")
    plan.local_context()
    pins, manifest = plan.source(core)
    nets = {k: pins[f"COMPOSE_{k.upper()}_SUBNET"] for k in ("core", "data", "ue")}
    plan.check_scope(project, nets.values(), *plan.inventory())
    graph = constrain(plan.render(project, manifest, plan.images(pins), nets), token)
    bundle = root / "keys" / project
    bundle.mkdir(mode=0o700)
    files = {}
    for name, service in graph["services"].items():
        for mount in service.get("volumes", []):
            if mount["type"] != "bind":
                continue
            rel = Path(mount["source"])
            plan.require(name not in files and rel.parts[:2] == ("configs", "compose")
                         and ".." not in rel.parts, "unexpected template")
            files[name] = plan.read("git", "--no-replace-objects", "-C", str(core),
                                    "show", f"{plan.CORE}:{rel}") + "\n"
    plan.require(set(files) == plan.SERVICES - {"mongodb", "data-network"}, "incomplete mounts")
    files["ue"], files["subscriber-init"] = subscriber(files["ue"], files["subscriber-init"])
    for name, data in files.items():
        service = graph["services"][name]
        path = bundle / service["volumes"][0]["source"]
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        plan.require(path.resolve() == path and path.is_relative_to(bundle), "mount escaped bundle")
        with path.open("x") as stream:
            stream.write(data)
        uid = service["user"].split(":")[0]
        plan.read("/usr/bin/setfacl", "-m", f"u:{uid}:r--", str(path))
    output = bundle / "compose.json"
    with output.open("x") as stream:
        json.dump(graph, stream, indent=2)
    return output
