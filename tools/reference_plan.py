"""Read-only review of the pinned Compose reference. No deployment or key creation."""

import argparse
import json
import os
import re
import subprocess
from ipaddress import ip_network
from pathlib import Path, PurePosixPath

CORE = "fd7b03444dd2285ee72f38aac4716a7fd3741889"
ORIGIN = "https://github.com/abdelrahman-fawaz18/cloud-native-5g-core-platform.git"
SERVICES = set("mongodb subscriber-init nrf scp amf ausf udm udr pcf nssf smf upf data-network gnb ue".split())
DOCKER = ("docker", "--context", "default")


class ReviewError(ValueError):
    """A check failed with a non-sensitive explanation."""


def require(condition, reason):
    if not condition:
        raise ReviewError(reason)


def read(*args, data=None):
    # Exclude inherited Compose files, remote daemon settings and shell interpolation.
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=30,
                            env={"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"})
    require(result.returncode == 0, f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result.stdout.strip()


def source(directory):
    git = ("git", "--no-replace-objects", "-C", str(directory))
    require(read(*git, "remote", "get-url", "origin") == ORIGIN, "unexpected core origin")
    require(read(*git, "rev-parse", "HEAD") == CORE, "unexpected core revision")
    # Read committed objects only. Never execute the inherited .env file or lifecycle.
    bill = read(*git, "show", f"{CORE}:versions/compose-runtime.env")
    pins = dict(re.findall(r"^([A-Z0-9_]+)='([^']+)'$", bill, re.MULTILINE))
    return pins, read(*git, "show", f"{CORE}:compose.yaml")


def local_context():
    require(not any(k.startswith(("DOCKER_", "COMPOSE_")) for k in os.environ),
            "remove Docker/Compose overrides from this invocation")
    require(read("docker", "context", "show") == "default", "unexpected Docker context")
    endpoint = read(*DOCKER, "context", "inspect", "default", "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint == "unix:///var/run/docker.sock", "local Docker socket required")


def inspect_image(identity):
    record = json.loads(read(*DOCKER, "image", "inspect", identity))[0]
    require((record["Os"], record["Architecture"]) == ("linux", "amd64"), "wrong image platform")
    return record


def images(pins):
    refs = {}
    for component in ("OPEN5GS", "UERANSIM", "DATA_NETWORK"):
        tag = pins[component + "_LOCAL_IMAGE"]
        identity = pins[component + "_LOCAL_IMAGE_ID"]
        repository = tag.rsplit(":", 1)[0]
        digests = inspect_image(identity)["RepoDigests"] or []
        matches = [ref for ref in digests if ref.startswith(repository + "@sha256:")]
        require(len(matches) == 1, "missing or ambiguous repository digest")
        require(inspect_image(matches[0])["Id"] == identity, "cached build ID mismatch")
        refs[tag] = matches[0]
    mongo = pins["MONGODB_IMAGE"]
    ref = mongo.split(":", 1)[0] + "@" + mongo.split("@", 1)[1]
    require(ref in (inspect_image(ref)["RepoDigests"] or []), "MongoDB manifest absent")
    refs[mongo] = ref
    return refs


def check_scope(project, prefixes, occupied, resources):
    require(re.fullmatch(r"sa-ref-[0-9a-f]{16}", project), "invalid reference project name")
    for line in resources:
        name, _, owner = line.partition(" ")
        require(owner != project and name != project and not name.startswith((project + "_", project + "-")),
                "existing Docker resource in requested scope")
    seen = list(occupied)
    for prefix in prefixes:
        proposed = ip_network(prefix)
        require(not any(proposed.overlaps(net) for net in seen), f"overlap with proposed {prefix}")
        seen.append(proposed)


def inventory():
    resources = []
    for kind in ("network", "volume", "container"):
        column = "{{.Names}}" if kind == "container" else "{{.Name}}"
        options = ["--all"] if kind == "container" else []
        fmt = column + ' {{.Label "com.docker.compose.project"}}'
        resources.extend(read(*DOCKER, kind, "ls", *options, "--format", fmt).splitlines())
    occupied = []
    for net in read(*DOCKER, "network", "ls", "--quiet", "--no-trunc").splitlines():
        config = read(*DOCKER, "network", "inspect", net, "--format", "{{json .IPAM.Config}}")
        occupied.extend(ip_network(row["Subnet"]) for row in json.loads(config) or [])
    for device in json.loads(read("ip", "-j", "-4", "address", "show")):
        for addr in device["addr_info"]:
            occupied.append(ip_network(f"{addr['local']}/{addr['prefixlen']}", strict=False))
    for query in (("route", "show", "table", "all"), ("rule", "show")):
        for row in json.loads(read("ip", "-j", "-4", *query)):
            for key in ("dst", "src", "from", "to", "prefsrc"):
                value = row.get(key)
                if value and value not in ("default", "all", "0.0.0.0/0"):
                    occupied.append(ip_network(value, strict=False))
    return occupied, resources


def privileges(name, service):
    grants = {"mongodb": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
              "ue": {"NET_ADMIN", "NET_RAW"}, "upf": {"NET_ADMIN"},
              "data-network": {"NET_ADMIN", "SETGID", "SETUID"}}
    require(set(service.get("cap_add", [])) == grants.get(name, set()), "unexpected capabilities")
    require(service["security_opt"] == ["no-new-privileges:true"], "privilege escalation allowed")
    devices = [(d["source"], d["target"]) for d in service.get("devices", [])]
    tun = [("/dev/net/tun", "/dev/net/tun")] if name in {"ue", "upf"} else []
    require(devices == tun, "unexpected device mapping")


def render(project, manifest, refs, prefixes):
    command = (*DOCKER, "compose", "--project-name", project, "--env-file", "/dev/null",
               "--file", "-", "config", "--no-path-resolution", "--format", "json")
    graph = json.loads(read(*command, data=manifest))
    require(set(graph["services"]) == SERVICES, "unexpected service set")
    for service in graph["services"].values():
        service.pop("build", None)
        service["image"] = refs[service["image"]]
        service["pull_policy"] = "never"
        for mount in service.get("volumes", []):
            if mount["type"] == "bind":
                path = PurePosixPath(mount["source"])
                require(mount["read_only"] and path.parts[:2] == ("configs", "compose") and ".." not in path.parts,
                        "unexpected configuration mount")
                mount["bind"] = {"create_host_path": False}
    # Reparse the derivative. Paths are relative to a future private deployment directory.
    graph = json.loads(read(*command, data=json.dumps(graph)))
    require(graph["name"] == project and set(graph["services"]) == SERVICES, "project changed")
    for kind, names in (("networks", {"core", "data"}), ("volumes", {"mongodb-data", "mongodb-config"})):
        require(set(graph[kind]) == names, f"unexpected {kind}")
        for name, obj in graph[kind].items():
            require(not obj.get("external") and obj["name"] == f"{project}_{name}", "unscoped object")
    for name, network in graph["networks"].items():
        subnets = [row["subnet"] for row in network["ipam"]["config"]]
        require(network["internal"] and subnets == [prefixes[name]], "network boundary changed")
    for name, service in graph["services"].items():
        privileges(name, service)
        expected = {"upf": {"core", "data"}, "data-network": {"data"}}.get(name, {"core"})
        require(set(service["networks"]) == expected, "unexpected network attachment")
        require(not any(service.get(k) for k in ("ports", "privileged", "network_mode", "build", "container_name")),
                "unexpected exposure or build")
        require(service["pull_policy"] == "never" and service["image"] in refs.values(), "unlocked image")
        require(service["read_only"] and service["cap_drop"] == ["ALL"], "unsafe container defaults")
        for mount in service.get("volumes", []):
            if mount["type"] == "volume":
                require(name == "mongodb" and mount["source"] in graph["volumes"], "unexpected volume")
            else:
                require(mount["type"] == "bind" and mount["read_only"]
                        and mount["bind"]["create_host_path"] is False, "unsafe bind mount")
    return graph


def review(directory, project):
    pins, manifest = source(directory)
    local_context()
    prefixes = {key: pins[f"COMPOSE_{key.upper()}_SUBNET"] for key in ("core", "data", "ue")}
    check_scope(project, prefixes.values(), *inventory())
    refs = images(pins)
    graph = render(project, manifest, refs, prefixes)
    return {"review": "offline only", "core": CORE, "project": project, "prefixes": prefixes,
            "services": sorted(graph["services"]), "images": sorted(refs.values()),
            "networks": sorted(graph["networks"]), "volumes": sorted(graph["volumes"]),
            "before_start": ["fresh private subscriber and mounts", "live lease and inverse",
                             "firewall comparison", "scoped capture permissions", "recheck ownership"],
            "inverse": "No changes applied. A future teardown must recheck IDs and ownership labels."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("project", help="sa-ref- followed by 16 lowercase hex digits")
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.core, args.project), indent=2))
    except (ValueError, OSError, subprocess.TimeoutExpired, KeyError, TypeError, IndexError) as error:
        reason = str(error) if isinstance(error, ReviewError) else type(error).__name__
        parser.exit(1, f"Review stopped. {reason}\n")
