"""Render the paired OAI CI profile from committed blobs and a fresh lab subscription."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil

import yaml

from tools import reference_plan as plan, transport_plan as transport
from tools.reference_config import MODE, OWNER, prepare, private
from tools.reference_plan import read, require

OAI = "3d5e648816bfeea5f7c05f3672fbf174b22c04d7"
ORIGIN = "https://github.com/OPENAIRINTERFACE/openairinterface5g.git"
PAIR = {
    "gnb": ("conf_files/gnb.sa.band78.106prb.rfsim.yaml", "09aaeb47d3165f22a8b3819e137ee748608c3111"),
    "ue": ("conf_files/nrue.uicc.yaml", "e3164c7ab9643540bb9331936a3bc0d126bc9489"),
    "ci": ("yaml_files/5g_rfsimulator/docker-compose.yaml", "7f715f88d1abebf88b2873ff8f826c695daa6010"),
}
TUN = "oaitun_ue1"
LOADER = "ld-linux-x86-64.so.2"
BUILD = Path(".private/build/rfsim")
LOCK = Path("locks/rfsim-runtime.sha256")
OBJECTS = {"nr-softmodem", "nr-uesoftmodem", "libcoding.so", "libdfts.so", "libldpc.so",
           "libldpc_orig.so", "libparams_libconfig.so", "libparams_yaml.so", "librfsimulator.so"}


def templates(oai):
    git = ("git", "--no-replace-objects", "-C", str(oai))
    require(read(*git, "remote", "get-url", "origin") == ORIGIN and read(*git, "rev-parse", "HEAD") == OAI
            and not read(*git, "status", "--porcelain"), "unexpected OAI source")
    result = {}
    for role, (name, blob) in PAIR.items():
        ref = f"{OAI}:ci-scripts/{name}"
        require(read(*git, "rev-parse", ref) == blob, "OAI example changed")
        if role != "ci":
            result[role] = read(*git, "show", ref) + "\n"
    return result


def parse_private(data):
    try:
        return yaml.safe_load(data)
    except yaml.YAMLError:
        raise plan.ReviewError("private YAML could not be parsed") from None


def render(pair, subscriber, profile="direct"):
    # Preserve the YAML scalars (yes/no, hexadecimal values) and the complete PHY block.
    gnb = pair["gnb"]
    for old, new, count in (("mcc: 208", "mcc: 999", 1), ("mnc: 99", "mnc: 70", 1),
                            ("192.168.71.132", "172.28.0.12", 1), ("192.168.71.140", transport.gnb_address(profile), 2),
                            ("    sdr_addrs: serial=XXXXXXX\n", "", 1),
                            ("serveraddr: server\n", "serveraddr: server\n    serverport: 4043\n", 1)):
        require(gnb.count(old) == count, "gNB template drift")
        gnb = gnb.replace(old, new)
    require((subscriber["mcc"], subscriber["mnc"], subscriber["opType"]) == ("999", "70", "OPC")
            and subscriber["sessions"] == [{"type": "IPv4", "apn": "internet", "slice": {"sst": 1}}]
            and re.fullmatch(r"imsi-99970[0-9]{10}", subscriber["supi"])
            and all(re.fullmatch("[0-9a-f]{32}", subscriber[k]) for k in ("key", "op")),
            "unexpected lab subscription")
    uicc = dict(imsi=subscriber["supi"][5:], nmc_size=2, key=subscriber["key"], opc=subscriber["op"],
                pdu_sessions=[dict(id=1, type="IPv4", dnn="internet", nssai_sst=1)])
    ue = pair["ue"]
    require(ue.count("uicc0:") == ue.count("thread-pool:") == ue.count('serveraddr: "127.0.0.1"') == 1,
            "UE template drift")
    ue = (ue[:ue.index("uicc0:")] + yaml.safe_dump({"uicc0": uicc}, sort_keys=False)
          + "\n" + ue[ue.index("thread-pool:"):])
    ue = ue.replace('serveraddr: "127.0.0.1"', 'serveraddr: "10.63.0.2"\n    serverport: 4043')
    require(parse_private(ue)["uicc0"] == uicc and "sdr_addrs" not in gnb, "radio configuration")
    return {"gnb": gnb, "ue": ue}


def runtime(directory):
    """Copy only hash-approved objects, then check resolution with this exact loader."""
    directory.mkdir()
    hashes = {}
    for row in LOCK.read_text().splitlines():
        value, name = row.split()
        require(re.fullmatch(r"[a-zA-Z0-9_.+-]+", name) and name not in (".", "..") and name not in hashes,
                "bad runtime lock")
        hashes[name] = value
        if name in OBJECTS | {"libconfig.so.9"}:
            source = BUILD / name
            require(source.resolve().is_relative_to(BUILD.parent.resolve()), "foreign build object")
        else:
            source = Path("/usr/sbin/nft") if name == "nft" else Path("/lib/x86_64-linux-gnu") / name
            require(source.resolve().is_relative_to("/usr") and source.stat().st_uid == 0, "foreign runtime")
        dest = directory / name
        shutil.copyfile(source, dest)
        require(hashlib.sha256(dest.read_bytes()).hexdigest() == value, "runtime changed: " + name)
        dest.chmod(0o555 if name in {LOADER, "nft", "nr-softmodem", "nr-uesoftmodem"} else 0o444)
    require(OBJECTS | {LOADER, "nft"} <= hashes.keys(), "incomplete runtime")
    for name in sorted(OBJECTS | {"nft"}):
        result = read(str(directory / LOADER), "--inhibit-cache", "--library-path", str(directory),
                      "--list", str(directory / name))
        for line in result.splitlines():
            if " => " in line:
                require(Path(line.split()[2]).parent == directory, "unlocked dependency for " + name)
    directory.chmod(0o555)


def anchors(graph, token, profile="direct"):
    source = transport.gnb_address(profile)
    graph["networks"]["radio"] = dict(name=graph["name"] + "_radio", internal=True, driver="bridge",
                                      labels={OWNER: token}, driver_opts={MODE: "isolated"},
                                      ipam={"config": [{"subnet": "10.63.0.0/24", "gateway": "10.63.0.1"}]})
    for role, addr in (("gnb", "10.63.0.2"), ("ue", "10.63.0.3")):
        old = graph["services"][role]
        networks = {"radio": {"ipv4_address": addr}}
        if role == "gnb" and profile == "direct":
            networks["core"] = {"ipv4_address": source}
        graph["services"][role] = dict(
            image=old["image"], pull_policy="never", entrypoint=["/bin/sleep"], command=["infinity"],
            labels={OWNER: token}, networks=networks, user="65532:65532", cap_drop=["ALL"],
            read_only=True, security_opt=["no-new-privileges:true"], restart="no",
            sysctls={"net.ipv4.ip_forward": "0"}, pids_limit=16, mem_limit="32m",
            ulimits={"core": {"soft": 0, "hard": 0}}, logging={"driver": "none"})


def adapt(config, oai, token, profile="direct"):
    graph = json.loads(config.read_text())
    if profile == "routed":
        transport.preflight(graph["name"], *plan.inventory())
    else:
        plan.check_scope(graph["name"], ["10.63.0.0/24"], *plan.inventory())
    bundle = config.parent
    private(bundle)
    subscriber = parse_private((bundle / graph["services"]["ue"]["volumes"][0]["source"]).read_text())
    for role, data in render(templates(oai), subscriber, profile).items():
        target = bundle / (role + ".yaml")
        with target.open("x") as out:
            out.write(data)
        uid = "65532" if role == "gnb" else "0"
        read("/usr/bin/setfacl", "-m", f"u:{uid}:r--", str(target))
    runtime(bundle / "runtime")
    anchors(graph, token, profile)
    target = bundle / "radio.json"
    with target.open("x") as out:
        json.dump(graph, out, indent=2)
    return target


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("oai", type=Path)
    parser.add_argument("--routed", action="store_true")
    args = parser.parse_args()
    token, project = secrets.token_hex(16), "sa-ref-" + secrets.token_hex(8)
    path = adapt(prepare(args.core, project, token), args.oai, token, "routed" if args.routed else "direct")
    read(*plan.DOCKER, "compose", "--project-name", project, "--env-file", "/dev/null",
         "-f", str(path), "config", "--quiet")
    print("Private render verified. No containers created.", project)
