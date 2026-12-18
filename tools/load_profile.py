"""One pinned uplink workload. Keep both ends off the host network."""

import hashlib
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re
import shutil

from tools.reference_plan import read, require
from tools.rfsim_config import TUN

# Live routed tests stop at the approved cap. Retain wider decoding and capture
# budgets for the original pilots and the isolated instrument fixture.
LIVE_RATES = (250_000, 500_000, 1_000_000)
RATES = (*LIVE_RATES, 2_000_000, 4_000_000)
ENDPOINT = "10.62.0.10"
PORT, SOURCE = 5201, 45201
SIZE, SECONDS = 1000, 74
MAX_FRAMES, MAX_MIB = 48_000, 64
LOCK = Path("locks/load-runtime.sha256")
IMAGE = "cn5g/benchmark@sha256:7c586571d399c4609a566b110e4116ee67d5c3196ffbe47d348b7a93b99949f8"
BUILD = Path(".private/build/load/alpine")
LOADER = "ld-musl-x86_64.so.1"
FILES = {"iperf3", LOADER, "libiperf.so.0", "libcrypto.so.3"}


def prepare(folder):
    dest = (folder / "load").absolute()
    dest.mkdir()
    for line in LOCK.read_text().splitlines():
        digest, name = line.split()
        require(name in FILES and not (dest / name).exists(), "unexpected load runtime")
        source = BUILD / name
        require(source.is_file() and not source.is_symlink(), "missing load runtime")
        target = dest / name
        shutil.copyfile(source, target)
        require(hashlib.sha256(target.read_bytes()).hexdigest() == digest, "load runtime drift")
        target.chmod(0o555 if name in {LOADER, "iperf3"} else 0o444)
    require({p.name for p in dest.iterdir()} == FILES, "incomplete runtime")
    dest.chmod(0o555)
    args = [str(dest / LOADER), "--library-path", str(dest)]
    result = read(*args, "--list", str(dest / "iperf3"))
    # musl implements libc in the loader itself. Both entries must map to the very same address.
    loader, *objects = (line.split() for line in result.splitlines())
    require(loader[0] == "/lib/" + LOADER and len(objects) == 3, "unexpected interpreter")
    expected = {"libiperf.so.0": str(dest / "libiperf.so.0"), "libcrypto.so.3": str(dest / "libcrypto.so.3"),
                "libc.musl-x86_64.so.1": loader[0]}
    require({obj[0]: obj[2] for obj in objects} == expected and
            all(obj[3] == loader[1] for obj in objects if obj[2] == loader[0]), "unlocked load dependency")
    require(read(*args, str(dest / "iperf3"), "--version").startswith("iperf 3.19.1 ("), "version drift")
    return dest


def ue_address(value):
    ip = IPv4Address(value)
    require(str(ip) == value and ip in IPv4Network("10.60.0.0/24").hosts() and int(ip) % 256 > 1,
            "unexpected UE address")
    return value


def arguments(role, ue, interface, rate):
    ue_address(ue)
    require(type(rate) is int and rate in RATES, "unsupported load rate")
    common = ["-4", "-J", "-p", str(PORT), "--bind-dev", interface]
    if role == "server":
        require(re.fullmatch(r"eth[0-9]+", interface), "wrong server device")
        return [*common, "-s", "-1", "-B", ENDPOINT, "--idle-timeout", "30"]
    require(role == "client" and interface == TUN, "wrong client device")
    return [*common, "-c", ENDPOINT, "-B", ue, "--cport", str(SOURCE), "-u", "--udp-counters-64bit",
            "--dont-fragment", "-l", str(SIZE), "-b", str(rate), "-t", str(SECONDS), "--connect-timeout", "3000"]


def packet_filter(ue):
    return (f"host {ue_address(ue)} and host {ENDPOINT} and "
            f"(udp port 46000 or udp port {PORT} or tcp port {PORT})")


def limits(role, enabled):
    # Only five taps see the background flow. A diverted path must never silently overflow.
    if enabled and role in {"ue", "data-network", "upf", "site-router-p0", "core-router-p0"}:
        return MAX_FRAMES, MAX_MIB
    return 2000, 32


def budget():
    # Reserve 5% above target, all 1,800 probe frames and 2,000 control/other frames.
    expected = RATES[-1] * SECONDS // (8 * SIZE)
    frames = (expected * 105 + 99) // 100 + 1800 + 2000
    # Largest planned Ethernet record: 14 + 20 + 8 + 16 + 20 + 8 + payload + 16.
    peak = 24 + (expected * 105 // 100) * (SIZE + 102) + 3800 * (1514 + 16)
    require(frames < MAX_FRAMES and peak < MAX_MIB * 1024**2, "capture allowance exceeded")
    return dict(nominal_packets=expected, planned_frames=frames, planned_bytes=peak,
                capture_ceiling_mib=5 * MAX_MIB + 3 * 32)


def rules(ue, device, role, opening):
    """Restrict both transports to the discovered UE and N6. Restore only the owned namespace."""
    from tools.rfsim import policy
    ue_address(ue)
    require(role in ("ue", "data-network") and re.fullmatch(r"eth\d+", device), "bad policy endpoint")
    if role == "ue":
        if not opening:
            return "delete table inet sa_radio\n" + policy("ue", "routed")
        rows = []
        for proto in ("tcp", "udp"):
            extra = f" {proto} sport {SOURCE}" if proto == "udp" else ""
            reply = f" {proto} dport {SOURCE}" if proto == "udp" else ""
            rows += [f'add rule inet sa_radio output oifname "{TUN}" ip saddr {ue} ip daddr {ENDPOINT} '
                     f'{proto} dport {PORT}{extra} counter accept',
                     f'add rule inet sa_radio input iifname "{TUN}" ip saddr {ENDPOINT} ip daddr {ue} '
                     f'{proto} sport {PORT}{reply} counter accept']
        return "\n".join(rows) + "\n"
    if not opening:
        return "delete table inet sa_load\n"
    rows = ["table inet sa_load {", " chain input {", "  type filter hook input priority 0; policy accept;"]
    for proto in ("tcp", "udp"):
        extra = f" {proto} sport {SOURCE}" if proto == "udp" else ""
        rows.append(f'  iifname "{device}" ip saddr {ue} ip daddr {ENDPOINT} {proto} dport {PORT}{extra} counter accept')
        rows.append(f"  {proto} dport {PORT} counter drop")
    return "\n".join([*rows, " }", "}", ""])


def radio_cpus():
    """This experiment is local to the inventoried two clusters of four efficiency cores."""
    import os
    root = Path("/sys/devices/system/cpu")
    require(Path("/sys/bus/event_source/devices/cpu_atom/cpus").read_text().strip() == "16-23"
            and set(range(16, 24)) <= os.sched_getaffinity(0), "different efficiency CPU topology")
    clusters = []
    for cpu in range(16, 24):
        core = root / f"cpu{cpu}" / "topology"
        require((core / "thread_siblings_list").read_text().strip() == str(cpu), "unexpected SMT sibling")
        clusters.append(int((core / "cluster_id").read_text()))
    require(len(set(clusters)) == 2 and clusters == [clusters[0]]*4 + [clusters[4]]*4,
            "unexpected efficiency cluster layout")
    return {"gnb": "16-19", "ue": "20-23"}


def check_mask(status, expected):
    require(re.findall(r"^Cpus_allowed_list:\s*(\S+)$", status, re.M) == [expected],
            "radio CPU placement changed")
