"""Transit observers stay attached during a link-down event. Check SLL2 indices on every frame."""

import hashlib
import re
import socket
import struct
import subprocess
import time

from tools import transport_fixture as fixture, transport_plan as plan
from tools.reference_plan import require


def expression(index, clause):
    require(type(index) is int and index > 1, "bad transit index")
    return f"ifindex {index} and ({clause})"


def packets(file, index):
    with file.open("rb") as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:4] == bytes.fromhex("d4c3b2a1") and
                struct.unpack_from("<I", header, 20)[0] == 276, "expected Linux cooked v2")
        while row := stream.read(16):
            require(len(row) == 16, "partial capture header")
            _, _, size, wire = struct.unpack("<IIII", row)
            require(40 <= size == wire <= 65535, "invalid capture length")
            frame = stream.read(size)
            require(len(frame) == size and frame[:2] == b"\x08\x00" and
                    struct.unpack_from("!I", frame, 4)[0] == index, "wrong capture interface")
            yield frame[20:]


def start(root, handles, stack):
    """Private synthetic fixture only. A fixed packet limit lets each tcpdump close itself."""
    result = {}
    for role in plan.ROUTERS:
        fixture.enter(handles[role])
        for link in plan.PATHS:
            name = role + "-" + link
            index = socket.if_nametoindex(link)
            limit = 4 if link == "p0" else 2
            bpf = expression(index, f"host {plan.GNB} and host {plan.UPF} and udp port 2152")
            log, file = root/(name+".capture"), root/(name+".pcap")
            with log.open("xb") as err, file.open("xb") as out:
                child = subprocess.Popen(["setpriv", "--bounding-set=-all,+net_raw", "--no-new-privs",
                                          "/usr/bin/tcpdump", "-p", "-nn", "-i", "any", "-y", "LINUX_SLL2",
                                          "-U", "-s", "0", "-Z", "root", "-c", str(limit), "-w", "-", bpf],
                                         stdout=out, stderr=err)
            stack.callback(child.kill)
            until = time.monotonic() + 4
            while "listening on any," not in log.read_text():
                require(child.poll() is None and time.monotonic() < until, "transit capture startup")
                time.sleep(0.02)
            result[role, link] = child, log, file, index, limit
    return result


def finish(workers):
    result = {}
    for (role, link), (child, log, file, index, limit) in workers.items():
        require(child.wait(timeout=4) == 0 and re.search(r"^0 packets dropped by kernel$", log.read_text(), re.M),
                "unclean observer")
        frames = list(packets(file, index))
        require(len(frames) == limit and all(len(p) == 52 and p[0] == 69 and p[9] == 17 and
                struct.unpack_from("!HH", p, 20) == (2152, 2152) for p in frames), "marker frame mismatch")
        peers = {plan.GNB, plan.UPF}
        directions = [(socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])) for p in frames]
        require(all(set(pair) == peers for pair in directions) and
                [a for a, _ in directions] == [plan.GNB, plan.UPF] * (limit//2), "marker directions")
        values = [hashlib.sha256(p[28:]).hexdigest() for p in frames]
        require(len(set(values)) == limit and result.setdefault(link, values) == values, "different marker bytes")
    return result
