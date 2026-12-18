"""Run the actual size sweep on loopback or a disposable 1500-byte veth pair."""

from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile

RUN = secrets.token_hex(16)
COUNT = 33
SIZES = (156, 1399, 1400, 1401, 1455, 1456, 1457, 1499, 1500, 1501, 156) * 3


def exercise(binary, handles=None):
    with ExitStack() as stack:
        def launch(role, port):
            dev, local, peer, prefix = "lo", "127.0.0.1", "127.0.0.1", []
            if handles:
                os.setns(handles[role], os.CLONE_NEWNET)
                dev, local, peer = endpoints(role)
                prefix = ["setpriv", "--bounding-set=-all", "--no-new-privs"]
            proc = subprocess.Popen([*prefix, binary, dev, local, peer, str(port), RUN, str(COUNT), role],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            stack.enter_context(proc)
            stack.callback(proc.kill)
            ready = json.loads(proc.stdout.readline())
            assert ready["run_id"] == RUN and 0 < ready["ready"] < 65536
            return proc, ready["ready"]

        sender, port = launch("ue", 46000)
        receiver, service = launch("n6", port)
        assert service == 46000
        for proc in (sender, receiver):
            proc.stdin.write(b"G")
            proc.stdin.flush()
        rejected = {i for i, n in enumerate(SIZES, 1) if n > 1500 and handles}
        passed = set(range(1, COUNT+1)) - rejected
        for proc, source in ((sender, "mtu-ue"), (receiver, "mtu-n6")):
            rows = list(map(json.loads, proc.communicate(timeout=14)[0].splitlines()))
            assert proc.returncode == 0 and rows[-1]["event_type"] == "complete"
            assert all(row["run_id"] == RUN and row["source"] == source for row in rows)
            for kind, expected in (("sent", passed), ("received", passed), ("send_error", rejected)):
                selected = [row for row in rows if row["event_type"] == kind]
                assert len(selected) == len(expected) and {int(row["seq"]) for row in selected} == expected
                assert all(row["errno"] == (errno.EMSGSIZE if kind == "send_error" else 0) for row in selected)
            assert len(rows) == COUNT + len(passed) + 1
        print("Each direction:", len(passed), "received,", len(rejected), "local EMSGSIZE")
        return port


def endpoints(role):
    if role == "ue":
        return "oaitun_ue1", "10.60.0.2", "10.62.0.10"
    return "eth0", "10.62.0.10", "10.60.0.2"


def isolated(binary):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tools import transport_fixture as fixture
    assert os.getpid() == 1 and os.getuid() == 0
    with fixture.namespaces() as handles:
        handles = {"ue": handles["gnb"], "n6": handles["peers"]}
        fixture.pair(handles, "ue", "oaitun_ue1", "n6", "eth0")
        for role, handle in handles.items():
            fixture.enter(handle)
            dev, local, remote = endpoints(role)
            fixture.ip("addr", "add", local + "/32", "dev", dev)
            fixture.ip("route", "add", remote + "/32", "dev", dev)
        # Observe only this private link and require an independent byte-for-byte decode.
        from tools import transport_mtu as mtu
        from tools.reference_config import private
        os.setns(handles["ue"], os.CLONE_NEWNET)
        assert os.stat(fixture.NET).st_ino == os.fstat(handles["ue"]).st_ino
        cache = Path(".private/build")
        private(cache)
        with tempfile.TemporaryDirectory(dir=cache) as folder, ExitStack() as stack:
            base = Path(folder)
            output = stack.enter_context((base / "ue.pcap").open("xb"))
            tap = stack.enter_context(subprocess.Popen(
                ["setpriv", "--bounding-set=-all,+net_raw", "--no-new-privs", "tcpdump", "-nn", "-p",
                 "-i", "oaitun_ue1", "-s", "0", "-Z", "root", "-c", "60", "-w", "-", "udp port 46000"],
                stdout=output, stderr=subprocess.PIPE))
            assert select.select([tap.stderr], [], [], 4)[0] and b"listening on" in tap.stderr.readline()
            port = exercise(binary, handles)
            _, log = tap.communicate(timeout=4)
            assert tap.returncode == 0 and b"0 packets dropped by kernel" in log
            m = dict(run_id=RUN, source_port=port, ue=endpoints("ue")[1], endpoint=endpoints("n6")[1])
            seen = mtu.inspect(base, "ue", m, None, 60)
            assert set(seen) == {(d, i) for d in "UD" for i, n in enumerate(SIZES, 1) if n <= 1500}
            print("60 genuine DF datagrams verified by the offline reader")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        exercise(sys.argv[1])
    elif len(sys.argv) == 3 and sys.argv[2] == "--isolated":
        isolated(sys.argv[1])
    else:
        raise SystemExit("provide the MTU binary and optional --isolated")
