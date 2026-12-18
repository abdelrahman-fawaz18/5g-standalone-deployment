"""Local sockets only. Each child owns its own deadline, and CTest bounds the suite."""

import json
import select
import signal
import socket
import subprocess
import sys
import time
import unittest

from oracle import RUN, seal, vector

SENDER, ECHO = sys.argv[1:]
LOCAL = "127.0.0.1"
END = LOCAL, 46000


class Sockets(unittest.TestCase):
    def launch(self, program, port, count=5):
        cmd = [program, "lo", LOCAL, LOCAL, str(port), RUN.hex(), str(count)]
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(child.__exit__, None, None, None)
        self.addCleanup(child.kill)
        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
        ready = json.loads(child.stdout.readline())
        self.assertEqual(ready["run_id"], RUN.hex())
        return child, ready["ready"]

    def finish(self, child):
        data = child.communicate(timeout=13)[0]
        self.assertEqual(child.returncode, 0)
        events = list(map(json.loads, data.splitlines()))
        self.assertEqual(events.pop()["event_type"], "complete")
        return events

    def test_pair(self):
        sender, port = self.launch(SENDER, 46000)
        echo, listen = self.launch(ECHO, port)
        self.assertEqual(listen, 46000)
        sender.stdin.write(b"G")
        sender.stdin.flush()
        tx, rx = self.finish(sender), self.finish(echo)
        for events, kinds in [(tx, ("sent", "timely")), (rx, ("received", "echoed"))]:
            self.assertEqual(len(events), 10)
            for kind in kinds:
                self.assertEqual([int(e["seq"]) for e in events if e["event_type"] == kind], [1, 2, 3, 4, 5])

    def test_disorder(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.bind(END)
            peer.settimeout(3)
            child, port = self.launch(SENDER, 46000)
            child.stdin.write(b"G")
            child.stdin.flush()
            packets = []
            for seq in range(1, 6):
                raw, addr = peer.recvfrom(256)
                self.assertEqual(addr, (LOCAL, port))
                self.assertEqual(raw, vector(seq, int.from_bytes(raw[32:40], "big")))
                packets.append(raw)
            first = packets[0]
            for raw in [first[:20], first + b"x", seal(first[:8] + b"x"*16 + first[24:]),
                        vector(1, 123), vector(7, 123), *(packets[i-1] for i in [1, 2, 2, 4, 3])]:
                peer.sendto(raw, addr)
            events = self.finish(child)
            self.assertEqual(sum(e["event_type"] == "invalid" for e in events), 5)
            self.assertEqual([int(e["seq"]) for e in events if e["event_type"] == "timely"], [1, 2, 4, 3])
            self.assertEqual([e["seq"] for e in events if e["reordered"]], ["3"])
            self.assertEqual([e["seq"] for e in events if e["event_type"] == "duplicate"], ["2"])

    def test_limits(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ue, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outsider:
            ue.bind((LOCAL, 0))
            child, _ = self.launch(ECHO, ue.getsockname()[1], 1)
            raw = vector(1, 1234)
            outsider.sendto(raw, END)
            for packet in [raw[:1], raw + b"x", vector(2, 1234), *([raw] * 12)]:
                ue.sendto(packet, END)
            events = self.finish(child)
            kinds = [e["event_type"] for e in events]
            self.assertEqual(kinds.count("foreign"), 1)
            self.assertEqual(kinds.count("malformed"), 2)
            self.assertEqual(kinds.count("outside_run"), 1)
            self.assertEqual(kinds.count("repeat"), 11)
            self.assertTrue(1 <= kinds.count("echoed") <= 6)
            self.assertEqual(kinds.count("limited") + kinds.count("echoed"), 12)
            for _ in range(kinds.count("echoed")):
                self.assertEqual(ue.recvfrom(256), (raw, END))
            self.assertFalse(select.select([outsider, ue], [], [], 0.05)[0])

    def test_paused_generator(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.bind(END)
            peer.settimeout(2)
            sender, _ = self.launch(SENDER, 46000, 10)
            sender.stdin.write(b"G")
            sender.stdin.flush()
            peer.recvfrom(256)
            sender.send_signal(signal.SIGSTOP)
            try:
                time.sleep(0.38)
            finally:
                sender.send_signal(signal.SIGCONT)
            events = self.finish(sender)
            self.assertEqual([int(e["seq"]) for e in events], list(range(1, 11)))
            self.assertGreaterEqual(sum(e["event_type"] == "miss" for e in events), 2)
            attempts = [int(e["time_ns"]) for e in events if e["event_type"] == "sent"]
            self.assertGreaterEqual(len(attempts), 2)
            self.assertTrue(all(b-a >= 50_000_000 for a, b in zip(attempts, attempts[1:])))

    def test_interrupted_responder(self):
        child, _ = self.launch(ECHO, 54321)
        child.terminate()
        self.assertEqual(child.wait(timeout=3), -signal.SIGTERM)
        self.assertNotIn(b"complete", child.stdout.read())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as replacement:
            replacement.bind(END)

    def test_safety(self):
        for program, device, count in [(SENDER, "eth0", "1"), (ECHO, "lo", "901"), (SENDER, "lo", "1")]:
            result = subprocess.run([program, device, LOCAL, LOCAL, "46000", RUN.hex(), count],
                                    input=b"X", capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"complete", result.stdout)


if __name__ == "__main__":
    unittest.main(argv=sys.argv[:1])
