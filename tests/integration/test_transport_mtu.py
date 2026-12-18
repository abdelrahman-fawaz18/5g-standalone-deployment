"""Independent IPv4/GTP-U fixtures for the size sweep. No Docker or radio."""

from ipaddress import IPv4Address
from pathlib import Path
import struct
import tempfile
import unittest

from tools import transport_mtu as mtu, transport_plan as plan
from tools.reference_plan import ReviewError

M = dict(run_id="ac"*16, ue="10.60.0.2", source_port=49311, endpoint="10.62.0.10")
TUNNELS = (123, 456)


def ipv4(src, dst, body, flags=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(body)+20, 17, flags, 64, 17, 0,
                       IPv4Address(src).packed, IPv4Address(dst).packed) + body


def udp(a, b, body):
    return struct.pack("!HHHH", a, b, len(body)+8, 0) + body


def sample(seq, down):
    src, dst = M["ue"], M["endpoint"]
    a, b = M["source_port"], 46000
    if down:
        src, dst, a, b = dst, src, b, a
    size = (156, 1399, 1400, 1401, 1455, 1456, 1457, 1499, 1500, 1501, 156)[seq-1]
    body = struct.pack("!8s16sHH", b"SA-MTU1D" if down else b"SA-MTU1U", b"\xac"*16, seq*256, size)
    body += bytes((i+seq) % 256 for i in range(28, size-28))
    inner = ipv4(src, dst, udp(a, b, body), 0x4000)
    extras = bytes.fromhex("0000008501000000")
    gtp = struct.pack("!BBHI", 0x34, 255, size+8, TUNNELS[down]) + extras + inner
    outer = udp(2152, 2152, gtp)
    peers = (plan.UPF, plan.GNB) if down else (plan.GNB, plan.UPF)
    return inner, peers, outer


class Sweep(unittest.TestCase):
    def test_exact_boundary(self):
        for down in (True, False):
            inner, peers, outer = sample(6, down)
            self.assertEqual(len(inner), 1456)
            self.assertEqual(len(outer)+20, 1500)
            for packet, encapsulated in ((inner, False), (ipv4(*peers, outer), True)):
                key, info, rest = mtu.first(packet, encapsulated, M, TUNNELS)
                self.assertEqual(key, ("D" if down else "U", 6))
                self.assertTrue(info["complete"])
                self.assertFalse(info["fragmented"] or rest)

    def test_extent_and_corruption(self):
        inner, peers, outer = sample(7, False)
        packet = ipv4(*peers, outer)
        for changed in (packet[:-1], packet[:-1]+bytes([packet[-1]^1]),
                        packet[:35]+b"\x00"+packet[36:], packet[:40]+b"\x00"+packet[41:]):
            with self.assertRaises(ReviewError):
                mtu.first(changed, True, M, TUNNELS)
        with self.assertRaises(ReviewError):
            mtu.first(inner[:6]+b"\0\0"+inner[8:], False, M, TUNNELS)

    def test_two_fragments(self):
        _, peers, outer = sample(7, True)
        start = ipv4(*peers, outer[:1480], 0x2000)
        tail = ipv4(*peers, outer[1480:], 185)
        self.assertEqual((len(start), len(tail)), (1500, 21))

        def decode(*parts):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "upf.pcap"
                with path.open("wb") as out:
                    out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
                    for data in parts:
                        out.write(struct.pack("<IIII", 0, 0, len(data), len(data)) + data)
                return mtu.inspect(path.parent, "upf", M, TUNNELS, len(parts))

        item = decode(start, tail)["D", 7]
        self.assertEqual(item["expected_ip"], 1501)
        self.assertTrue(item["fragmented"] and item["complete"])
        self.assertFalse(decode(start)["D", 7]["complete"])
        for parts in ((tail,), (start, start), (start, tail[:-1]+bytes([tail[-1]^1])),
                      (start, ipv4(*peers, outer[1480:], 184))):
            with self.assertRaises(ReviewError):
                decode(*parts)

    def test_identity(self):
        with self.assertRaises(ReviewError):
            mtu.payload(M["run_id"], 34, "D")
        for control in (None, "../example", "invalid", "00"):
            with self.assertRaises(ReviewError):
                mtu.prerequisite(Path("."), control)
