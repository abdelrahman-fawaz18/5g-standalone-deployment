"""Exercise the installed TShark field decoder using synthetic RAW-link pcaps only."""

from pathlib import Path
import socket
import struct
import tempfile
import unittest
import zlib

from tools import probe_trace as trace
from tools.reference_plan import ReviewError

RID = bytes(range(16))
WIRE = 987654321
UE = "10.60.0.7"
END = "10.62.0.10"


def ipv4(src, dst, sport, dport, data):
    udp = struct.pack("!HHHH", sport, dport, len(data) + 8, 0) + data
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 69, 0, len(udp)+20, 42, 0, 63, 17, 0,
                                   socket.inet_aton(src), socket.inet_aton(dst)))
    total = sum(struct.unpack("!10H", header))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    struct.pack_into("!H", header, 10, (~total) & 65535)
    return header + udp


def synthetic(run, role, seq=1):
    payload = bytearray(struct.pack("!4sBBH16sQQHHI", b"5GSA", 1, 1, 0, RID, seq, WIRE, 80, 0, 0)
                        + bytes((seq+i) % 256 for i in range(80)))
    struct.pack_into("!I", payload, 44, zlib.crc32(payload))
    raw = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
    for down in (False, True):
        frame = ipv4(END, UE, 46000, 54321, payload) if down else ipv4(UE, END, 54321, 46000, payload)
        if role == "upf":
            extension = bytes.fromhex("0000008501000100" if down else "0000008501100100")
            gtp = struct.pack("!BBHI", 0x34, 255, len(frame)+8, 11 if down else 10) + extension + frame
            gnb, upf = "172.28.0.20", "172.28.0.19"
            frame = ipv4(upf, gnb, 2152, 2152, gtp) if down else ipv4(gnb, upf, 2152, 2152, gtp)
        raw += struct.pack("<IIII", 100, int(down), len(frame), len(frame)) + frame
    (run / (role+".pcap")).write_bytes(raw)
    (run / (role+".capture")).write_text("Synthetic only\n2 packets captured\n0 packets dropped by kernel\n")
    return trace.probe_frames(run, role)


class Capture(unittest.TestCase):
    def test_custom_protocol_overrides_cltp_guess(self):
        with tempfile.TemporaryDirectory() as temp:
            for seq in (155, 411, 667):
                for role in ("ue", "upf"):
                    for row in synthetic(Path(temp), role, seq):
                        packet = bytes.fromhex(row["udp.payload"].split(",")[-1].replace(":", ""))
                        self.assertEqual(packet, trace.payload(RID.hex(), seq, WIRE))

    def test_tshark_and_six_missing_positions(self):
        with tempfile.TemporaryDirectory() as temp:
            taps = {role: synthetic(Path(temp), role) for role in trace.TAPS}
        echo = [dict(seq=1, event_type=k, wire_ns=WIRE, errno=0) for k in ("received", "echoed", "complete")]

        def analyze():
            return trace.correlate(taps, UE, 54321, (10, 11), RID.hex(), {1: {"wire_ns": WIRE}}, {1: 99}, echo)

        self.assertEqual(analyze(), {1: [[1], [1], [1], [2], [2], [2]]})
        for role, rows in taps.items():
            for index in (0, 1):
                saved = rows.pop(index)
                with self.subTest(role=role, index=index), self.assertRaises(ReviewError):
                    analyze()
                rows.insert(index, saved)
