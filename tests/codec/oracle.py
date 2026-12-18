"""Cross-check the production C++ codec against network-order struct and zlib."""

import struct
import subprocess
import sys
import zlib

HEADER = struct.Struct("!4sBBH16sQQHHI")
RUN = bytes(range(16))
MAX = (1 << 64) - 1


def seal(raw):
    packet = bytearray(raw)
    packet[44:48] = bytes(4)
    struct.pack_into("!I", packet, 44, zlib.crc32(packet))
    return bytes(packet)


def vector(sequence, sent_ns):
    header = HEADER.pack(b"5GSA", 1, 1, 0, RUN, sequence, sent_ns, 80, 0, 0)
    return seal(header + bytes((sequence + i) % 256 for i in range(80)))


def malformed(base):
    for offset, value in [(0, b"X"), (4, b"\x02"), (5, b"\x02"), (7, b"\x01"),
                          (41, b"\x4f"), (42, b"\x01"), (8, bytes(16)), (24, bytes(8)), (127, b"\xff")]:
        yield seal(base[:offset] + value + base[offset + len(value):])
    yield base[:-1] + bytes([base[-1] ^ 1])


if __name__ == "__main__":
    cases = [(1, 0), (0x01020304050607FE, 0x8877665544332211), (MAX, MAX)]
    expected = b"".join(vector(*case) for case in cases)
    fixtures = b"".join(malformed(expected[:128]))
    actual = subprocess.run([sys.argv[1]], input=fixtures, stdout=subprocess.PIPE, check=True, timeout=10)
    if actual.stdout != expected:
        raise SystemExit("C++ datagrams disagree with independent Python vectors")
