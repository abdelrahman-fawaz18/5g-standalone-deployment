"""Synthetic protocol records. No real subscriber, privileges or captures."""

import unittest

from tools.reference_plan import ReviewError
from tools.reference_trace import FIELDS, flow, session


def row(**fields):
    return dict.fromkeys(FIELDS, "") | fields


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.n2 = [row(**{"ngap.procedureCode": "21", "ngap.successfulOutcome_element": "1"})]
        for outcome, teid in (("", "00000011"), ("1", "00000022")):
            self.n2.append(row(**{"ngap.procedureCode": "29", "ngap.successfulOutcome_element": outcome,
                                  "ngap.gTP_TEID": teid, "ngap.pDUSessionID": "3"}))
        self.n4 = [row(**{"pfcp.msg_type": str(n), "pfcp.seqno": str(n // 2),
                         "pfcp.cause": "1" if n % 2 else ""}) for n in range(50, 54)]
        self.n4[0]["pfcp.apn_dnn"] = "internet"
        self.n4[1]["pfcp.f_teid.teid"] = "0x11,0x33"
        self.n4[2]["pfcp.outer_hdr_creation.teid"] = "0x22"

    def test_identifiers(self):
        self.assertEqual(session(self.n2, self.n4), (17, 34))

    def test_reject_or_stale_peer(self):
        for index, field, bad in [(1, "pfcp.cause", "64"), (3, "pfcp.seqno", "7"),
                                  (2, "pfcp.outer_hdr_creation.teid", "0x11")]:
            with self.subTest(field=field), self.assertRaises(ReviewError):
                changed = [r.copy() for r in self.n4]
                changed[index][field] = bad
                session(self.n2, changed)


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.ue = "10.60.0.99"
        self.req = row(**{"frame.number": "3", "ip.src": self.ue, "ip.dst": "10.62.0.10",
                          "http.request.method": "GET", "http.request.uri": "/healthz",
                          "tcp.srcport": "52000", "tcp.dstport": "8080"})
        self.reply = row(**{"frame.number": "6", "ip.src": "10.62.0.10", "ip.dst": self.ue,
                            "http.response.code": "200", "tcp.srcport": "8080", "tcp.dstport": "52000",
                            "http.file_data": b"cn5g-data-network-ok\n".hex()})

    def test_order_independent_exact_multiset(self):
        before, frames = flow([self.req, self.reply], self.ue)
        self.assertEqual(frames, [3, 6])
        self.assertEqual(before, flow([self.reply, self.req], self.ue)[0])
        self.reply["tcp.payload"] = "ff"
        self.assertNotEqual(before, flow([self.req, self.reply], self.ue)[0])

    def test_address_translation(self):
        self.req["ip.src"] = "10.62.0.2"
        with self.assertRaises(ReviewError):
            flow([self.req, self.reply], self.ue)

    def test_swapped_direction(self):
        for packet, src, dst, teid in [(self.req, "20", "19", "11"), (self.reply, "19", "20", "22")]:
            packet["ip.src"] = "172.28.0." + src + "," + packet["ip.src"]
            packet["ip.dst"] = "172.28.0." + dst + "," + packet["ip.dst"]
            packet["gtp.teid"] = teid
        self.assertEqual(flow([self.req, self.reply], self.ue, (17, 34))[0].total(), 2)
        with self.assertRaises(ReviewError):
            flow([self.req, self.reply], self.ue, (34, 17))
