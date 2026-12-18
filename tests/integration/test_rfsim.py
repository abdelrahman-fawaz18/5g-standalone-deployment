"""Offline profile, topology, evidence and fail-closed checks. No live subscriber or Docker."""

from copy import deepcopy
import json
from pathlib import Path
import unittest

import yaml

from tools import reference_resources as resources
from tools import rfsim as radio
from tools import rfsim_config as config
from tools import rfsim_host as host
from tools import rfsim_trace as trace
from tools.reference_boundary import check_routes
from tools.reference_config import OWNER
from tools.reference_plan import ReviewError


class PairTests(unittest.TestCase):
    def setUp(self):
        self.sub = dict(mcc="999", mnc="70", opType="OPC", supi="imsi-99970" + "1"*10,
                        key="a"*32, op="b"*32, sessions=[dict(type="IPv4", apn="internet", slice={"sst": 1})])
        self.pair = dict(gnb="mcc: 208\nmnc: 99\n192.168.71.132\n192.168.71.140\n192.168.71.140\n"
                             "    sdr_addrs: serial=XXXXXXX\nserveraddr: server\nPHY: yes\n",
                         ue='uicc0:\n  key: original\nthread-pool: "-1"\nrfsimulator:\n  - serveraddr: "127.0.0.1"\n')

    def test_single_profile(self):
        pair = config.render(self.pair, self.sub)
        self.assertIn("PHY: yes\n", pair["gnb"])
        self.assertNotIn("sdr_addrs", pair["gnb"])
        self.assertNotIn("original", pair["ue"])
        ue = yaml.safe_load(pair["ue"])
        self.assertEqual(ue["uicc0"]["nmc_size"], 2)
        self.assertEqual(ue["uicc0"]["opc"], self.sub["op"])
        self.assertEqual(ue["uicc0"]["pdu_sessions"], [dict(id=1, dnn="internet", nssai_sst=1, type="IPv4")])
        self.assertEqual(ue["rfsimulator"], [dict(serveraddr="10.63.0.2", serverport=4043)])

    def test_unexpected_profiles(self):
        for change in (dict(mnc="001"), dict(opType="OP"), dict(key="placeholder"), dict(sessions=[])):
            with self.assertRaises(ReviewError):
                config.render(self.pair, {**self.sub, **change})
        with self.assertRaises(ReviewError):
            config.render({**self.pair, "gnb": self.pair["gnb"]*2}, self.sub)

    def test_no_subscriber_or_hardware_on_command_line(self):
        for role in ("gnb", "ue"):
            args = radio.argv(role)
            self.assertIn("--rfsim", args)
            self.assertIn("-E", args)
            self.assertFalse({"--noS1", "--phy-test", "--nsa"} & set(args))
            self.assertFalse(any(a in " ".join(args) for a in ("uicc", "imsi", "uhd", self.sub["key"])))
        self.assertIn("3319680000", radio.argv("ue"))
        with self.assertRaises(ReviewError):
            radio.argv("hardware")

    def test_isolated_anchors(self):
        graph = dict(name="test", services={s: {"image": "pinned"} for s in ("gnb", "ue", "amf")}, networks={})
        before = deepcopy(graph)
        config.anchors(graph, "t")
        self.assertEqual(graph["services"]["amf"], before["services"]["amf"])
        self.assertTrue(graph["networks"]["radio"]["internal"])
        for role, nets in (("gnb", {"core", "radio"}), ("ue", {"radio"})):
            anchor = graph["services"][role]
            self.assertEqual(set(anchor["networks"]), nets)
            self.assertEqual(anchor["cap_drop"], ["ALL"])
            self.assertFalse({"cap_add", "ports", "devices"} & anchor.keys())
            self.assertEqual(anchor["entrypoint"], ["/bin/sleep"])

    def test_locked_runtime(self):
        rows = [row.split() for row in Path("locks/rfsim-runtime.sha256").read_text().splitlines()]
        self.assertEqual(len(rows), len({p for _, p in rows}))
        self.assertTrue(config.OBJECTS <= {p for _, p in rows})
        for value, name in rows:
            self.assertRegex(value, "^[0-9a-f]{64}$")
            self.assertNotIn("/", name)


class ScopeTests(unittest.TestCase):
    def test_ownership(self):
        obj = {"Config": {"Labels": {OWNER: "owner", "sa.radio": "radio-ue"}}, "Name": "/a-radio-ue"}
        self.assertEqual(resources.owned("container", obj, "a", "owner", True), "radio-ue")
        for args in (("a", "foreign", True), ("a", "owner", False), ("b", "owner", True)):
            with self.assertRaises(ReviewError):
                resources.owned("container", obj, *args)

    def test_wrong_peer_or_extra_peer(self):
        line = "0 0 [::ffff:10.63.0.2]:4043 [::ffff:10.63.0.3]:5678"
        self.assertTrue(radio.peer(line, "gnb"))
        self.assertTrue(radio.peer("0 0 10.63.0.3:5678 10.63.0.2:4043", "ue"))
        self.assertFalse(radio.peer("", "ue"))
        for text in (line.replace("10.63.0.3", "172.28.0.12"), line + "\n" + line):
            with self.assertRaises(ReviewError):
                radio.peer(text, "gnb")

    def test_discover_and_reject_second_tunnel(self):
        link = dict(addr_info=[dict(local="10.60.0.2")], ifname=config.TUN, mtu=1500)
        self.assertEqual(radio.discover([link]), (config.TUN, "10.60.0.2", 1500))
        self.assertIsNone(radio.discover([]))
        for links in ([link, link], [dict(link, ifname="eth0")], [dict(link, addr_info=[dict(local="10.60.0.1")])]):
            with self.assertRaises(ReviewError):
                radio.discover(links)

    def test_no_bypass_in_any_table(self):
        routes = [dict(dst="default", dev=config.TUN, table=100002)]
        check_routes(routes, radio.SERVICE, config.TUN)
        with self.assertRaises(ReviewError):
            check_routes(routes, radio.SERVICE)
        for dev in ("eth0", "uesimtun0", "lo"):
            with self.assertRaises(ReviewError):
                check_routes([*routes, dict(dst="10.62.0.0/24", dev=dev)], radio.SERVICE, config.TUN)

    def test_rules(self):
        for role in ("ue", "gnb"):
            self.assertEqual(radio.policy(role).count("policy drop;"), 3)
            self.assertNotIn("flush", radio.policy(role))
        self.assertNotIn("172.28.", radio.policy("ue"))
        self.assertNotIn("10.62.", radio.policy("gnb"))
        self.assertIn('oifname "oaitun_ue1"', radio.policy("ue"))
        self.assertIn("sctp dport 38412", radio.policy("gnb"))

    def test_restore_and_extra_firewall_objects(self):
        a = dict(links=json.dumps([dict(mtu=1400, gc_timer=20)]))
        b = dict(links=json.dumps([dict(mtu=1400, gc_timer=5)]))
        self.assertEqual(host.compare(a, b), {"links": "timers"})
        self.assertEqual(host.compare(a, dict(links="[]")), {"links": "review"})
        with self.assertRaises(ReviewError):
            host.active_rules([], [{"table": {}}], {})
        with self.assertRaises(ReviewError):
            host.active_rules([], [], {"br-test": "10.63.0.0"})

    def test_partial_radio_events_are_distinct(self):
        log = "Initial sync failed\nInitial sync successful, PCI: 0\nSecurity algorithm is set to nea0\n"
        events = trace.milestones(log)
        self.assertEqual(set(events), {"synchronized", "as_cipher"})
        self.assertEqual(events["as_cipher"]["value"], "0")
        self.assertEqual(trace.milestones(log * 2)["synchronized"]["count"], 2)

    def test_reject_unexpected_process_privilege_or_library(self):
        status = "NoNewPrivs: 1\nCapEff: 0\nCapBnd: 0\nUid: 65532 65532 65532 65532"
        modules = ["/radio/" + f for f in ("nr-softmodem", config.LOADER, "libparams_yaml.so", "librfsimulator.so")]
        radio.check_process("gnb", status, modules)
        with self.assertRaises(ReviewError):
            radio.check_process("gnb", status.replace("CapEff: 0", "CapEff: 1000"), modules)
        for changed in (modules[:-1], modules + ["/lib/libc.so.6"], modules + ["/radio/libuhd.so"]):
            with self.assertRaises(ReviewError):
                radio.check_process("gnb", status, changed)

    def test_yaml_diagnostics_do_not_echo_subscription(self):
        with self.assertRaises(ReviewError) as error:
            config.parse_private("key: [sensitive")
        self.assertNotIn("sensitive", str(error.exception))


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        from tools.reference_trace import FIELDS

        def frame(no, code, local, remote, **fields):
            return {**dict.fromkeys([*FIELDS, *trace.EXTRA], ""), "frame.number": str(no),
                    "ngap.procedureCode": str(code), "ip.src": "172.28.0." + str(local),
                    "ip.dst": "172.28.0." + str(remote), **fields}

        self.n2 = [
            frame(1, 21, 20, 12, **{"ngap.pLMNIdentity": "99f907,99f907", "ngap.tAC": "1", "ngap.sST": "01"}),
            frame(2, 21, 12, 20, **{"ngap.successfulOutcome_element": "1"}),
            frame(3, 4, 12, 20, **{trace.NAS + "message_type": "0x56"}),
            frame(4, 46, 20, 12, **{trace.NAS + "message_type": "0x57"}),
            frame(5, 4, 12, 20, **{trace.NAS + "message_type": "0x5d", trace.NAS + "nas_sec_algo_enc": "0",
                                   trace.NAS + "nas_sec_algo_ip": "2"}),
            frame(6, 29, 12, 20, **{"ngap.gTP_TEID": "11", "ngap.pDUSessionID": "1", "ngap.sST": "01",
                                    "ngap.transportLayerAddress": "ac1c0013"}),
            frame(7, 29, 20, 12, **{"ngap.gTP_TEID": "22", "ngap.pDUSessionID": "1",
                                    "ngap.transportLayerAddress": "ac1c0014", "ngap.successfulOutcome_element": "1"})]
        self.n4 = [{"pfcp.msg_type": str(i), "pfcp.seqno": str(i // 2), "pfcp.cause": "1"} for i in range(50, 54)]
        self.n4[0]["pfcp.apn_dnn"] = "internet"
        self.n4[1]["pfcp.f_teid.teid"] = "0x11"
        self.n4[2]["pfcp.outer_hdr_creation.teid"] = "0x22"

    def test_null_cipher_is_explicit(self):
        result = trace.control(self.n2, self.n4)
        self.assertEqual((result["nas_cipher"], result["nas_integrity"]), ("NEA0", "NIA2"))
        self.assertEqual(result["ng_setup"], ["1", "2"])

    def test_mismatched_evidence(self):
        for i, field, value in ((0, "ngap.sD", "010203"), (1, "ip.src", "172.28.0.20"),
                                (3, trace.NAS + "message_type", "0x59"), (4, trace.NAS + "nas_sec_algo_ip", "0"),
                                (5, "ngap.transportLayerAddress", "ac1c0014"), (6, "ngap.gTP_TEID", "11")):
            changed = deepcopy(self.n2)
            changed[i][field] = value
            with self.subTest(field=field), self.assertRaises(ReviewError):
                trace.control(changed, self.n4)
