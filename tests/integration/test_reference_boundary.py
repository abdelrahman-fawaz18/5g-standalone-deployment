"""Fail closed on shortcuts, wrong endpoints and candidate drift. No live mutation."""

import unittest
from pathlib import Path
from unittest.mock import patch

from tools.reference_boundary import check_listener, check_routes
from tools.reference_pilot import check_candidate
from tools.reference_plan import ReviewError

ENDPOINT = "10.62.0.10"
TUN = {"dst": "default", "dev": "uesimtun0", "table": "rt_uesimtun0"}
LINKS = [{"addr_info": [{"local": addr}]} for addr in ("127.0.0.1", ENDPOINT)]
LISTEN = "0: 00000000:1F90 00000000:0000 0A"
IDLE = Path("watch-example/idle-example.json")


class BoundaryTests(unittest.TestCase):
    def test_only_tunnel_matches(self):
        check_routes([TUN, {"dst": "172.28.0.0/24", "dev": "eth0"}], ENDPOINT)
        check_listener(LISTEN, LINKS, ENDPOINT)

    def test_shortcut_in_another_table(self):
        for dst in ("default", "10.0.0.0/8", "10.62.0.0/24", ENDPOINT):
            with self.subTest(dst=dst), self.assertRaises(ReviewError):
                check_routes([TUN, {"dst": dst, "dev": "eth0", "table": 200}], ENDPOINT)

    def test_no_service_route(self):
        with self.assertRaises(ReviewError):
            check_routes([], ENDPOINT)

    def test_an_extra_interface_is_rejected_even_without_ipv4(self):
        with self.assertRaises(ReviewError):
            check_listener(LISTEN, LINKS + [{"addr_info": []}], ENDPOINT)

    def test_established_socket_is_not_a_listener(self):
        with self.assertRaises(ReviewError):
            check_listener(LISTEN.replace("0A", "01"), LINKS, ENDPOINT)

    def test_candidate_mismatch(self):
        for replies in (["different"], ["tree", "modified"], ["tree", "", "new-file"]):
            with patch("tools.reference_pilot.read", side_effect=replies), self.assertRaises(ReviewError):
                check_candidate("tree", IDLE)

    def test_cannot_reuse_an_active_observation(self):
        with self.assertRaises(ReviewError):
            check_candidate("tree", Path("watch-example/active-old.json"))
