"""Synthetic inventory and rendered-graph failures. No Docker daemon required."""

import json
import unittest
from ipaddress import ip_network
from unittest.mock import patch

from tools import reference_plan as plan

PROJECT = "sa-ref-0123456789abcdef"
PREFIXES = {"core": "172.28.0.0/24", "data": "10.62.0.0/24", "ue": "10.60.0.0/24"}


class ScopeTests(unittest.TestCase):
    def test_other_lab_is_disjoint(self):
        plan.check_scope(PROJECT, PREFIXES.values(), [ip_network("192.0.2.0/24")], ["other_db other"])

    def test_overlaps_in_either_direction(self):
        for net in ("10.0.0.0/8", "172.28.0.0/24", "10.62.0.42/32", "10.60.0.128/25"):
            with self.subTest(net=net), self.assertRaisesRegex(plan.ReviewError, "overlap"):
                plan.check_scope(PROJECT, PREFIXES.values(), [ip_network(net)], [])

    def test_duplicate_proposal(self):
        with self.assertRaisesRegex(plan.ReviewError, "overlap"):
            plan.check_scope(PROJECT, ["10.60.0.0/24", "10.60.0.1/32"], [], [])

    def test_original_or_ambiguous_name(self):
        for name in ("cn5g-compose", "", PROJECT + "-extra"):
            with self.subTest(name=name), self.assertRaisesRegex(plan.ReviewError, "invalid"):
                plan.check_scope(name, [], [], [])

    def test_volume_container_and_label_collisions(self):
        for item in (PROJECT + "_mongodb-data", PROJECT + "-ue-1", "foreign " + PROJECT):
            with self.subTest(item=item), self.assertRaisesRegex(plan.ReviewError, "existing"):
                plan.check_scope(PROJECT, [], [], [item])

    def test_override_stops_before_docker(self):
        with patch.dict("os.environ", {"DOCKER_HOST": "tcp://example.invalid"}), patch.object(plan, "read") as read:
            with self.assertRaisesRegex(plan.ReviewError, "overrides"):
                plan.local_context()
            read.assert_not_called()

    def test_remote_endpoint_stops_before_inspection(self):
        with patch.dict("os.environ", {}, clear=True), patch.object(
                plan, "read", side_effect=["default", "ssh://example.invalid"]):
            with self.assertRaisesRegex(plan.ReviewError, "socket"):
                plan.local_context()

    def test_build_id_and_manifest_can_differ(self):
        pins = {"MONGODB_IMAGE": "mongo:1-noble@sha256:1"}
        for name in ("OPEN5GS", "UERANSIM", "DATA_NETWORK"):
            pins[name + "_LOCAL_IMAGE"] = name.lower() + ":1"
            pins[name + "_LOCAL_IMAGE_ID"] = "sha256:" + name

        def inspect(ref):
            name = ref.split("@")[0] if "@" in ref else ref.split(":")[1].lower()
            return {"Id": "sha256:" + name.upper(), "RepoDigests": [name + "@sha256:1"]}

        with patch.object(plan, "inspect_image", side_effect=inspect):
            self.assertEqual(plan.images(pins)["open5gs:1"], "open5gs@sha256:1")

    def test_stale_build_id(self):
        pins = {"MONGODB_IMAGE": "mongo:1-noble@sha256:1", "MONGODB_VERSION": "1"}
        for name in ("OPEN5GS", "UERANSIM", "DATA_NETWORK"):
            pins[name + "_LOCAL_IMAGE"] = "fixture:1"
            pins[name + "_LOCAL_IMAGE_ID"] = "sha256:2"
        meta = {"Os": "linux", "Architecture": "amd64", "Id": "sha256:3",
                "RepoDigests": ["fixture@sha256:2"]}
        with patch.object(plan, "read", return_value=json.dumps([meta])):
            with self.assertRaisesRegex(plan.ReviewError, "build ID"):
                plan.images(pins)


class GraphTests(unittest.TestCase):
    def setUp(self):
        networks = {key: {"name": PROJECT + "_" + key, "internal": True,
                          "ipam": {"config": [{"subnet": PREFIXES[key]}]}} for key in ("core", "data")}
        volumes = {key: {"name": PROJECT + "_" + key} for key in ("mongodb-data", "mongodb-config")}
        services = {name: {"image": "demo", "build": {}, "read_only": True, "cap_drop": ["ALL"],
                           "networks": {"core": {}}} for name in plan.SERVICES}
        for service in services.values():
            service["security_opt"] = ["no-new-privileges:true"]
        for name in ("upf", "ue"):
            services[name]["devices"] = [{"source": "/dev/net/tun", "target": "/dev/net/tun"}]
        services["upf"]["cap_add"] = ["NET_ADMIN"]
        services["ue"]["cap_add"] = ["NET_ADMIN", "NET_RAW"]
        services["data-network"]["cap_add"] = ["NET_ADMIN", "SETGID", "SETUID"]
        services["mongodb"]["cap_add"] = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]
        services["upf"]["networks"]["data"] = {}
        services["data-network"]["networks"] = {"data": {}}
        services["ue"]["volumes"] = [{"type": "bind", "read_only": True, "source": "./configs/compose/ue.yaml"}]
        self.graph = {"name": PROJECT, "services": services, "networks": networks, "volumes": volumes}

    def render(self):
        # The mock only passes JSON through. The real Compose parser is checked separately.
        with patch.object(plan, "read", side_effect=lambda *args, data: data):
            return plan.render(PROJECT, json.dumps(self.graph), {"demo": "demo@sha256:1"}, PREFIXES)

    def test_locked_graph(self):
        ue = self.render()["services"]["ue"]
        self.assertNotIn("build", ue)
        self.assertEqual(ue["image"], "demo@sha256:1")
        self.assertEqual(ue["pull_policy"], "never")
        self.assertIs(ue["volumes"][0]["bind"]["create_host_path"], False)

    def test_shortcut(self):
        self.graph["services"]["ue"]["networks"]["data"] = {}
        with self.assertRaisesRegex(plan.ReviewError, "attachment"):
            self.render()

    def test_external_database(self):
        self.graph["volumes"]["mongodb-data"]["external"] = True
        with self.assertRaisesRegex(plan.ReviewError, "unscoped"):
            self.render()

    def test_escape(self):
        self.graph["services"]["ue"]["volumes"][0]["source"] = "./configs/compose/../../other"
        with self.assertRaisesRegex(plan.ReviewError, "mount"):
            self.render()

    def test_published_port(self):
        self.graph["services"]["data-network"]["ports"] = [{"published": "8080"}]
        with self.assertRaisesRegex(plan.ReviewError, "exposure"):
            self.render()


    def test_extra_capability(self):
        self.graph["services"]["gnb"]["cap_add"] = ["SYS_ADMIN"]
        with self.assertRaisesRegex(plan.ReviewError, "capabilities"):
            self.render()

    def test_unexpected_device(self):
        self.graph["services"]["upf"]["devices"][0]["source"] = "/dev/other"
        with self.assertRaisesRegex(plan.ReviewError, "device"):
            self.render()
