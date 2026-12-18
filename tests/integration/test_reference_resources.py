"""Synthetic negative controls. Tests never start or remove Docker resources."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import reference_config as config
from tools import reference_resources as resources
from tools.reference_plan import ReviewError

PROJECT = "sa-ref-0123456789abcdef"
TOKEN = "1" * 32


class ConfigTests(unittest.TestCase):
    def test_replacement(self):
        ue = (f"supi: 'imsi-99970{'0'*10}'\nkey: '{'a'*32}'\nop: '{'b'*32}'\nopType: 'OPC'\n")
        db = (f"  imsi: '99970{'0'*10}',\n  k: '{'a'*32}',\n  opc: '{'b'*32}',\n  name: 'internet',\n")
        new, init = config.subscriber(ue, db)
        for i, row in enumerate(new.splitlines()[:3]):
            value = row.split("'")[1].removeprefix("imsi-")
            self.assertNotIn(value, ue)
            self.assertEqual(value, init.splitlines()[i].split("'")[1])
        with self.assertRaises(ReviewError):
            config.subscriber(ue, db.replace("b"*32, "e"*32))
        with self.assertRaises(ReviewError):
            config.subscriber(ue + ue, db)

    def test_private_root(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config.private(root)
            (root / "link").symlink_to(root)
            with self.assertRaises(ReviewError):
                config.private(root / "link")
            os.chmod(root, 0o750)
            with self.assertRaises(ReviewError):
                config.private(root)


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.scope = resources.Scope(PROJECT, TOKEN, Path("."))
        self.labels = {config.OWNER: TOKEN, resources.PREFIX + "project": PROJECT,
                       resources.PREFIX + "service": "ue"}
        self.obj = {"Name": "/" + PROJECT + "-ue-1", "Config": {"Labels": self.labels}, "Id": "a"}

    def test_expected_owner(self):
        self.assertEqual(resources.owned("container", self.obj, PROJECT, TOKEN), "ue")

    def test_changed_label_never_removed(self):
        self.labels[config.OWNER] = "other"
        with patch.object(self.scope, "objects", return_value=["a"]), \
             patch.object(resources, "inspect", return_value=self.obj), \
             patch.object(resources, "docker") as docker, self.assertRaises(ReviewError):
            self.scope.release()
        docker.assert_not_called()

    def test_container_replaced(self):
        with patch.object(resources, "inspect", return_value=self.obj):
            self.scope.verify("container", "a")
            self.obj["Id"] = "b"
            with self.assertRaises(ReviewError):
                self.scope.verify("container", "b")

    def test_unknown_volume(self):
        self.labels[resources.PREFIX + "volume"] = "other"
        with self.assertRaises(ReviewError):
            resources.owned("volume", {"Name": PROJECT + "_other", "Labels": self.labels}, PROJECT, TOKEN)

    def test_tap_impersonation(self):
        self.labels["sa.tap"] = "ue"
        with self.assertRaises(ReviewError):
            resources.owned("container", self.obj, PROJECT, TOKEN)
