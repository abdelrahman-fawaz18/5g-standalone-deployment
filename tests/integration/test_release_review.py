"""Synthetic failure cases for the read-only evidence reviewer. No host or radio access."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import release_review as review
from tools.reference_plan import ReviewError


class EvidenceIndex(unittest.TestCase):
    def setUp(self):
        storage = TemporaryDirectory()
        self.addCleanup(storage.cleanup)
        self.root = Path(storage.name).resolve()
        self.file = self.root / "observation"
        self.file.write_bytes(b"original")
        self.index = self.root / "index"
        self.line = hashlib.sha256(self.file.read_bytes()).hexdigest() + "  observation\n"
        self.index.write_text(self.line)

    def verify(self):
        digest = hashlib.sha256(self.index.read_bytes()).hexdigest()
        return review.verify_index(self.root, self.index, digest)

    def test_valid_single_record(self):
        self.assertEqual(self.verify(), {self.file})
        self.assertEqual(self.file.read_bytes(), b"original")

    def test_changed_index_or_member(self):
        with self.assertRaises(ReviewError):
            review.verify_index(self.root, self.index, "0" * 64)
        self.file.write_bytes(b"changed")
        with self.assertRaises(ReviewError):
            self.verify()

    def test_missing_duplicate_and_empty_records(self):
        for text in ("", self.line * 2, self.line.replace("observation", "missing")):
            with self.subTest(text=text), self.assertRaises(ReviewError):
                self.index.write_text(text)
                self.verify()

    def test_unsafe_members(self):
        (self.root / "alias").symlink_to(self.file)
        (self.root / "sub").mkdir()
        for name in ("alias", str(self.file), "sub/../observation"):
            with self.subTest(name=name), self.assertRaises(ReviewError):
                self.index.write_text(self.line.replace("observation", name))
                self.verify()

    def test_only_one_reference(self):
        for values in (set(), {"a", "b"}):
            with self.assertRaises(ReviewError):
                review.one(values)

    def test_incomplete_uplink_cannot_pass(self):
        item = review.ROOT / "reviews" / review.UPLINK / "uplink-test" / "contract.json"
        with patch.object(review.load_series, "contract", return_value={}), \
             patch.object(review.load_series, "history", return_value=[]), \
             self.assertRaises(ReviewError):
            review.uplink({item})


if __name__ == "__main__":
    unittest.main()
