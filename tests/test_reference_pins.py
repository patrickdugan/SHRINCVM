"""Keep the executed dependency distinct from unpinned local source."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from shrincvm.reference import LOCK_PATH, PUBLIC_SEED, verify_reference


class ReferencePinTests(unittest.TestCase):
    def test_absent_source_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "missing pinned source"):
                verify_reference(Path(directory))

    def test_changed_module_fails_before_import(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "impl/shrincs.py"
            source.parent.mkdir()
            source.write_text("raise RuntimeError('must never execute')\n")
            with self.assertRaisesRegex(ValueError, "source hash mismatch"):
                verify_reference(Path(directory))

    def test_public_fixture_seed_is_unambiguous(self):
        self.assertEqual(PUBLIC_SEED, bytes(range(48)))
        lock = json.loads(LOCK_PATH.read_text())
        self.assertEqual(len(lock["shrincs_reference"]["commit"]), 40)


if __name__ == "__main__":
    unittest.main()
