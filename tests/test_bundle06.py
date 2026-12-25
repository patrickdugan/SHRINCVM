"""Replay archive integrity and clean-extraction tests for SHRINCVM-06."""

from __future__ import annotations

import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bundle06  # type: ignore[import-not-found]


class Bundle06Tests(unittest.TestCase):
    def test_bundle_is_deterministic_and_verifies(self) -> None:
        raw1 = bundle06.build_bundle(ROOT)
        raw2 = bundle06.build_bundle(ROOT)
        self.assertEqual(raw1, raw2)
        count = bundle06.verify_bundle(raw1)
        self.assertEqual(count, len(bundle06.INCLUDED_FILES))

    def test_tampered_member_and_path_traversal_rejected(self) -> None:
        raw = bundle06.build_bundle(ROOT)
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "research/shrincvm06/claims.json":
                    data = data + b" "
                zout.writestr(item, data)
        with self.assertRaises(ValueError):
            bundle06.verify_bundle(buf.getvalue())

        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zout:
            manifest = {"files": {"../escape.txt": {"bytes": 1, "sha256": "0" * 64}}}
            zout.writestr("MANIFEST.json", json.dumps(manifest))
            zout.writestr("../escape.txt", b"x")
        with self.assertRaises(ValueError):
            bundle06.verify_bundle(bad_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
