"""Replay archive integrity and clean-extraction tests for SHRINCVM-05."""

from __future__ import annotations

import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bundle05  # type: ignore[import-not-found]


class Bundle05Tests(unittest.TestCase):
    def test_bundle_is_deterministic_and_verifies(self) -> None:
        raw1 = bundle05.build_bundle(ROOT)
        raw2 = bundle05.build_bundle(ROOT)
        self.assertEqual(raw1, raw2)
        count = bundle05.verify_bundle(raw1)
        self.assertEqual(count, len(bundle05.INCLUDED_FILES))

    def test_tampered_member_and_path_traversal_rejected(self) -> None:
        raw = bundle05.build_bundle(ROOT)
        # Tamper with one manifested file -> must fail digest check
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "research/shrincvm05/claims.json":
                    data = data + b" "
                zout.writestr(item, data)
        with self.assertRaises(ValueError):
            bundle05.verify_bundle(buf.getvalue())

        # Path traversal in MANIFEST -> must reject
        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zout:
            manifest = {"files": {"../escape.txt": {"bytes": 1, "sha256": "0" * 64}}}
            zout.writestr("MANIFEST.json", json.dumps(manifest))
            zout.writestr("../escape.txt", b"x")
        with self.assertRaises(ValueError):
            bundle05.verify_bundle(bad_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
