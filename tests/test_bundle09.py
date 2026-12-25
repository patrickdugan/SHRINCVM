"""Replay archive integrity and release-artifact checks for SHRINCVM-09."""

from __future__ import annotations

import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import bundle09  # type: ignore[import-not-found]
from unified.assurance import audit_text_for_overclaims, audit_text_for_scrub_hygiene


class Bundle09AndSdkReleaseTests(unittest.TestCase):
    def test_bundle_is_deterministic_and_verifies(self) -> None:
        raw1 = bundle09.build_bundle(ROOT)
        raw2 = bundle09.build_bundle(ROOT)
        self.assertEqual(raw1, raw2)
        count = bundle09.verify_bundle(raw1)
        self.assertEqual(count, len(bundle09.INCLUDED_FILES))

    def test_tampered_member_and_path_traversal_rejected(self) -> None:
        raw = bundle09.build_bundle(ROOT)
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "research/shrincvm09/claims.json":
                    data = data + b" "
                zout.writestr(item, data)
        with self.assertRaises(ValueError):
            bundle09.verify_bundle(buf.getvalue())

        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zout:
            manifest = {"files": {"../escape.txt": {"bytes": 1, "sha256": "0" * 64}}}
            zout.writestr("MANIFEST.json", json.dumps(manifest))
            zout.writestr("../escape.txt", b"x")
        with self.assertRaises(ValueError):
            bundle09.verify_bundle(bad_buf.getvalue())

    def test_sdk_release_deliverables_scrub_and_no_overclaims(self) -> None:
        release_files = [
            "sdk/DEVELOPER_GUIDE.md",
            "research/shrincvm09/PER_APP_COMPATIBILITY_MATRIX.md",
            "research/shrincvm09/ASSURANCE_REPORT.md",
            "research/shrincvm09/REPORT.md",
            "research/shrincvm09/claims.json",
            "research/shrincvm09/COMPATIBILITY_MATRIX.json",
        ]
        for rel in release_files:
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(audit_text_for_scrub_hygiene(txt, source_label=rel), [], f"scrub hit in {rel}")
            self.assertEqual(audit_text_for_overclaims(txt, source_label=rel), [], f"overclaim hit in {rel}")

        claims = json.loads((ROOT / "research/shrincvm09/claims.json").read_text(encoding="utf-8"))
        self.assertFalse(claims["production_custody_qualified"])
        self.assertTrue(claims["no_live_money_or_production_deployment"])
        valid_classes = {"executed", "derived", "model-only", "proposed", "open"}
        for c in claims["claims"]:
            self.assertIn(c["class"], valid_classes)
            self.assertTrue((ROOT / c["evidence"]).is_file(), f"missing evidence {c['evidence']}")


if __name__ == "__main__":
    unittest.main()
