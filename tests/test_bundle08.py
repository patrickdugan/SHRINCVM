"""Replay archive integrity and release-artifact checks for SHRINCVM-08."""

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

import bundle08  # type: ignore[import-not-found]
from unified.assurance import audit_text_for_overclaims, audit_text_for_scrub_hygiene


class Bundle08AndReleaseTests(unittest.TestCase):
    def test_bundle_is_deterministic_and_verifies(self) -> None:
        raw1 = bundle08.build_bundle(ROOT)
        raw2 = bundle08.build_bundle(ROOT)
        self.assertEqual(raw1, raw2)
        count = bundle08.verify_bundle(raw1)
        self.assertEqual(count, len(bundle08.INCLUDED_FILES))

    def test_tampered_member_and_path_traversal_rejected(self) -> None:
        raw = bundle08.build_bundle(ROOT)
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "research/shrincvm08/claims.json":
                    data = data + b" "
                zout.writestr(item, data)
        with self.assertRaises(ValueError):
            bundle08.verify_bundle(buf.getvalue())

        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zout:
            manifest = {"files": {"../escape.txt": {"bytes": 1, "sha256": "0" * 64}}}
            zout.writestr("MANIFEST.json", json.dumps(manifest))
            zout.writestr("../escape.txt", b"x")
        with self.assertRaises(ValueError):
            bundle08.verify_bundle(bad_buf.getvalue())

    def test_release_deliverables_scrub_and_no_overclaims(self) -> None:
        release_files = [
            "research/shrincvm08/MIGRATION_COVERAGE_MATRIX.md",
            "research/shrincvm08/RESIDUAL_CLASSICAL_ASSUMPTIONS.md",
            "research/shrincvm08/RELEASE_READINESS_REPORT.md",
            "research/shrincvm08/claims.json",
            "research/shrincvm08/COMPATIBILITY_MATRIX.json",
        ]
        for rel in release_files:
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(audit_text_for_scrub_hygiene(txt, source_label=rel), [], f"scrub hit in {rel}")
            self.assertEqual(audit_text_for_overclaims(txt, source_label=rel), [], f"overclaim hit in {rel}")

        claims = json.loads((ROOT / "research/shrincvm08/claims.json").read_text(encoding="utf-8"))
        self.assertFalse(claims["production_custody_qualified"])
        valid_classes = {"executed", "derived", "model-only", "proposed", "open"}
        for c in claims["claims"]:
            self.assertIn(c["class"], valid_classes)
            self.assertTrue((ROOT / c["evidence"]).is_file(), f"missing evidence {c['evidence']}")


if __name__ == "__main__":
    unittest.main()
