"""Verify deterministic SHRINCVM-10 Sparrow adaptation replay bundle."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestBundle10(unittest.TestCase):
    def test_bundle10_check(self) -> None:
        bundle_zip = ROOT / "research/shrincvm10/bundle/shrincvm10-replay.zip"
        if not bundle_zip.is_file():
            self.skipTest("bundle10 not yet written")
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/bundle10.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"bundle10 check failed: {proc.stderr or proc.stdout}")


if __name__ == "__main__":
    unittest.main()
