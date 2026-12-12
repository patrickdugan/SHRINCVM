"""Manifest verification must catch substitution and missing replay files."""

import importlib.util
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bundle_tool", ROOT / "tools/bundle.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "README.md").write_text("public test fixture\n")
        self.original = bundle.build_bundle(self.root)

    def test_deterministic_build(self):
        self.assertEqual(self.original, bundle.build_bundle(self.root))
        self.assertEqual(bundle.verify_bundle(self.original), 1)

    def test_substitution_and_missing_member(self):
        for remove in (False, True):
            with self.subTest(remove=remove):
                changed = io.BytesIO()
                with zipfile.ZipFile(io.BytesIO(self.original)) as src, zipfile.ZipFile(changed, "w") as dst:
                    for name in src.namelist():
                        if name == "README.md":
                            if not remove:
                                dst.writestr(name, b"substituted")
                        else:
                            dst.writestr(name, src.read(name))
                with self.assertRaises(ValueError):
                    bundle.verify_bundle(changed.getvalue())

    def test_path_traversal_rejected(self):
        changed = io.BytesIO()
        with zipfile.ZipFile(changed, "w") as dst:
            dst.writestr("../outside", b"bad")
        with self.assertRaisesRegex(ValueError, "unsafe"):
            bundle.verify_bundle(changed.getvalue())


if __name__ == "__main__":
    unittest.main()
