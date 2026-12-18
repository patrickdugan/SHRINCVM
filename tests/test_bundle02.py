"""The new campaign archive must preserve its scope and public file integrity."""

import importlib.util
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bundle02_tool", ROOT / "tools/bundle02.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


class Bundle02Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data=b"public fixture\n"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def test_archives_dependencies_and_caches_are_excluded(self):
        for name in ["README.md", "research/shrincvm01/results/reference.json", "research/shrincvm02/fixtures/transcript_vectors.json", "src/shrincvm/example.py"]:
            self.write(name)
        for name in ["research/shrincvm01/bundle/old.zip", "research/shrincvm02/bundle/current.zip", "research/shrincvm03/bundle/future.zip", ".deps/shrincs-bip/impl/shrincs.py", "src/shrincvm/__pycache__/example.pyc", "research/shrincvm02/.cache/intermediate.json"]:
            self.write(name)
        data = bundle.build_bundle(self.root)
        self.assertEqual(bundle.verify_bundle(data), 4)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.namelist()), {
                "MANIFEST.json", "README.md", "research/shrincvm01/results/reference.json",
                "research/shrincvm02/fixtures/transcript_vectors.json", "src/shrincvm/example.py",
            })
            self.assertTrue(all(item.compress_type == zipfile.ZIP_STORED for item in archive.infolist()))

    def test_repeated_build_ignores_existing_bundle_bytes(self):
        self.write("README.md")
        first = bundle.build_bundle(self.root)
        self.write("research/shrincvm02/bundle/shrincvm02-replay.zip", first)
        self.write("research/shrincvm02/bundle/shrincvm02-replay.zip.sha256", b"checksum")
        self.assertEqual(bundle.build_bundle(self.root), first)

    def test_changed_payload_fails_manifest_verification(self):
        self.write("README.md")
        data = bundle.build_bundle(self.root)
        output = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(output, "w") as dst:
            for name in src.namelist():
                dst.writestr(name, b"altered" if name == "README.md" else src.read(name))
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            bundle.verify_bundle(output.getvalue())

    def test_symlink_to_dependency_is_excluded(self):
        self.write("README.md")
        self.write(".deps/private-local/example.py")
        (self.root / "src").mkdir()
        try:
            (self.root / "src/link.py").symlink_to(self.root / ".deps/private-local/example.py")
            (self.root / "src/dependency").symlink_to(self.root / ".deps/private-local", target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.assertEqual(bundle.verify_bundle(bundle.build_bundle(self.root)), 1)


if __name__ == "__main__":
    unittest.main()
