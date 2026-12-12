#!/usr/bin/env python3
"""Build and verify the SHRINCVM-02 replay archive.

This archive includes the current first-party sources and public receipts from
both campaigns. Existing replay archives stay outside it. The source for the
upstream signature implementation is acquired through the pinned fetcher.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = ROOT / "research/shrincvm02/bundle/shrincvm02-replay.zip"
BASELINE_COMMIT = "13ae0859004a62e442c0af8e8427ce8052940793"
BASELINE_BUNDLE_SHA256 = "d840f39764d2c8f81c148b0301a56456b99585d4008c065d317e0b0c475c9888"
ROOT_FILES = {"AGENTS.md", "README.md", "LICENSE", "pyproject.toml", ".gitignore", ".gitattributes"}
TREES = {"docs", "src", "tests", "tools", "research", ".github"}
EXCLUDED_DIRECTORIES = {".git", ".deps", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache", "cache"}

# Keep campaign 01's verifier and archive format unchanged.
_spec = importlib.util.spec_from_file_location("shrincvm_bundle01_verifier", ROOT / "tools/bundle.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("unable to load baseline archive verifier")
_baseline = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_baseline)
verify_bundle = _baseline.verify_bundle


def _excluded_directory(path: Path, root: Path) -> bool:
    relative = path.relative_to(root)
    if path.is_symlink() or any(part in EXCLUDED_DIRECTORIES for part in relative.parts):
        return True
    return len(relative.parts) >= 3 and relative.parts[0] == "research" and "bundle" in relative.parts[2:]


def files_for_bundle(root: Path = ROOT) -> list[Path]:
    """Select first-party trees while pruning dependencies and archived bundles."""
    selected = []
    for name in sorted(ROOT_FILES):
        path = root / name
        if path.is_file() and not path.is_symlink():
            selected.append(path)
    for name in sorted(TREES):
        tree = root / name
        if not tree.is_dir() or _excluded_directory(tree, root):
            continue
        for directory, names, files in os.walk(tree, followlinks=False):
            parent = Path(directory)
            names[:] = [name for name in sorted(names) if not _excluded_directory(parent / name, root)]
            for name in sorted(files):
                path = parent / name
                if path.is_symlink() or path.suffix in {".pyc", ".pyo"}:
                    continue
                if path.is_file():
                    selected.append(path)
    return sorted(selected, key=lambda path: path.relative_to(root).as_posix())


def build_bundle(root: Path = ROOT) -> bytes:
    payloads = {path.relative_to(root).as_posix(): path.read_bytes() for path in files_for_bundle(root)}
    manifest = {
        "schema_version": 1,
        "campaign": "SHRINCVM-02",
        "baseline_commit": BASELINE_COMMIT,
        "baseline_bundle_sha256": BASELINE_BUNDLE_SHA256,
        "source_scope": "Current first-party source, public fixtures and receipts. Prior archives and external dependencies are excluded.",
        "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)} for name, data in payloads.items()},
    }
    payloads["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 12, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    return output.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--verify", type=Path, help="Verify the supplied archive independently of the current tree")
    args = parser.parse_args()
    if args.verify:
        count = verify_bundle(args.verify.read_bytes())
        print(f"verified {count} manifested files")
        return 0
    built = build_bundle()
    count = verify_bundle(built)
    digest = hashlib.sha256(built).hexdigest()
    checksum_path = BUNDLE_PATH.with_suffix(".zip.sha256")
    checksum_text = f"{digest}  {BUNDLE_PATH.name}\n"
    if args.write:
        BUNDLE_PATH.parent.mkdir(parents=True, exist_ok=True)
        BUNDLE_PATH.write_bytes(built)
        checksum_path.write_text(checksum_text)
    else:
        if not BUNDLE_PATH.is_file() or BUNDLE_PATH.read_bytes() != built:
            print("campaign-02 bundle differs from current source and receipts", file=sys.stderr)
            return 1
        if not checksum_path.is_file() or checksum_path.read_text() != checksum_text:
            print("campaign-02 bundle checksum differs", file=sys.stderr)
            return 1
        verify_bundle(BUNDLE_PATH.read_bytes())
    print(json.dumps({"files": count, "bytes": len(built), "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
