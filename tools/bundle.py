#!/usr/bin/env python3
"""Build or verify a deterministic replay ZIP with an independent file manifest.

The archive holds this repository's curriculum, code, tests and public receipts.
Upstream cryptographic source is acquired separately through the pinned fetcher.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = ROOT / "research/shrincvm01/bundle/shrincvm01-replay.zip"
ROOT_FILES = {"AGENTS.md", "README.md", "LICENSE", "pyproject.toml", ".gitignore", ".gitattributes"}
TREES = {"docs", "src", "tests", "tools", "research", ".github"}


def files_for_bundle(root: Path = ROOT) -> list[Path]:
    selected = []
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if not path.is_file() or path.is_symlink():
            continue
        if "__pycache__" in relative.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        if relative.parts[:3] == ("research", "shrincvm01", "bundle"):
            continue
        if relative.as_posix() in ROOT_FILES or relative.parts[0] in TREES:
            selected.append(path)
    return sorted(selected, key=lambda p: p.relative_to(root).as_posix())


def build_bundle(root: Path = ROOT) -> bytes:
    payloads = {path.relative_to(root).as_posix(): path.read_bytes() for path in files_for_bundle(root)}
    manifest = {
        "schema_version": 1,
        "source_scope": "SHRINCVM first-party source and public fixtures. External reference acquisition is pinned in sources.lock.json.",
        "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)} for name, data in payloads.items()},
    }
    payloads["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    output = io.BytesIO()
    # Stored entries avoid platform-specific compressor differences.
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 12, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    return output.getvalue()


def verify_bundle(data: bytes) -> int:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate archive member")
        for name in names:
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name:
                raise ValueError("unsafe archive member")
        manifest = json.loads(archive.read("MANIFEST.json"))
        if manifest["schema_version"] != 1:
            raise ValueError("unsupported manifest version")
        expected = manifest["files"]
        if set(names) != set(expected) | {"MANIFEST.json"}:
            raise ValueError("archive member set differs from manifest")
        for name, receipt in expected.items():
            content = archive.read(name)
            if len(content) != receipt["bytes"] or hashlib.sha256(content).hexdigest() != receipt["sha256"]:
                raise ValueError(f"manifest mismatch: {name}")
    return len(expected)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--verify", type=Path, help="Verify an archive without comparing the working tree")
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
            print("bundle differs from current source and receipts", file=sys.stderr)
            return 1
        if not checksum_path.is_file() or checksum_path.read_text() != checksum_text:
            print("bundle checksum differs", file=sys.stderr)
            return 1
        verify_bundle(BUNDLE_PATH.read_bytes())
    print(json.dumps({"files": count, "bytes": len(built), "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
