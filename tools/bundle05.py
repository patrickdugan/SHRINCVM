#!/usr/bin/env python3
"""Build and verify the deterministic SHRINCVM-05 replay archive.

Packages campaign-05 first-party library modules, unit tests, runners, docs,
and public receipts (excluding external dependencies, binaries, and nested bundles).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = ROOT / "research/shrincvm05/bundle/shrincvm05-replay.zip"
BASELINE_COMMIT = "11383d44a9116eea665332e8e474b27823c83363"

INCLUDED_FILES = [
    "AGENTS.md",
    "README.md",
    "docs/CURRICULUM.md",
    "src/shrincvm/__init__.py",
    "src/shrincvm/reference.py",
    "src/shrincvm/bitvm/__init__.py",
    "src/shrincvm/bitvm/bool_verifier.py",
    "src/shrincvm/bitvm/garble.py",
    "src/shrincvm/bitvm/chunked_protocol.py",
    "src/shrincvm/bitvm/taproot.py",
    "src/shrincvm/bitvm/tapscript_compiler.py",
    "src/shrincvm/bitvm/native_bitvm.py",
    "tests/test_bitvm_bool_verifier.py",
    "tests/test_bitvm_c09_protocols.py",
    "tests/test_bitvm_tapscript.py",
    "tests/test_bundle05.py",
    "tools/fetch_reference.py",
    "tools/bundle05.py",
    "research/shrincvm01/sources.lock.json",
    "research/shrincvm05/SPEC.md",
    "research/shrincvm05/REPORT.md",
    "research/shrincvm05/claims.json",
    "research/shrincvm05/run_campaign.py",
    "research/shrincvm05/run_native_core31.py",
    "research/shrincvm05/results/c08_boolean_verifier.json",
    "research/shrincvm05/results/c09_witness_protocols.json",
    "research/shrincvm05/results/native_core31_receipt.json",
    ".github/workflows/bitvm05.yml",
]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_bundle(raw_zip: bytes) -> int:
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        names = zf.namelist()
        if "MANIFEST.json" not in names:
            raise ValueError("MANIFEST.json missing")
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        expected_files = manifest["files"]
        actual_set = set(names)
        expected_set = set(expected_files.keys()) | {"MANIFEST.json"}
        if len(names) != len(actual_set) or actual_set != expected_set:
            raise ValueError("archive member set mismatch")
        for rel, meta in expected_files.items():
            if rel.startswith("/") or ".." in Path(rel).parts:
                raise ValueError(f"unsafe path: {rel}")
            data = zf.read(rel)
            if len(data) != meta["bytes"] or _sha(data) != meta["sha256"]:
                raise ValueError(f"digest mismatch for {rel}")
        return len(expected_files)


def build_bundle(root: Path = ROOT) -> bytes:
    payloads: dict[str, bytes] = {}
    for rel in sorted(INCLUDED_FILES):
        p = root / rel
        if not p.is_file() or p.is_symlink():
            raise FileNotFoundError(f"missing manifested file: {rel}")
        payloads[rel] = p.read_bytes()

    manifest = {
        "schema_version": 1,
        "campaign": "SHRINCVM-05",
        "baseline_commit": BASELINE_COMMIT,
        "source_scope": "SHRINCVM-BitVM C08-C11 first-party source, tests, specification, security ledger and public receipts.",
        "files": {
            rel: {"sha256": _sha(data), "bytes": len(data)}
            for rel, data in sorted(payloads.items())
        },
    }
    payloads["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(rel, date_time=(2026, 12, 13, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            zf.writestr(info, data)
    return out.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()

    if args.verify:
        n = verify_bundle(args.verify.read_bytes())
        print(f"verified {n} manifested files")
        return 0

    built = build_bundle()
    n = verify_bundle(built)
    digest = _sha(built)
    sha_path = BUNDLE_PATH.with_suffix(".zip.sha256")
    sha_text = f"{digest}  {BUNDLE_PATH.name}\n"

    if args.write:
        BUNDLE_PATH.parent.mkdir(parents=True, exist_ok=True)
        BUNDLE_PATH.write_bytes(built)
        sha_path.write_text(sha_text, encoding="utf-8", newline="\n")
    else:
        if not BUNDLE_PATH.is_file() or BUNDLE_PATH.read_bytes() != built:
            print("campaign-05 bundle differs from current source and receipts", file=sys.stderr)
            return 1
        if not sha_path.is_file() or sha_path.read_text(encoding="utf-8") != sha_text:
            print("campaign-05 bundle checksum differs", file=sys.stderr)
            return 1
        verify_bundle(BUNDLE_PATH.read_bytes())

    print(json.dumps({"files": n, "bytes": len(built), "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
