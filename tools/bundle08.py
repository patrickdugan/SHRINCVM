#!/usr/bin/env python3
"""Build and verify the deterministic SHRINCVM-08 reproducible regtest replay archive.

Packages all five PI-qualified SHRINCVM-08 worktree modules (authorization inventory,
unified wallet & state lifecycle, 5-protocol composition & unified demo, 8-dimension
proof economics, and independent assurance + reproducible Core 31.1 CI provisioning),
final PI release reports, claims ledger, compatibility matrix, tests, and receipts.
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
BUNDLE_PATH = ROOT / "research/shrincvm08/bundle/shrincvm08-replay.zip"
BASELINE_COMMIT = "22a7b65201477dabf6bcc587bf8e92be780b0922"

INCLUDED_FILES = [
    "AGENTS.md",
    ".github/workflows/curriculum.yml",
    ".github/workflows/shrincvm08.yml",
    "tools/fetch_core31.py",
    "tools/bundle08.py",
    "unified/__init__.py",
    "unified/README.md",
    "unified/errors.py",
    "unified/domain.py",
    "unified/inventory.py",
    "unified/lifecycle.py",
    "unified/adapters.py",
    "unified/journey.py",
    "unified/demo.py",
    "unified/benchmarks.py",
    "unified/assurance.py",
    "research/shrincvm08/DEPENDENCY_GRAPH.md",
    "research/shrincvm08/COMPATIBILITY_MATRIX.json",
    "research/shrincvm08/AUTHORIZATION_INVENTORY.md",
    "research/shrincvm08/BENCHMARK_FRONTIER.md",
    "research/shrincvm08/ASSURANCE_AUDIT.md",
    "research/shrincvm08/MIGRATION_COVERAGE_MATRIX.md",
    "research/shrincvm08/RESIDUAL_CLASSICAL_ASSUMPTIONS.md",
    "research/shrincvm08/RELEASE_READINESS_REPORT.md",
    "research/shrincvm08/claims.json",
    "research/shrincvm08/run_benchmarks.py",
    "research/shrincvm08/results/authorization_inventory.json",
    "research/shrincvm08/results/unified_lifecycle.json",
    "research/shrincvm08/results/unified_journey_regtest.json",
    "research/shrincvm08/results/proof_economics.json",
    "research/shrincvm08/results/assurance_audit.json",
    "tests/test_shrincvm08_inventory.py",
    "tests/test_shrincvm08_lifecycle.py",
    "tests/test_shrincvm08_composition.py",
    "tests/test_shrincvm08_economics.py",
    "tests/test_shrincvm08_assurance.py",
    "tests/test_bundle08.py",
]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024


def _is_safe_member_name(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name or ":" in name:
        return False
    if name.startswith("/") or name.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def _read_bounded(zf: zipfile.ZipFile, name: str, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    with zf.open(name, "r") as fp:
        while True:
            chunk = fp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"decompressed size exceeds limit for {name}")
            chunks.append(chunk)
    return b"".join(chunks)


def verify_bundle(raw_zip: bytes) -> int:
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        names = zf.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate archive member")
        for name in names:
            if not _is_safe_member_name(name):
                raise ValueError(f"unsafe path: {name}")
        if "MANIFEST.json" not in names:
            raise ValueError("MANIFEST.json missing")
        manifest = json.loads(_read_bounded(zf, "MANIFEST.json", MAX_MEMBER_BYTES).decode("utf-8"))
        if (
            not isinstance(manifest, dict)
            or type(manifest.get("schema_version")) is not int
            or manifest.get("schema_version") != 1
            or not isinstance(manifest.get("files"), dict)
        ):
            raise ValueError("invalid MANIFEST.json schema")
        expected_files = manifest["files"]
        actual_set = set(names)
        expected_set = set(expected_files.keys()) | {"MANIFEST.json"}
        if actual_set != expected_set:
            raise ValueError("archive member set mismatch")
        total_bytes = 0
        for rel, meta in expected_files.items():
            if not _is_safe_member_name(rel):
                raise ValueError(f"unsafe path: {rel}")
            if (
                not isinstance(meta, dict)
                or type(meta.get("bytes")) is not int
                or meta["bytes"] < 0
                or meta["bytes"] > MAX_MEMBER_BYTES
                or not isinstance(meta.get("sha256"), str)
            ):
                raise ValueError(f"invalid manifest entry for {rel}")
            if total_bytes + meta["bytes"] > MAX_ARCHIVE_BYTES:
                raise ValueError("archive uncompressed size exceeds limit")
            data = _read_bounded(zf, rel, min(MAX_MEMBER_BYTES, MAX_ARCHIVE_BYTES - total_bytes))
            total_bytes += len(data)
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
        "campaign": "SHRINCVM-08",
        "baseline_commit": BASELINE_COMMIT,
        "source_scope": (
            "SHRINCVM-08 unified authorization inventory, wallet/state lifecycle, "
            "5-protocol regtest journeys, 8-dimension proof economics, independent assurance, "
            "reproducible Core 31.1 CI provisioning, release reports, tests, and receipts."
        ),
        "files": {
            rel: {"sha256": _sha(data), "bytes": len(data)}
            for rel, data in sorted(payloads.items())
        },
    }
    payloads["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(rel, date_time=(2026, 12, 25, 0, 0, 0))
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
            print("campaign-08 bundle differs from current source and receipts", file=sys.stderr)
            return 1
        if not sha_path.is_file() or sha_path.read_text(encoding="utf-8") != sha_text:
            print("campaign-08 bundle checksum differs", file=sys.stderr)
            return 1
        verify_bundle(BUNDLE_PATH.read_bytes())

    print(json.dumps({"files": n, "bytes": len(built), "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
