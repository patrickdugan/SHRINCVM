#!/usr/bin/env python3
"""Build and verify the deterministic SHRINCVM-09 SDK replay archive.

Packages the complete SHRINCVM-09 Unified VM Application SDK (Core VM, Proof
Admission Gate & WHIR/BitVM2/3 backends, 5 migrated applications including the
cross-repo Lightninger BETA-01 conformance workload, unified demos, assurance
engine, hosted Core 31.1 CI workflow, developer guide, per-app compatibility
matrix, claims ledger, unit tests, and executed receipts).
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
BUNDLE_PATH = ROOT / "research/shrincvm09/bundle/shrincvm09-replay.zip"
BASELINE_COMMIT = "6016a2ca9618f4ba55fcd23e741ee582a7736abf"

INCLUDED_FILES = [
    "AGENTS.md",
    ".github/workflows/shrincvm09.yml",
    "tools/bundle09.py",
    "sdk/__init__.py",
    "sdk/DEVELOPER_GUIDE.md",
    "sdk/types.py",
    "sdk/runtime.py",
    "sdk/demos.py",
    "sdk/assurance.py",
    "sdk/proofs/__init__.py",
    "sdk/proofs/contract.py",
    "sdk/proofs/whir_backend.py",
    "sdk/proofs/bitvm_backend.py",
    "sdk/apps/__init__.py",
    "sdk/apps/rubin_app.py",
    "sdk/apps/ark_app.py",
    "sdk/apps/utxoref_app.py",
    "sdk/apps/ln_settlement_app.py",
    "sdk/apps/lightninger_beta.py",
    "research/shrincvm09/DEPENDENCY_GRAPH.md",
    "research/shrincvm09/COMPATIBILITY_MATRIX.json",
    "research/shrincvm09/PER_APP_COMPATIBILITY_MATRIX.md",
    "research/shrincvm09/ASSURANCE_REPORT.md",
    "research/shrincvm09/REPORT.md",
    "research/shrincvm09/claims.json",
    "research/shrincvm09/results/sdk_core_vm.json",
    "research/shrincvm09/results/sdk_proof_backend.json",
    "research/shrincvm09/results/sdk_applications_regtest.json",
    "research/shrincvm09/results/sdk_assurance.json",
    "tests/test_shrincvm09_core_vm.py",
    "tests/test_shrincvm09_proof_backend.py",
    "tests/test_shrincvm09_applications.py",
    "tests/test_shrincvm09_assurance.py",
    "tests/test_bundle09.py",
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
        "campaign": "SHRINCVM-09",
        "baseline_commit": BASELINE_COMMIT,
        "source_scope": (
            "SHRINCVM-09 Unified VM Application SDK (Core VM, ProofAdmissionGate + WHIR/BitVM2/3, "
            "Rubin/Ark/UTXORef/LN-Settlement + Lightninger BETA-01 conformance target, assurance, "
            "hosted Core 31.1 CI, developer guide, per-app compatibility matrix, tests, and receipts)."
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
            print("campaign-09 bundle differs from current source and receipts", file=sys.stderr)
            return 1
        if not sha_path.is_file() or sha_path.read_text(encoding="utf-8") != sha_text:
            print("campaign-09 bundle checksum differs", file=sys.stderr)
            return 1
        verify_bundle(BUNDLE_PATH.read_bytes())

    print(json.dumps({"files": n, "bytes": len(built), "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
