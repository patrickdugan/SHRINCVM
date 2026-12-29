#!/usr/bin/env python3
"""Build and verify the deterministic SHRINCVM-07 replay archive.

Packages all five SHRINCVM-07 protocol/verifier recreations under protocols/
(Rubin Taproot state scripts, Ark, SatsHedgeZero LN-DLC, UTXORef, and WHIR
verifier port), unit tests, claims, report, and Bitcoin Core 31.1 receipts.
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
BUNDLE_PATH = ROOT / "research/shrincvm07/bundle/shrincvm07-replay.zip"
BASELINE_COMMIT = "fade733ab90ec3044bebc739e90282f155d65d00"

INCLUDED_FILES = [
    "AGENTS.md",
    "protocols/__init__.py",
    "protocols/README.md",
    "protocols/rubin_state/__init__.py",
    "protocols/rubin_state/README.md",
    "protocols/rubin_state/lamport_state.py",
    "protocols/rubin_state/taproot_state_machine.py",
    "protocols/rubin_state/regtest_runner.py",
    "protocols/ark/__init__.py",
    "protocols/ark/README.md",
    "protocols/ark/types.py",
    "protocols/ark/scripts.py",
    "protocols/ark/engine.py",
    "protocols/ark/regtest.py",
    "protocols/ln_dlc/__init__.py",
    "protocols/ln_dlc/README.md",
    "protocols/ln_dlc/payoff.py",
    "protocols/ln_dlc/oracle.py",
    "protocols/ln_dlc/scripts.py",
    "protocols/ln_dlc/channel.py",
    "protocols/ln_dlc/simulation.py",
    "protocols/ln_dlc/regtest.py",
    "protocols/utxoref/__init__.py",
    "protocols/utxoref/README.md",
    "protocols/utxoref/types_v1.py",
    "protocols/utxoref/checkpoint_v2.py",
    "protocols/utxoref/bitvm_graph.py",
    "protocols/utxoref/regtest_runner.py",
    "protocols/whir_verifier/__init__.py",
    "protocols/whir_verifier/README.md",
    "protocols/whir_verifier/field.py",
    "protocols/whir_verifier/poseidon2.py",
    "protocols/whir_verifier/merkle.py",
    "protocols/whir_verifier/whir.py",
    "protocols/whir_verifier/vectors.py",
    "protocols/whir_verifier/bitvm_bridge.py",
    "protocols/whir_verifier/regtest.py",
    "research/shrincvm07/REPORT.md",
    "research/shrincvm07/claims.json",
    "research/shrincvm07/results/rubin_state.json",
    "research/shrincvm07/results/ark.json",
    "research/shrincvm07/results/ln_dlc.json",
    "research/shrincvm07/results/utxoref.json",
    "research/shrincvm07/results/whir_verifier.json",
    "tests/test_shrincvm07_rubin_state.py",
    "tests/test_shrincvm07_ark.py",
    "tests/test_shrincvm07_ln_dlc.py",
    "tests/test_shrincvm07_utxoref.py",
    "tests/test_shrincvm07_whir_verifier.py",
    "tests/test_bundle07.py",
    "tools/bundle07.py",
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
        "campaign": "SHRINCVM-07",
        "baseline_commit": BASELINE_COMMIT,
        "source_scope": (
            "SHRINCVM-07 protocol recreations (Rubin Taproot state scripts, Ark, SatsHedgeZero LN-DLC, "
            "UTXORef) and WHIR IOPP verifier port, with tests, claims ledger, and Bitcoin Core 31.1 receipts."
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
            print("campaign-07 bundle differs from current source and receipts", file=sys.stderr)
            return 1
        if not sha_path.is_file() or sha_path.read_text(encoding="utf-8") != sha_text:
            print("campaign-07 bundle checksum differs", file=sys.stderr)
            return 1
        verify_bundle(BUNDLE_PATH.read_bytes())

    print(json.dumps({"files": n, "bytes": len(built), "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
