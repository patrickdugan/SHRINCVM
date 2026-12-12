"""Adapter around a separately acquired, byte-pinned SHRINCS reference module.

All keys here derive from a public seed. They provide reproducible test vectors
and have zero custody value. The module holds no persistent signing state.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = REPO_ROOT / "research/shrincvm01/sources.lock.json"
PUBLIC_SEED = bytes(range(48))
CONTEXT = b"SHRINCVM:reference:v1"


def verify_reference(reference: Path) -> dict:
    lock = json.loads(LOCK_PATH.read_text())["shrincs_reference"]
    for name, expected in lock["files"].items():
        file_path = reference / name
        if not file_path.is_file():
            raise ValueError(f"missing pinned source: {name}")
        observed = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if observed != expected:
            raise ValueError(f"source hash mismatch: {name}; expected {expected}; observed {observed}")
    if (reference / ".git").exists():
        commit = subprocess.check_output(["git", "-C", str(reference), "rev-parse", "HEAD"], text=True).strip()
        if commit != lock["commit"]:
            raise ValueError(f"reference commit mismatch: expected {lock['commit']}; observed {commit}")
    return {"repository": lock["repository"], "commit": lock["commit"], "files": lock["files"]}


def load_reference(reference: Path):
    provenance = verify_reference(reference)
    spec = importlib.util.spec_from_file_location("shrincvm_pinned_reference", reference / "impl/shrincs.py")
    if spec is None or spec.loader is None:
        raise ValueError("unable to load pinned reference module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module, provenance


def run_reference(reference: Path) -> tuple[dict, dict]:
    ref, provenance = load_reference(reference)
    structure = bytes([ref.FXMSS_SHAPE_BALANCED, 2])
    pair = ref.shrincs_keygen(PUBLIC_SEED, structure)
    if isinstance(pair, ref.Err):
        raise RuntimeError(f"reference keygen failed: {pair!r}")
    sk, pk = pair
    vectors = []
    cases = []

    def record(case_id: str, expected, observed) -> None:
        cases.append({"case_id": case_id, "expected": expected, "observed": observed, "pass": expected == observed})

    for counter in range(5):
        payload = {"domain": "SHRINCVM/curriculum/v1", "network": "synthetic", "session": "public-fixture-01", "counter": counter, "statement": "reference-signature-roundtrip"}
        message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sig = ref.shrincs_sign(message, CONTEXT, sk, counter, None)
        if isinstance(sig, ref.Err):
            raise RuntimeError(f"reference signing failed for counter {counter}: {sig!r}")
        kind = "stateful" if counter < 4 else "stateless_fallback"
        expected_size = 564 if counter < 4 else 5777
        prefix = f"{kind}_{counter}"

        record(prefix + ":valid", True, ref.shrincs_verify(message, sig, CONTEXT, pk))
        record(prefix + ":signature_size", expected_size, len(sig))
        record(prefix + ":message_substitution", False, ref.shrincs_verify(message + b"!", sig, CONTEXT, pk))
        record(prefix + ":context_substitution", False, ref.shrincs_verify(message, sig, b"SHRINCVM:other:v1", pk))
        mutated = sig[:-1] + bytes([sig[-1] ^ 1])
        record(prefix + ":signature_mutation", False, ref.shrincs_verify(message, mutated, CONTEXT, pk))
        record(prefix + ":truncation", False, ref.shrincs_verify(message, sig[:-1], CONTEXT, pk))
        record(prefix + ":append", False, ref.shrincs_verify(message, sig + b"\x00", CONTEXT, pk))
        for component, position in [("public_seed", 0), ("stateless_root", 16), ("stateful_root", 32)]:
            mutated_pk = pk[:position] + bytes([pk[position] ^ 1]) + pk[position + 1:]
            record(prefix + ":" + component + "_substitution", False, ref.shrincs_verify(message, sig, CONTEXT, mutated_pk))
        record(prefix + ":public_key_length", False, ref.shrincs_verify(message, sig, CONTEXT, pk[:-1]))
        record(prefix + ":context_length", False, ref.shrincs_verify(message, sig, bytes(256), pk))

        vectors.append({"counter": counter, "kind": kind, "message_hex": message.hex(), "context_hex": CONTEXT.hex(), "signature_hex": sig.hex(), "signature_sha256": hashlib.sha256(sig).hexdigest(), "signature_bytes": len(sig)})

    record("stateful_exhaustion_selects_stateless", None, ref.shrincs_sf_leaf_select(structure, 4))
    record("oversized_signing_context_rejected", True, isinstance(ref.shrincs_sign(b"invalid", bytes(256), sk, None, None), ref.Err))
    record("zero_depth_keygen_rejected", True, isinstance(ref.shrincs_keygen(PUBLIC_SEED, bytes([1, 0])), ref.Err))

    fixtures = {
        "schema_version": 1,
        "scope": "Public synthetic fixtures; the seed is deliberately public and provides no secrecy.",
        "source": provenance,
        "public_test_seed_hex": PUBLIC_SEED.hex(),
        "stateful_structure_hex": structure.hex(),
        "public_key_hex": pk.hex(),
        "vectors": vectors,
    }
    report = {
        "schema_version": 1,
        "status": "PASS" if all(c["pass"] for c in cases) else "FAIL",
        "evidence_class": "executed_reference",
        "source": provenance,
        "scope": "Pinned upstream SHRINCS reference sign/verify and substitutions, balanced depth 2 with four leaves. No protocol or Bitcoin enforcement.",
        "public_key_bytes": len(pk),
        "stateful_signature_bytes": 564,
        "stateless_signature_bytes": 5777,
        "vectors": [{k: v[k] for k in ("counter", "kind", "signature_bytes", "signature_sha256")} for v in vectors],
        "cases": cases,
        "open": ["independent implementation cross-check", "protocol transcript integration", "durable non-clonable signing state", "Bitcoin enforcement"],
    }
    return report, fixtures
