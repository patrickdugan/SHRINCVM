"""Independent red-team assurance engine for SHRINCVM-08.

Provides deterministic, zero-external-dependency programmatic verification across:
1. Exhaustive per-path conformance verdicts for all `105` authorization paths in
   `unified/inventory.py` (`43 CONFORMANT_SHRINCS_NATIVE`, `30 CONFORMANT_HYBRID_WITH_ECC_RESIDUAL`,
   `23 CONFORMANT_CLASSICAL_BOUNDARY`, `9 NON_CONFORMANT_BLOCKED_UNSUPPORTED`).
2. Full historical & campaign-08 replay verification:
   - Frozen bundles `bundle01`, `bundle02`, `bundle05`, `bundle06`, `bundle07`
   - Offline model replay `tools/replay.py` (`34/34`)
   - Campaign-06 offline receipt replay `research/shrincvm06/run_campaign.py --check`
   - All `9` Bitcoin Core 31.1.0 (`310100`) isolated regtest receipts across
     `SHRINCVM-05` (`23`), `SHRINCVM-06` (`12`), `SHRINCVM-07` (`88`),
     `SHRINCVM-08 WT3` (`38`), and `SHRINCVM-08 WT4` (`17`) = `178` executed tx checks
   - All `4` SHRINCVM-08 receipts (`authorization_inventory.json`, `unified_lifecycle.json`,
     `unified_journey_regtest.json`, `proof_economics.json`).
3. Overclaim, spec-guarantee boundary, closed-trap, and scrub hygiene audit across all
   historical `claims.json` files (`shrincvm01`, `shrincvm02`, `shrincvm05`, `shrincvm06`,
   `shrincvm07`) and all SHRINCVM-08 reports & receipts.
4. Reproducible Bitcoin Core 31.1 CI provisioning audit (`tools/fetch_core31.py`,
   `.github/workflows/curriculum.yml`, `.github/workflows/shrincvm08.yml`) verifying zero
   test suppression and fail-closed SHA-256 pinning.

Zero external pip dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import zipfile
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from shrincvm.bitvm.native_bitvm import CORE_31_1_PINS  # noqa: E402
from unified.benchmarks import _extract_deterministic_consensus_payload  # noqa: E402
from unified.inventory import (  # noqa: E402
    AuthorizationClass,
    AuthorizationPath,
    build_authorization_inventory,
    build_consensus_assumptions,
    verify_inventory_against_codebase,
)
from unified.journey import verify_journey_receipt  # noqa: E402
from unified.lifecycle import INVARIANT_IDS  # noqa: E402

ASSURANCE_SCHEMA_VERSION = 1
DEFAULT_AUDIT_RECEIPT_REL = Path("research/shrincvm08/results/assurance_audit.json")
DEFAULT_AUDIT_REPORT_REL = Path("research/shrincvm08/ASSURANCE_AUDIT.md")

VALID_EVIDENCE_CLASSES: frozenset[str] = frozenset(
    {"executed", "derived", "model-only", "proposed", "open"}
)

ALLOWED_CORE31_BINARY_SHAS: frozenset[str] = frozenset(
    {
        CORE_31_1_PINS["linux_x86_64_bitcoind_sha256"],
        CORE_31_1_PINS["windows_x86_64_bitcoind_sha256"],
    }
)


class ConformanceVerdict(str, Enum):
    """Strict 4-way independent assurance conformance verdict."""

    CONFORMANT_SHRINCS_NATIVE = "CONFORMANT_SHRINCS_NATIVE"
    CONFORMANT_HYBRID_WITH_ECC_RESIDUAL = "CONFORMANT_HYBRID_WITH_ECC_RESIDUAL"
    CONFORMANT_CLASSICAL_BOUNDARY = "CONFORMANT_CLASSICAL_BOUNDARY"
    NON_CONFORMANT_BLOCKED_UNSUPPORTED = "NON_CONFORMANT_BLOCKED_UNSUPPORTED"


EXPECTED_VERDICT_COUNTS: dict[str, int] = {
    ConformanceVerdict.CONFORMANT_SHRINCS_NATIVE.value: 43,
    ConformanceVerdict.CONFORMANT_HYBRID_WITH_ECC_RESIDUAL.value: 30,
    ConformanceVerdict.CONFORMANT_CLASSICAL_BOUNDARY.value: 23,
    ConformanceVerdict.NON_CONFORMANT_BLOCKED_UNSUPPORTED.value: 9,
}

EXPECTED_FROZEN_BUNDLES: tuple[dict[str, Any], ...] = (
    {
        "id": "bundle01",
        "tool": "tools/bundle.py",
        "archive": "research/shrincvm01/bundle/shrincvm01-replay.zip",
        "expected_sha256": "d840f39764d2c8f81c148b0301a56456b99585d4008c065d317e0b0c475c9888",
        "expected_files": 36,
        "mode": "verify_archive",
    },
    {
        "id": "bundle02",
        "tool": "tools/bundle02.py",
        "archive": "research/shrincvm02/bundle/shrincvm02-replay.zip",
        "expected_sha256": "d3c3f877dbd4e51ab3a05c94d522a7c922db18d141a5609af76c13429f7dd618",
        "expected_files": 57,
        "mode": "verify_archive",
    },
    {
        "id": "bundle05",
        "tool": "tools/bundle05.py",
        "archive": "research/shrincvm05/bundle/shrincvm05-replay.zip",
        "expected_sha256": "94fa7a8295fe305575bcf5a8b184c3938a6a91b4242295f95a2ba373b5f30288",
        "expected_files": 28,
        "mode": "check_tree",
    },
    {
        "id": "bundle06",
        "tool": "tools/bundle06.py",
        "archive": "research/shrincvm06/bundle/shrincvm06-replay.zip",
        "expected_sha256": "24b67498e0e6ce84cd3326b39a53fa79f076769f2f555fe2183929545ec67734",
        "expected_files": 28,
        "mode": "check_tree",
    },
    {
        "id": "bundle07",
        "tool": "tools/bundle07.py",
        "archive": "research/shrincvm07/bundle/shrincvm07-replay.zip",
        "expected_sha256": "cc01367c73d5366877249c2256ee901b06a3f54784b3281d85202013328ae531",
        "expected_files": 51,
        "mode": "verify_archive",
    },
)

EXPECTED_CORE31_RECEIPTS: tuple[dict[str, Any], ...] = (
    {
        "campaign": "SHRINCVM-05",
        "label": "shrincvm05_bitvm2_native",
        "path": "research/shrincvm05/results/native_core31_receipt.json",
        "expected_tx_checks": 23,
        "schema_kind": "top_level_txs",
        "has_bip341_111vb_control": True,
    },
    {
        "campaign": "SHRINCVM-06",
        "label": "shrincvm06_state_equivocation",
        "path": "research/shrincvm06/results/native_core31_shrincvm06.json",
        "expected_tx_checks": 12,
        "schema_kind": "top_level_txs",
        "has_bip341_111vb_control": True,
    },
    {
        "campaign": "SHRINCVM-07",
        "label": "shrincvm07_rubin_state",
        "path": "research/shrincvm07/results/rubin_state.json",
        "expected_tx_checks": 17,
        "schema_kind": "top_level_txs",
        "has_bip341_111vb_control": True,
    },
    {
        "campaign": "SHRINCVM-07",
        "label": "shrincvm07_ark",
        "path": "research/shrincvm07/results/ark.json",
        "expected_tx_checks": 24,
        "schema_kind": "top_level_txs",
        "has_bip341_111vb_control": False,
    },
    {
        "campaign": "SHRINCVM-07",
        "label": "shrincvm07_ln_dlc",
        "path": "research/shrincvm07/results/ln_dlc.json",
        "expected_tx_checks": 16,
        "schema_kind": "nested_regtest_core31",
        "has_bip341_111vb_control": False,
    },
    {
        "campaign": "SHRINCVM-07",
        "label": "shrincvm07_utxoref",
        "path": "research/shrincvm07/results/utxoref.json",
        "expected_tx_checks": 17,
        "schema_kind": "top_level_txs",
        "has_bip341_111vb_control": False,
    },
    {
        "campaign": "SHRINCVM-07",
        "label": "shrincvm07_whir_verifier",
        "path": "research/shrincvm07/results/whir_verifier.json",
        "expected_tx_checks": 14,
        "schema_kind": "top_level_txs",
        "has_bip341_111vb_control": True,
    },
    {
        "campaign": "SHRINCVM-08_WT3",
        "label": "shrincvm08_unified_journeys",
        "path": "research/shrincvm08/results/unified_journey_regtest.json",
        "expected_tx_checks": 38,
        "schema_kind": "unified_journey",
        "has_bip341_111vb_control": True,
    },
    {
        "campaign": "SHRINCVM-08_WT4",
        "label": "shrincvm08_proof_economics_dim8",
        "path": "research/shrincvm08/results/proof_economics.json",
        "expected_tx_checks": 17,
        "schema_kind": "economics_dim8",
        "has_bip341_111vb_control": True,
    },
)

BIP341_111VB_CONTROL_RECEIPTS: tuple[str, ...] = (
    "research/shrincvm05/results/native_core31_receipt.json",
    "research/shrincvm06/results/native_core31_shrincvm06.json",
    "research/shrincvm07/results/rubin_state.json",
    "research/shrincvm07/results/whir_verifier.json",
    "research/shrincvm08/results/unified_journey_regtest.json",
    "research/shrincvm08/results/proof_economics.json",
)

CLAIMS_FILES: tuple[str, ...] = (
    "research/shrincvm01/claims.json",
    "research/shrincvm02/claims.json",
    "research/shrincvm05/claims.json",
    "research/shrincvm06/claims.json",
    "research/shrincvm07/claims.json",
)

SHRINCVM08_AUDITED_ARTIFACTS: tuple[str, ...] = (
    "research/shrincvm08/AUTHORIZATION_INVENTORY.md",
    "research/shrincvm08/BENCHMARK_FRONTIER.md",
    "research/shrincvm08/DEPENDENCY_GRAPH.md",
    "research/shrincvm08/COMPATIBILITY_MATRIX.json",
    "unified/README.md",
    "research/shrincvm08/results/authorization_inventory.json",
    "research/shrincvm08/results/unified_lifecycle.json",
    "research/shrincvm08/results/unified_journey_regtest.json",
    "research/shrincvm08/results/proof_economics.json",
)

UNSUPPORTED_GATE_SPECS: dict[str, dict[str, str]] = {
    "UNSUP-01": {
        "required_gate_category": "soft_fork",
        "quantified_blocker_metric": "BIP-342 520 B push ceiling < 548-5,777 B SHRINCS sigs; 0 native SHRINCS opcodes in Core 31.1",
        "required_gate_summary": "Activate BIP-363 OP_CHECKSHRINCS soft fork inside keypath-less BIP-360 P2MR outputs.",
    },
    "UNSUP-02": {
        "required_gate_category": "soft_fork",
        "quantified_blocker_metric": "111 vB CRQC key-path bypass demonstrated on all Core 31.1 P2TR outputs (even under NUMS)",
        "required_gate_summary": "Activate keypath-less BIP-360 Pay-to-Merkle-Root (P2MR) soft fork.",
    },
    "UNSUP-03": {
        "required_gate_category": "soft_fork",
        "quantified_blocker_metric": "14 non-native paths require presigned secp256k1 Schnorr graphs due to zero introspection opcodes",
        "required_gate_summary": "Activate OP_CTV / OP_TEMPLATEHASH (+ optional OP_CSFS) combined with BIP-360 P2MR.",
    },
    "UNSUP-04": {
        "required_gate_category": "soft_fork",
        "quantified_blocker_metric": "65,420-69,143 vB u4 SHA-256 Tapscripts and untweaked 32 B WOTS floor required without OP_CAT",
        "required_gate_summary": "Activate BIP-347 OP_CAT soft fork for tweaked WOTS+C chains and >50x Tapscript compression.",
    },
    "UNSUP-05": {
        "required_gate_category": "soft_fork_or_bitvm_circuit",
        "quantified_blocker_metric": "BIP-342 4-byte CScriptNum lacks OP_MUL / 31-bit field mul; Core 31.1 100 kvB standardness ceiling",
        "required_gate_summary": "Chunked BitVM2/3 Poseidon2 sub-circuits or 64-bit script arithmetic + OP_MUL/OP_CAT soft fork.",
    },
    "UNSUP-06": {
        "required_gate_category": "hardware_qualification",
        "quantified_blocker_metric": "32 B streaming Merkle anchor & fsync WAL are host-software primitives; whole-disk snapshot rollback open",
        "required_gate_summary": "Qualify physical secure-element / TPM monotonic NV counters and flash-wear resilience.",
    },
    "UNSUP-07": {
        "required_gate_category": "proof_and_security_gate",
        "quantified_blocker_metric": "Single-shot 216.14 MiB Free-XOR + Half-Gates table lacks N-instance cut-and-choose / DV-SNARK soundness",
        "required_gate_summary": "Implement and verify cut-and-choose or DV-SNARK garbler honesty amplification protocol.",
    },
    "UNSUP-08": {
        "required_gate_category": "proof_and_security_gate",
        "quantified_blocker_metric": "0 mainnet satoshis custodied; synthetic regtest fixtures only; formal QROM multi-user proofs open",
        "required_gate_summary": "Complete peer-reviewed QROM proofs, mainnet fee/censorship audit, and hardware custody qualification.",
    },
    "UNSUP-09": {
        "required_gate_category": "protocol_deferred",
        "quantified_blocker_metric": "Non-aggregatable hash signatures (no MuSig-equiv); BIP-448 rebinding & Taproot Assets/RGB deferred",
        "required_gate_summary": "Multi-sig OP_CHECKSHRINCS / PQ proof aggregation and dedicated asset-layer integration.",
    },
}

_FORBIDDEN_OPT_OUT_HANDLE = bytes.fromhex("6564696c6d65646569726f73").decode("ascii")

SCRUB_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WINDOWS_USER_PATH", re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE)),
    ("WINDOWS_USER_JSON_ESCAPED_PATH", re.compile(r"[A-Za-z]:\\\\Users\\\\", re.IGNORECASE)),
    ("WINDOWS_USER_FWD_PATH", re.compile(r"[A-Za-z]:/Users/", re.IGNORECASE)),
    ("POSIX_HOME_PATH", re.compile(r"/home/[A-Za-z0-9_.-]+/")),
    ("MACOS_USER_PATH", re.compile(r"/Users/[A-Za-z0-9_.-]+/")),
    ("GITHUB_PAT", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("HF_TOKEN", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("OPTOUT_HANDLE", re.compile(re.escape(_FORBIDDEN_OPT_OUT_HANDLE), re.IGNORECASE)),
)

# Affirmative overclaim patterns (flagged when NOT negated / marked open)
_PROD_OVERCLAIM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PRODUCTION_CUSTODY_READY",
        re.compile(
            r"\b(production[\s-]+custody[\s-]+qualified|production[\s-]+qualified(?:\s+for\s+custody)?|"
            r"production[\s-]+ready\s+(?:for\s+)?(?:mainnet|custody|deployment)|"
            r"ready\s+for\s+mainnet\s+custody|mainnet\s+custody\s+qualified|"
            r"qualified\s+for\s+(?:production|mainnet)\s+custody|"
            r"safe\s+for\s+mainnet\s+custody|mainnet[\s-]+ready\s+custody)\b",
            re.IGNORECASE,
        ),
    ),
)

_HIDDEN_BIP341_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "HIDDEN_BIP341_RESIDUAL",
        re.compile(
            r"\b(eliminates?\s+(?:all\s+)?bip[- ]?341\s+(?:ecc\s+)?key[- ]?path\s+residual\s+on\s+(?:unmodified\s+)?core\s*31\.1|"
            r"zero\s+(?:classical|ecc)\s+(?:assumptions?|residual)\s+on\s+(?:unmodified\s+)?(?:bitcoin\s+)?core\s*31\.1|"
            r"100%\s+post[- ]?quantum\s+on\s+(?:unmodified\s+)?(?:l1|bitcoin\s+core\s*31\.1)\s+today|"
            r"nums\s+(?:internal\s+key\s+)?(?:completely\s+)?eliminates?\s+crqc\s+key[- ]?path|"
            r"p2tr\s+key[- ]?path\s+is\s+(?:quantum[- ]?safe|post[- ]?quantum))\b",
            re.IGNORECASE,
        ),
    ),
)

_CLOSED_TRAP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "CLOSED_TRAP_16B_UNTWEAKED_WOTS",
        re.compile(r"\b16\s*[- ]?(?:B|byte)s?\s+untweaked\s+(?:OP_SHA256\s+)?WOTS\b", re.IGNORECASE),
    ),
    (
        "CLOSED_TRAP_M_NEQ_2_POW_B",
        re.compile(r"\b(?:M\s*=\s*640|M\s*!=\s*2\^B)\b"),
    ),
    (
        "CLOSED_TRAP_L_IN_2_4",
        re.compile(r"\b(?:L\s*=\s*[24]|L\s+in\s*\{2\s*,\s*4\})\b"),
    ),
    (
        "CLOSED_TRAP_U_LT_16",
        re.compile(r"\b(?:U\s*=\s*8|U\s*<\s*16)\b"),
    ),
    (
        "CLOSED_TRAP_SMGRID_IN_WOTS",
        re.compile(r"\bSmGrid(?:-in-WOTS)?\b", re.IGNORECASE),
    ),
)

_NEGATION_OR_OPEN_RE = re.compile(
    r"\b(not|no|never|zero|none|without|remain(?:s|ing)?\s+open|open\s+(?:gate|before|work)|"
    r"unqualified|non-production|refus(?:e|es|ed|ing)|reject(?:s|ed|ing)?|block(?:s|ed|ing)?|"
    r"forbid(?:s|den)?|prohibit(?:s|ed)?|negative\s+control|unsafe|closed\s+.*trap|closed\s+trap|"
    r"do\s+not|cannot|lacks?|synthetic\s+.*zero\s+custody|false|requires?\s+(?:a\s+)?(?:soft[- ]?fork|bip[- ]?360))\b",
    re.IGNORECASE,
)

_ENDORSEMENT_RE = re.compile(
    r"\b(adopt(?:s|ed|ing)?|recommend(?:s|ed|ing)?|select(?:s|ed|ing)?|enabl(?:e|es|ed|ing)|"
    r"use(?:s|d)?|safe\s+to\s+use|approved|endorsed?|optimal|chosen|production\s+use)\b",
    re.IGNORECASE,
)

CI_SUPPRESSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CONTINUE_ON_ERROR_TRUE", re.compile(r"continue-on-error\s*:\s*true", re.IGNORECASE)),
    ("SHELL_OR_TRUE", re.compile(r"\|\|\s*true\b")),
    ("UNITTEST_SKIP", re.compile(r"\b(skipTest|unittest\.skip)\b")),
    ("PYTEST_OR_FILTER_EXCLUDE", re.compile(r"(?:\s-k\s+['\"]?not\b|--ignore\b|--exclude\b)")),
    ("SKIP_ENV_FLAG", re.compile(r"\b(SHRINCVM_SKIP|SKIP_REGTEST|SKIP_CORE31|SKIP_LIVE)\b")),
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _load_module_from_path(module_name: str, file_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# 1. Exhaustive 105-Path Conformance Evaluation
# ---------------------------------------------------------------------------


def _evidence_for_path(path: AuthorizationPath) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Map every inventoried path to concrete executed receipts and test suites."""
    pid = path.path_id
    sub = path.subsystem

    if sub == "src/shrincvm":
        if pid == "SRC-REF-01":
            return (
                ("research/shrincvm01/results/reference.json",),
                ("tests/test_reference_pins.py",),
            )
        if pid == "SRC-AUTH-01":
            return (
                ("research/shrincvm01/results/authority.json",),
                ("tests/test_authority.py",),
            )
        if pid == "SRC-DISP-01":
            return (
                ("research/shrincvm01/results/dispute.json",),
                ("tests/test_dispute.py",),
            )
        if pid == "SRC-DISP-02":
            return (
                (
                    "research/shrincvm01/results/dispute.json",
                    "research/shrincvm05/results/native_core31_receipt.json",
                ),
                ("tests/test_dispute.py", "tests/test_bitvm_tapscript.py"),
            )
        if pid in {"SRC-TRANS-01", "SRC-SIGN-01", "SRC-INT-01", "SRC-EXP02-01"}:
            return (
                ("research/shrincvm02/results/reference_integration.json",),
                ("tests/test_transcript.py", "tests/test_integration_review.py"),
            )
        if pid == "SRC-BVM-BOOL-01":
            return (
                (
                    "research/shrincvm05/results/c08_boolean_verifier.json",
                    "research/shrincvm08/results/proof_economics.json",
                ),
                ("tests/test_bitvm_bool_verifier.py", "tests/test_shrincvm08_economics.py"),
            )
        if pid in {"SRC-BVM-GARB-01", "SRC-BVM-CHUNK-01"}:
            return (
                (
                    "research/shrincvm05/results/c09_witness_protocols.json",
                    "research/shrincvm08/results/proof_economics.json",
                ),
                ("tests/test_bitvm_c09_protocols.py", "tests/test_shrincvm08_economics.py"),
            )
        return (
            (
                "research/shrincvm05/results/native_core31_receipt.json",
                "research/shrincvm08/results/unified_journey_regtest.json",
                "research/shrincvm08/results/proof_economics.json",
            ),
            ("tests/test_bitvm_tapscript.py", "tests/test_shrincvm08_composition.py"),
        )

    if sub == "state":
        if pid.startswith("STATE-BVM-"):
            return (
                (
                    "research/shrincvm06/results/bitvm_compaction_and_circuits.json",
                    "research/shrincvm06/results/taptree_certificate.json",
                    "research/shrincvm06/results/native_core31_shrincvm06.json",
                    "research/shrincvm08/results/proof_economics.json",
                ),
                ("tests/test_shrincvm06_bitvm.py", "tests/test_shrincvm08_economics.py"),
            )
        return (
            (
                "research/shrincvm06/results/state_wallet_suite.json",
                "research/shrincvm08/results/unified_lifecycle.json",
            ),
            ("tests/test_state_wallet.py", "tests/test_shrincvm08_lifecycle.py"),
        )

    if sub == "protocols/rubin_state":
        return (
            (
                "research/shrincvm07/results/rubin_state.json",
                "research/shrincvm08/results/unified_journey_regtest.json",
            ),
            ("tests/test_shrincvm07_rubin_state.py", "tests/test_shrincvm08_composition.py"),
        )

    if sub == "protocols/ark":
        return (
            (
                "research/shrincvm07/results/ark.json",
                "research/shrincvm08/results/unified_journey_regtest.json",
            ),
            ("tests/test_shrincvm07_ark.py", "tests/test_shrincvm08_composition.py"),
        )

    if sub == "protocols/ln_dlc":
        return (
            (
                "research/shrincvm07/results/ln_dlc.json",
                "research/shrincvm08/results/unified_journey_regtest.json",
            ),
            ("tests/test_shrincvm07_ln_dlc.py", "tests/test_shrincvm08_composition.py"),
        )

    if sub == "protocols/utxoref":
        return (
            (
                "research/shrincvm07/results/utxoref.json",
                "research/shrincvm08/results/unified_journey_regtest.json",
            ),
            ("tests/test_shrincvm07_utxoref.py", "tests/test_shrincvm08_composition.py"),
        )

    if sub == "protocols/whir_verifier":
        return (
            (
                "research/shrincvm07/results/whir_verifier.json",
                "research/shrincvm08/results/unified_journey_regtest.json",
                "research/shrincvm08/results/proof_economics.json",
            ),
            (
                "tests/test_shrincvm07_whir_verifier.py",
                "tests/test_shrincvm08_composition.py",
                "tests/test_shrincvm08_economics.py",
            ),
        )

    # consensus_and_deployment (UNSUP-01..09)
    return (
        (
            "research/shrincvm08/results/authorization_inventory.json",
            "docs/SECURITY_ASSUMPTIONS.md",
            "research/shrincvm08/results/unified_journey_regtest.json",
        ),
        ("tests/test_shrincvm08_inventory.py", "tests/test_shrincvm08_assurance.py"),
    )


def evaluate_105_path_conformance(repo_root: Path = _REPO_ROOT) -> dict[str, Any]:
    """Produce exhaustive conformance verdicts for all 105 paths in `unified/inventory.py`."""
    root = Path(repo_root).resolve()
    ast_verification = verify_inventory_against_codebase(root)
    paths = build_authorization_inventory()
    assumptions_by_id = {a.assumption_id: a for a in build_consensus_assumptions()}

    verdicts: list[dict[str, Any]] = []
    counts_by_verdict: dict[str, int] = {v.value: 0 for v in ConformanceVerdict}
    unclassified_paths: list[str] = []
    paths_lacking_evidence_or_blocker: list[str] = []
    missing_evidence_files: list[str] = []
    seen_ids: set[str] = set()

    for p in paths:
        if p.path_id in seen_ids:
            unclassified_paths.append(p.path_id)
            continue
        seen_ids.add(p.path_id)

        receipts, tests = _evidence_for_path(p)
        for rel in (*receipts, *tests):
            if not (root / rel).is_file():
                if rel not in missing_evidence_files:
                    missing_evidence_files.append(rel)

        if p.auth_class == AuthorizationClass.SHRINCS_NATIVE:
            verdict = ConformanceVerdict.CONFORMANT_SHRINCS_NATIVE
            extra: dict[str, Any] = {
                "ecc_assumption_present": False,
                "conformance_rationale": (
                    "Pure post-quantum SHRINCS or OP_SHA256 hash-based path with zero secp256k1/ECC dependency; "
                    f"verified under {p.evidence_class} evidence."
                ),
            }
            if not receipts or not tests:
                paths_lacking_evidence_or_blocker.append(p.path_id)

        elif p.auth_class == AuthorizationClass.HYBRID:
            verdict = ConformanceVerdict.CONFORMANT_HYBRID_WITH_ECC_RESIDUAL
            classical_assumptions = [
                aid
                for aid in p.consensus_assumptions
                if aid in {"CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC", "CA-MISSING-BIP360-P2MR", "CA-MISSING-COVENANTS", "CA-MISSING-OP-CHECKSHRINCS"}
            ]
            residual_titles = [assumptions_by_id[aid].title for aid in classical_assumptions if aid in assumptions_by_id]
            extra = {
                "ecc_assumption_present": True,
                "residual_classical_assumptions": classical_assumptions,
                "residual_classical_summary": "; ".join(residual_titles) if residual_titles else str(p.migration_blocker),
                "crqc_keypath_control_vsize_vb": 111,
                "crqc_keypath_control_receipts": list(BIP341_111VB_CONTROL_RECEIPTS),
                "conformance_rationale": (
                    "Conformant as hybrid Core 31.1 path combining PQ SHRINCS/OP_SHA256 logic with explicit "
                    f"residual classical assumption ({p.blocker_code}); BIP-341 CRQC key-path control executed at 111 vB."
                ),
            }
            if not receipts or not tests or not p.migration_blocker or p.blocker_code == "NONE" or not classical_assumptions:
                paths_lacking_evidence_or_blocker.append(p.path_id)

        elif p.auth_class == AuthorizationClass.CLASSICAL_REQUIRED:
            verdict = ConformanceVerdict.CONFORMANT_CLASSICAL_BOUNDARY
            extra = {
                "ecc_assumption_present": True,
                "consensus_blocker_code": p.blocker_code,
                "consensus_blocker_detail": p.migration_blocker,
                "crqc_keypath_control_vsize_vb": 111,
                "conformance_rationale": (
                    f"Explicitly bounded classical-required path under unmodified Core 31.1 ({p.blocker_code}); "
                    "documented with concrete target PQ migration architecture."
                ),
            }
            if not receipts or not tests or not p.migration_blocker or p.blocker_code == "NONE":
                paths_lacking_evidence_or_blocker.append(p.path_id)

        elif p.auth_class == AuthorizationClass.UNSUPPORTED:
            verdict = ConformanceVerdict.NON_CONFORMANT_BLOCKED_UNSUPPORTED
            gate = UNSUPPORTED_GATE_SPECS.get(p.path_id)
            if gate is None or not p.migration_blocker or p.blocker_code == "NONE":
                paths_lacking_evidence_or_blocker.append(p.path_id)
                gate = {
                    "required_gate_category": "missing",
                    "quantified_blocker_metric": "",
                    "required_gate_summary": "",
                }
            extra = {
                "ecc_assumption_present": p.blocker_code in {"BIP341_KEYPATH_CRQC_RESIDUAL", "NO_COVENANT_PRESIGNING_REQUIRED"},
                "required_gate_category": gate["required_gate_category"],
                "quantified_blocker_metric": gate["quantified_blocker_metric"],
                "required_gate_summary": gate["required_gate_summary"],
                "conformance_rationale": (
                    f"Non-conformant / blocked on unmodified Core 31.1 ({p.blocker_code}); "
                    f"gated by {gate['required_gate_category']}: {gate['required_gate_summary']}"
                ),
            }
        else:
            unclassified_paths.append(p.path_id)
            continue

        counts_by_verdict[verdict.value] += 1
        verdicts.append(
            {
                "path_id": p.path_id,
                "subsystem": p.subsystem,
                "name": p.name,
                "source_file": p.source_file,
                "symbol": p.symbol,
                "auth_class": p.auth_class.value,
                "conformance_verdict": verdict.value,
                "evidence_class": p.evidence_class,
                "campaign_origin": p.campaign_origin,
                "consensus_assumptions": list(p.consensus_assumptions),
                "blocker_code": p.blocker_code,
                "migration_blocker": p.migration_blocker,
                "target_architecture": p.target_architecture,
                "evidence_receipts": list(receipts),
                "evidence_tests": list(tests),
                **extra,
            }
        )

    passed = (
        ast_verification["passed"] is True
        and len(verdicts) == 105
        and len(unclassified_paths) == 0
        and len(paths_lacking_evidence_or_blocker) == 0
        and len(missing_evidence_files) == 0
        and counts_by_verdict == EXPECTED_VERDICT_COUNTS
    )

    return {
        "passed": passed,
        "total_paths": len(verdicts),
        "ast_inventory_passed": bool(ast_verification["passed"]),
        "counts_by_verdict": counts_by_verdict,
        "expected_counts_by_verdict": dict(EXPECTED_VERDICT_COUNTS),
        "unclassified_paths": unclassified_paths,
        "paths_lacking_evidence_or_blocker": paths_lacking_evidence_or_blocker,
        "missing_evidence_files": sorted(missing_evidence_files),
        "verdicts": verdicts,
    }


# ---------------------------------------------------------------------------
# 2. Historical & Campaign-08 Receipt Replay Verification
# ---------------------------------------------------------------------------


def verify_frozen_bundles(repo_root: Path = _REPO_ROOT) -> dict[str, Any]:
    """Programmatically verify frozen replay archives bundle01, bundle02, bundle05, bundle06, bundle07."""
    root = Path(repo_root).resolve()
    results: list[dict[str, Any]] = []
    all_ok = True

    for spec in EXPECTED_FROZEN_BUNDLES:
        bid = spec["id"]
        tool_path = root / spec["tool"]
        archive_path = root / spec["archive"]
        sha_file = archive_path.with_suffix(".zip.sha256")
        errors: list[str] = []
        actual_sha = ""
        file_count = 0

        if not tool_path.is_file():
            errors.append(f"MISSING_TOOL:{spec['tool']}")
        if not archive_path.is_file():
            errors.append(f"MISSING_ARCHIVE:{spec['archive']}")

        if not errors:
            raw = archive_path.read_bytes()
            actual_sha = _sha256_bytes(raw)
            if actual_sha != spec["expected_sha256"]:
                errors.append(f"SHA256_MISMATCH:{actual_sha}")

            mod = _load_module_from_path(f"_assurance_{bid}", tool_path)
            try:
                file_count = int(mod.verify_bundle(raw))
                if file_count != spec["expected_files"]:
                    errors.append(f"FILE_COUNT_MISMATCH:{file_count}!={spec['expected_files']}")
            except Exception as exc:
                errors.append(f"VERIFY_BUNDLE_ERROR:{exc}")

            if spec["mode"] == "check_tree":
                try:
                    rebuilt = mod.build_bundle(root)
                    if rebuilt != raw:
                        errors.append("REBUILT_BUNDLE_DIFFERS_FROM_FROZEN_ZIP")
                except Exception as exc:
                    errors.append(f"BUILD_BUNDLE_ERROR:{exc}")
            if spec["mode"] == "check_tree" or sha_file.is_file():
                expected_sha_text = f"{spec['expected_sha256']}  {archive_path.name}\n"
                if not sha_file.is_file() or sha_file.read_text(encoding="utf-8") != expected_sha_text:
                    errors.append("SHA256_SIDECAR_MISMATCH")

        ok = len(errors) == 0
        all_ok = all_ok and ok
        results.append(
            {
                "bundle_id": bid,
                "archive": spec["archive"],
                "mode": spec["mode"],
                "ok": ok,
                "files_manifested": file_count,
                "sha256": actual_sha,
                "errors": errors,
            }
        )

    return {
        "passed": all_ok,
        "bundles_verified": sum(1 for r in results if r["ok"]),
        "bundles_total": len(results),
        "bundles": results,
    }


def verify_offline_replays(
    repo_root: Path = _REPO_ROOT,
    *,
    run_campaign06_replay: bool = True,
) -> dict[str, Any]:
    """Replay `tools/replay.py --check` (34/34) and `research/shrincvm06/run_campaign.py --check`."""
    root = Path(repo_root).resolve()

    # 1. tools/replay.py (34/34 offline models)
    replay_mod = _load_module_from_path("_assurance_replay01", root / "tools/replay.py")
    reports = replay_mod.build_reports()
    summary = reports["summary"]
    replay_files: dict[str, bool] = {}
    replay_ok = summary["status"] == "PASS_SCOPED_MODELS"
    for name, rep in reports.items():
        target = root / "research/shrincvm01/results" / f"{name}.json"
        raw = json.dumps(rep, indent=2, sort_keys=True, allow_nan=False) + "\n"
        same = target.is_file() and target.read_text(encoding="utf-8") == raw
        replay_files[f"research/shrincvm01/results/{name}.json"] = same
        replay_ok = replay_ok and same

    replay01_entry = {
        "ok": replay_ok,
        "cases_passed": int(summary["offline_model_cases"]["passed"]),
        "cases_total": int(summary["offline_model_cases"]["total"]),
        "matched_files": replay_files,
    }

    # 2. research/shrincvm06/run_campaign.py --check
    c06_results = (
        "research/shrincvm06/results/state_wallet_suite.json",
        "research/shrincvm06/results/bitvm_compaction_and_circuits.json",
        "research/shrincvm06/results/taptree_certificate.json",
    )
    if run_campaign06_replay:
        proc = subprocess.run(
            [sys.executable, "-B", str(root / "research/shrincvm06/run_campaign.py"), "--check"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=240,
        )
        c06_ok = proc.returncode == 0
        matched_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("MATCH ")]
        c06_entry = {
            "executed": True,
            "ok": c06_ok and len(matched_lines) == 3,
            "matched_count": len(matched_lines),
            "expected_files": list(c06_results),
            "returncode": int(proc.returncode),
        }
    else:
        present = all((root / rel).is_file() for rel in c06_results)
        c06_entry = {
            "executed": False,
            "ok": present,
            "matched_count": 0,
            "expected_files": list(c06_results),
            "returncode": None,
        }

    return {
        "passed": bool(replay01_entry["ok"] and c06_entry["ok"]),
        "replay_py": replay01_entry,
        "campaign06_run_campaign": c06_entry,
    }


def _extract_core31_pin_and_tx_count(data: dict[str, Any], schema_kind: str) -> tuple[dict[str, Any], int, bool]:
    """Return `(core_pin, executed_tx_check_count, bip341_111vb_verified)` for a Core 31.1 receipt."""
    if schema_kind == "top_level_txs":
        core_pin = data.get("core_pin") or {}
        txs = data.get("transactions") or []
        summary = data.get("summary") or {}
        count = len(txs)
        if "total_tx_checks" in summary and int(summary["total_tx_checks"]) != count:
            raise ValueError(f"summary.total_tx_checks={summary['total_tx_checks']} != len(transactions)={count}")
        has_111 = any(
            int(t.get("vsize", -1)) == 111 and bool(t.get("block_accepted"))
            for t in txs
            if isinstance(t, dict)
        )
        return core_pin, count, has_111

    if schema_kind == "nested_regtest_core31":
        reg = data.get("regtest_core31") or {}
        core_pin = reg.get("core_pin") or {}
        txs = reg.get("transactions") or []
        summary = reg.get("summary") or {}
        count = len(txs)
        if "total_tx_checks" in summary and int(summary["total_tx_checks"]) != count:
            raise ValueError(f"regtest_core31.summary.total_tx_checks={summary['total_tx_checks']} != {count}")
        return core_pin, count, False

    if schema_kind == "unified_journey":
        core_pin = data.get("core_pin") or {}
        ja_txs = (data.get("journey_a_cooperative_proof_verified") or {}).get("transactions") or []
        jb = data.get("journey_b_adversarial_dispute_and_slashing") or {}
        jb_txs = jb.get("transactions") or []
        count = len(ja_txs) + len(jb_txs)
        overall = data.get("overall_summary") or {}
        if int(overall.get("total_tx_checks", -1)) != count:
            raise ValueError(f"overall_summary.total_tx_checks={overall.get('total_tx_checks')} != {count}")
        b7 = (jb.get("scenarios") or {}).get("b7_bip341_ecc_keypath_residual_control") or {}
        has_111 = bool(b7.get("keypath_bypass_mined")) and int(b7.get("keypath_bypass_vsize", -1)) == 111
        return core_pin, count, has_111

    if schema_kind == "economics_dim8":
        dim8 = (data.get("dimensions") or {}).get("8_core31_regtest_end_to_end_settlement") or {}
        core_pin = dim8.get("core_pin") or {}
        inv = dim8.get("consensus_and_mathematical_invariants") or {}
        scenarios = inv.get("scenarios") or []
        neg_ctrls = inv.get("negative_controls_rejected") or []
        pos_trials = sum(int(s.get("trials", 0)) for s in scenarios if s.get("all_block_accepted") and s.get("all_mempool_allowed"))
        neg_rejected = sum(1 for n in neg_ctrls if n.get("mempool_allowed") is False)
        count = pos_trials + neg_rejected
        has_111 = any(
            s.get("scenario_id") == "classical_p2tr_keypath_spend"
            and int(s.get("vsize_vb", -1)) == 111
            and bool(s.get("all_block_accepted"))
            for s in scenarios
        )
        return core_pin, count, has_111

    raise ValueError(f"Unknown receipt schema_kind: {schema_kind!r}")


def verify_core31_receipts_and_tx_totals(repo_root: Path = _REPO_ROOT) -> dict[str, Any]:
    """Verify every Core 31.1 regtest receipt (version, pin, offline isolation) and exact tx counts."""
    root = Path(repo_root).resolve()
    receipt_rows: list[dict[str, Any]] = []
    totals_by_campaign: dict[str, int] = {}
    all_ok = True
    bip341_controls_verified = 0
    bundle07_zip_path = root / "research/shrincvm07/bundle/shrincvm07-replay.zip"

    for spec in EXPECTED_CORE31_RECEIPTS:
        rel = spec["path"]
        fp = root / rel
        errors: list[str] = []
        tx_count = 0
        sha = ""
        has_111 = False
        version_int = None

        if not fp.is_file():
            errors.append(f"MISSING_RECEIPT:{rel}")
        else:
            raw_bytes = fp.read_bytes()
            sha = _sha256_bytes(raw_bytes)
            if spec["campaign"] == "SHRINCVM-07" and bundle07_zip_path.is_file():
                with zipfile.ZipFile(bundle07_zip_path, "r") as zf:
                    if rel in zf.namelist():
                        sha = _sha256_bytes(zf.read(rel))
            data = json.loads(raw_bytes.decode("utf-8"))
            try:
                core_pin, tx_count, has_111 = _extract_core31_pin_and_tx_count(data, spec["schema_kind"])
            except Exception as exc:
                errors.append(f"PARSE_ERROR:{exc}")
                core_pin = {}

            version_int = core_pin.get("version_int")
            if version_int != CORE_31_1_PINS["version_int"]:
                errors.append(f"VERSION_INT_MISMATCH:{version_int}")
            if core_pin.get("bitcoind_sha256") not in ALLOWED_CORE31_BINARY_SHAS:
                errors.append(f"UNPINNED_BITCOIND_SHA256:{core_pin.get('bitcoind_sha256')}")
            if core_pin.get("networkactive_before") is not False or core_pin.get("networkactive_after") is not False:
                errors.append("NETWORKACTIVE_NOT_FALSE")
            if core_pin.get("connections_before") != 0 or core_pin.get("connections_after") != 0:
                errors.append("CONNECTIONS_NONZERO")
            if tx_count != spec["expected_tx_checks"]:
                errors.append(f"TX_COUNT_MISMATCH:{tx_count}!={spec['expected_tx_checks']}")
            if spec["has_bip341_111vb_control"] and not has_111:
                errors.append("MISSING_111VB_BIP341_CONTROL")
            if has_111:
                bip341_controls_verified += 1

        ok = len(errors) == 0
        all_ok = all_ok and ok
        campaign = spec["campaign"]
        totals_by_campaign[campaign] = totals_by_campaign.get(campaign, 0) + tx_count
        receipt_rows.append(
            {
                "campaign": campaign,
                "label": spec["label"],
                "path": rel,
                "ok": ok,
                "version_int": version_int,
                "offline_isolated": ok,
                "tx_checks": tx_count,
                "expected_tx_checks": spec["expected_tx_checks"],
                "bip341_111vb_control_verified": has_111,
                "receipt_sha256": sha,
                "errors": errors,
            }
        )

    grand_total = sum(totals_by_campaign.values())
    expected_campaign_totals = {
        "SHRINCVM-05": 23,
        "SHRINCVM-06": 12,
        "SHRINCVM-07": 88,
        "SHRINCVM-08_WT3": 38,
        "SHRINCVM-08_WT4": 17,
    }
    if totals_by_campaign != expected_campaign_totals or grand_total != 178:
        all_ok = False

    return {
        "passed": all_ok,
        "receipts_verified": sum(1 for r in receipt_rows if r["ok"]),
        "receipts_total": len(receipt_rows),
        "totals_by_campaign": totals_by_campaign,
        "expected_totals_by_campaign": expected_campaign_totals,
        "shrincvm08_combined_tx_checks": totals_by_campaign.get("SHRINCVM-08_WT3", 0) + totals_by_campaign.get("SHRINCVM-08_WT4", 0),
        "grand_total_core31_tx_checks": grand_total,
        "bip341_111vb_controls_verified": bip341_controls_verified,
        "receipts": receipt_rows,
    }


def verify_campaign08_receipts(repo_root: Path = _REPO_ROOT) -> dict[str, Any]:
    """Deeply verify all 4 SHRINCVM-08 receipts (WT1 inventory, WT2 lifecycle, WT3 journey, WT4 economics)."""
    root = Path(repo_root).resolve()
    checks: dict[str, dict[str, Any]] = {}
    all_ok = True

    # 1. authorization_inventory.json
    inv_path = root / "research/shrincvm08/results/authorization_inventory.json"
    inv_errors: list[str] = []
    inv_sha = ""
    if not inv_path.is_file():
        inv_errors.append("MISSING_FILE")
    else:
        raw = inv_path.read_bytes()
        inv_sha = _sha256_bytes(raw)
        data = json.loads(raw.decode("utf-8"))
        ast_ver = verify_inventory_against_codebase(root)
        if not ast_ver["passed"]:
            inv_errors.append("AST_VERIFICATION_FAILED")
        if data.get("summary", {}).get("total_paths") != 105:
            inv_errors.append("TOTAL_PATHS_NEQ_105")
        if data.get("summary", {}).get("counts_by_class") != {
            "SHRINCS-native": 43,
            "hybrid": 30,
            "classical-required": 23,
            "unsupported": 9,
        }:
            inv_errors.append("CLASS_COUNTS_MISMATCH")
        body_no_sha = {k: v for k, v in data.items() if k != "content_sha256"}
        recomputed = _sha256_bytes(_canonical_json_bytes(body_no_sha))
        if data.get("content_sha256") != recomputed:
            inv_errors.append("CONTENT_SHA256_MISMATCH")
    checks["authorization_inventory"] = {
        "path": "research/shrincvm08/results/authorization_inventory.json",
        "ok": len(inv_errors) == 0,
        "sha256": inv_sha,
        "errors": inv_errors,
    }
    all_ok = all_ok and checks["authorization_inventory"]["ok"]

    # 2. unified_lifecycle.json
    lc_path = root / "research/shrincvm08/results/unified_lifecycle.json"
    lc_errors: list[str] = []
    lc_sha = ""
    if not lc_path.is_file():
        lc_errors.append("MISSING_FILE")
    else:
        raw = lc_path.read_bytes()
        lc_sha = _sha256_bytes(raw)
        data = json.loads(raw.decode("utf-8"))
        if data.get("status") != "PASS" or data.get("evidence_class") != "executed":
            lc_errors.append("BAD_STATUS_OR_CLASS")
        if data.get("upstream_shrincs_verified") is not True:
            lc_errors.append("UPSTREAM_NOT_VERIFIED")
        dom = data.get("domain_separation") or {}
        if not dom.get("all_five_protocols_under_600_bytes") or not dom.get("sign_domain_mismatch_rejected"):
            lc_errors.append("DOMAIN_SEPARATION_CHECK_FAILED")
        conc = data.get("concurrency_and_fencing") or {}
        if conc.get("duplicate_leaf_allocations") != 0 or not conc.get("exclusive_file_lock_rejected"):
            lc_errors.append("CONCURRENCY_CHECK_FAILED")
        crash = data.get("crash_recovery_and_rollback") or {}
        if crash.get("escalated_slot") != 2 or crash.get("escalated_signature_bytes") != 596 or not crash.get("disk_wal_truncation_rollback_rejected"):
            lc_errors.append("CRASH_RECOVERY_CHECK_FAILED")
        eq = data.get("equivocation_slashing") or {}
        if not eq.get("eval_tapscript_positive_slash_ok") or eq.get("eval_tapscript_forged_preimage_ok") is not False:
            lc_errors.append("EQUIVOCATION_TAPSCRIPT_CHECK_FAILED")
        inv_sec = data.get("state_transition_invariants") or {}
        if inv_sec.get("invariants_enforced") != list(INVARIANT_IDS) or not inv_sec.get("batch_audit_ok"):
            lc_errors.append("STATE_INVARIANTS_CHECK_FAILED")
    checks["unified_lifecycle"] = {
        "path": "research/shrincvm08/results/unified_lifecycle.json",
        "ok": len(lc_errors) == 0,
        "sha256": lc_sha,
        "errors": lc_errors,
    }
    all_ok = all_ok and checks["unified_lifecycle"]["ok"]

    # 3. unified_journey_regtest.json
    jr_path = root / "research/shrincvm08/results/unified_journey_regtest.json"
    jr_ver = verify_journey_receipt(jr_path)
    jr_errors = list(jr_ver.get("errors") or []) if jr_ver.get("ok") is False else []
    if not jr_ver.get("ok") and not jr_errors:
        jr_errors.append(str(jr_ver.get("reason") or "VERIFY_JOURNEY_FAILED"))
    checks["unified_journey_regtest"] = {
        "path": "research/shrincvm08/results/unified_journey_regtest.json",
        "ok": bool(jr_ver.get("ok")),
        "sha256": str(jr_ver.get("receipt_sha256") or ""),
        "errors": jr_errors,
    }
    all_ok = all_ok and checks["unified_journey_regtest"]["ok"]

    # 4. proof_economics.json
    ec_path = root / "research/shrincvm08/results/proof_economics.json"
    ec_errors: list[str] = []
    ec_sha = ""
    if not ec_path.is_file():
        ec_errors.append("MISSING_FILE")
    else:
        raw = ec_path.read_bytes()
        ec_sha = _sha256_bytes(raw)
        data = json.loads(raw.decode("utf-8"))
        if data.get("status") != "PASS_ALL_8_DIMENSIONS_EXECUTED_ON_PINNED_CORE31_AND_SHRINCS":
            ec_errors.append("BAD_STATUS")
        if data.get("evidence_separation_policy", {}).get("linear_shadow_price_extrapolation") is not False:
            ec_errors.append("SHADOW_PRICE_POLICY_VIOLATION")
        payload = _extract_deterministic_consensus_payload(data)
        expected_digest = _sha256_bytes(_canonical_json_bytes(payload))
        if data.get("deterministic_consensus_digest_sha256") != expected_digest:
            ec_errors.append("CONSENSUS_DIGEST_MISMATCH")
        if len(data.get("dimensions") or {}) != 8:
            ec_errors.append("MISSING_BENCHMARK_DIMENSIONS")
    checks["proof_economics"] = {
        "path": "research/shrincvm08/results/proof_economics.json",
        "ok": len(ec_errors) == 0,
        "sha256": ec_sha,
        "errors": ec_errors,
    }
    all_ok = all_ok and checks["proof_economics"]["ok"]

    return {
        "passed": all_ok,
        "receipts_verified": sum(1 for v in checks.values() if v["ok"]),
        "receipts_total": len(checks),
        "receipts": checks,
    }


# ---------------------------------------------------------------------------
# 3. Overclaim, Spec-Guarantee Boundary & Scrub Auditor
# ---------------------------------------------------------------------------


def _sentences(text: str) -> list[str]:
    """Split prose into clause/sentence windows for negation-aware overclaim auditing."""
    parts = re.split(r"(?<=[.!?;])\s+|\n+", text)
    return [p.strip() for p in parts if p.strip()]


def audit_text_for_overclaims(text: str, *, source_label: str) -> list[dict[str, Any]]:
    """Inspect a prose string or document for production overclaims, hidden BIP-341 residuals, or closed-trap endorsements."""
    findings: list[dict[str, Any]] = []

    for sentence in _sentences(text):
        is_negated = bool(_NEGATION_OR_OPEN_RE.search(sentence))

        for code, pat in _PROD_OVERCLAIM_PATTERNS:
            m = pat.search(sentence)
            if m and not is_negated:
                findings.append(
                    {
                        "source": source_label,
                        "code": code,
                        "matched": m.group(0),
                        "context": sentence[:180],
                    }
                )

        for code, pat in _HIDDEN_BIP341_PATTERNS:
            m = pat.search(sentence)
            if m and not is_negated:
                findings.append(
                    {
                        "source": source_label,
                        "code": code,
                        "matched": m.group(0),
                        "context": sentence[:180],
                    }
                )

        for code, pat in _CLOSED_TRAP_PATTERNS:
            m = pat.search(sentence)
            if m and not is_negated:
                # Flag if endorsed/recommended OR asserted without explicit rejection/negative-control framing.
                if _ENDORSEMENT_RE.search(sentence) or not re.search(
                    r"\b(trap|reject|unsafe|forbid|closed|negative\s+control|control|drop|vulnerable|broken|below)\b",
                    sentence,
                    re.IGNORECASE,
                ):
                    findings.append(
                        {
                            "source": source_label,
                            "code": code,
                            "matched": m.group(0),
                            "context": sentence[:180],
                        }
                    )

    return findings


def audit_text_for_scrub_hygiene(text: str, *, source_label: str, is_python_source: bool = False) -> list[dict[str, Any]]:
    """Verify zero local host paths, credentials/tokens, external handles, or opt-out reviewer handles."""
    violations: list[dict[str, Any]] = []
    for code, pat in SCRUB_PATTERNS:
        m = pat.search(text)
        if m:
            violations.append({"source": source_label, "code": code, "matched": m.group(0)[:64]})

    # External at-handle detector (allow valid Python decorators and pinned repo@commit SHAs like shrincs-bip@9a04e765)
    handle_re = re.compile(r"(?<![A-Za-z0-9_./-])@[A-Za-z][A-Za-z0-9_-]{2,}")
    allowed_py_decorators = {"@dataclass", "@property", "@classmethod", "@staticmethod", "@abstractmethod"}
    for m in handle_re.finditer(text):
        tok = m.group(0)
        if is_python_source and tok in allowed_py_decorators:
            continue
        violations.append({"source": source_label, "code": "EXTERNAL_AT_HANDLE", "matched": tok})
    return violations


def audit_claim_entry(
    claim: Mapping[str, Any],
    *,
    base_dir: Path,
    repo_root: Path,
    source_label: str,
) -> list[dict[str, Any]]:
    """Audit a single claim dict against AGENTS.md evidence class, file existence, and overclaim rules."""
    findings: list[dict[str, Any]] = []
    cid = str(claim.get("id") or "<unnamed>")
    label = f"{source_label}::{cid}"

    ev_class = claim.get("class") if "class" in claim else claim.get("classification")
    if not isinstance(ev_class, str) or ev_class not in VALID_EVIDENCE_CLASSES:
        findings.append(
            {
                "source": label,
                "code": "INVALID_EVIDENCE_CLASS",
                "matched": repr(ev_class),
                "context": f"Allowed AGENTS.md evidence classes: {sorted(VALID_EVIDENCE_CLASSES)}",
            }
        )

    raw_ev = claim.get("evidence")
    ev_paths: list[str] = []
    if isinstance(raw_ev, str):
        ev_paths = [raw_ev]
    elif isinstance(raw_ev, list):
        ev_paths = [str(x) for x in raw_ev]

    if not ev_paths:
        findings.append(
            {
                "source": label,
                "code": "MISSING_EVIDENCE_FIELD",
                "matched": repr(raw_ev),
                "context": "Every claim must cite at least one verifiable repository evidence path.",
            }
        )
    else:
        for ev_rel in ev_paths:
            if not ev_rel or ev_rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", ev_rel):
                findings.append(
                    {
                        "source": label,
                        "code": "ABSOLUTE_EVIDENCE_PATH",
                        "matched": ev_rel,
                        "context": "Evidence references must be repo-relative POSIX paths.",
                    }
                )
                continue
            cand_root = (repo_root / ev_rel).resolve()
            cand_base = (base_dir / ev_rel).resolve()
            inside_root = False
            found = False
            for cand in (cand_root, cand_base):
                try:
                    cand.relative_to(repo_root.resolve())
                except ValueError:
                    continue
                inside_root = True
                if cand.exists():
                    found = True
                    break
            if not inside_root or not found:
                findings.append(
                    {
                        "source": label,
                        "code": "MISSING_EVIDENCE_FILE",
                        "matched": ev_rel,
                        "context": "Cited evidence file does not exist inside repository.",
                    }
                )

    prose_chunks = [
        str(claim.get("statement") or ""),
        str(claim.get("boundary") or ""),
        str(claim.get("scope") or ""),
    ]
    for chunk in prose_chunks:
        findings.extend(audit_text_for_overclaims(chunk, source_label=label))

    return findings


def _collect_json_prose(obj: Any, path: str = "") -> list[tuple[str, str]]:
    """Extract human-readable prose strings from JSON receipts for overclaim auditing."""
    prose_keys = {
        "boundary",
        "boundary_note",
        "description",
        "implementation_calibration_note",
        "note",
        "notes",
        "scope",
        "statement",
        "status",
        "summary_note",
    }
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            if isinstance(v, str) and k in prose_keys:
                out.append((sub, v))
            elif isinstance(v, (dict, list)):
                out.extend(_collect_json_prose(v, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                out.extend(_collect_json_prose(item, f"{path}[{idx}]"))
    return out


def audit_claims_and_boundaries(
    repo_root: Path = _REPO_ROOT,
    *,
    extra_claims: Sequence[Mapping[str, Any]] | None = None,
    extra_texts: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Audit all historical `claims.json` files and SHRINCVM-08 deliverables for overclaims and scrub hygiene."""
    root = Path(repo_root).resolve()
    findings: list[dict[str, Any]] = []
    scrub_violations: list[dict[str, Any]] = []
    claims_audited = 0
    claims_by_class: dict[str, int] = {c: 0 for c in sorted(VALID_EVIDENCE_CLASSES)}
    files_audited: list[str] = []

    for rel in CLAIMS_FILES:
        fp = root / rel
        if not fp.is_file():
            findings.append({"source": rel, "code": "MISSING_CLAIMS_FILE", "matched": rel, "context": "Missing claims.json"})
            continue
        files_audited.append(rel)
        raw_text = fp.read_text(encoding="utf-8")
        scrub_violations.extend(audit_text_for_scrub_hygiene(raw_text, source_label=rel))
        data = json.loads(raw_text)
        for claim in data.get("claims") or []:
            claims_audited += 1
            ev_class = claim.get("class") if "class" in claim else claim.get("classification")
            if isinstance(ev_class, str) and ev_class in claims_by_class:
                claims_by_class[ev_class] += 1
            findings.extend(
                audit_claim_entry(claim, base_dir=fp.parent, repo_root=root, source_label=rel)
            )

    if extra_claims:
        for idx, claim in enumerate(extra_claims):
            claims_audited += 1
            findings.extend(
                audit_claim_entry(claim, base_dir=root, repo_root=root, source_label=f"injected_claim_{idx}")
            )

    # Audit SHRINCVM-08 reports & receipts
    bip341_disclosed: dict[str, bool] = {}
    for rel in SHRINCVM08_AUDITED_ARTIFACTS:
        fp = root / rel
        if not fp.is_file():
            findings.append({"source": rel, "code": "MISSING_SHRINCVM08_ARTIFACT", "matched": rel, "context": "Expected deliverable missing"})
            continue
        files_audited.append(rel)
        raw_text = fp.read_text(encoding="utf-8")
        scrub_violations.extend(audit_text_for_scrub_hygiene(raw_text, source_label=rel))
        if rel.endswith(".md"):
            findings.extend(audit_text_for_overclaims(raw_text, source_label=rel))
        elif rel.endswith(".json"):
            parsed = json.loads(raw_text)
            for field_path, prose in _collect_json_prose(parsed):
                findings.extend(audit_text_for_overclaims(prose, source_label=f"{rel}::{field_path}"))
        if rel in {
            "research/shrincvm08/AUTHORIZATION_INVENTORY.md",
            "research/shrincvm08/BENCHMARK_FRONTIER.md",
            "research/shrincvm08/results/unified_journey_regtest.json",
        }:
            has_bip341 = ("BIP-341" in raw_text or "BIP341" in raw_text) and ("111 vB" in raw_text or "111" in raw_text) and ("P2MR" in raw_text or "BIP-360" in raw_text)
            bip341_disclosed[rel] = has_bip341
            if not has_bip341:
                findings.append(
                    {
                        "source": rel,
                        "code": "MISSING_BIP341_RESIDUAL_DISCLOSURE",
                        "matched": rel,
                        "context": "On-chain SHRINCVM-08 artifact must explicitly disclose BIP-341 111 vB CRQC residual & BIP-360 P2MR boundary.",
                    }
                )

    if extra_texts:
        for label, body in extra_texts.items():
            findings.extend(audit_text_for_overclaims(body, source_label=label))
            scrub_violations.extend(audit_text_for_scrub_hygiene(body, source_label=label))

    return {
        "passed": len(findings) == 0 and len(scrub_violations) == 0,
        "claims_files_audited": list(CLAIMS_FILES),
        "total_claims_audited": claims_audited,
        "claims_by_evidence_class": claims_by_class,
        "artifacts_audited_count": len(files_audited),
        "bip341_residual_explicitly_disclosed": bip341_disclosed,
        "closed_traps_checked": [code for code, _ in _CLOSED_TRAP_PATTERNS],
        "overclaim_and_boundary_findings": findings,
        "scrub_violations": scrub_violations,
    }


# ---------------------------------------------------------------------------
# 4. CI Provisioning & Zero-Test-Suppression Audit
# ---------------------------------------------------------------------------


def audit_ci_workflows_and_core31_provisioner(repo_root: Path = _REPO_ROOT) -> dict[str, Any]:
    """Verify `tools/fetch_core31.py` pins, local Core 31.1 check, and zero-suppression CI workflows."""
    root = Path(repo_root).resolve()
    errors: list[str] = []

    fetch_path = root / "tools/fetch_core31.py"
    local_verified = False
    pinned_artifacts_summary: dict[str, Any] = {}

    if not fetch_path.is_file():
        errors.append("MISSING_FETCH_CORE31_PY")
    else:
        fetch_mod = _load_module_from_path("_assurance_fetch_core31", fetch_path)
        artifacts = fetch_mod.CORE_31_1_ARTIFACTS
        linux_spec = artifacts.get("linux") or {}
        win_spec = artifacts.get("windows") or {}

        if linux_spec.get("archive_sha256") != "b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e":
            errors.append("LINUX_ARCHIVE_SHA256_MISMATCH")
        if linux_spec.get("binary_sha256") != CORE_31_1_PINS["linux_x86_64_bitcoind_sha256"]:
            errors.append("LINUX_BINARY_SHA256_MISMATCH")
        if linux_spec.get("posix_bridge_relpath") != "bitcoin-31.1/bin/bitcoind.exe" or linux_spec.get("posix_bridge_target") != "bitcoind":
            errors.append("LINUX_POSIX_BRIDGE_SPEC_INVALID")
        if win_spec.get("archive_sha256") != "c99ef173471c58e6766d9eebd12e6c35349082eeed3939bc99eed58ef57db587":
            errors.append("WINDOWS_ARCHIVE_SHA256_MISMATCH")
        if win_spec.get("binary_sha256") != CORE_31_1_PINS["windows_x86_64_bitcoind_sha256"]:
            errors.append("WINDOWS_BINARY_SHA256_MISMATCH")

        pinned_artifacts_summary = {
            "version": fetch_mod.CORE_31_1_VERSION,
            "version_int": fetch_mod.CORE_31_1_VERSION_INT,
            "linux_archive_sha256": linux_spec.get("archive_sha256"),
            "linux_binary_sha256": linux_spec.get("binary_sha256"),
            "linux_posix_compat_bridge": f"{linux_spec.get('posix_bridge_relpath')} -> {linux_spec.get('posix_bridge_target')}",
            "windows_archive_sha256": win_spec.get("archive_sha256"),
            "windows_binary_sha256": win_spec.get("binary_sha256"),
        }

        try:
            plat = fetch_mod.detect_platform("auto")
            ver = fetch_mod.verify_provisioned_core31(root / ".deps/core31", plat)
            local_verified = bool(
                ver.get("verified")
                and ver.get("version_int") == CORE_31_1_PINS["version_int"]
                and ver.get("binary_sha256") in ALLOWED_CORE31_BINARY_SHAS
            )
            if not local_verified:
                errors.append("LOCAL_CORE31_CHECK_RETURNED_FALSE")
        except Exception as exc:
            errors.append(f"LOCAL_CORE31_CHECK_FAILED:{exc}")

    # Inspect CI workflows
    workflow_results: dict[str, dict[str, Any]] = {}
    wf_specs = (
        (
            ".github/workflows/curriculum.yml",
            (
                "python -B tools/fetch_reference.py",
                "python -B tools/fetch_core31.py",
                "python -B tools/fetch_core31.py --check",
                "python -B -m unittest discover -s tests -v",
                "native03:",
            ),
        ),
        (
            ".github/workflows/shrincvm08.yml",
            (
                "python -B tools/fetch_reference.py",
                "python -B tools/fetch_core31.py",
                "python -B tools/fetch_core31.py --check",
                "tests/test_shrincvm08_inventory.py",
                "tests/test_shrincvm08_lifecycle.py",
                "tests/test_shrincvm08_composition.py",
                "tests/test_shrincvm08_economics.py",
                "tests/test_shrincvm08_assurance.py",
                "python -B -m unified.demo --verify-receipt",
                "python -B tools/bundle05.py --check",
                "python -B tools/bundle06.py --check",
                "python -B tools/bundle07.py --check",
                "python -B tools/replay.py --check",
                "tools/bundle08.py",
            ),
        ),
    )

    for rel, required_snippets in wf_specs:
        fp = root / rel
        wf_errors: list[str] = []
        suppressions: list[dict[str, str]] = []
        if not fp.is_file():
            wf_errors.append(f"MISSING_WORKFLOW:{rel}")
        else:
            txt = fp.read_text(encoding="utf-8")
            for snip in required_snippets:
                if snip not in txt:
                    wf_errors.append(f"MISSING_REQUIRED_STEP:{snip}")
            for code, pat in CI_SUPPRESSION_PATTERNS:
                m = pat.search(txt)
                if m:
                    suppressions.append({"code": code, "matched": m.group(0)})
                    wf_errors.append(f"TEST_SUPPRESSION_FOUND:{code}")
            if rel.endswith("curriculum.yml"):
                tm = re.search(r"replay:\s*\n\s*runs-on:[^\n]+\n\s*timeout-minutes:\s*(\d+)", txt)
                if not tm or int(tm.group(1)) < 20:
                    wf_errors.append("CURRICULUM_REPLAY_TIMEOUT_TOO_LOW")
            scrub_hits = audit_text_for_scrub_hygiene(txt, source_label=rel)
            if scrub_hits:
                wf_errors.append("WORKFLOW_SCRUB_VIOLATION")

        ok = len(wf_errors) == 0
        if not ok:
            errors.extend(f"{rel}:{e}" for e in wf_errors)
        workflow_results[rel] = {
            "ok": ok,
            "provisions_core31": ok,
            "suppression_patterns_found": suppressions,
            "errors": wf_errors,
        }

    return {
        "passed": len(errors) == 0 and local_verified,
        "local_provisioned_binary_verified": local_verified,
        "pinned_core31_artifacts": pinned_artifacts_summary,
        "workflows": workflow_results,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# 5. Master Assurance Audit Runner & CLI
# ---------------------------------------------------------------------------


def run_assurance_audit(
    repo_root: Path = _REPO_ROOT,
    *,
    run_campaign06_replay: bool = True,
) -> dict[str, Any]:
    """Execute complete independent SHRINCVM-08 assurance audit and return deterministic JSON payload."""
    root = Path(repo_root).resolve()
    conformance = evaluate_105_path_conformance(root)
    bundles = verify_frozen_bundles(root)
    offline = verify_offline_replays(root, run_campaign06_replay=run_campaign06_replay)
    core31_receipts = verify_core31_receipts_and_tx_totals(root)
    campaign08_receipts = verify_campaign08_receipts(root)
    claims_audit = audit_claims_and_boundaries(root)
    ci_provisioning = audit_ci_workflows_and_core31_provisioner(root)

    all_passed = all(
        (
            conformance["passed"],
            bundles["passed"],
            offline["passed"],
            core31_receipts["passed"],
            campaign08_receipts["passed"],
            claims_audit["passed"],
            ci_provisioning["passed"],
        )
    )

    body: dict[str, Any] = {
        "schema_version": ASSURANCE_SCHEMA_VERSION,
        "campaign": "SHRINCVM-08",
        "module": "wt5_independent_assurance",
        "evidence_class": "executed",
        "status": "PASS_INDEPENDENT_ASSURANCE_AUDIT" if all_passed else "FAIL_INDEPENDENT_ASSURANCE_AUDIT",
        "summary": {
            "all_gates_passed": all_passed,
            "total_paths_evaluated": conformance["total_paths"],
            "unclassified_paths_count": len(conformance["unclassified_paths"]),
            "paths_lacking_evidence_or_blocker_count": len(conformance["paths_lacking_evidence_or_blocker"]),
            "conformance_verdict_counts": conformance["counts_by_verdict"],
            "frozen_bundles_verified": bundles["bundles_verified"],
            "frozen_bundles_total": bundles["bundles_total"],
            "offline_replay_cases_passed": offline["replay_py"]["cases_passed"],
            "offline_replay_cases_total": offline["replay_py"]["cases_total"],
            "campaign06_offline_replay_verified": bool(offline["campaign06_run_campaign"]["ok"] and offline["campaign06_run_campaign"]["executed"]),
            "core31_regtest_receipts_verified": core31_receipts["receipts_verified"],
            "core31_regtest_tx_checks_by_campaign": core31_receipts["totals_by_campaign"],
            "core31_regtest_tx_checks_grand_total": core31_receipts["grand_total_core31_tx_checks"],
            "bip341_111vb_controls_verified": core31_receipts["bip341_111vb_controls_verified"],
            "campaign08_receipts_verified": campaign08_receipts["receipts_verified"],
            "claims_audited_total": claims_audit["total_claims_audited"],
            "overclaim_findings_count": len(claims_audit["overclaim_and_boundary_findings"]),
            "scrub_violations_count": len(claims_audit["scrub_violations"]),
            "ci_zero_test_suppression_verified": ci_provisioning["passed"],
            "local_core31_provisioner_verified": ci_provisioning["local_provisioned_binary_verified"],
            "production_custody_qualified": False,
        },
        "conformance_105_paths": conformance,
        "frozen_bundles": bundles,
        "offline_replays": offline,
        "core31_regtest_receipts": core31_receipts,
        "campaign08_receipts": campaign08_receipts,
        "claims_and_boundary_audit": claims_audit,
        "ci_provisioning_and_workflows": ci_provisioning,
        "boundary_note": (
            "Independent assurance confirms all 105 SHRINCVM authorization paths have explicit evidence-backed "
            "conformance verdicts, all 5 frozen historical bundles (01/02/05/06/07) and 178 live Core 31.1.0 "
            "regtest tx checks verify cleanly, CI provisions pinned Core 31.1 reproducibly with zero test "
            "suppression, and zero overclaims or closed-trap endorsements exist. Production mainnet custody "
            "remains explicitly NOT qualified (open gates UNSUP-01..UNSUP-09: BIP-360 P2MR, covenants, "
            "OP_CHECKSHRINCS, hardware monotonic NV, BitVM3 amplification, and formal QROM multi-user proofs)."
        ),
    }
    content_sha = _sha256_bytes(_canonical_json_bytes(body))
    return {**body, "content_sha256": content_sha}


def write_assurance_receipt(
    repo_root: Path = _REPO_ROOT,
    output_path: Path | None = None,
    *,
    run_campaign06_replay: bool = True,
) -> dict[str, Any]:
    """Run full assurance audit and write deterministic canonical JSON receipt."""
    root = Path(repo_root).resolve()
    out = Path(output_path) if output_path is not None else (root / DEFAULT_AUDIT_RECEIPT_REL)
    report = run_assurance_audit(root, run_campaign06_replay=run_campaign06_replay)
    raw = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(raw, encoding="utf-8", newline="\n")
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SHRINCVM-08 Independent Assurance Audit CLI")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Run full audit and write deterministic receipt JSON")
    mode.add_argument("--check", action="store_true", help="Run full audit and compare byte-for-byte against committed receipt")
    parser.add_argument("--json", action="store_true", help="Print full JSON payload")
    parser.add_argument("--receipt-path", type=Path, default=None, help="Override receipt output/check path")
    args = parser.parse_args(list(argv) if argv is not None else None)

    receipt_path = args.receipt_path or (_REPO_ROOT / DEFAULT_AUDIT_RECEIPT_REL)

    if args.write:
        report = write_assurance_receipt(_REPO_ROOT, receipt_path, run_campaign06_replay=True)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(
                json.dumps(
                    {
                        "status": report["status"],
                        "content_sha256": report["content_sha256"],
                        "summary": report["summary"],
                    },
                    sort_keys=True,
                )
            )
        return 0 if report["status"] == "PASS_INDEPENDENT_ASSURANCE_AUDIT" else 1

    report = run_assurance_audit(_REPO_ROOT, run_campaign06_replay=True)
    rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"

    if args.check:
        if not receipt_path.is_file():
            print(f"MISSING {receipt_path.name}", file=sys.stderr)
            return 1
        committed = receipt_path.read_text(encoding="utf-8")
        if committed != rendered:
            print("MISMATCH research/shrincvm08/results/assurance_audit.json", file=sys.stderr)
            return 1
        if report["status"] != "PASS_INDEPENDENT_ASSURANCE_AUDIT":
            print(f"AUDIT_FAILED {report['status']}", file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "match": True,
                    "status": report["status"],
                    "content_sha256": report["content_sha256"],
                    "verdict_counts": report["summary"]["conformance_verdict_counts"],
                    "core31_tx_checks_grand_total": report["summary"]["core31_regtest_tx_checks_grand_total"],
                },
                sort_keys=True,
            )
        )
        return 0

    if args.json:
        print(rendered, end="")
    else:
        print(json.dumps({"status": report["status"], "summary": report["summary"]}, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS_INDEPENDENT_ASSURANCE_AUDIT" else 1


__all__ = [
    "ASSURANCE_SCHEMA_VERSION",
    "ALLOWED_CORE31_BINARY_SHAS",
    "BIP341_111VB_CONTROL_RECEIPTS",
    "CI_SUPPRESSION_PATTERNS",
    "CLAIMS_FILES",
    "ConformanceVerdict",
    "DEFAULT_AUDIT_RECEIPT_REL",
    "DEFAULT_AUDIT_REPORT_REL",
    "EXPECTED_CORE31_RECEIPTS",
    "EXPECTED_FROZEN_BUNDLES",
    "EXPECTED_VERDICT_COUNTS",
    "SHRINCVM08_AUDITED_ARTIFACTS",
    "UNSUPPORTED_GATE_SPECS",
    "VALID_EVIDENCE_CLASSES",
    "audit_ci_workflows_and_core31_provisioner",
    "audit_claim_entry",
    "audit_claims_and_boundaries",
    "audit_text_for_overclaims",
    "audit_text_for_scrub_hygiene",
    "evaluate_105_path_conformance",
    "run_assurance_audit",
    "verify_campaign08_receipts",
    "verify_core31_receipts_and_tx_totals",
    "verify_frozen_bundles",
    "verify_offline_replays",
    "write_assurance_receipt",
]


if __name__ == "__main__":
    raise SystemExit(main())
