"""Unified fail-closed proof-admission contract for SHRINCVM-09.

Provides ONE strict, deterministic, backend-agnostic proof-admission gate across:
- WHIR IOPP & Spartan-WHIR DirectSparse (`protocols/whir_verifier/*`)
- Lightninger BETA-01 `r1_f6_4_p16` (`JohnsonBound`, `L1 >= 100.36 b`, `K in {1, 2, 4}` zero-swap)
- BitVM2 compacted 240-slot SHRINCS & 25-chunk WHIR+SHRINCS Tapscript dispute DAGs
- BitVM3 Free-XOR Half-Gates garbled circuits (`whir_koalabear_sumcheck_add`,
  `state_leaf_increment`, `BooleanShrincs240Verifier`)

Enforces fail-closed admission BEFORE and AFTER backend verification:
1. Soundness policy floor (`l1_interactive_bits >= 96.0`, rejecting relaxed `r2_f6_4_p24` at `93.11 b`)
2. Yukon closed-trap & untweaked BitVM WOTS safety audit (`32 B` safe; `16 B`, `M!=2^B`, `L in {2,4}`, `U<16`, `SmGrid` rejected)
3. Zero-cold-swap batch rung policy (`K in {1, 2, 4}`; rejecting `K=8` / `K=16` on `10 GiB` hosts)
4. Canonical zero-effect sentinel padding validation for partial batches (`K=4, m=3, pad=1`)
5. Fail-closed Data Availability (DA) integrity (`proof_bytes` non-empty and SHA-256 matched)
6. Pinned Verifying Key (VK) SHA-256 binding per `(profile_id, batch_k)`
7. Deterministic content-addressed `VerificationReceipt` with explicit L1 consensus boundary notes
   and stateless offline `cold_replay_verify`.

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from protocols.whir_verifier.field import EXTENSION_DEGREE, KOALABEAR_P
from protocols.whir_verifier.vectors import CONTROL_VK_ID_SHA256, PINNED_UPSTREAM_REVS
from protocols.whir_verifier.whir import WhirOpeningSpec, build_whir_iopp_spec
from state.profiles import audit_configuration_safety

RECEIPT_VERSION: str = "shrincvm09-proof-v1"
CANONICAL_SENTINEL_SLOT_DIGEST: str = "00" * 32
DEFAULT_MIN_L1_INTERACTIVE_BITS: float = 96.0
STRICT_BETA_L1_INTERACTIVE_BITS: float = 100.0
DEFAULT_MAX_RSS_MIB_CEILING: int = 10_240

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

WHIR_BOUNDARY_NOTE: str = (
    "stock_consensus_verifies_whir_proof=False; off-chain KoalaBear/Quintic/Poseidon2 "
    "WHIR IOPP verification is NOT Bitcoin L1 consensus enforcement; "
    "custody_authorized=False; mainnet_allowed=False."
)
BITVM2_BOUNDARY_NOTE: str = (
    "stock_consensus_verifies_compiled_tapscript_disprove_leaves=True "
    "(unmodified Bitcoin Core 31.1 BIP-342 Tapscript enforces OP_SHA256 WOTS + 64-round u4 SHA-256 "
    "+ KoalaBear modular sumcheck disprove leaves < 100 kvB); "
    "stock_consensus_verifies_whir_proof=False (full off-chain WHIR IOPP is not verified natively by L1); "
    "residual BIP-341 secp256k1 key-path ECC assumption remains until keypath-less covenants (e.g. BIP-360 P2MR)."
)
BITVM3_BOUNDARY_NOTE: str = (
    "stock_consensus_verifies_whir_proof=False; bitvm3_onchain_verified=False; "
    "off-chain Free-XOR Half-Gates garbled circuit verification with cryptographic "
    "input-label equivocation secret Delta recovery; custody_authorized=False; mainnet_allowed=False."
)


class ProofBackendId(str, Enum):
    """Canonical proof backend identifiers supported by SHRINCVM-09."""

    WHIR_CONTROL_SPARTAN = "whir_control_spartan"
    WHIR_MULTIROUND_POW = "whir_multiround_pow"
    WHIR_BATCH_LADDER = "whir_batch_ladder"
    BITVM2_DISPUTE_DAG = "bitvm2_dispute_dag"
    BITVM3_GARBLED_CIRCUIT = "bitvm3_garbled_circuit"


class SoundnessModel(str, Enum):
    """Explicit cryptographic soundness model pinned per proof profile."""

    JOHNSON_BOUND = "johnson_bound"
    UNIQUE_DECODING = "unique_decoding"
    SHA256_ROM_2_OVER_R = "sha256_rom_2_over_r"
    FREE_XOR_HALF_GATES = "free_xor_half_gates"


class ProofVerdict(str, Enum):
    """Machine-readable fail-closed admission verdicts."""

    ADMITTED = "ADMITTED"
    REJECTED_INVALID_PROOF = "REJECTED_INVALID_PROOF"
    REJECTED_VK_MISMATCH = "REJECTED_VK_MISMATCH"
    REJECTED_SOUNDNESS_POLICY = "REJECTED_SOUNDNESS_POLICY"
    REJECTED_DATA_UNAVAILABLE = "REJECTED_DATA_UNAVAILABLE"
    REJECTED_BAD_SENTINEL_PAD = "REJECTED_BAD_SENTINEL_PAD"
    REJECTED_RUNG_NOT_ALLOWED = "REJECTED_RUNG_NOT_ALLOWED"
    REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE = "REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE"


def is_hex_digest64(value: Any) -> bool:
    """Return True iff `value` is a canonical 64-character lowercase SHA-256 hex string."""
    return type(value) is str and bool(_HEX64_RE.match(value))


def compute_proof_sha256(proof_bytes: bytes) -> str:
    """Compute canonical lowercase SHA-256 hex digest of raw proof envelope bytes."""
    return hashlib.sha256(proof_bytes).hexdigest()


def consensus_boundary_note_for(backend_id: ProofBackendId) -> str:
    """Return the explicit L1 consensus enforcement boundary note for `backend_id`."""
    if backend_id == ProofBackendId.BITVM2_DISPUTE_DAG:
        return BITVM2_BOUNDARY_NOTE
    if backend_id == ProofBackendId.BITVM3_GARBLED_CIRCUIT:
        return BITVM3_BOUNDARY_NOTE
    return WHIR_BOUNDARY_NOTE


def compute_batch_statement_digest(
    slot_digests: Sequence[str],
    *,
    active_slots: int,
    batch_k: int,
) -> str:
    """Compute canonical domain-separated SHA-256 statement digest over a K-slot batch."""
    payload = {
        "schema": "shrincvm09-batch-statement-v1",
        "batch_k": int(batch_k),
        "active_slots": int(active_slots),
        "slot_digests": list(slot_digests),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(b"SHRINCVM09/BATCH-STATEMENT/v1\x00" + raw).hexdigest()


def build_whir_profile_opening_spec(profile_id: str, batch_k: int) -> WhirOpeningSpec:
    """Return the deterministic `WhirOpeningSpec` for `(profile_id, batch_k)`."""
    if batch_k < 1 or (batch_k & (batch_k - 1)) != 0:
        raise ValueError(f"batch_k must be a positive power of two, got {batch_k}")

    if profile_id == "whir_pow_multiround_v6_f22_p8":
        return build_whir_iopp_spec(
            num_variables=6,
            folding_schedule=(2, 2),
            starting_log_inv_rate=2,
            ood_samples=1,
            num_queries=6,
            pow_bits=8,
            folding_pow_bits=6,
            domain_tag=b"SHRINCVM09-WHIR-POW-V6-F22-P8",
        )

    if profile_id == "r1_f6_4_p16":
        # Linear slot scaling: 32 KoalaBear elements per batch slot => 2^(5 + log2(K)) table size
        # K=1 -> n=5 (32 elems), K=2 -> n=6 (64 elems), K=4 -> n=7 (128 elems)
        k_log = batch_k.bit_length() - 1
        num_vars = 5 + k_log
        folding = (2, 1) if num_vars == 5 else (2, 2)
        return build_whir_iopp_spec(
            num_variables=num_vars,
            folding_schedule=folding,
            starting_log_inv_rate=2,
            ood_samples=1,
            num_queries=6,
            pow_bits=8,
            folding_pow_bits=6,
            domain_tag=f"SHRINCVM09-BETA-R1F64P16-K{batch_k}".encode("ascii"),
        )

    # Generic deterministic WHIR IOPP profile spec for custom/test profiles
    k_log = batch_k.bit_length() - 1
    num_vars = max(5, 5 + k_log)
    folding = (2, 1) if num_vars == 5 else (2, 2)
    return build_whir_iopp_spec(
        num_variables=num_vars,
        folding_schedule=folding,
        starting_log_inv_rate=2,
        ood_samples=1,
        num_queries=6,
        pow_bits=8,
        folding_pow_bits=6,
        domain_tag=f"SHRINCVM09-WHIR-{profile_id}-K{batch_k}".encode("utf-8"),
    )


def compute_whir_vk_sha256(profile_id: str, batch_k: int) -> str:
    """Compute deterministic pinned Verifying Key SHA-256 for `(profile_id, batch_k)`.

    For `spartan_whir_control_direct` (`batch_k == 1`), returns the exact upstream pinned
    `CONTROL_VK_ID_SHA256` from `protocols/whir_verifier/vectors.py`.
    """
    if profile_id == "spartan_whir_control_direct" and batch_k == 1:
        return CONTROL_VK_ID_SHA256

    spec = build_whir_profile_opening_spec(profile_id, batch_k)
    vk_doc = {
        "schema": "shrincvm09-whir-vk-v1",
        "profile_id": profile_id,
        "batch_k": int(batch_k),
        "base_field_p": KOALABEAR_P,
        "extension_degree": EXTENSION_DEGREE,
        "upstream_pins": {
            "spartan_whir": PINNED_UPSTREAM_REVS["spartan_whir"],
            "plonky3": PINNED_UPSTREAM_REVS["plonky3"],
        },
        "num_variables": spec.num_variables,
        "whir_domain_separator": list(spec.whir_domain_separator),
        "commitment_ood_samples": spec.commitment_ood_samples,
        "initial_folding_factor": spec.initial_folding_factor,
        "starting_folding_pow_bits": spec.starting_folding_pow_bits,
        "rounds": [
            {
                "num_variables": r.num_variables,
                "ood_samples": r.ood_samples,
                "pow_bits": r.pow_bits,
                "domain_size": r.domain_size,
                "folding_factor": r.folding_factor,
                "folded_domain_gen": r.folded_domain_gen,
                "num_queries": r.num_queries,
                "next_folding_factor": r.next_folding_factor,
                "folding_pow_bits": r.folding_pow_bits,
            }
            for r in spec.rounds
        ],
        "final_round": {
            "num_variables": spec.final_round.num_variables,
            "pow_bits": spec.final_round.pow_bits,
            "domain_size": spec.final_round.domain_size,
            "folding_factor": spec.final_round.folding_factor,
            "folded_domain_gen": spec.final_round.folded_domain_gen,
            "num_queries": spec.final_round.num_queries,
            "final_sumcheck_rounds": spec.final_round.final_sumcheck_rounds,
            "final_folding_pow_bits": spec.final_round.final_folding_pow_bits,
        },
    }
    raw = json.dumps(vk_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(b"SHRINCVM09/WHIR-VK/v1\x00" + raw).hexdigest()


def compute_bitvm_vk_sha256(profile_id: str, batch_k: int = 1) -> str:
    """Compute deterministic pinned Verifying Key SHA-256 for a BitVM2 / BitVM3 profile."""
    vk_doc = {
        "schema": "shrincvm09-bitvm-vk-v1",
        "profile_id": profile_id,
        "batch_k": int(batch_k),
        "bitcoin_core_policy_vsize_ceiling": 100_000,
        "bip342_peak_stack_ceiling": 1000,
        "bip342_max_push_bytes": 520,
        "wots_chain_bytes": 32,
        "wots_base_w": 16,
        "shrincs_active_slots": 240,
        "garbled_snark_verifier_pin": PINNED_UPSTREAM_REVS["garbled_snark_verifier"],
    }
    raw = json.dumps(vk_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(b"SHRINCVM09/BITVM-VK/v1\x00" + raw).hexdigest()


@dataclass(frozen=True)
class ProofProfileSpec:
    """Immutable proof profile pinning soundness bounds, VK digests, and resource ceilings."""

    profile_id: str
    backend_id: ProofBackendId
    soundness_model: SoundnessModel
    l1_interactive_bits: float
    l2_non_interactive_bits: float
    allowed_batch_rungs: tuple[int, ...]
    expected_vk_sha256: dict[int, str]
    wots_chain_bytes: int = 32
    allow_cold_rung_swap: bool = False
    max_rss_mib_ceiling: int = DEFAULT_MAX_RSS_MIB_CEILING
    wots_is_tweaked: bool = False
    wots_total_chain_links: int = 160_200
    fts_ring_size_M: int | None = None
    fts_middle_rounds_L: int | None = None
    fts_u_param: int | None = None
    use_smgrid_in_wots: bool = False
    bxmss_depth: int | None = None
    consensus_enforced_on_l1: bool = False
    upstream_pins: tuple[tuple[str, str], ...] = ()
    description: str = ""

    def pinned_vk_for_rung(self, batch_k: int) -> str | None:
        return self.expected_vk_sha256.get(batch_k)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "backend_id": self.backend_id.value,
            "soundness_model": self.soundness_model.value,
            "l1_interactive_bits": self.l1_interactive_bits,
            "l2_non_interactive_bits": self.l2_non_interactive_bits,
            "allowed_batch_rungs": list(self.allowed_batch_rungs),
            "expected_vk_sha256": {str(k): v for k, v in sorted(self.expected_vk_sha256.items())},
            "wots_chain_bytes": self.wots_chain_bytes,
            "allow_cold_rung_swap": self.allow_cold_rung_swap,
            "max_rss_mib_ceiling": self.max_rss_mib_ceiling,
            "consensus_enforced_on_l1": self.consensus_enforced_on_l1,
            "upstream_pins": {k: v for k, v in self.upstream_pins},
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# Curated Proof Profiles (Pinned to LIGHTNINGER-BETA-01 & SHRINCVM-06/07/08)
# ---------------------------------------------------------------------------

WHIR_BETA_K124_PROFILE = ProofProfileSpec(
    profile_id="r1_f6_4_p16",
    backend_id=ProofBackendId.WHIR_BATCH_LADDER,
    soundness_model=SoundnessModel.JOHNSON_BOUND,
    l1_interactive_bits=100.36,
    l2_non_interactive_bits=113.60,
    allowed_batch_rungs=(1, 2, 4),
    expected_vk_sha256={
        1: compute_whir_vk_sha256("r1_f6_4_p16", 1),
        2: compute_whir_vk_sha256("r1_f6_4_p16", 2),
        4: compute_whir_vk_sha256("r1_f6_4_p16", 4),
    },
    wots_chain_bytes=32,
    allow_cold_rung_swap=False,
    max_rss_mib_ceiling=10_240,
    consensus_enforced_on_l1=False,
    upstream_pins=(
        ("satshedgezero_beta01", "beb17f4"),
        ("whir_batch_01", "c5671a8"),
        ("spartan_whir", PINNED_UPSTREAM_REVS["spartan_whir"]),
        ("plonky3", PINNED_UPSTREAM_REVS["plonky3"]),
    ),
    description=(
        "LIGHTNINGER-BETA-01 zero-cold-swap K={1,2,4} WHIR batch ladder under JohnsonBound "
        "(L1=100.36 b >= 100 b, L2=113.60 b, <=10 GiB RSS ceiling)."
    ),
)

WHIR_SPARTAN_CONTROL_PROFILE = ProofProfileSpec(
    profile_id="spartan_whir_control_direct",
    backend_id=ProofBackendId.WHIR_CONTROL_SPARTAN,
    soundness_model=SoundnessModel.JOHNSON_BOUND,
    l1_interactive_bits=100.0,
    l2_non_interactive_bits=100.0,
    allowed_batch_rungs=(1,),
    expected_vk_sha256={1: CONTROL_VK_ID_SHA256},
    wots_chain_bytes=32,
    allow_cold_rung_swap=False,
    max_rss_mib_ceiling=10_240,
    consensus_enforced_on_l1=False,
    upstream_pins=(
        ("spartan_whir", PINNED_UPSTREAM_REVS["spartan_whir"]),
        ("plonky3", PINNED_UPSTREAM_REVS["plonky3"]),
    ),
    description=(
        "Pinned ethereum/spartan-whir@14d6da42 + Plonky3@458ef546 DirectSparse LVSW v1 "
        "control proof (1,896 B, 24/24 checks, 215 Fiat-Shamir transcript events)."
    ),
)

WHIR_POW_MULTIROUND_PROFILE = ProofProfileSpec(
    profile_id="whir_pow_multiround_v6_f22_p8",
    backend_id=ProofBackendId.WHIR_MULTIROUND_POW,
    soundness_model=SoundnessModel.JOHNSON_BOUND,
    l1_interactive_bits=100.0,
    l2_non_interactive_bits=108.0,
    allowed_batch_rungs=(1,),
    expected_vk_sha256={1: compute_whir_vk_sha256("whir_pow_multiround_v6_f22_p8", 1)},
    wots_chain_bytes=32,
    allow_cold_rung_swap=False,
    max_rss_mib_ceiling=10_240,
    consensus_enforced_on_l1=False,
    upstream_pins=(
        ("spartan_whir", PINNED_UPSTREAM_REVS["spartan_whir"]),
        ("plonky3", PINNED_UPSTREAM_REVS["plonky3"]),
    ),
    description=(
        "Fresh KoalaBear/Quintic/Poseidon2 multi-round PoW-grinding WHIR IOPP profile "
        "(num_vars=6, folding=(2,2), pow_bits=8, folding_pow_bits=6)."
    ),
)

BITVM2_COMPACTED_240_PROFILE = ProofProfileSpec(
    profile_id="bitvm2_compacted_240_wots32",
    backend_id=ProofBackendId.BITVM2_DISPUTE_DAG,
    soundness_model=SoundnessModel.SHA256_ROM_2_OVER_R,
    l1_interactive_bits=118.855,
    l2_non_interactive_bits=237.71,
    allowed_batch_rungs=(1,),
    expected_vk_sha256={1: compute_bitvm_vk_sha256("bitvm2_compacted_240_wots32", 1)},
    wots_chain_bytes=32,
    wots_is_tweaked=False,
    wots_total_chain_links=160_200,
    allow_cold_rung_swap=False,
    max_rss_mib_ceiling=10_240,
    consensus_enforced_on_l1=True,
    upstream_pins=(("shrincs_bip", "9a04e765"),),
    description=(
        "Compacted 240-slot SHRINCS BitVM2 dispute DAG (268 chunks, 32 B untweaked OP_SHA256 WOTS, "
        "skewed depth-1 TapTree, universal < 100 kvB Core 31.1 standardness certificate)."
    ),
)

BITVM3_OBLIVIOUS_240_PROFILE = ProofProfileSpec(
    profile_id="bitvm3_oblivious_240_half_gates",
    backend_id=ProofBackendId.BITVM3_GARBLED_CIRCUIT,
    soundness_model=SoundnessModel.FREE_XOR_HALF_GATES,
    l1_interactive_bits=128.0,
    l2_non_interactive_bits=128.0,
    allowed_batch_rungs=(1,),
    expected_vk_sha256={1: compute_bitvm_vk_sha256("bitvm3_oblivious_240_half_gates", 1)},
    wots_chain_bytes=32,
    allow_cold_rung_swap=False,
    max_rss_mib_ceiling=10_240,
    consensus_enforced_on_l1=False,
    upstream_pins=(("garbled_snark_verifier", PINNED_UPSTREAM_REVS["garbled_snark_verifier"]),),
    description=(
        "BitVM3 Free-XOR Half-Gates garbled verification profile covering "
        "whir_koalabear_sumcheck_add (226 AND / 7,232 B), state_leaf_increment "
        "(45,918 AND / 1,469,376 B), and BooleanShrincs240Verifier (7,082,362 AND / 216.14 MiB)."
    ),
)

CURATED_PROOF_PROFILES: dict[str, ProofProfileSpec] = {
    p.profile_id: p
    for p in (
        WHIR_BETA_K124_PROFILE,
        WHIR_SPARTAN_CONTROL_PROFILE,
        WHIR_POW_MULTIROUND_PROFILE,
        BITVM2_COMPACTED_240_PROFILE,
        BITVM3_OBLIVIOUS_240_PROFILE,
    )
}

DEFAULT_PROFILE_BY_BACKEND: dict[ProofBackendId, ProofProfileSpec] = {
    p.backend_id: p for p in CURATED_PROOF_PROFILES.values()
}


# ---------------------------------------------------------------------------
# Request, Artifact, Receipt & Policy Data Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProofRequest:
    """Typed proof-admission request bound to an application statement digest."""

    app_id: str
    statement_digest_hex: str
    batch_k: int = 1
    active_slots: int = 1
    slot_digests: tuple[str, ...] = ()
    sentinel_pad_flags: tuple[bool, ...] = ()
    expected_vk_sha256: str | None = None
    da_envelope_bytes: bytes | None = None
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProofArtifact:
    """Self-contained proof artifact suitable for warm verification and cold offline replay."""

    backend_id: ProofBackendId
    profile_id: str
    batch_k: int
    active_slots: int
    statement_digest_hex: str
    vk_sha256: str
    proof_bytes: bytes
    proof_sha256: str
    public_metadata: dict[str, Any] = field(default_factory=dict)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "backend_id": self.backend_id.value,
            "profile_id": self.profile_id,
            "batch_k": self.batch_k,
            "active_slots": self.active_slots,
            "statement_digest_hex": self.statement_digest_hex,
            "vk_sha256": self.vk_sha256,
            "proof_bytes_len": len(self.proof_bytes),
            "proof_sha256": self.proof_sha256,
            "public_metadata": dict(self.public_metadata),
        }


@dataclass(frozen=True)
class VerificationReceipt:
    """Deterministic, content-addressed proof verification receipt."""

    verdict: ProofVerdict
    admitted: bool
    backend_id: ProofBackendId
    profile_id: str
    statement_digest_hex: str
    vk_sha256: str
    proof_sha256: str
    proof_bytes_len: int
    checks_passed: int
    checks_total: int
    failure_reason: str | None
    consensus_boundary_note: str
    content_sha256: str
    receipt_version: str = RECEIPT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_version": self.receipt_version,
            "verdict": self.verdict.value,
            "admitted": self.admitted,
            "backend_id": self.backend_id.value,
            "profile_id": self.profile_id,
            "statement_digest_hex": self.statement_digest_hex,
            "vk_sha256": self.vk_sha256,
            "proof_sha256": self.proof_sha256,
            "proof_bytes_len": self.proof_bytes_len,
            "checks_passed": self.checks_passed,
            "checks_total": self.checks_total,
            "failure_reason": self.failure_reason,
            "consensus_boundary_note": self.consensus_boundary_note,
            "content_sha256": self.content_sha256,
        }

    def verify_integrity(self) -> bool:
        """Return True iff `content_sha256` and `admitted` match canonical receipt fields."""
        if self.admitted != (self.verdict == ProofVerdict.ADMITTED):
            return False
        expected = compute_receipt_content_sha256(
            receipt_version=self.receipt_version,
            verdict=self.verdict,
            admitted=self.admitted,
            backend_id=self.backend_id,
            profile_id=self.profile_id,
            statement_digest_hex=self.statement_digest_hex,
            vk_sha256=self.vk_sha256,
            proof_sha256=self.proof_sha256,
            proof_bytes_len=self.proof_bytes_len,
            checks_passed=self.checks_passed,
            checks_total=self.checks_total,
            failure_reason=self.failure_reason,
            consensus_boundary_note=self.consensus_boundary_note,
        )
        return self.content_sha256 == expected


def compute_receipt_content_sha256(
    *,
    receipt_version: str,
    verdict: ProofVerdict,
    admitted: bool,
    backend_id: ProofBackendId,
    profile_id: str,
    statement_digest_hex: str,
    vk_sha256: str,
    proof_sha256: str,
    proof_bytes_len: int,
    checks_passed: int,
    checks_total: int,
    failure_reason: str | None,
    consensus_boundary_note: str,
) -> str:
    """Compute canonical SHA-256 over all deterministic `VerificationReceipt` fields."""
    body = {
        "receipt_version": receipt_version,
        "verdict": verdict.value,
        "admitted": bool(admitted),
        "backend_id": backend_id.value,
        "profile_id": profile_id,
        "statement_digest_hex": statement_digest_hex,
        "vk_sha256": vk_sha256,
        "proof_sha256": proof_sha256,
        "proof_bytes_len": int(proof_bytes_len),
        "checks_passed": int(checks_passed),
        "checks_total": int(checks_total),
        "failure_reason": failure_reason,
        "consensus_boundary_note": consensus_boundary_note,
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(b"SHRINCVM09/VERIFICATION-RECEIPT/v1\x00" + raw).hexdigest()


def make_verification_receipt(
    *,
    verdict: ProofVerdict,
    backend_id: ProofBackendId,
    profile_id: str,
    statement_digest_hex: str,
    vk_sha256: str,
    proof_sha256: str,
    proof_bytes_len: int,
    checks_passed: int,
    checks_total: int,
    failure_reason: str | None = None,
    consensus_boundary_note: str | None = None,
    receipt_version: str = RECEIPT_VERSION,
) -> VerificationReceipt:
    """Construct a deterministic, hash-committed `VerificationReceipt`."""
    admitted = verdict == ProofVerdict.ADMITTED
    if admitted:
        failure_reason = None
    note = (
        consensus_boundary_note
        if consensus_boundary_note is not None
        else consensus_boundary_note_for(backend_id)
    )
    digest = compute_receipt_content_sha256(
        receipt_version=receipt_version,
        verdict=verdict,
        admitted=admitted,
        backend_id=backend_id,
        profile_id=profile_id,
        statement_digest_hex=statement_digest_hex,
        vk_sha256=vk_sha256,
        proof_sha256=proof_sha256,
        proof_bytes_len=proof_bytes_len,
        checks_passed=checks_passed,
        checks_total=checks_total,
        failure_reason=failure_reason,
        consensus_boundary_note=note,
    )
    return VerificationReceipt(
        verdict=verdict,
        admitted=admitted,
        backend_id=backend_id,
        profile_id=profile_id,
        statement_digest_hex=statement_digest_hex,
        vk_sha256=vk_sha256,
        proof_sha256=proof_sha256,
        proof_bytes_len=proof_bytes_len,
        checks_passed=checks_passed,
        checks_total=checks_total,
        failure_reason=failure_reason,
        consensus_boundary_note=note,
        content_sha256=digest,
        receipt_version=receipt_version,
    )


@dataclass(frozen=True)
class BackendVerifyOutcome:
    """Result returned by a pluggable `ProofBackend.verify` implementation."""

    ok: bool
    checks_passed: int
    checks_total: int
    failure_reason: str | None = None
    verdict_override: ProofVerdict | None = None
    details: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class ProofBackend(Protocol):
    """Pluggable proof backend protocol consumed by `ProofAdmissionGate`."""

    supported_backends: tuple[ProofBackendId, ...]

    def prove(self, request: ProofRequest, profile: ProofProfileSpec) -> ProofArtifact:
        ...

    def verify(
        self,
        artifact: ProofArtifact,
        profile: ProofProfileSpec,
        *,
        request: ProofRequest | None = None,
    ) -> BackendVerifyOutcome:
        ...


# ---------------------------------------------------------------------------
# Canonical Sentinel Padding Validation & Batch Request Helper
# ---------------------------------------------------------------------------

def validate_sentinel_padding(
    batch_k: int,
    active_slots: int,
    slot_digests: Sequence[str],
    sentinel_pad_flags: Sequence[bool],
) -> tuple[bool, str | None]:
    """Fail-closed validation of canonical zero-effect sentinel padding (`AB5`).

    Rules:
    - `1 <= active_slots <= batch_k`
    - When `slot_digests` is non-empty:
      * `len(slot_digests) == batch_k`
      * every entry is a 64-char lowercase hex SHA-256 digest
      * active slots `0 .. active_slots - 1` MUST NOT equal `CANONICAL_SENTINEL_SLOT_DIGEST`
      * padded slots `active_slots .. batch_k - 1` MUST equal `CANONICAL_SENTINEL_SLOT_DIGEST`
    - When `sentinel_pad_flags` is non-empty:
      * `len(sentinel_pad_flags) == batch_k`
      * every entry is a `bool`
      * flags MUST equal `[False] * active_slots + [True] * (batch_k - active_slots)`
    """
    if batch_k < 1 or active_slots < 1 or active_slots > batch_k:
        return False, f"INVALID_ACTIVE_SLOT_BOUNDS:active={active_slots},batch_k={batch_k}"

    if sentinel_pad_flags:
        if len(sentinel_pad_flags) != batch_k:
            return False, f"SENTINEL_FLAG_LEN_MISMATCH:{len(sentinel_pad_flags)}!={batch_k}"
        expected_flags = [False] * active_slots + [True] * (batch_k - active_slots)
        for idx, (got_f, exp_f) in enumerate(zip(sentinel_pad_flags, expected_flags)):
            if type(got_f) is not bool or got_f != exp_f:
                return False, f"NON_CANONICAL_SENTINEL_FLAG_AT_SLOT_{idx}:got={got_f},expected={exp_f}"

    if slot_digests:
        if len(slot_digests) != batch_k:
            return False, f"SLOT_DIGEST_LEN_MISMATCH:{len(slot_digests)}!={batch_k}"
        for idx, dig in enumerate(slot_digests):
            if not is_hex_digest64(dig):
                return False, f"MALFORMED_SLOT_DIGEST_AT_SLOT_{idx}"
            if idx < active_slots:
                if dig == CANONICAL_SENTINEL_SLOT_DIGEST:
                    return False, f"ACTIVE_SLOT_{idx}_USES_SENTINEL_DIGEST"
            else:
                if dig != CANONICAL_SENTINEL_SLOT_DIGEST:
                    return False, f"FORGED_INACTIVE_PADDING_SLOT_{idx}:non_canonical_digest"

    return True, None


def make_batch_proof_request(
    app_id: str,
    active_slot_digests: Sequence[str],
    *,
    batch_k: int,
    expected_vk_sha256: str | None = None,
    da_envelope_bytes: bytes | None = None,
    payload: dict[str, Any] | None = None,
) -> ProofRequest:
    """Build a canonical K-rung `ProofRequest` with zero-effect sentinel padding."""
    active_slots = len(active_slot_digests)
    if active_slots < 1 or active_slots > batch_k:
        raise ValueError(f"active_slots={active_slots} outside 1..{batch_k}")
    pad_count = batch_k - active_slots
    slot_digests = tuple(active_slot_digests) + (CANONICAL_SENTINEL_SLOT_DIGEST,) * pad_count
    sentinel_flags = (False,) * active_slots + (True,) * pad_count
    stmt_hex = compute_batch_statement_digest(slot_digests, active_slots=active_slots, batch_k=batch_k)
    return ProofRequest(
        app_id=app_id,
        statement_digest_hex=stmt_hex,
        batch_k=batch_k,
        active_slots=active_slots,
        slot_digests=slot_digests,
        sentinel_pad_flags=sentinel_flags,
        expected_vk_sha256=expected_vk_sha256,
        da_envelope_bytes=da_envelope_bytes,
        payload=dict(payload) if payload else {},
    )


# ---------------------------------------------------------------------------
# Fail-Closed Admission Policy & Gate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProofAdmissionPolicy:
    """Fail-closed policy parameters enforced by `ProofAdmissionGate`."""

    min_l1_interactive_bits: float = DEFAULT_MIN_L1_INTERACTIVE_BITS
    enforce_vk_pin: bool = True
    require_da_bytes: bool = True
    enforce_zero_cold_swap: bool = True
    max_rss_mib_ceiling: int = DEFAULT_MAX_RSS_MIB_CEILING
    min_wots_chain_bytes: int = 32
    max_bxmss_depth_policy: int = 12
    mainnet_allowed: bool = False


class ProofAdmissionGate:
    """Single fail-closed proof-admission gate unifying WHIR, BitVM2, and BitVM3 backends."""

    def __init__(
        self,
        policy: ProofAdmissionPolicy | None = None,
        *,
        profiles: Mapping[str, ProofProfileSpec] | None = None,
    ) -> None:
        self.policy: ProofAdmissionPolicy = policy or ProofAdmissionPolicy()
        self._backends: dict[ProofBackendId, ProofBackend] = {}
        self._profiles: dict[str, ProofProfileSpec] = dict(CURATED_PROOF_PROFILES)
        if profiles:
            self._profiles.update(profiles)

    def register_backend(self, backend_id: ProofBackendId, backend: ProofBackend) -> None:
        """Register a `ProofBackend` implementation for `backend_id`."""
        if not isinstance(backend_id, ProofBackendId):
            raise TypeError(f"backend_id must be ProofBackendId, got {type(backend_id).__name__}")
        self._backends[backend_id] = backend

    def register_multi_backend(self, backend: ProofBackend) -> None:
        """Register `backend` for every `ProofBackendId` in `backend.supported_backends`."""
        for bid in backend.supported_backends:
            self.register_backend(bid, backend)

    def register_profile(self, profile: ProofProfileSpec) -> None:
        """Register or override a named `ProofProfileSpec` for lookup during cold replay."""
        self._profiles[profile.profile_id] = profile

    def get_profile(self, profile_id: str) -> ProofProfileSpec:
        if profile_id not in self._profiles:
            raise KeyError(f"UNKNOWN_PROOF_PROFILE:{profile_id}")
        return self._profiles[profile_id]

    def registered_backends(self) -> tuple[ProofBackendId, ...]:
        return tuple(self._backends.keys())

    # ------------------------------------------------------------------
    # Fail-closed policy checks (executed BEFORE and AFTER backend verify)
    # ------------------------------------------------------------------

    def _audit_policy_and_request(
        self,
        profile: ProofProfileSpec,
        *,
        batch_k: int,
        active_slots: int,
        slot_digests: Sequence[str],
        sentinel_pad_flags: Sequence[bool],
        expected_vk_sha256: str | None,
        payload: Mapping[str, Any],
        da_envelope_bytes: bytes | None,
    ) -> tuple[ProofVerdict | None, str | None]:
        pol = self.policy

        # 1. Soundness policy floor (`AB7C`: reject relaxed soundness < 96.0 b, e.g. r2_f6_4_p24 @ 93.11 b)
        if not isinstance(profile.soundness_model, SoundnessModel):
            return ProofVerdict.REJECTED_SOUNDNESS_POLICY, "UNSUPPORTED_SOUNDNESS_MODEL"
        if profile.l1_interactive_bits < pol.min_l1_interactive_bits:
            return (
                ProofVerdict.REJECTED_SOUNDNESS_POLICY,
                f"RELAXED_L1_SOUNDNESS:{profile.profile_id}:{profile.l1_interactive_bits:.2f}b"
                f"<{pol.min_l1_interactive_bits:.2f}b",
            )
        if profile.l2_non_interactive_bits < pol.min_l1_interactive_bits:
            return (
                ProofVerdict.REJECTED_SOUNDNESS_POLICY,
                f"RELAXED_L2_SOUNDNESS:{profile.profile_id}:{profile.l2_non_interactive_bits:.2f}b"
                f"<{pol.min_l1_interactive_bits:.2f}b",
            )
        req_assumption = payload.get("soundness_assumption")
        if req_assumption is not None and req_assumption not in (
            "JohnsonBound",
            "UniqueDecoding",
            "SHA256Rom2OverR",
            "FreeXorHalfGates",
        ):
            return (
                ProofVerdict.REJECTED_SOUNDNESS_POLICY,
                f"UNSUPPORTED_SOUNDNESS_ASSUMPTION:{req_assumption}",
            )

        # 2. Yukon closed traps & untweaked WOTS chain safety (`16 B` truncation / M!=2^B / L in {2,4} / U<16 / SmGrid)
        wots_chain_bytes = int(payload.get("wots_chain_bytes", profile.wots_chain_bytes))
        wots_is_tweaked = bool(payload.get("wots_is_tweaked", profile.wots_is_tweaked))
        total_links = int(payload.get("total_chain_links", profile.wots_total_chain_links))
        fts_m = payload.get("fts_ring_size_M", profile.fts_ring_size_M)
        fts_l = payload.get("fts_middle_rounds_L", profile.fts_middle_rounds_L)
        fts_u = payload.get("fts_u_param", profile.fts_u_param)
        smgrid = bool(payload.get("use_smgrid_in_wots", profile.use_smgrid_in_wots))
        bxmss_d = payload.get("bxmss_depth", profile.bxmss_depth)

        safety = audit_configuration_safety(
            wots_chain_bytes=wots_chain_bytes,
            wots_is_tweaked=wots_is_tweaked,
            total_chain_links=total_links,
            fts_ring_size_M=fts_m,
            fts_middle_rounds_L=fts_l,
            fts_u_param=fts_u,
            use_smgrid_in_wots=smgrid,
            bxmss_depth=bxmss_d,
            max_bxmss_depth_policy=pol.max_bxmss_depth_policy,
        )
        if not safety["safe"]:
            return (
                ProofVerdict.REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE,
                ";".join(safety["violations"]),
            )
        if not wots_is_tweaked and wots_chain_bytes < pol.min_wots_chain_bytes:
            return (
                ProofVerdict.REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE,
                f"UNTWEAKED_WOTS_BELOW_POLICY_MIN:{wots_chain_bytes}B<{pol.min_wots_chain_bytes}B",
            )

        # 3. Disallowed batch rung / zero-cold-swap policy (`SVC5`: reject K=8, K=16 on 10 GiB hosts)
        if batch_k not in profile.allowed_batch_rungs:
            return (
                ProofVerdict.REJECTED_RUNG_NOT_ALLOWED,
                f"BATCH_RUNG_DISALLOWED:K={batch_k}_not_in_{list(profile.allowed_batch_rungs)}",
            )
        if pol.enforce_zero_cold_swap and profile.allow_cold_rung_swap:
            return (
                ProofVerdict.REJECTED_RUNG_NOT_ALLOWED,
                f"COLD_RUNG_SWAP_FORBIDDEN:{profile.profile_id}",
            )
        if profile.max_rss_mib_ceiling > pol.max_rss_mib_ceiling:
            return (
                ProofVerdict.REJECTED_RUNG_NOT_ALLOWED,
                f"RSS_CEILING_EXCEEDED:{profile.max_rss_mib_ceiling}>{pol.max_rss_mib_ceiling}",
            )

        # 4. Canonical zero-effect sentinel padding (`AB5`)
        pad_ok, pad_err = validate_sentinel_padding(batch_k, active_slots, slot_digests, sentinel_pad_flags)
        if not pad_ok:
            return ProofVerdict.REJECTED_BAD_SENTINEL_PAD, pad_err

        # 5. Withheld DA envelope check (`AB7B`)
        if pol.require_da_bytes:
            if payload.get("withhold_da") is True:
                return ProofVerdict.REJECTED_DATA_UNAVAILABLE, "DA_ENVELOPE_WITHHELD"
            if da_envelope_bytes is not None and len(da_envelope_bytes) == 0:
                return ProofVerdict.REJECTED_DATA_UNAVAILABLE, "EMPTY_DA_ENVELOPE_BYTES"

        # 6. Pinned VK SHA-256 check (`AB7A`)
        pinned_vk = profile.pinned_vk_for_rung(batch_k)
        if pol.enforce_vk_pin:
            if not pinned_vk or not is_hex_digest64(pinned_vk):
                return (
                    ProofVerdict.REJECTED_VK_MISMATCH,
                    f"MISSING_PINNED_VK_FOR_RUNG:{profile.profile_id}:K={batch_k}",
                )
            if expected_vk_sha256 is not None and expected_vk_sha256 != pinned_vk:
                return (
                    ProofVerdict.REJECTED_VK_MISMATCH,
                    f"REQUEST_VK_PIN_MISMATCH:got={expected_vk_sha256[:16]}!=pinned={pinned_vk[:16]}",
                )

        return None, None

    def prove_and_admit(
        self,
        request: ProofRequest,
        profile: ProofProfileSpec,
    ) -> tuple[ProofArtifact | None, VerificationReceipt]:
        """Enforce pre-admission policy, invoke registered prover backend, and independently verify."""
        pinned_vk = profile.pinned_vk_for_rung(request.batch_k) or ""
        if not is_hex_digest64(request.statement_digest_hex):
            receipt = make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=str(request.statement_digest_hex),
                vk_sha256=request.expected_vk_sha256 or pinned_vk,
                proof_sha256="",
                proof_bytes_len=0,
                checks_passed=0,
                checks_total=1,
                failure_reason="MALFORMED_STATEMENT_DIGEST_HEX",
            )
            return None, receipt

        verdict, reason = self._audit_policy_and_request(
            profile,
            batch_k=request.batch_k,
            active_slots=request.active_slots,
            slot_digests=request.slot_digests,
            sentinel_pad_flags=request.sentinel_pad_flags,
            expected_vk_sha256=request.expected_vk_sha256,
            payload=request.payload,
            da_envelope_bytes=request.da_envelope_bytes,
        )
        if verdict is not None:
            receipt = make_verification_receipt(
                verdict=verdict,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=request.expected_vk_sha256 or pinned_vk,
                proof_sha256="",
                proof_bytes_len=0,
                checks_passed=0,
                checks_total=1,
                failure_reason=reason,
            )
            return None, receipt

        backend = self._backends.get(profile.backend_id)
        if backend is None:
            receipt = make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=pinned_vk,
                proof_sha256="",
                proof_bytes_len=0,
                checks_passed=0,
                checks_total=1,
                failure_reason=f"UNREGISTERED_BACKEND:{profile.backend_id.value}",
            )
            return None, receipt

        from sdk.types import suspend_tracemalloc_for_heavy_crypto

        with suspend_tracemalloc_for_heavy_crypto():
            artifact = backend.prove(request, profile)
        receipt = self.verify_and_admit(artifact, profile, request=request)
        return artifact, receipt

    def verify_and_admit(
        self,
        artifact: ProofArtifact | None,
        profile: ProofProfileSpec,
        *,
        request: ProofRequest | None = None,
    ) -> VerificationReceipt:
        """Fail-closed verification and admission of an existing `ProofArtifact`."""
        stmt_hex = (
            artifact.statement_digest_hex
            if artifact is not None
            else (request.statement_digest_hex if request is not None else "")
        )
        batch_k = artifact.batch_k if artifact is not None else (request.batch_k if request is not None else 1)
        active_slots = (
            artifact.active_slots if artifact is not None else (request.active_slots if request is not None else 1)
        )
        pinned_vk = profile.pinned_vk_for_rung(batch_k) or ""
        art_vk = artifact.vk_sha256 if artifact is not None else (request.expected_vk_sha256 or pinned_vk if request else pinned_vk)
        art_sha = artifact.proof_sha256 if artifact is not None else ""
        art_len = len(artifact.proof_bytes) if artifact is not None else 0

        # Pre-verification policy check
        verdict, reason = self._audit_policy_and_request(
            profile,
            batch_k=batch_k,
            active_slots=active_slots,
            slot_digests=request.slot_digests if request is not None else (),
            sentinel_pad_flags=request.sentinel_pad_flags if request is not None else (),
            expected_vk_sha256=request.expected_vk_sha256 if request is not None else None,
            payload=request.payload if request is not None else {},
            da_envelope_bytes=request.da_envelope_bytes if request is not None else None,
        )
        if verdict is not None:
            return make_verification_receipt(
                verdict=verdict,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=art_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason=reason,
            )

        # Data Availability gate (`AB7B`)
        if artifact is None or (self.policy.require_da_bytes and not artifact.proof_bytes):
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_DATA_UNAVAILABLE,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256="",
                proof_bytes_len=0,
                checks_passed=0,
                checks_total=1,
                failure_reason="MISSING_PROOF_DA_BYTES",
            )

        # Artifact metadata consistency
        if artifact.backend_id != profile.backend_id:
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=art_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason=f"BACKEND_ID_MISMATCH:{artifact.backend_id.value}!={profile.backend_id.value}",
            )
        if artifact.profile_id != profile.profile_id:
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=art_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason=f"PROFILE_ID_MISMATCH:{artifact.profile_id}!={profile.profile_id}",
            )
        if not is_hex_digest64(artifact.statement_digest_hex):
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=art_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason="MALFORMED_ARTIFACT_STATEMENT_DIGEST",
            )
        if request is not None and artifact.statement_digest_hex != request.statement_digest_hex:
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=art_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason="REQUEST_ARTIFACT_STATEMENT_MISMATCH",
            )

        # DA blob SHA-256 integrity check (`SVC6`)
        actual_sha = compute_proof_sha256(artifact.proof_bytes)
        if actual_sha != artifact.proof_sha256:
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=actual_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason="DA_BLOB_SHA256_INTEGRITY_VIOLATION",
            )

        # Pinned VK SHA-256 verification on artifact (`AB7A`)
        if self.policy.enforce_vk_pin:
            if artifact.vk_sha256 != pinned_vk:
                return make_verification_receipt(
                    verdict=ProofVerdict.REJECTED_VK_MISMATCH,
                    backend_id=profile.backend_id,
                    profile_id=profile.profile_id,
                    statement_digest_hex=stmt_hex,
                    vk_sha256=art_vk,
                    proof_sha256=actual_sha,
                    proof_bytes_len=art_len,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"ARTIFACT_VK_PIN_MISMATCH:got={art_vk[:16]}!=pinned={pinned_vk[:16]}",
                )
            if request is not None and request.expected_vk_sha256 is not None and artifact.vk_sha256 != request.expected_vk_sha256:
                return make_verification_receipt(
                    verdict=ProofVerdict.REJECTED_VK_MISMATCH,
                    backend_id=profile.backend_id,
                    profile_id=profile.profile_id,
                    statement_digest_hex=stmt_hex,
                    vk_sha256=art_vk,
                    proof_sha256=actual_sha,
                    proof_bytes_len=art_len,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="REQUEST_ARTIFACT_VK_MISMATCH",
                )

        # Invoke registered cryptographic verifier backend
        backend = self._backends.get(profile.backend_id)
        if backend is None:
            return make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=actual_sha,
                proof_bytes_len=art_len,
                checks_passed=0,
                checks_total=1,
                failure_reason=f"UNREGISTERED_BACKEND:{profile.backend_id.value}",
            )

        from sdk.types import suspend_tracemalloc_for_heavy_crypto

        with suspend_tracemalloc_for_heavy_crypto():
            outcome = backend.verify(artifact, profile, request=request)

        # Post-verification fail-closed gate: require positive check count and 100% pass rate
        if not outcome.ok or outcome.checks_total <= 0 or outcome.checks_passed != outcome.checks_total:
            fail_verdict = outcome.verdict_override or ProofVerdict.REJECTED_INVALID_PROOF
            if fail_verdict == ProofVerdict.ADMITTED:
                fail_verdict = ProofVerdict.REJECTED_INVALID_PROOF
            return make_verification_receipt(
                verdict=fail_verdict,
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                statement_digest_hex=stmt_hex,
                vk_sha256=art_vk,
                proof_sha256=actual_sha,
                proof_bytes_len=art_len,
                checks_passed=max(0, min(outcome.checks_passed, outcome.checks_total)),
                checks_total=max(1, outcome.checks_total),
                failure_reason=outcome.failure_reason or "BACKEND_VERIFICATION_FAILED",
            )

        return make_verification_receipt(
            verdict=ProofVerdict.ADMITTED,
            backend_id=profile.backend_id,
            profile_id=profile.profile_id,
            statement_digest_hex=stmt_hex,
            vk_sha256=art_vk,
            proof_sha256=actual_sha,
            proof_bytes_len=art_len,
            checks_passed=outcome.checks_passed,
            checks_total=outcome.checks_total,
            failure_reason=None,
        )

    def cold_replay_verify(
        self,
        artifact: ProofArtifact,
        expected_receipt: VerificationReceipt,
        *,
        profile: ProofProfileSpec | None = None,
    ) -> tuple[bool, VerificationReceipt]:
        """Stateless cold offline replay verification independent of prover state.

        Re-verifies `artifact` from raw bytes alone and checks bit-for-bit deterministic
        equality against `expected_receipt` (including `content_sha256`).
        """
        resolved_profile = profile if profile is not None else self._profiles.get(artifact.profile_id)
        if resolved_profile is None:
            replayed = make_verification_receipt(
                verdict=ProofVerdict.REJECTED_INVALID_PROOF,
                backend_id=artifact.backend_id,
                profile_id=artifact.profile_id,
                statement_digest_hex=artifact.statement_digest_hex,
                vk_sha256=artifact.vk_sha256,
                proof_sha256=compute_proof_sha256(artifact.proof_bytes) if artifact.proof_bytes else "",
                proof_bytes_len=len(artifact.proof_bytes),
                checks_passed=0,
                checks_total=1,
                failure_reason=f"UNKNOWN_PROFILE_FOR_COLD_REPLAY:{artifact.profile_id}",
            )
            return False, replayed

        replayed = self.verify_and_admit(artifact, resolved_profile, request=None)
        matched = (
            expected_receipt.verify_integrity()
            and replayed.verify_integrity()
            and replayed == expected_receipt
            and replayed.content_sha256 == expected_receipt.content_sha256
        )
        return matched, replayed


__all__ = [
    "BITVM2_BOUNDARY_NOTE",
    "BITVM2_COMPACTED_240_PROFILE",
    "BITVM3_BOUNDARY_NOTE",
    "BITVM3_OBLIVIOUS_240_PROFILE",
    "BackendVerifyOutcome",
    "CANONICAL_SENTINEL_SLOT_DIGEST",
    "CURATED_PROOF_PROFILES",
    "DEFAULT_MAX_RSS_MIB_CEILING",
    "DEFAULT_MIN_L1_INTERACTIVE_BITS",
    "DEFAULT_PROFILE_BY_BACKEND",
    "ProofAdmissionGate",
    "ProofAdmissionPolicy",
    "ProofArtifact",
    "ProofBackend",
    "ProofBackendId",
    "ProofProfileSpec",
    "ProofRequest",
    "ProofVerdict",
    "RECEIPT_VERSION",
    "STRICT_BETA_L1_INTERACTIVE_BITS",
    "SoundnessModel",
    "VerificationReceipt",
    "WHIR_BETA_K124_PROFILE",
    "WHIR_BOUNDARY_NOTE",
    "WHIR_POW_MULTIROUND_PROFILE",
    "WHIR_SPARTAN_CONTROL_PROFILE",
    "build_whir_profile_opening_spec",
    "compute_batch_statement_digest",
    "compute_bitvm_vk_sha256",
    "compute_proof_sha256",
    "compute_receipt_content_sha256",
    "compute_whir_vk_sha256",
    "consensus_boundary_note_for",
    "is_hex_digest64",
    "make_batch_proof_request",
    "make_verification_receipt",
    "validate_sentinel_padding",
]
