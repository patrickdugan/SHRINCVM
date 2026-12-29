"""Lightninger BETA-01 cross-repo conformance target migrated onto SHRINCVM-09 SDK.

Implements `LightningerBetaApp` (`TransitionHandler`, `AppId.LIGHTNINGER_BETA`) faithfully
porting the `SatsHedgeZero LIGHTNINGER-BETA-01 @ beb17f4` (built on `WHIR-BATCH-01 @ c5671a8`)
qualification workload onto SHRINCVM-09's `ShrincsAppVm` + `ProofAdmissionGate`:

- Upgrades off-chain participant authorization from `ML-DSA-44` to `< 600 B` SHRINCS stateful
  PQ keys via `ShrincsAppVm` (`CONTRACT_BITVM_600` & `BXMSS_4_PROFILE`), while preserving ALL
  4 atomic settlement predicates:
  1. `Predicate 1 (sequential_state_validity)`: exact satoshi conservation, causal continuity
     (`old_seq + 1 == new_seq`, `old_state_root`, `old_nullifier_root`), and canonical
     zero-effect sentinel padding (`AB5`).
  2. `Predicate 2 (participant_authorization)`: dual-party `< 600 B` SHRINCS stateful PQ
     co-signing (`long` + `short`) verified by pinned upstream `shrincs_verify` (`AB2`).
  3. `Predicate 3 (oracle_evidence)`: 3-of-5 PQ SHRINCS oracle quorum votes with strict
     anti-equivocation verification (`AB3`).
  4. `Predicate 4 (whir_proof_and_da_admission)`: `ProofAdmissionGate` enforcing `r1_f6_4_p16`
     (`JohnsonBound`, `L1 = 100.36 b >= 100 b` strict gate), zero-cold-swap `allowed_rungs=(1,2,4)`
     (`K=8`/`K=16` rejected), pinned VK SHA-256 (`AB7A`), DA availability & integrity (`AB7B`, `SVC6`),
     1-bit WHIR proof tamper rejection (`AB4`), and canonical sentinel padding (`AB5`).

- Enforces hard `SdkBoundaryFlags`: `custody_authorized=False`,
  `stock_consensus_verifies_whir_proof=False`, `testnet4_deployment_approved=False`,
  `mainnet_allowed=False`.

- Executes all 3 qualification phases LIVE on Bitcoin Core 31.1.0 regtest:
  - Phase 1: `k1_single` (`K=1`) vs `adaptive_k124` (`allowed_rungs=(1,2,4)`, `K=8`/`K=16` rejected)
    measuring WHIR proof bandwidth/settlement & L1 `OP_RETURN` anchor vByte amortization.
  - Phase 2: Exact `CH_BETA_SEQ_01` `seq 0 -> 8` sequential channel lifecycle (`batch_00001_seq_k4_m4`,
    abrupt crash after WAL fsync on `seq 4 -> 5` -> `restart_and_recover()` escalating stranded
    primary leaf to `596 B` reserve leaf & draining `batch_00002_seq_k1_m1`, cross-restart `409`
    replay & `422` broken-state-binding rejections, `batch_00003_seq_k4_m3` with canonical sentinel
    pad, live optimistic `CSV(6)` close on Core 31.1, and `3/3` stateless offline cold replay-audit).
  - Phase 3: Complete `17/17` operational & cryptographic controls (`SVC1`–`SVC8` + `AB1`–`AB7C`).

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import sys
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ln_dlc.payoff import InverseContractSpec  # noqa: E402
from protocols.ln_dlc.scripts import (  # noqa: E402
    build_channel_funding_taptree,
    build_commitment_local_taptree,
    sorted_party_keys,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    PrevOut,
    TxIn,
    TxOut,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
    xonly_pubkey,
)
from state.profiles import BXMSS_4_PROFILE, CONTRACT_BITVM_600  # noqa: E402
from unified.errors import InvariantViolationError  # noqa: E402
from unified.lifecycle import UnifiedSignReceipt  # noqa: E402

from sdk.proofs.bitvm_backend import create_default_admission_gate  # noqa: E402
from sdk.proofs.contract import (  # noqa: E402
    CANONICAL_SENTINEL_SLOT_DIGEST,
    STRICT_BETA_L1_INTERACTIVE_BITS,
    WHIR_BETA_K124_PROFILE,
    ProofAdmissionGate,
    ProofAdmissionPolicy,
    ProofArtifact,
    ProofBackendId,
    ProofRequest,
    ProofVerdict,
    VerificationReceipt,
    compute_batch_statement_digest,
    compute_proof_sha256,
    make_batch_proof_request,
)
from sdk.proofs.whir_backend import WhirProofBackend  # noqa: E402
from sdk.runtime import ShrincsAppVm, TransitionHandler  # noqa: E402
from sdk.types import (  # noqa: E402
    CANONICAL_SENTINEL_ACTION,
    DEFAULT_BOUNDARY_FLAGS,
    INV_8_TYPED_SCHEMA_CONFORMANCE,
    SDK_INVARIANT_IDS,
    AppAuthorizationPolicy,
    AppId,
    AppTransition,
    AssetFlow,
    BackpressureQueueFullError,
    BrokenStateBindingError,
    BudgetExceededError,
    DaIntegrityError,
    HostilePolicyError,
    ReplayRejectedError,
    SchemaViolationError,
    SdkBoundaryFlags,
    TransitionResult,
    TypedStateSchema,
    canonical_sha256,
    make_canonical_sentinel_state,
)

LIGHTNINGER_BETA_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "channel_update",
        "channel_cosign",
        "oracle_attest_slot",
        "commit_whir_batch",
        "optimistic_csv6_close",
        CANONICAL_SENTINEL_ACTION,
    }
)

LIGHTNINGER_BETA_CONTROL_IDS: tuple[str, ...] = (
    "SVC1_BACKPRESSURE_QUEUE_BOUND",
    "SVC2_CROSS_RESTART_REPLAY_PROTECTION",
    "SVC3_BROKEN_SEQUENTIAL_STATE_BINDING",
    "SVC4_VALUE_AND_FEE_BUDGET_CEILINGS",
    "SVC5_PINNED_AND_HOSTILE_CONFIG_AUDIT",
    "SVC6_CORRUPTED_DA_BLOB_FAIL_CLOSED",
    "SVC7_DETERMINISTIC_RESTART_RECOVERY",
    "SVC8_STATUS_UI_CLI_AND_CUSTODY_BOUNDARY",
    "AB1_CONSERVATION_TAMPER_SLOT3",
    "AB2_SHRINCS_AUTH_TAMPER_SLOT2",
    "AB3_ORACLE_EQUIVOCATION_SLOT1",
    "AB4_WHIR_PROOF_BITFLIP",
    "AB5_FORGED_INACTIVE_PADDING_SLOT",
    "AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK",
    "AB7A_WRONG_VK_PIN",
    "AB7B_WITHHELD_PROOF_DA",
    "AB7C_RELAXED_SOUNDNESS_REJECTED",
)

LIGHTNINGER_BETA_SCHEMA = TypedStateSchema(
    app_id=AppId.LIGHTNINGER_BETA,
    schema_version=1,
    required_fields={
        "channel_label": str,
        "old_seq": int,
        "new_seq": int,
        "old_state_root_hex": str,
        "new_state_root_hex": str,
        "old_nullifier_root_hex": str,
        "new_nullifier_root_hex": str,
        "long_sats": int,
        "short_sats": int,
        "mark_price_usd": int,
        "whir_profile": str,
    },
    optional_fields={
        "batch_id": str,
        "batch_k": int,
        "active_slots": int,
        "pad_slots": int,
        "slot_index": int,
        "oracle_member_index": int,
        "l1_anchor_txid": str,
    },
)


@dataclass(frozen=True)
class BetaOracleVoteRecord:
    """Single 3-of-5 PQ SHRINCS oracle vote attached to a Lightninger batch slot."""

    member_index: int
    event_id: str
    price_usd: int
    receipt: UnifiedSignReceipt


@dataclass(frozen=True)
class BetaBatchSlot:
    """One slot inside a K-rung Lightninger BETA-01 batch (`active` or `sentinel_pad`)."""

    slot_index: int
    slot_label: str
    is_sentinel_pad: bool
    old_seq: int
    new_seq: int
    old_state_root_hex: str
    new_state_root_hex: str
    old_nullifier_root_hex: str
    new_nullifier_root_hex: str
    asset_flow: AssetFlow
    long_receipt: UnifiedSignReceipt | None = None
    short_receipt: UnifiedSignReceipt | None = None
    oracle_votes: tuple[BetaOracleVoteRecord, ...] = ()
    slot_digest_hex: str = CANONICAL_SENTINEL_SLOT_DIGEST
    sentinel_state: dict[str, Any] | None = None


def _derive_synth_ecc(label: str) -> tuple[bytes, bytes]:
    sec = hashlib.sha256(f"SHRINCVM09/BETA01/SYNTH-ECC/{label}".encode("ascii")).digest()
    return sec, xonly_pubkey(sec)


def _sign_2of2_ordered(
    sighash: bytes,
    long_sec: bytes,
    long_xonly: bytes,
    short_sec: bytes,
    short_xonly: bytes,
) -> tuple[bytes, bytes]:
    pk0, _ = sorted_party_keys(long_xonly, short_xonly)
    if pk0 == long_xonly:
        return schnorr_sign(sighash, short_sec), schnorr_sign(sighash, long_sec)
    return schnorr_sign(sighash, long_sec), schnorr_sign(sighash, short_sec)


def _compute_channel_roots(
    channel_label: str,
    seq: int,
    prev_state_root: str,
    prev_nullifier_root: str,
    long_sats: int,
    short_sats: int,
    price_usd: int,
) -> tuple[str, str]:
    """Deterministic causal `(new_state_root_hex, new_nullifier_root_hex)` for sequential steps."""
    new_state = canonical_sha256(
        {
            "channel_label": channel_label,
            "seq": seq,
            "prev_state_root": prev_state_root,
            "long_sats": long_sats,
            "short_sats": short_sats,
            "price_usd": price_usd,
        },
        domain_prefix="SHRINCVM09/BETA01-STATE-ROOT/v1",
    )
    new_null = canonical_sha256(
        {
            "channel_label": channel_label,
            "seq": seq,
            "prev_nullifier_root": prev_nullifier_root,
            "new_state_root": new_state,
        },
        domain_prefix="SHRINCVM09/BETA01-NULLIFIER-ROOT/v1",
    )
    return new_state, new_null


class LightningerBetaApp:
    """Cross-repo conformance target (`SatsHedgeZero LIGHTNINGER-BETA-01 @ beb17f4`) on SHRINCVM-09 SDK."""

    def __init__(
        self,
        *,
        gate: ProofAdmissionGate | None = None,
        session_id: str = "beta01",
    ) -> None:
        self._schema = LIGHTNINGER_BETA_SCHEMA
        # Enforce strict >= 100.0 b L1 interactive gate matching LIGHTNINGER-BETA-01!
        self.strict_proof_policy = ProofAdmissionPolicy(
            min_l1_interactive_bits=STRICT_BETA_L1_INTERACTIVE_BITS,
            enforce_vk_pin=True,
            require_da_bytes=True,
            enforce_zero_cold_swap=True,
            max_rss_mib_ceiling=10_240,
            min_wots_chain_bytes=32,
            mainnet_allowed=False,
        )
        self.gate: ProofAdmissionGate = (
            gate if gate is not None else create_default_admission_gate(self.strict_proof_policy)
        )
        self.session_id = session_id
        self.boundary_flags: SdkBoundaryFlags = DEFAULT_BOUNDARY_FLAGS
        self.long_sec, self.long_xonly = _derive_synth_ecc(f"long-{session_id}")
        self.short_sec, self.short_xonly = _derive_synth_ecc(f"short-{session_id}")
        self.funding_tree = build_channel_funding_taptree(self.long_xonly, self.short_xonly)
        self.spec = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)

    @property
    def app_id(self) -> AppId:
        return AppId.LIGHTNINGER_BETA

    @property
    def schema(self) -> TypedStateSchema:
        return self._schema

    def prepare_transition(
        self,
        *,
        contract_id: str,
        funding_outpoint: str,
        epoch: int,
        action: str,
        prev_state_root: str,
        state_input: Mapping[str, Any],
        asset_flow: AssetFlow,
        replay_nonce: str,
        metadata: Mapping[str, Any] | None = None,
        require_proof: bool = False,
        delayed_recovery: bool = False,
        is_sentinel_pad: bool = False,
    ) -> AppTransition:
        next_state = (
            self._schema.expected_sentinel_state
            if is_sentinel_pad and not state_input
            else dict(state_input)
        )
        return AppTransition(
            app_id=AppId.LIGHTNINGER_BETA,
            contract_id=contract_id,
            funding_outpoint=funding_outpoint,
            epoch=epoch,
            action=CANONICAL_SENTINEL_ACTION if is_sentinel_pad and not action else action,
            prev_state_root=prev_state_root,
            next_state=next_state,
            asset_flow=asset_flow,
            replay_nonce=replay_nonce,
            metadata=dict(metadata) if metadata else {},
            require_proof=require_proof,
            delayed_recovery=delayed_recovery,
            is_sentinel_pad=is_sentinel_pad,
        )

    def validate_domain_rules(
        self,
        transition: AppTransition,
        *,
        prior_state: Mapping[str, Any] | None = None,
    ) -> None:
        if transition.action not in LIGHTNINGER_BETA_ALLOWED_ACTIONS:
            raise SchemaViolationError(
                "BETA01_UNKNOWN_ACTION",
                f"unsupported Lightninger BETA-01 action: {transition.action!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.is_sentinel_pad:
            return
        st = transition.next_state
        if str(st["whir_profile"]) != WHIR_BETA_K124_PROFILE.profile_id:
            raise SchemaViolationError(
                "BETA01_UNPINNED_WHIR_PROFILE",
                f"whir_profile must be {WHIR_BETA_K124_PROFILE.profile_id!r}, got {st['whir_profile']!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if int(st["long_sats"]) < 0 or int(st["short_sats"]) < 0:
            raise SchemaViolationError(
                "BETA01_NEGATIVE_BALANCE",
                "long_sats and short_sats must be non-negative",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.action == "channel_update":
            if int(st["new_seq"]) != int(st["old_seq"]) + 1:
                raise SchemaViolationError(
                    "BETA01_NON_SEQUENTIAL_STEP",
                    f"expected new_seq == old_seq + 1, got {st['old_seq']} -> {st['new_seq']}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            if prior_state is not None and int(st["old_seq"]) > int(prior_state["new_seq"]):
                raise SchemaViolationError(
                    "BETA01_SEQ_CONTINUITY_GAP",
                    f"old_seq {st['old_seq']} > prior new_seq {prior_state['new_seq']}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        if transition.action == "commit_whir_batch":
            bk = int(st.get("batch_k", 0))
            if bk not in WHIR_BETA_K124_PROFILE.allowed_batch_rungs:
                raise SchemaViolationError(
                    "BETA01_DISALLOWED_BATCH_RUNG",
                    f"batch_k={bk} not in zero-cold-swap ladder {WHIR_BETA_K124_PROFILE.allowed_batch_rungs}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )

    def status_report(
        self,
        *,
        committed_batches: int,
        channel_tip_seq: int,
        channel_tip_root_hex: str,
        queue_depth: int = 0,
    ) -> dict[str, Any]:
        """Emit operator status JSON + CLI summary asserting hard `SdkBoundaryFlags` (`SVC8`)."""
        flags = self.boundary_flags.to_dict()
        cli_summary = (
            f"lightninger-beta-01 | profile=r1_f6_4_p16 | rungs=[1,2,4] | "
            f"batches={committed_batches} | seq={channel_tip_seq} | "
            f"custody_authorized={str(flags['custody_authorized']).lower()} | "
            f"stock_consensus_verifies_whir_proof={str(flags['stock_consensus_verifies_whir_proof']).lower()} | "
            f"testnet4_deployment_approved={str(flags['testnet4_deployment_approved']).lower()} | "
            f"mainnet_allowed={str(flags['mainnet_allowed']).lower()}"
        )
        return {
            "schema": "lightninger-beta-01/status-view/v1",
            "whir_profile_id": WHIR_BETA_K124_PROFILE.profile_id,
            "allowed_rungs": list(WHIR_BETA_K124_PROFILE.allowed_batch_rungs),
            "committed_batches": committed_batches,
            "channel_tip_seq": channel_tip_seq,
            "channel_tip_root_hex": channel_tip_root_hex,
            "queue_depth": queue_depth,
            "boundary_flags": flags,
            "cli_status_line": cli_summary,
        }

    def verify_batch_four_predicates(
        self,
        *,
        vm: ShrincsAppVm,
        slots: Sequence[BetaBatchSlot],
        batch_k: int,
        sequential_mode: bool,
        artifact: ProofArtifact | None,
        profile: Any = WHIR_BETA_K124_PROFILE,
        expected_vk_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Atomically verify all 4 Lightninger BETA-01 predicates on a K-slot batch.

        Returns `{"ok": True, "applied_settlements": active_count, ...}` iff ALL 4 predicates
        pass; otherwise returns `{"ok": False, "applied_settlements": 0, "failed_predicate": ..., "reason": ...}`.
        """
        if len(slots) != batch_k:
            return {
                "ok": False,
                "applied_settlements": 0,
                "failed_predicate": "predicate_1_state_validity",
                "reason": f"SLOT_COUNT_MISMATCH:{len(slots)}!={batch_k}",
            }

        active_slots = [s for s in slots if not s.is_sentinel_pad]
        pad_slots = [s for s in slots if s.is_sentinel_pad]
        if not active_slots:
            return {
                "ok": False,
                "applied_settlements": 0,
                "failed_predicate": "predicate_1_state_validity",
                "reason": "NO_ACTIVE_SLOTS",
            }

        # Check contiguous layout: active slots first, canonical sentinel pads at tail
        expected_flags = tuple([False] * len(active_slots) + [True] * len(pad_slots))
        observed_flags = tuple(s.is_sentinel_pad for s in slots)
        if observed_flags != expected_flags:
            return {
                "ok": False,
                "applied_settlements": 0,
                "failed_predicate": "predicate_1_state_validity",
                "reason": "NON_CONTIGUOUS_SENTINEL_SLOTS",
            }

        # --- Predicate 1: Sequential State Validity, Conservation & Canonical Sentinel Padding ---
        prev_active: BetaBatchSlot | None = None
        for idx, slot in enumerate(slots):
            if slot.is_sentinel_pad:
                if not slot.asset_flow.is_zero_effect:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_1_state_validity",
                        "reason": f"FORGED_INACTIVE_PADDING_SLOT:{idx}:non_zero_flow",
                    }
                if slot.slot_digest_hex != CANONICAL_SENTINEL_SLOT_DIGEST:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_1_state_validity",
                        "reason": f"FORGED_INACTIVE_PADDING_SLOT:{idx}:non_canonical_digest",
                    }
                if slot.sentinel_state is not None:
                    try:
                        self._schema.validate(slot.sentinel_state, is_sentinel_pad=True)
                    except SchemaViolationError as exc:
                        return {
                            "ok": False,
                            "applied_settlements": 0,
                            "failed_predicate": "predicate_1_state_validity",
                            "reason": f"FORGED_INACTIVE_PADDING_SLOT:{idx}:{exc.code}",
                        }
                continue

            if not slot.asset_flow.is_conserved:
                return {
                    "ok": False,
                    "applied_settlements": 0,
                    "failed_predicate": "predicate_1_state_validity",
                    "reason": (
                        f"slot {idx} ({slot.slot_label!r}) Predicate 1 (sequential state_validity) failed: "
                        "net on-chain output + anchor + fee conservation violated"
                    ),
                }
            if sequential_mode:
                if slot.new_seq != slot.old_seq + 1:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_1_state_validity",
                        "reason": f"slot {idx} non-monotonic seq {slot.old_seq}->{slot.new_seq}",
                    }
                if prev_active is not None:
                    if (
                        slot.old_seq != prev_active.new_seq
                        or slot.old_state_root_hex != prev_active.new_state_root_hex
                        or slot.old_nullifier_root_hex != prev_active.new_nullifier_root_hex
                    ):
                        return {
                            "ok": False,
                            "applied_settlements": 0,
                            "failed_predicate": "predicate_1_state_validity",
                            "reason": f"sequential chain state_root discontinuity between slots {idx - 1} and {idx}",
                        }
            prev_active = slot

        # --- Predicate 2: Dual-Party <600 B SHRINCS Stateful Participant Authorization ---
        seen_participant_sigs: set[str] = set()
        slot_party_pubkeys: list[tuple[str, str]] = []
        for idx, slot in enumerate(active_slots):
            for role_name, expected_domain_role, rec in (
                ("long", "channel_long", slot.long_receipt),
                ("short", "channel_short", slot.short_receipt),
            ):
                if rec is None:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_2_participant_authorization",
                        "reason": f"slot {idx} ({slot.slot_label!r}) missing SHRINCS receipt for role {role_name}",
                    }
                if rec.domain.role != expected_domain_role:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_2_participant_authorization",
                        "reason": (
                            f"slot {idx} ({slot.slot_label!r}) role domain mismatch for {role_name}: "
                            f"got {rec.domain.role!r}, expected {expected_domain_role!r}"
                        ),
                    }
                if rec.signature_bytes >= 600:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_2_participant_authorization",
                        "reason": f"slot {idx} SHRINCS signature >= 600 B ({rec.signature_bytes} B)",
                    }
                if rec.signature_sha256 in seen_participant_sigs:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_2_participant_authorization",
                        "reason": f"slot {idx} replayed participant SHRINCS signature for role {role_name}",
                    }
                if not vm.authority.verify(rec, require_upstream=True):
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_2_participant_authorization",
                        "reason": (
                            f"slot {idx} ({slot.slot_label!r}) Predicate 2 (participant_authorization) failed: "
                            f"SHRINCS PQ signature verification failed for role {role_name}"
                        ),
                    }
                seen_participant_sigs.add(rec.signature_sha256)
            assert slot.long_receipt is not None and slot.short_receipt is not None
            if slot.long_receipt.public_key_hex == slot.short_receipt.public_key_hex:
                return {
                    "ok": False,
                    "applied_settlements": 0,
                    "failed_predicate": "predicate_2_participant_authorization",
                    "reason": f"slot {idx} long and short receipts share the same public key",
                }
            slot_party_pubkeys.append(
                (slot.long_receipt.public_key_hex, slot.short_receipt.public_key_hex)
            )

        # --- Predicate 3: 3-of-5 PQ SHRINCS Oracle Quorum + Anti-Equivocation ---
        seen_oracle_sigs: set[str] = set()
        for idx, slot in enumerate(active_slots):
            party_pks = set(slot_party_pubkeys[idx])
            seen_by_member: dict[int, tuple[int, str, str, BetaOracleVoteRecord]] = {}
            seen_oracle_pks: dict[str, int] = {}
            price_votes: dict[int, set[int]] = {}
            for v in slot.oracle_votes:
                if type(v.member_index) is not int or not (0 <= v.member_index < 5):
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": f"slot {idx} invalid oracle member_index {v.member_index!r}",
                    }
                if type(v.price_usd) is not int or v.price_usd <= 0:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": f"slot {idx} invalid oracle price_usd {v.price_usd!r}",
                    }
                if v.event_id != slot.slot_label:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": (
                            f"slot {idx} oracle vote event_id {v.event_id!r} != slot_label {slot.slot_label!r}"
                        ),
                    }
                if v.receipt.domain.role != "oracle_member":
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": (
                            f"slot {idx} oracle member {v.member_index} has wrong domain role "
                            f"{v.receipt.domain.role!r}"
                        ),
                    }
                if v.receipt.public_key_hex in party_pks:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": f"slot {idx} oracle vote reuses channel participant key",
                    }
                if v.receipt.signature_sha256 in seen_oracle_sigs:
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": f"slot {idx} replayed oracle SHRINCS signature for member {v.member_index}",
                    }
                if v.receipt.signature_bytes >= 600 or not vm.authority.verify(v.receipt, require_upstream=True):
                    return {
                        "ok": False,
                        "applied_settlements": 0,
                        "failed_predicate": "predicate_3_oracle_evidence",
                        "reason": f"slot {idx} oracle member {v.member_index} SHRINCS signature invalid",
                    }
                if v.member_index in seen_by_member:
                    prev_price, prev_event, prev_pk, _ = seen_by_member[v.member_index]
                    if prev_pk != v.receipt.public_key_hex:
                        return {
                            "ok": False,
                            "applied_settlements": 0,
                            "failed_predicate": "predicate_3_oracle_evidence",
                            "reason": f"slot {idx} oracle member {v.member_index} conflicting public keys",
                        }
                    if prev_price != v.price_usd or prev_event != v.event_id:
                        return {
                            "ok": False,
                            "applied_settlements": 0,
                            "failed_predicate": "predicate_3_oracle_evidence",
                            "reason": (
                                f"slot {idx} ({slot.slot_label!r}) Predicate 3 (oracle_evidence) failed: "
                                f"oracle equivocation detected for member {v.member_index}: "
                                f"conflicting prices {prev_price} vs {v.price_usd}"
                            ),
                        }
                else:
                    if v.receipt.public_key_hex in seen_oracle_pks:
                        return {
                            "ok": False,
                            "applied_settlements": 0,
                            "failed_predicate": "predicate_3_oracle_evidence",
                            "reason": (
                                f"slot {idx} duplicate oracle public key across members "
                                f"{seen_oracle_pks[v.receipt.public_key_hex]} and {v.member_index}"
                            ),
                        }
                    seen_by_member[v.member_index] = (
                        v.price_usd,
                        v.event_id,
                        v.receipt.public_key_hex,
                        v,
                    )
                    seen_oracle_pks[v.receipt.public_key_hex] = v.member_index
                    price_votes.setdefault(v.price_usd, set()).add(v.member_index)
                seen_oracle_sigs.add(v.receipt.signature_sha256)
            max_price_quorum = max((len(members) for members in price_votes.values()), default=0)
            if max_price_quorum < 3:
                return {
                    "ok": False,
                    "applied_settlements": 0,
                    "failed_predicate": "predicate_3_oracle_evidence",
                    "reason": f"slot {idx} insufficient agreeing oracle quorum ({max_price_quorum} < 3)",
                }

        # --- Predicate 4: WHIR Proof & DA Admission via `ProofAdmissionGate` ---
        slot_digests = tuple(s.slot_digest_hex for s in slots)
        expected_stmt_hex = compute_batch_statement_digest(
            slot_digests,
            active_slots=len(active_slots),
            batch_k=batch_k,
        )
        req_check = ProofRequest(
            app_id=AppId.LIGHTNINGER_BETA.value,
            statement_digest_hex=expected_stmt_hex,
            batch_k=batch_k,
            active_slots=len(active_slots),
            slot_digests=slot_digests,
            sentinel_pad_flags=expected_flags,
            expected_vk_sha256=expected_vk_sha256,
        )
        ver_rec = self.gate.verify_and_admit(artifact, profile, request=req_check)
        if not ver_rec.admitted:
            return {
                "ok": False,
                "applied_settlements": 0,
                "failed_predicate": "predicate_4_whir_proof_admission",
                "verdict": ver_rec.verdict.value,
                "reason": ver_rec.failure_reason or ver_rec.verdict.value,
                "verification_receipt": ver_rec.to_dict(),
            }

        return {
            "ok": True,
            "applied_settlements": len(active_slots),
            "batch_k": batch_k,
            "pad_slots": len(pad_slots),
            "verdict": ver_rec.verdict.value,
            "verification_receipt": ver_rec,
        }

    def run_live_regtest(
        self,
        ctx: Any,
        work_dir: Path,
        *,
        reference_path: Path | None = None,
    ) -> dict[str, Any]:
        """Execute Phases 1, 2 (`CH_BETA_SEQ_01` `seq 0->8`), and 3 (`17/17` controls) live on Core 31.1."""
        assert isinstance(self, TransitionHandler)
        t_start = time.perf_counter()
        from sdk.types import get_peak_traced_bytes, reset_peak_traced_bytes

        already_tracing = tracemalloc.is_tracing()
        if not already_tracing:
            tracemalloc.start()
        reset_peak_traced_bytes()

        try:
            policy = AppAuthorizationPolicy(
                allowed_networks=("regtest",),
                max_value_sat=10_000_000,
                max_fee_sat=10_000,
                max_queue_depth=16,
                max_hot_sig_bytes=599,
                component_policy="stateful_only",
                quorum_sites=3,
                require_upstream_verify=True,
                reject_mainnet=True,
            )
            sig_sizes: list[int] = []
            upstream_flags: list[bool] = []
            proof_modes_used: list[str] = []
            total_proof_bytes = 0
            total_proof_verify_ms = 0.0
            txs: list[dict[str, Any]] = []

            def _track_sig(rec: UnifiedSignReceipt) -> None:
                assert rec.signature_bytes < 600 and rec.upstream_verified
                sig_sizes.append(rec.signature_bytes)
                upstream_flags.append(rec.upstream_verified)

            def _track_tr(res: TransitionResult) -> None:
                assert res.accepted and res.envelope is not None
                _track_sig(res.envelope.sign_receipt)

            def _prove_batch_whir(
                active_vm: ShrincsAppVm,
                batch_id: str,
                active_digests: Sequence[str],
                batch_k: int,
            ) -> tuple[ProofArtifact, VerificationReceipt, str, float]:
                nonlocal total_proof_bytes, total_proof_verify_ms
                req = make_batch_proof_request(
                    AppId.LIGHTNINGER_BETA.value,
                    active_digests,
                    batch_k=batch_k,
                    expected_vk_sha256=WHIR_BETA_K124_PROFILE.expected_vk_sha256[batch_k],
                    payload={"batch_id": batch_id},
                )
                t0 = time.perf_counter()
                art, rec = self.gate.prove_and_admit(req, WHIR_BETA_K124_PROFILE)
                assert art is not None and rec.admitted, f"WHIR batch {batch_id} rejected: {rec.failure_reason}"
                ms = (time.perf_counter() - t0) * 1000.0
                da_sha = active_vm.da_store.put_json(
                    {
                        "kind": "whir_proof_da_v9",
                        "batch_id": batch_id,
                        "proof_bytes_hex": art.proof_bytes.hex(),
                        "proof_sha256": art.proof_sha256,
                        "summary": art.to_summary_dict(),
                        "receipt": rec.to_dict(),
                    }
                )
                if art.backend_id.value not in proof_modes_used:
                    proof_modes_used.append(art.backend_id.value)
                total_proof_bytes += len(art.proof_bytes)
                total_proof_verify_ms += ms
                return art, rec, da_sha, ms

            # ==================================================================
            # PHASE 1: INDEPENDENT (`k1_single`) vs ADAPTIVE LADDER (`adaptive_k124`)
            # ==================================================================
            vm_p1 = ShrincsAppVm(
                Path(work_dir) / "beta01_phase1_vm",
                policy=policy,
                handlers=(self,),
                authority_id=f"shrincvm09-beta01-p1-{self.session_id}",
                chain_id=f"shrincvm09-beta01-p1-chain-{self.session_id}",
                reference_path=reference_path,
            )
            indep_digests: list[str] = []
            k1_whir_bytes = 0
            k1_anchor_vbytes = 0
            k1_anchors: list[str] = []

            for i in range(4):
                cid = f"indep-ch-{i:02d}"
                op = f"{hashlib.sha256(f'SHRINCVM09/BETA01/P1/{i}'.encode()).hexdigest()}:0"
                vm_p1.register_contract(
                    AppId.LIGHTNINGER_BETA, cid, op, role="batch_operator", network="regtest", profile=CONTRACT_BITVM_600
                )
                g_root = hashlib.sha256(f"P1-GENESIS-{i}".encode()).hexdigest()
                g_null = hashlib.sha256(f"P1-NULL-{i}".encode()).hexdigest()
                ns, nn = _compute_channel_roots(cid, 1, g_root, g_null, 500_000, 500_000, 100_000 + i * 500)
                slot_dig = canonical_sha256({"cid": cid, "new_state": ns, "new_null": nn}, domain_prefix="SHRINCVM09/BETA01-SLOT/v1")
                indep_digests.append(slot_dig)

                # Mode A: `k1_single` (K=1 per independent settlement -> 4 WHIR proofs + 4 L1 OP_RETURN anchors!)
                art_k1, rec_k1, _, _ = _prove_batch_whir(vm_p1, f"p1_k1_single_{i}", [slot_dig], batch_k=1)
                cold_ok_k1, _ = WhirProofBackend.cold_replay_verify(art_k1, rec_k1, policy=self.strict_proof_policy)
                assert cold_ok_k1
                k1_whir_bytes += len(art_k1.proof_bytes)
                anchor_payload = b"SHZ9K1" + bytes([i]) + bytes.fromhex(rec_k1.content_sha256)[:32] + bytes.fromhex(art_k1.proof_sha256)[:32]
                r_anc_k1 = ctx.mine_op_return_anchor(f"BETA01_P1_K1_ANCHOR_{i}", anchor_payload)
                txs.append(r_anc_k1)
                k1_anchor_vbytes += int(r_anc_k1["vsize"])
                k1_anchors.append(r_anc_k1["txid"])

                with vm_p1.open_session(AppId.LIGHTNINGER_BETA, cid) as psess:
                    res_p1 = psess.submit(
                        action="channel_update",
                        state_input={
                            "channel_label": cid,
                            "old_seq": 0,
                            "new_seq": 1,
                            "old_state_root_hex": g_root,
                            "new_state_root_hex": ns,
                            "old_nullifier_root_hex": g_null,
                            "new_nullifier_root_hex": nn,
                            "long_sats": 500_000,
                            "short_sats": 500_000,
                            "mark_price_usd": 100_000 + i * 500,
                            "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                            "batch_id": f"p1_k1_single_{i}",
                            "batch_k": 1,
                            "active_slots": 1,
                            "pad_slots": 0,
                            "l1_anchor_txid": r_anc_k1["txid"],
                        },
                        asset_flow=AssetFlow(inputs_sat=(1_001_000,), outputs_sat=(500_000, 500_000), anchor_fee_sat=330, fee_sat=670),
                        replay_nonce=f"beta01-p1-k1-{i}",
                        require_proof=True,
                        proof_receipt_digest=rec_k1.content_sha256,
                    )
                    _track_tr(res_p1)

            # Mode B: `adaptive_k124` (same 4 settlements batched into single K=4 proof + single L1 OP_RETURN anchor!)
            art_k4_p1, rec_k4_p1, _, _ = _prove_batch_whir(vm_p1, "p1_adaptive_k4_m4", indep_digests, batch_k=4)
            cold_ok_k4, _ = WhirProofBackend.cold_replay_verify(art_k4_p1, rec_k4_p1, policy=self.strict_proof_policy)
            assert cold_ok_k4
            k4_whir_bytes = len(art_k4_p1.proof_bytes)
            anchor_k4_payload = b"SHZ9K4\x04" + bytes.fromhex(rec_k4_p1.content_sha256)[:32] + bytes.fromhex(art_k4_p1.proof_sha256)[:32]
            r_anc_k4 = ctx.mine_op_return_anchor("BETA01_P1_ADAPTIVE_K4_ANCHOR", anchor_k4_payload)
            txs.append(r_anc_k4)
            k4_anchor_vbytes = int(r_anc_k4["vsize"])

            # Explicitly verify K=8 and K=16 are strictly rejected under zero-cold-swap ladder
            disallowed_rungs_rejected: dict[str, str] = {}
            for bad_k in (8, 16):
                _, bad_rec = self.gate.prove_and_admit(
                    ProofRequest(
                        app_id=AppId.LIGHTNINGER_BETA.value,
                        statement_digest_hex=canonical_sha256({"bad_k": bad_k}),
                        batch_k=bad_k,
                        active_slots=bad_k,
                    ),
                    WHIR_BETA_K124_PROFILE,
                )
                assert not bad_rec.admitted and bad_rec.verdict == ProofVerdict.REJECTED_RUNG_NOT_ALLOWED
                disallowed_rungs_rejected[f"K={bad_k}"] = bad_rec.verdict.value

            phase1_report = {
                "k1_single": {
                    "settlements": 4,
                    "batches": 4,
                    "total_whir_bytes": k1_whir_bytes,
                    "whir_bytes_per_settlement": round(k1_whir_bytes / 4.0, 2),
                    "total_l1_anchor_vbytes": k1_anchor_vbytes,
                    "l1_anchor_vbytes_per_settlement": round(k1_anchor_vbytes / 4.0, 2),
                    "anchor_txids": k1_anchors,
                    "cold_replay_passed": True,
                },
                "adaptive_k124": {
                    "allowed_rungs": list(WHIR_BETA_K124_PROFILE.allowed_batch_rungs),
                    "settlements": 4,
                    "batches": 1,
                    "batch_k": 4,
                    "total_whir_bytes": k4_whir_bytes,
                    "whir_bytes_per_settlement": round(k4_whir_bytes / 4.0, 2),
                    "total_l1_anchor_vbytes": k4_anchor_vbytes,
                    "l1_anchor_vbytes_per_settlement": round(k4_anchor_vbytes / 4.0, 2),
                    "anchor_txid": r_anc_k4["txid"],
                    "cold_replay_passed": True,
                },
                "whir_bandwidth_compression_ratio": round((k1_whir_bytes / 4.0) / (k4_whir_bytes / 4.0), 3),
                "l1_anchor_vbyte_amortization_ratio": round((k1_anchor_vbytes / 4.0) / (k4_anchor_vbytes / 4.0), 3),
                "disallowed_cold_swap_rungs_rejected": disallowed_rungs_rejected,
            }

            # ==================================================================
            # PHASE 2: EXACT `CH_BETA_SEQ_01` `seq 0 -> 8` + CRASH RECOVERY + CSV(6) + COLD AUDIT
            # ==================================================================
            seq_vm_dir = Path(work_dir) / "beta01_seq_vm"
            seq_auth_id = f"shrincvm09-beta01-seq-{self.session_id}"
            seq_chain_id = f"shrincvm09-beta01-seq-chain-{self.session_id}"
            vm_seq = ShrincsAppVm(
                seq_vm_dir,
                policy=policy,
                handlers=(self,),
                authority_id=seq_auth_id,
                chain_id=seq_chain_id,
                reference_path=reference_path,
            )

            # Fund CH_BETA_SEQ_01 2-of-2 channel UTXO on Core 31.1 regtest!
            ch_fund_txid, ch_fund_vout, ch_fund_prev, _ = ctx.fund_taptree(self.funding_tree, 1_210_000)
            ch_outpoint = f"{ch_fund_txid}:{ch_fund_vout}"
            batch_outpoint = f"{ch_fund_txid}:10"
            short_outpoint = f"{ch_fund_txid}:11"
            pad_outpoint = f"{ch_fund_txid}:12"

            # Register contracts on ShrincsAppVm:
            # - Long & Short participant channels use BXMSS_4_PROFILE (16 leaves, all 596 B < 600 B!)
            # - Batch coordinator uses CONTRACT_BITVM_600 (2 primary 564 B + 8 reserve 596 B -> escalates to 596 B!)
            # - 5 PQ SHRINCS oracle members use BXMSS_4_PROFILE (16 leaves, all 596 B < 600 B!)
            vm_seq.register_contract(
                AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-long", ch_outpoint, role="channel_long", network="regtest", profile=BXMSS_4_PROFILE
            )
            vm_seq.register_contract(
                AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-short", short_outpoint, role="channel_short", network="regtest", profile=BXMSS_4_PROFILE
            )
            h_batch = vm_seq.register_contract(
                AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-batch", batch_outpoint, role="batch_operator", network="regtest", profile=CONTRACT_BITVM_600
            )
            vm_seq.register_contract(
                AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-pad", pad_outpoint, role="sentinel_pad", network="regtest", profile=CONTRACT_BITVM_600
            )
            oracle_cids: list[str] = []
            for m_idx in range(5):
                ocid = f"beta-oracle-{m_idx}"
                oop = f"{hashlib.sha256(f'SHRINCVM09/BETA01/ORACLE/{m_idx}'.encode()).hexdigest()}:{m_idx}"
                vm_seq.register_contract(
                    AppId.LIGHTNINGER_BETA, ocid, oop, role="oracle_member", network="regtest", profile=BXMSS_4_PROFILE
                )
                oracle_cids.append(ocid)

            # 8 deterministic price steps for CH_BETA_SEQ_01 seq 0 -> 8
            seq_prices = (101_000, 102_200, 105_000, 110_000, 118_000, 128_000, 140_000, 150_000)
            cur_state_root = canonical_sha256({"channel": "CH_BETA_SEQ_01", "seq": 0}, domain_prefix="SHRINCVM09/BETA01-GENESIS/v1")
            cur_null_root = canonical_sha256({"channel": "CH_BETA_SEQ_01", "null": 0}, domain_prefix="SHRINCVM09/BETA01-NULL-GENESIS/v1")

            def _execute_seq_step(
                active_vm: ShrincsAppVm,
                step_num: int,
                price_usd: int,
                *,
                admit_only: bool = False,
            ) -> tuple[BetaBatchSlot, TransitionResult | None, AppTransition]:
                nonlocal cur_state_root, cur_null_root
                old_seq = step_num - 1
                payout = self.spec.payout_at_price(price_usd)
                old_sr = cur_state_root
                old_nr = cur_null_root
                new_sr, new_nr = _compute_channel_roots(
                    "CH_BETA_SEQ_01", step_num, old_sr, old_nr, payout.long_sats, payout.short_sats, price_usd
                )
                flow = AssetFlow(
                    inputs_sat=(1_201_000,),
                    outputs_sat=(payout.long_sats, payout.short_sats),
                    anchor_fee_sat=330,
                    fee_sat=670,
                )
                state_in = {
                    "channel_label": "CH_BETA_SEQ_01",
                    "old_seq": old_seq,
                    "new_seq": step_num,
                    "old_state_root_hex": old_sr,
                    "new_state_root_hex": new_sr,
                    "old_nullifier_root_hex": old_nr,
                    "new_nullifier_root_hex": new_nr,
                    "long_sats": payout.long_sats,
                    "short_sats": payout.short_sats,
                    "mark_price_usd": price_usd,
                    "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                    "slot_index": (step_num - 1) % 4,
                }
                nonce = f"ch_beta_seq_01:seq:{step_num}"

                # 3-of-5 PQ SHRINCS oracle votes signed via ShrincsAppVm sessions
                votes: list[BetaOracleVoteRecord] = []
                for m_idx in (0, 1, 2):
                    with active_vm.open_session(AppId.LIGHTNINGER_BETA, oracle_cids[m_idx]) as osess:
                        res_ov = osess.submit(
                            action="oracle_attest_slot",
                            state_input={**state_in, "oracle_member_index": m_idx},
                            asset_flow=AssetFlow(inputs_sat=(1_200_000,), outputs_sat=(1_200_000,)),
                            replay_nonce=f"ch_beta_seq_01:oracle:{step_num}:m{m_idx}",
                        )
                        _track_tr(res_ov)
                        assert res_ov.envelope is not None
                        votes.append(
                            BetaOracleVoteRecord(
                                member_index=m_idx,
                                event_id=f"CH_BETA_SEQ_01_S{step_num:02d}",
                                price_usd=price_usd,
                                receipt=res_ov.envelope.sign_receipt,
                            )
                        )

                # Short participant co-signs through ShrincsAppVm
                with active_vm.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-short") as ssess:
                    res_short = ssess.submit(
                        action="channel_cosign",
                        state_input=state_in,
                        asset_flow=flow,
                        replay_nonce=f"{nonce}:short",
                    )
                    _track_tr(res_short)
                    assert res_short.envelope is not None
                    short_rec = res_short.envelope.sign_receipt

                slot_digest = canonical_sha256(
                    {
                        "slot_label": f"CH_BETA_SEQ_01_S{step_num:02d}",
                        "old_seq": old_seq,
                        "new_seq": step_num,
                        "old_state_root_hex": old_sr,
                        "new_state_root_hex": new_sr,
                        "old_nullifier_root_hex": old_nr,
                        "new_nullifier_root_hex": new_nr,
                        "long_sats": payout.long_sats,
                        "short_sats": payout.short_sats,
                    },
                    domain_prefix="SHRINCVM09/BETA01-SLOT/v1",
                )

                with active_vm.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-long") as lsess:
                    tr_long = lsess.prepare(
                        action="channel_update",
                        state_input=state_in,
                        asset_flow=flow,
                        replay_nonce=nonce,
                    )
                    if admit_only:
                        adm_res = lsess.admit(tr_long)
                        assert adm_res.http_status == 202
                        cur_state_root, cur_null_root = new_sr, new_nr
                        slot = BetaBatchSlot(
                            slot_index=(step_num - 1) % 4,
                            slot_label=f"CH_BETA_SEQ_01_S{step_num:02d}",
                            is_sentinel_pad=False,
                            old_seq=old_seq,
                            new_seq=step_num,
                            old_state_root_hex=old_sr,
                            new_state_root_hex=new_sr,
                            old_nullifier_root_hex=old_nr,
                            new_nullifier_root_hex=new_nr,
                            asset_flow=flow,
                            long_receipt=None,
                            short_receipt=short_rec,
                            oracle_votes=tuple(votes),
                            slot_digest_hex=slot_digest,
                        )
                        return slot, adm_res, tr_long
                    res_long = active_vm.execute_transition(tr_long)
                    _track_tr(res_long)
                    assert res_long.envelope is not None
                    cur_state_root, cur_null_root = new_sr, new_nr
                    slot = BetaBatchSlot(
                        slot_index=(step_num - 1) % 4,
                        slot_label=f"CH_BETA_SEQ_01_S{step_num:02d}",
                        is_sentinel_pad=False,
                        old_seq=old_seq,
                        new_seq=step_num,
                        old_state_root_hex=old_sr,
                        new_state_root_hex=new_sr,
                        old_nullifier_root_hex=old_nr,
                        new_nullifier_root_hex=new_nr,
                        asset_flow=flow,
                        long_receipt=res_long.envelope.sign_receipt,
                        short_receipt=short_rec,
                        oracle_votes=tuple(votes),
                        slot_digest_hex=slot_digest,
                    )
                    return slot, res_long, tr_long

            # --- Step 2a: seq 0 -> 4 batched into `batch_00001_seq_k4_m4` (K=4, m=4) ---
            batch1_slots: list[BetaBatchSlot] = []
            tr_seq1_original: AppTransition | None = None
            for step_i in range(1, 5):
                sl, _, tr_i = _execute_seq_step(vm_seq, step_i, seq_prices[step_i - 1], admit_only=False)
                batch1_slots.append(sl)
                if step_i == 1:
                    tr_seq1_original = tr_i
            assert tr_seq1_original is not None
            seq4_root_hex = cur_state_root

            art_b1, rec_b1, da_b1, _ = _prove_batch_whir(
                vm_seq, "batch_00001_seq_k4_m4", [s.slot_digest_hex for s in batch1_slots], batch_k=4
            )
            p4_b1 = self.verify_batch_four_predicates(
                vm=vm_seq, slots=batch1_slots, batch_k=4, sequential_mode=True, artifact=art_b1
            )
            assert p4_b1["ok"] and p4_b1["applied_settlements"] == 4, p4_b1

            b1_anchor_payload = b"SHZ9B1\x04" + bytes.fromhex(seq4_root_hex)[:32] + bytes.fromhex(art_b1.proof_sha256)[:32]
            r_b1_anchor = ctx.mine_op_return_anchor("BETA01_SEQ_BATCH1_K4_M4_ANCHOR", b1_anchor_payload)
            txs.append(r_b1_anchor)

            with vm_seq.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-batch") as bsess:
                res_b1 = bsess.submit(
                    action="commit_whir_batch",
                    state_input={
                        "channel_label": "CH_BETA_SEQ_01",
                        "old_seq": 0,
                        "new_seq": 4,
                        "old_state_root_hex": batch1_slots[0].old_state_root_hex,
                        "new_state_root_hex": seq4_root_hex,
                        "old_nullifier_root_hex": batch1_slots[0].old_nullifier_root_hex,
                        "new_nullifier_root_hex": cur_null_root,
                        "long_sats": self.spec.payout_at_price(seq_prices[3]).long_sats,
                        "short_sats": self.spec.payout_at_price(seq_prices[3]).short_sats,
                        "mark_price_usd": seq_prices[3],
                        "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                        "batch_id": "batch_00001_seq_k4_m4",
                        "batch_k": 4,
                        "active_slots": 4,
                        "pad_slots": 0,
                        "l1_anchor_txid": r_b1_anchor["txid"],
                    },
                    asset_flow=AssetFlow(
                        inputs_sat=(1_201_000,),
                        outputs_sat=(self.spec.payout_at_price(seq_prices[3]).long_sats, self.spec.payout_at_price(seq_prices[3]).short_sats),
                        anchor_fee_sat=330,
                        fee_sat=670,
                    ),
                    replay_nonce="batch_00001_seq_k4_m4",
                    require_proof=True,
                    proof_receipt_digest=rec_b1.content_sha256,
                )
                _track_tr(res_b1)
                assert res_b1.envelope is not None
                assert res_b1.envelope.sign_receipt.slot == 0
                assert res_b1.envelope.sign_receipt.tier == "primary"
                assert res_b1.envelope.sign_receipt.signature_bytes == 564

            # --- Step 2b: Abrupt crash after WAL fsync on seq 4 -> 5 -> deterministic recovery on 596 B reserve leaf ---
            slot5_pending, adm_s5, _ = _execute_seq_step(vm_seq, 5, seq_prices[4], admit_only=True)
            assert adm_s5 is not None and adm_s5.http_status == 202
            art_b2, rec_b2, da_b2, _ = _prove_batch_whir(
                vm_seq, "batch_00002_seq_k1_m1", [slot5_pending.slot_digest_hex], batch_k=1
            )
            with vm_seq.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-batch") as bsess:
                tr_b2_pending = bsess.prepare(
                    action="commit_whir_batch",
                    state_input={
                        "channel_label": "CH_BETA_SEQ_01",
                        "old_seq": 4,
                        "new_seq": 5,
                        "old_state_root_hex": slot5_pending.old_state_root_hex,
                        "new_state_root_hex": slot5_pending.new_state_root_hex,
                        "old_nullifier_root_hex": slot5_pending.old_nullifier_root_hex,
                        "new_nullifier_root_hex": slot5_pending.new_nullifier_root_hex,
                        "long_sats": self.spec.payout_at_price(seq_prices[4]).long_sats,
                        "short_sats": self.spec.payout_at_price(seq_prices[4]).short_sats,
                        "mark_price_usd": seq_prices[4],
                        "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                        "batch_id": "batch_00002_seq_k1_m1",
                        "batch_k": 1,
                        "active_slots": 1,
                        "pad_slots": 0,
                    },
                    asset_flow=slot5_pending.asset_flow,
                    replay_nonce="batch_00002_seq_k1_m1",
                    require_proof=True,
                )
                adm_b2 = bsess.admit(tr_b2_pending, proof_receipt_digest=rec_b2.content_sha256)
                assert adm_b2.http_status == 202

            # Abruptly halt VM stranding primary slot 1 (564 B) on `ch-beta-seq-01-batch`!
            crash_meta = vm_seq.simulate_abrupt_crash(
                strand_contract_keys=(h_batch.contract_key,),
                reason="beta01_abrupt_crash_after_wal_fsync_seq4_to_5",
            )
            assert crash_meta["stranded_contracts"][0]["stranded_slot"] == 1

            # Fresh restart: verifies ALL DA blobs SHA-256 on disk, escalates stranded primary slot 1 -> 596 B reserve slot 2,
            # and drains both pending WAL items (`seq 4->5` + `batch_00002_seq_k1_m1`) without loss or duplication!
            vm_seq, rec_rep = ShrincsAppVm.restart_and_recover(
                seq_vm_dir,
                handlers=(self,),
                policy=policy,
                authority_id=seq_auth_id,
                chain_id=seq_chain_id,
                reference_path=reference_path,
                drain_pending=True,
            )
            assert rec_rep.status == "RECOVERED"
            assert rec_rep.pending_drained_count == 2
            assert h_batch.contract_key in rec_rep.escalated_contracts
            assert rec_rep.stateless_cliff_avoided is True
            assert rec_rep.ledger_integrity_ok is True

            drained_s5 = rec_rep.drained_results[0]
            drained_b2 = rec_rep.drained_results[1]
            _track_tr(drained_s5)
            _track_tr(drained_b2)
            assert drained_s5.envelope is not None and drained_b2.envelope is not None
            assert drained_b2.envelope.sign_receipt.slot == 2
            assert drained_b2.envelope.sign_receipt.tier == "reserve"
            assert drained_b2.envelope.sign_receipt.signature_bytes == 596
            assert drained_b2.status == "RECOVERED_COMMITTED"

            slot5_committed = dataclasses.replace(slot5_pending, long_receipt=drained_s5.envelope.sign_receipt)
            p4_b2 = self.verify_batch_four_predicates(
                vm=vm_seq, slots=[slot5_committed], batch_k=1, sequential_mode=True, artifact=art_b2
            )
            assert p4_b2["ok"] and p4_b2["applied_settlements"] == 1, p4_b2

            b2_anchor_payload = b"SHZ9B2\x01" + bytes.fromhex(slot5_committed.new_state_root_hex)[:32] + bytes.fromhex(art_b2.proof_sha256)[:32]
            r_b2_anchor = ctx.mine_op_return_anchor("BETA01_SEQ_BATCH2_K1_M1_ANCHOR", b2_anchor_payload)
            txs.append(r_b2_anchor)

            # --- Step 2c: Cross-restart replay `seq 0->1` (409) & tampered `old_state_root` on `seq 5->6` (422) ---
            _, current_lane_tip = vm_seq.lane_tip(ch_outpoint)
            svc2_status = 0
            svc2_detail = ""
            try:
                vm_seq.admit_pending(
                    dataclasses.replace(
                        tr_seq1_original,
                        epoch=vm_seq.next_epoch,
                        prev_state_root=current_lane_tip,
                    )
                )
                raise AssertionError("cross-restart replay must fail with 409")
            except ReplayRejectedError as exc:
                svc2_status = exc.http_status
                svc2_detail = f"HTTP {exc.http_status} {exc.code}: {exc.message}"
            assert svc2_status == 409

            svc3_status = 0
            svc3_detail = ""
            try:
                with vm_seq.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-long") as lsess:
                    bad_tr_s6 = lsess.prepare(
                        action="channel_update",
                        state_input={
                            "channel_label": "CH_BETA_SEQ_01",
                            "old_seq": 5,
                            "new_seq": 6,
                            "old_state_root_hex": "ff" * 32,
                            "new_state_root_hex": "ee" * 32,
                            "old_nullifier_root_hex": cur_null_root,
                            "new_nullifier_root_hex": "dd" * 32,
                            "long_sats": 400_000,
                            "short_sats": 800_000,
                            "mark_price_usd": seq_prices[5],
                            "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                        },
                        asset_flow=AssetFlow(inputs_sat=(1_201_000,), outputs_sat=(400_000, 800_000), anchor_fee_sat=330, fee_sat=670),
                        replay_nonce="ch_beta_seq_01:seq:6:tampered_tip",
                        prev_state_root="ff" * 32,  # broken state binding!
                    )
                    vm_seq.admit_pending(bad_tr_s6)
                raise AssertionError("tampered old_state_root must fail with 422")
            except BrokenStateBindingError as exc:
                svc3_status = exc.http_status
                svc3_detail = f"HTTP {exc.http_status} {exc.code}: {exc.message}"
            assert svc3_status == 422

            # --- Step 2d: seq 5 -> 8 (3 active + 1 canonical sentinel pad) -> `batch_00003_seq_k4_m3` ---
            batch3_active: list[BetaBatchSlot] = []
            for step_i in range(6, 9):
                sl, _, _ = _execute_seq_step(vm_seq, step_i, seq_prices[step_i - 1], admit_only=False)
                batch3_active.append(sl)
            seq8_root_hex = cur_state_root

            # Canonical zero-effect sentinel pad slot committed on ShrincsAppVm (`INV-8` + `AB5`)
            with vm_seq.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-pad") as psess:
                res_pad = psess.submit_sentinel_pad(replay_nonce="batch_00003_seq_k4_m3:sentinel_pad")
                _track_tr(res_pad)

            sentinel_slot = BetaBatchSlot(
                slot_index=3,
                slot_label="SENTINEL_PAD_SLOT_3",
                is_sentinel_pad=True,
                old_seq=0,
                new_seq=0,
                old_state_root_hex="00" * 32,
                new_state_root_hex="00" * 32,
                old_nullifier_root_hex="00" * 32,
                new_nullifier_root_hex="00" * 32,
                asset_flow=AssetFlow(inputs_sat=(), outputs_sat=(), anchor_fee_sat=0, fee_sat=0),
                slot_digest_hex=CANONICAL_SENTINEL_SLOT_DIGEST,
                sentinel_state=make_canonical_sentinel_state(),
            )
            batch3_slots = [*batch3_active, sentinel_slot]

            art_b3, rec_b3, da_b3, _ = _prove_batch_whir(
                vm_seq, "batch_00003_seq_k4_m3", [s.slot_digest_hex for s in batch3_active], batch_k=4
            )
            p4_b3 = self.verify_batch_four_predicates(
                vm=vm_seq, slots=batch3_slots, batch_k=4, sequential_mode=True, artifact=art_b3
            )
            assert p4_b3["ok"] and p4_b3["applied_settlements"] == 3 and p4_b3["pad_slots"] == 1, p4_b3

            b3_anchor_payload = b"SHZ9B3\x03" + bytes.fromhex(seq8_root_hex)[:32] + bytes.fromhex(art_b3.proof_sha256)[:32]
            r_b3_anchor = ctx.mine_op_return_anchor("BETA01_SEQ_BATCH3_K4_M3_ANCHOR", b3_anchor_payload)
            txs.append(r_b3_anchor)

            final_payout = self.spec.payout_at_price(seq_prices[7])  # $150,000 -> 533,333 / 666,667
            assert final_payout.long_sats == 533_333 and final_payout.short_sats == 666_667

            with vm_seq.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-batch") as bsess:
                res_b3 = bsess.submit(
                    action="commit_whir_batch",
                    state_input={
                        "channel_label": "CH_BETA_SEQ_01",
                        "old_seq": 5,
                        "new_seq": 8,
                        "old_state_root_hex": batch3_active[0].old_state_root_hex,
                        "new_state_root_hex": seq8_root_hex,
                        "old_nullifier_root_hex": batch3_active[0].old_nullifier_root_hex,
                        "new_nullifier_root_hex": cur_null_root,
                        "long_sats": final_payout.long_sats,
                        "short_sats": final_payout.short_sats,
                        "mark_price_usd": seq_prices[7],
                        "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                        "batch_id": "batch_00003_seq_k4_m3",
                        "batch_k": 4,
                        "active_slots": 3,
                        "pad_slots": 1,
                        "l1_anchor_txid": r_b3_anchor["txid"],
                    },
                    asset_flow=AssetFlow(
                        inputs_sat=(1_201_000,),
                        outputs_sat=(final_payout.long_sats, final_payout.short_sats),
                        anchor_fee_sat=330,
                        fee_sat=670,
                    ),
                    replay_nonce="batch_00003_seq_k4_m3",
                    require_proof=True,
                    proof_receipt_digest=rec_b3.content_sha256,
                )
                _track_tr(res_b3)
                assert res_b3.envelope is not None and res_b3.envelope.sign_receipt.slot == 3
                assert res_b3.envelope.sign_receipt.signature_bytes == 596

            # --- Step 2e: Live Optimistic CSV(6) Close on Core 31.1 Regtest ---
            _, long_spk = ctx.new_bech32m_address()
            _, short_spk = ctx.new_bech32m_address()
            close_rev_hash = hashlib.sha256(b"SHRINCVM09/BETA01/CSV6-CHALLENGE-HASH").digest()
            csv6_tree, _ = build_commitment_local_taptree(close_rev_hash, self.short_xonly, self.long_xonly, csv_blocks=6)
            lf_fund = self.funding_tree.leaves["CHANNEL_2OF2"]
            vin_assert = [TxIn(ch_fund_txid, ch_fund_vout, sequence=0xFFFFFFFD)]
            vout_assert = [TxOut(1_205_000, csv6_tree.script_pubkey)]
            sh_assert = taproot_sighash(2, vin_assert, vout_assert, [ch_fund_prev], 0, leaf_hash=lf_fund.leaf_hash)
            as1, as0 = _sign_2of2_ordered(sh_assert, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_csv6_assert = tx_metrics(
                2, vin_assert, vout_assert, [[as1, as0, lf_fund.script, self.funding_tree.control_block("CHANNEL_2OF2")]]
            )
            r_csv6_assert = ctx.submit_tx("BETA01_SEQ_CSV6_ASSERT_MINED", str(m_csv6_assert["raw_hex"]), m_csv6_assert, mine=True)
            assert r_csv6_assert["mempool_allowed"] and r_csv6_assert["block_accepted"]
            txs.append(r_csv6_assert)

            csv6_prev = PrevOut(1_205_000, csv6_tree.script_pubkey)
            lf_del = csv6_tree.leaves["DELAYED_TO_LOCAL"]
            vin_pay = [TxIn(r_csv6_assert["txid"], 0, sequence=6)]
            vout_pay = [TxOut(final_payout.long_sats, long_spk), TxOut(final_payout.short_sats, short_spk)]
            sh_pay = taproot_sighash(2, vin_pay, vout_pay, [csv6_prev], 0, leaf_hash=lf_del.leaf_hash)
            m_csv6_pay = tx_metrics(
                2, vin_pay, vout_pay, [[schnorr_sign(sh_pay, self.long_sec), lf_del.script, csv6_tree.control_block("DELAYED_TO_LOCAL")]]
            )
            ctx.mine_blocks(3)
            r_csv6_prem = ctx.submit_tx("BETA01_CTRL_PREMATURE_CSV6_CLOSE", str(m_csv6_pay["raw_hex"]), m_csv6_pay, mine=False)
            assert not r_csv6_prem["mempool_allowed"]
            txs.append(r_csv6_prem)

            ctx.mine_blocks(3)
            r_csv6_pay = ctx.submit_tx("BETA01_SEQ_CSV6_FINAL_PAYOUT_MINED", str(m_csv6_pay["raw_hex"]), m_csv6_pay, mine=True)
            assert r_csv6_pay["mempool_allowed"] and r_csv6_pay["block_accepted"]
            assert ctx.get_tx_vout_sats(r_csv6_pay["txid"]) == [533_333, 666_667]
            txs.append(r_csv6_pay)

            # --- Step 2f: Offline Cold Replay-Audit (`3/3` Batches + `3/3` DA Blobs) ---
            cold_batch_reports: list[dict[str, Any]] = []
            for bid, art_orig, rec_orig, da_sha in (
                ("batch_00001_seq_k4_m4", art_b1, rec_b1, da_b1),
                ("batch_00002_seq_k1_m1", art_b2, rec_b2, da_b2),
                ("batch_00003_seq_k4_m3", art_b3, rec_b3, da_b3),
            ):
                disk_envelope = json.loads(vm_seq.da_store.get(da_sha).decode("utf-8"))
                disk_bytes = bytes.fromhex(str(disk_envelope["proof_bytes_hex"]))
                assert compute_proof_sha256(disk_bytes) == art_orig.proof_sha256
                cold_art = dataclasses.replace(
                    art_orig,
                    proof_bytes=disk_bytes,
                    proof_sha256=compute_proof_sha256(disk_bytes),
                )
                tc0 = time.perf_counter()
                c_ok, c_rec = WhirProofBackend.cold_replay_verify(cold_art, rec_orig, policy=self.strict_proof_policy)
                tc_ms = (time.perf_counter() - tc0) * 1000.0
                total_proof_verify_ms += tc_ms
                assert c_ok and c_rec == rec_orig
                cold_batch_reports.append(
                    {
                        "batch_id": bid,
                        "batch_k": art_orig.batch_k,
                        "active_slots": art_orig.active_slots,
                        "da_blob_sha256": da_sha,
                        "cold_replay_passed": True,
                        "cold_verify_ms": round(tc_ms, 3),
                    }
                )
            da_full_audit = vm_seq.da_store.verify_all(expected_digests=[da_b1, da_b2, da_b3])
            assert da_full_audit["ok"] is True

            final_lane_seq, final_lane_root = vm_seq.lane_tip(ch_outpoint)
            assert final_lane_seq == 8

            phase2_report = {
                "channel_id": "CH_BETA_SEQ_01",
                "steps_committed": final_lane_seq,
                "seq4_pre_crash_state_root_hex": seq4_root_hex,
                "seq8_final_state_root_hex": seq8_root_hex,
                "vm_lane_tip_root_hex": final_lane_root,
                "crash_recovery": {
                    "stranded_primary_slot": 1,
                    "escalated_reserve_slot": 2,
                    "escalated_sig_bytes": 596,
                    "pending_drained_count": rec_rep.pending_drained_count,
                    "stateless_cliff_avoided": rec_rep.stateless_cliff_avoided,
                    "da_blobs_verified_on_restart": rec_rep.da_blobs_verified,
                },
                "cross_restart_replay_http_code": svc2_status,
                "stale_root_http_code": svc3_status,
                "l1_anchor_txids": {
                    "batch_00001_seq_k4_m4": r_b1_anchor["txid"],
                    "batch_00002_seq_k1_m1": r_b2_anchor["txid"],
                    "batch_00003_seq_k4_m3": r_b3_anchor["txid"],
                },
                "final_l1_csv6_close": {
                    "assertion_txid": r_csv6_assert["txid"],
                    "assertion_vsize": r_csv6_assert["vsize"],
                    "final_payout_txid": r_csv6_pay["txid"],
                    "final_payout_vsize": r_csv6_pay["vsize"],
                    "total_vbytes": r_csv6_assert["vsize"] + r_csv6_pay["vsize"],
                    "payouts_sat": {"long_sats": 533_333, "short_sats": 666_667},
                },
                "cold_replay_audit": {
                    "batches_replayed": len(cold_batch_reports),
                    "batches_passed": sum(1 for r in cold_batch_reports if r["cold_replay_passed"]),
                    "da_blobs_verified": 3,
                    "total_vm_da_blobs_verified": da_full_audit["blobs_verified"],
                    "batch_reports": cold_batch_reports,
                },
            }

            # ==================================================================
            # PHASE 3: COMPLETE 17/17 OPERATIONAL & CRYPTOGRAPHIC CONTROLS
            # ==================================================================
            controls: list[dict[str, Any]] = []

            def _add_ctrl(cid: str, cat: str, passed: bool, detail: str) -> None:
                assert passed, f"Control {cid} FAILED: {detail}"
                controls.append({"control_id": cid, "category": cat, "passed": True, "detail": detail})

            # SVC1_BACKPRESSURE_QUEUE_BOUND: max_queue_depth=3 -> [202, 202, 202, 429]
            vm_bp = ShrincsAppVm(
                Path(work_dir) / "beta01_svc1_bp",
                policy=AppAuthorizationPolicy(max_queue_depth=3),
                handlers=(self,),
                authority_id="beta01-svc1-auth",
                chain_id="beta01-svc1-chain",
                reference_path=reference_path,
            )
            bp_codes: list[int] = []
            for idx in range(4):
                bcid = f"bp-ch-{idx:02d}"
                bop = f"{(0x70 + idx):02x}" * 32 + f":{idx}"
                vm_bp.register_contract(AppId.LIGHTNINGER_BETA, bcid, bop, role="batch_operator", network="regtest")
                _, btip = vm_bp.lane_tip(bop)
                btr = AppTransition(
                    app_id=AppId.LIGHTNINGER_BETA,
                    contract_id=bcid,
                    funding_outpoint=bop,
                    epoch=idx + 1,
                    action="channel_update",
                    prev_state_root=btip,
                    next_state={
                        "channel_label": bcid,
                        "old_seq": 0,
                        "new_seq": 1,
                        "old_state_root_hex": "10" * 32,
                        "new_state_root_hex": "20" * 32,
                        "old_nullifier_root_hex": "30" * 32,
                        "new_nullifier_root_hex": "40" * 32,
                        "long_sats": 50_000,
                        "short_sats": 50_000,
                        "mark_price_usd": 100_000,
                        "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                    },
                    asset_flow=AssetFlow(inputs_sat=(101_000,), outputs_sat=(50_000, 50_000), anchor_fee_sat=330, fee_sat=670),
                    replay_nonce=f"svc1-bp-{idx}",
                )
                try:
                    bp_codes.append(vm_bp.admit_pending(btr).http_status)
                except BackpressureQueueFullError as exc:
                    bp_codes.append(exc.http_status)
            _add_ctrl(
                "SVC1_BACKPRESSURE_QUEUE_BOUND",
                "service_backpressure",
                bp_codes == [202, 202, 202, 429],
                f"HTTP status sequence {bp_codes} at max_queue_depth=3",
            )

            # SVC2_CROSS_RESTART_REPLAY_PROTECTION (captured live in Phase 2)
            _add_ctrl("SVC2_CROSS_RESTART_REPLAY_PROTECTION", "service_replay", svc2_status == 409, svc2_detail)

            # SVC3_BROKEN_SEQUENTIAL_STATE_BINDING (captured live in Phase 2)
            _add_ctrl("SVC3_BROKEN_SEQUENTIAL_STATE_BINDING", "service_state_binding", svc3_status == 422, svc3_detail)

            # SVC4_VALUE_AND_FEE_BUDGET_CEILINGS (20M > 10M sat value cap; 25k > 10k sat fee cap)
            val_cap_code = 0
            fee_cap_code = 0
            with vm_seq.open_session(AppId.LIGHTNINGER_BETA, "ch-beta-seq-01-long") as lsess:
                try:
                    lsess.admit(
                        lsess.prepare(
                            action="channel_update",
                            state_input={
                                "channel_label": "CH_BETA_SEQ_01",
                                "old_seq": 8,
                                "new_seq": 9,
                                "old_state_root_hex": seq8_root_hex,
                                "new_state_root_hex": "11" * 32,
                                "old_nullifier_root_hex": cur_null_root,
                                "new_nullifier_root_hex": "22" * 32,
                                "long_sats": 10_000_000,
                                "short_sats": 10_000_000,
                                "mark_price_usd": 150_000,
                                "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                            },
                            asset_flow=AssetFlow(inputs_sat=(20_000_000,), outputs_sat=(10_000_000, 10_000_000), fee_sat=0),
                            replay_nonce="svc4-value-cap",
                        )
                    )
                except BudgetExceededError as exc:
                    assert exc.budget_kind == "value"
                    val_cap_code = exc.http_status
                try:
                    lsess.admit(
                        lsess.prepare(
                            action="channel_update",
                            state_input={
                                "channel_label": "CH_BETA_SEQ_01",
                                "old_seq": 8,
                                "new_seq": 9,
                                "old_state_root_hex": seq8_root_hex,
                                "new_state_root_hex": "33" * 32,
                                "old_nullifier_root_hex": cur_null_root,
                                "new_nullifier_root_hex": "44" * 32,
                                "long_sats": 500_000,
                                "short_sats": 500_000,
                                "mark_price_usd": 150_000,
                                "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                            },
                            asset_flow=AssetFlow(inputs_sat=(1_025_000,), outputs_sat=(500_000, 500_000), anchor_fee_sat=5_000, fee_sat=20_000),
                            replay_nonce="svc4-fee-cap",
                        )
                    )
                except BudgetExceededError as exc:
                    assert exc.budget_kind == "fee"
                    fee_cap_code = exc.http_status
            _add_ctrl(
                "SVC4_VALUE_AND_FEE_BUDGET_CEILINGS",
                "service_budget",
                val_cap_code == 422 and fee_cap_code == 422,
                f"Value cap rejected ({val_cap_code} VALUE_BUDGET_EXCEEDED), Fee cap rejected ({fee_cap_code} FEE_BUDGET_EXCEEDED)",
            )

            # SVC5_PINNED_AND_HOSTILE_CONFIG_AUDIT
            hostile_rejected = 0
            for factory in (
                lambda: AppAuthorizationPolicy(allowed_networks=("mainnet",)),
                lambda: AppAuthorizationPolicy(allowed_networks=("testnet4",)),
                lambda: AppAuthorizationPolicy(max_hot_sig_bytes=600),
                lambda: SdkBoundaryFlags(testnet4_deployment_approved=True),
                lambda: SdkBoundaryFlags(custody_authorized=True),
                lambda: SdkBoundaryFlags(mainnet_allowed=True),
            ):
                try:
                    factory()
                except HostilePolicyError:
                    hostile_rejected += 1
            # Also check K=8, K=16, and relaxed p24 rejected by ProofAdmissionGate
            p24_prof = dataclasses.replace(WHIR_BETA_K124_PROFILE, profile_id="r2_f6_4_p24", l1_interactive_bits=93.11)
            _, rec_p24 = self.gate.prove_and_admit(
                ProofRequest(app_id=AppId.LIGHTNINGER_BETA.value, statement_digest_hex="ab" * 32), p24_prof
            )
            svc5_ok = hostile_rejected == 6 and not rec_p24.admitted and len(disallowed_rungs_rejected) == 2
            _add_ctrl(
                "SVC5_PINNED_AND_HOSTILE_CONFIG_AUDIT",
                "service_config",
                svc5_ok,
                "regtest policy PASS; mainnet, testnet4, 600B sig, boundary bypasses, r2_f6_4_p24, K=8, K=16 ALL REJECTED",
            )

            # SVC6_CORRUPTED_DA_BLOB_FAIL_CLOSED (on isolated clone of seq_vm_dir so live dir stays intact!)
            tamper_dir = Path(work_dir) / "beta01_svc6_tamper_clone"
            shutil.copytree(seq_vm_dir, tamper_dir)
            tamper_blob = tamper_dir / "da_store" / f"{da_b2}.blob"
            orig_b = tamper_blob.read_bytes()
            tamper_blob.write_bytes(bytes([orig_b[0] ^ 0x01]) + orig_b[1:])
            svc6_startup_failed = False
            svc6_code = ""
            try:
                ShrincsAppVm.restart_and_recover(
                    tamper_dir,
                    handlers=(self,),
                    policy=policy,
                    authority_id=seq_auth_id,
                    chain_id=seq_chain_id,
                    reference_path=reference_path,
                )
            except DaIntegrityError as exc:
                svc6_startup_failed = True
                svc6_code = exc.code
            # Also verify ProofAdmissionGate rejects mutated DA bytes against pinned proof_sha256
            flipped_proof = bytes([art_b2.proof_bytes[0] ^ 0x01]) + art_b2.proof_bytes[1:]
            svc6_gate_rec = self.gate.verify_and_admit(
                dataclasses.replace(art_b2, proof_bytes=flipped_proof),
                WHIR_BETA_K124_PROFILE,
            )
            _add_ctrl(
                "SVC6_CORRUPTED_DA_BLOB_FAIL_CLOSED",
                "service_da_integrity",
                svc6_startup_failed and not svc6_gate_rec.admitted,
                f"1-bit DA blob tamper rejected on startup ({svc6_code}) & ProofAdmissionGate ({svc6_gate_rec.failure_reason})",
            )

            # SVC7_DETERMINISTIC_RESTART_RECOVERY (verified in Phase 2!)
            _add_ctrl(
                "SVC7_DETERMINISTIC_RESTART_RECOVERY",
                "service_recovery",
                rec_rep.pending_drained_count == 2 and final_lane_seq == 8 and rec_rep.stateless_cliff_avoided,
                f"Recovered pending seq 4->5 + batch_00002 on 596 B reserve leaf (slot 2); final seq=8 root={seq8_root_hex[:16]}...",
            )

            # SVC8_STATUS_UI_CLI_AND_CUSTODY_BOUNDARY
            status_view = self.status_report(
                committed_batches=3,
                channel_tip_seq=final_lane_seq,
                channel_tip_root_hex=seq8_root_hex,
                queue_depth=vm_seq.pending_queue_depth,
            )
            bf = status_view["boundary_flags"]
            svc8_ok = (
                bf["custody_authorized"] is False
                and bf["stock_consensus_verifies_whir_proof"] is False
                and bf["testnet4_deployment_approved"] is False
                and bf["mainnet_allowed"] is False
                and "custody_authorized=false" in status_view["cli_status_line"]
                and "stock_consensus_verifies_whir_proof=false" in status_view["cli_status_line"]
            )
            _add_ctrl(
                "SVC8_STATUS_UI_CLI_AND_CUSTODY_BOUNDARY",
                "service_custody_boundary",
                svc8_ok,
                status_view["cli_status_line"],
            )

            # AB1_CONSERVATION_TAMPER_SLOT3 (+1 sat inflation in slot 3 of batch 1)
            ab1_slots = list(batch1_slots)
            s3_orig = ab1_slots[3]
            ab1_slots[3] = dataclasses.replace(
                s3_orig,
                asset_flow=AssetFlow(
                    inputs_sat=s3_orig.asset_flow.inputs_sat,
                    outputs_sat=(s3_orig.asset_flow.outputs_sat[0] + 1, s3_orig.asset_flow.outputs_sat[1]),
                    anchor_fee_sat=s3_orig.asset_flow.anchor_fee_sat,
                    fee_sat=s3_orig.asset_flow.fee_sat,
                ),
            )
            ab1_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=ab1_slots, batch_k=4, sequential_mode=True, artifact=art_b1
            )
            _add_ctrl(
                "AB1_CONSERVATION_TAMPER_SLOT3",
                "preserved_whir_batch01_negative_control",
                not ab1_res["ok"] and ab1_res["applied_settlements"] == 0,
                f"applied_settlements=0, reason={ab1_res['reason']}",
            )

            # AB2_SHRINCS_AUTH_TAMPER_SLOT2 (1-bit flip in slot 2 long SHRINCS signature!)
            ab2_slots = list(batch1_slots)
            s2_orig = ab2_slots[2]
            assert s2_orig.long_receipt is not None
            mut_sig = s2_orig.long_receipt.signature[:-1] + bytes([s2_orig.long_receipt.signature[-1] ^ 0x01])
            bad_long_rec = dataclasses.replace(
                s2_orig.long_receipt,
                signature_hex=mut_sig.hex(),
                signature_sha256=hashlib.sha256(mut_sig).hexdigest(),
            )
            ab2_slots[2] = dataclasses.replace(s2_orig, long_receipt=bad_long_rec)
            ab2_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=ab2_slots, batch_k=4, sequential_mode=True, artifact=art_b1
            )
            _add_ctrl(
                "AB2_SHRINCS_AUTH_TAMPER_SLOT2",
                "preserved_whir_batch01_negative_control",
                not ab2_res["ok"] and ab2_res["applied_settlements"] == 0,
                f"applied_settlements=0, reason={ab2_res['reason']}",
            )

            # AB3_ORACLE_EQUIVOCATION_SLOT1 (member 1 signs conflicting prices 102200 vs 102700!)
            ab3_slots = list(batch1_slots)
            s1_orig = ab3_slots[1]
            with vm_seq.open_session(AppId.LIGHTNINGER_BETA, oracle_cids[1]) as o1sess:
                res_conf = o1sess.submit(
                    action="oracle_attest_slot",
                    state_input={
                        "channel_label": "CH_BETA_SEQ_01",
                        "old_seq": 1,
                        "new_seq": 2,
                        "old_state_root_hex": s1_orig.old_state_root_hex,
                        "new_state_root_hex": s1_orig.new_state_root_hex,
                        "old_nullifier_root_hex": s1_orig.old_nullifier_root_hex,
                        "new_nullifier_root_hex": s1_orig.new_nullifier_root_hex,
                        "long_sats": 200_000,
                        "short_sats": 1_000_000,
                        "mark_price_usd": 102_700,
                        "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                        "oracle_member_index": 1,
                    },
                    asset_flow=AssetFlow(inputs_sat=(1_200_000,), outputs_sat=(1_200_000,)),
                    replay_nonce="ab3-oracle-equivocation-m1-102700",
                )
                _track_tr(res_conf)
                assert res_conf.envelope is not None
                conflicting_vote = BetaOracleVoteRecord(
                    member_index=1,
                    event_id="CH_BETA_SEQ_01_S02",
                    price_usd=102_700,
                    receipt=res_conf.envelope.sign_receipt,
                )
            ab3_slots[1] = dataclasses.replace(s1_orig, oracle_votes=(*s1_orig.oracle_votes, conflicting_vote))
            ab3_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=ab3_slots, batch_k=4, sequential_mode=True, artifact=art_b1
            )
            _add_ctrl(
                "AB3_ORACLE_EQUIVOCATION_SLOT1",
                "preserved_whir_batch01_negative_control",
                not ab3_res["ok"] and ab3_res["applied_settlements"] == 0,
                f"applied_settlements=0, reason={ab3_res['reason']}",
            )

            # AB4_WHIR_PROOF_BITFLIP (1-bit flip in SHZW01 proof bytes with recomputed proof_sha256!)
            flip_b = bytearray(art_b3.proof_bytes)
            flip_b[-17] ^= 0x01
            flip_bytes = bytes(flip_b)
            ab4_art = dataclasses.replace(art_b3, proof_bytes=flip_bytes, proof_sha256=compute_proof_sha256(flip_bytes))
            ab4_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=batch3_slots, batch_k=4, sequential_mode=True, artifact=ab4_art
            )
            _add_ctrl(
                "AB4_WHIR_PROOF_BITFLIP",
                "preserved_whir_batch01_negative_control",
                not ab4_res["ok"] and ab4_res["applied_settlements"] == 0,
                f"applied_settlements=0, verdict={ab4_res.get('verdict')}, reason={ab4_res['reason']}",
            )

            # AB5_FORGED_INACTIVE_PADDING_SLOT (mutated sentinel slot in partial K=4 m=3 pad=1 batch!)
            ab5_slots = list(batch3_slots)
            ab5_slots[3] = dataclasses.replace(
                sentinel_slot,
                sentinel_state={**make_canonical_sentinel_state(), "delta_sat": 1},
            )
            ab5_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=ab5_slots, batch_k=4, sequential_mode=True, artifact=art_b3
            )
            # Also confirm ProofAdmissionGate rejects forged sentinel digest directly
            _, ab5_gate_rec = self.gate.prove_and_admit(
                ProofRequest(
                    app_id=AppId.LIGHTNINGER_BETA.value,
                    statement_digest_hex=canonical_sha256({"ab5": True}),
                    batch_k=4,
                    active_slots=3,
                    slot_digests=(*(s.slot_digest_hex for s in batch3_active), "ff" * 32),
                    sentinel_pad_flags=(False, False, False, True),
                ),
                WHIR_BETA_K124_PROFILE,
            )
            _add_ctrl(
                "AB5_FORGED_INACTIVE_PADDING_SLOT",
                "preserved_whir_batch01_negative_control",
                not ab5_res["ok"] and ab5_res["applied_settlements"] == 0 and ab5_gate_rec.verdict == ProofVerdict.REJECTED_BAD_SENTINEL_PAD,
                f"applied_settlements=0, reason={ab5_res['reason']}, gate={ab5_gate_rec.verdict.value}",
            )

            # AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK (broken old_state_root link between slots 1 and 2 in SEQ_K4!)
            ab6_slots = list(batch1_slots)
            ab6_slots[2] = dataclasses.replace(ab6_slots[2], old_state_root_hex="de" * 32)
            ab6_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=ab6_slots, batch_k=4, sequential_mode=True, artifact=art_b1
            )
            _add_ctrl(
                "AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK",
                "preserved_whir_batch01_negative_control",
                not ab6_res["ok"] and ab6_res["applied_settlements"] == 0,
                f"applied_settlements=0, reason={ab6_res['reason']}",
            )

            # AB7A_WRONG_VK_PIN
            ab7a_res = self.verify_batch_four_predicates(
                vm=vm_seq,
                slots=batch1_slots,
                batch_k=4,
                sequential_mode=True,
                artifact=art_b1,
                expected_vk_sha256="aa" * 32,
            )
            _add_ctrl(
                "AB7A_WRONG_VK_PIN",
                "preserved_whir_batch01_negative_control",
                not ab7a_res["ok"] and ab7a_res["applied_settlements"] == 0 and ab7a_res.get("verdict") == ProofVerdict.REJECTED_VK_MISMATCH.value,
                f"applied_settlements=0, verdict={ab7a_res.get('verdict')}, reason={ab7a_res['reason']}",
            )

            # AB7B_WITHHELD_PROOF_DA
            ab7b_art = dataclasses.replace(art_b1, proof_bytes=b"", proof_sha256="")
            ab7b_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=batch1_slots, batch_k=4, sequential_mode=True, artifact=ab7b_art
            )
            _add_ctrl(
                "AB7B_WITHHELD_PROOF_DA",
                "preserved_whir_batch01_negative_control",
                not ab7b_res["ok"] and ab7b_res["applied_settlements"] == 0 and ab7b_res.get("verdict") == ProofVerdict.REJECTED_DATA_UNAVAILABLE.value,
                f"applied_settlements=0, verdict={ab7b_res.get('verdict')}, reason={ab7b_res['reason']}",
            )

            # AB7C_RELAXED_SOUNDNESS_REJECTED (`r2_f6_4_p24` L1=93.11 b < 100.0 b strict gate)
            ab7c_res = self.verify_batch_four_predicates(
                vm=vm_seq, slots=batch1_slots, batch_k=4, sequential_mode=True, artifact=art_b1, profile=p24_prof
            )
            _add_ctrl(
                "AB7C_RELAXED_SOUNDNESS_REJECTED",
                "preserved_whir_batch01_negative_control",
                not ab7c_res["ok"] and ab7c_res["applied_settlements"] == 0 and ab7c_res.get("verdict") == ProofVerdict.REJECTED_SOUNDNESS_POLICY.value,
                f"applied_settlements=0, verdict={ab7c_res.get('verdict')}, reason={ab7c_res['reason']}",
            )

            assert [c["control_id"] for c in controls] == list(LIGHTNINGER_BETA_CONTROL_IDS)

            batch_seq = vm_seq.export_batch_receipt()
            assert batch_seq.batch_receipt.audit_result["ok"] is True
            disk = vm_seq.disk_usage_bytes()
            cur_b, _ = tracemalloc.get_traced_memory()
            peak_b = get_peak_traced_bytes()
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            vm_snap = vm_seq.snapshot_resources(
                label="lightninger_beta_regtest",
                signature_bytes=sum(sig_sizes),
                latency_ms=elapsed_ms,
                peak_memory_kib=peak_b / 1024.0,
                current_memory_kib=cur_b / 1024.0,
            )

            pos_txs = [t for t in txs if "_CTRL_" not in t["id"] and t.get("block_accepted")]
            neg_l1_txs = [t for t in txs if "_CTRL_" in t["id"] and not t["mempool_allowed"]]
            pos_vsizes = [int(t["vsize"]) for t in pos_txs]

            return {
                "app_id": AppId.LIGHTNINGER_BETA.value,
                "status": "PASS",
                "conformance_target": {
                    "repo": "patrickdugan/SatsHedgeZero",
                    "campaign": "LIGHTNINGER-BETA-01",
                    "commit": "beb17f4",
                    "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
                    "l1_interactive_bits": WHIR_BETA_K124_PROFILE.l1_interactive_bits,
                    "l2_non_interactive_bits": WHIR_BETA_K124_PROFILE.l2_non_interactive_bits,
                    "allowed_rungs": list(WHIR_BETA_K124_PROFILE.allowed_batch_rungs),
                    "offchain_auth_upgrade": "SHRINCS stateful FXMSS (<600 B, upstream shrincs_verify)",
                },
                "vm_invariants_enforced": list(SDK_INVARIANT_IDS),
                "batch_merkle_root_hex": batch_seq.batch_merkle_root_hex,
                "batch_committed_count": batch_seq.committed_count,
                "comparable_resources": {
                    "shrinx_sig_bytes_range": {
                        "min": min(sig_sizes),
                        "max": max(sig_sizes),
                        "count": len(sig_sizes),
                        "all_under_600_bytes": all(s < 600 for s in sig_sizes),
                        "all_upstream_verified": all(upstream_flags),
                    },
                    "l1_tx_count": len(pos_txs),
                    "l1_min_vsize": min(pos_vsizes),
                    "l1_max_vsize": max(pos_vsizes),
                    "l1_total_vsize": sum(pos_vsizes),
                    "l1_total_weight_wu": sum(int(t["weight"]) for t in pos_txs),
                    "negative_controls_rejected": len(neg_l1_txs) + len(controls),
                    "l1_negative_controls_rejected": len(neg_l1_txs),
                    "sdk_proof_negative_controls_rejected": len(controls),
                    "proof_backend_modes_used": proof_modes_used,
                    "proof_bytes": total_proof_bytes,
                    "proof_verify_ms": round(total_proof_verify_ms, 3),
                    "peak_ram_kib": round(peak_b / 1024.0, 3),
                    "durable_storage_bytes": disk["total_disk_bytes"],
                    "durable_storage_breakdown": disk,
                    "settlement_wall_ms": round(elapsed_ms, 3),
                    "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
                },
                "vm_resource_snapshot": vm_snap.to_dict(),
                "transactions": txs,
                "app_details": {
                    "phase1_workloads": phase1_report,
                    "phase2_sequential_lifecycle": phase2_report,
                    "phase3_controls": {
                        "all_passed": all(c["passed"] for c in controls),
                        "controls_passed": sum(1 for c in controls if c["passed"]),
                        "controls_total": len(controls),
                        "controls": controls,
                    },
                    "status_view": status_view,
                },
            }
        finally:
            if not already_tracing:
                tracemalloc.stop()


__all__ = [
    "BetaBatchSlot",
    "BetaOracleVoteRecord",
    "LIGHTNINGER_BETA_ALLOWED_ACTIONS",
    "LIGHTNINGER_BETA_CONTROL_IDS",
    "LIGHTNINGER_BETA_SCHEMA",
    "LightningerBetaApp",
]
