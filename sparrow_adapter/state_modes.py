"""Dual-mode Stateful SHRINCS state management: FSM-only (no ZK) vs. ZK-bound vs. Hybrid.

Implements and contrasts two fundamentally different state-enforcement paradigms behind
one shared Sparrow Wallet + SHRINCVM interface:

1. `FSM_ONLY` (Deterministic Finite-State Machine — No ZK):
   - Enforces explicit enumerated states and allowed transitions over a hash-chained WAL,
     3-site quorum, height-27 packed sparse Merkle `32 B` NV anchor, Delving #3666 44 B
     masked HMAC `OP_RETURN` recovery + 6-conf gate, Delving #3864 all-or-none PSBT
     preflight, and BitVM2 `DISPROVE_SHRINCS_EQUIVOCATION`.
   - Cheap & fast: `0 ms` ZK proving, `0 B` ZK proof bytes, minimal RAM.
   - Structural trade-off ("can miss / must replay linearly"):
     * A watch-only or recovering wallet that missed `K > 1` intermediate off-chain
       transitions CANNOT verify `(anchor_root, seq=0) -> (new_root, seq=K)` in O(1);
       `FSM_ONLY` fails closed (`FSM_MISSED_STATE_GAP`) unless all `K` intermediate edges
       are downloaded and linearly replayed (`O(K)`).
     * Dynamic / cross-app composite predicates not pre-enumerated in the FSM edge table
       or TapTree fail closed (`FSM_UNENUMERATED_PREDICATE`).

2. `ZK_BOUND` (WHIR IOPP + BitVM3 Free-XOR Half-Gates `state_leaf_increment`):
   - Binds every single-step spend, `K`-step missed-state gap checkpoint (`K in {1, 2, 4}`),
     and cross-app composite VM transition to a `ProofAdmissionGate`-verified WHIR IOPP
     proof (`WHIR_MULTIROUND_POW` or `WHIR_BATCH_LADDER` `r1_f6_4_p16`, `JohnsonBound`,
     `L1 = 100.36 b >= 100 b`) and optionally BitVM3 Free-XOR Half-Gates garbled
     `state_leaf_increment` (`45,918` AND gates / `1,469,376 B` tables).
   - Unlocks state you cannot miss: a watch-only or recovering wallet verifies a `K`-step
     gap jump or composite multi-app predicate in one O(1) `cold_replay_verify` check
     without linear replay, rejecting any 1-bit proof/DA tamper fail-closed.
   - Measured cost ("expensive"): real WHIR proving/verification milliseconds, KiB-scale
     proof envelopes, MiB-scale BitVM3 garbled tables, and explicit consensus boundary
     (`stock_consensus_verifies_whir_proof=False`).

3. `HYBRID_ESCALATING` (Sparrow Ergonomic Policy):
   - Runs cheap `FSM_ONLY` on routine 1-step enumerated UTXO spends (`~548-596 B`, `0 ms`
     ZK proving), and automatically escalates to `ZK_BOUND` on missed-state gaps
     (`step_delta > 1`), cross-app composite predicates, watch-only catch-up checkpoints,
     or high-value threshold spends.

Zero third-party dependencies (Python 3.11+ stdlib + first-party SHRINCVM imports).
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import os
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sdk.proofs.bitvm_backend import (  # noqa: E402
    BITVM3_CIRCUIT_STATE_INCREMENT,
    BITVM3_ENVELOPE_MAGIC,
    BitVmProofBackend,
    _unpack_envelope as _unpack_bitvm_envelope,
    create_default_admission_gate,
)
from sdk.proofs.contract import (  # noqa: E402
    BITVM3_OBLIVIOUS_240_PROFILE,
    CANONICAL_SENTINEL_SLOT_DIGEST,
    STRICT_BETA_L1_INTERACTIVE_BITS,
    WHIR_BETA_K124_PROFILE,
    WHIR_POW_MULTIROUND_PROFILE,
    ProofAdmissionGate,
    ProofAdmissionPolicy,
    ProofArtifact,
    ProofBackendId,
    ProofRequest,
    ProofVerdict,
    VerificationReceipt,
    compute_batch_statement_digest,
    make_batch_proof_request,
    validate_sentinel_padding,
)
from sdk.proofs.whir_backend import (  # noqa: E402
    SHZW01_MAGIC,
    WhirProofBackend,
    _unpack_framed_envelope as _unpack_whir_envelope,
)
from sdk.types import (  # noqa: E402
    DEFAULT_BOUNDARY_FLAGS,
    SdkBoundaryFlags,
    canonical_sha256,
    suspend_tracemalloc_for_heavy_crypto,
)


# ---------------------------------------------------------------------------
# Process RSS Helper (No tracemalloc 27x crypto slowdown)
# ---------------------------------------------------------------------------


def current_process_rss_kib() -> int:
    """Return current process RSS in KiB without enabling Python tracemalloc."""
    if os.name == "nt":
        try:
            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            handle = k32.GetCurrentProcess()
            fn = getattr(k32, "K32GetProcessMemoryInfo", None) or ctypes.windll.psapi.GetProcessMemoryInfo
            fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), ctypes.c_ulong]
            fn.restype = ctypes.c_int
            ok = fn(handle, ctypes.byref(counters), counters.cb)
            if ok:
                return int(counters.WorkingSetSize // 1024)
        except Exception:
            return 0
    else:
        try:
            import resource

            usage = resource.getrusage(resource.RUSAGE_SELF)
            # Linux ru_maxrss is KiB; macOS is bytes
            return int(usage.ru_maxrss // 1024) if sys.platform == "darwin" else int(usage.ru_maxrss)
        except Exception:
            return 0
    return 0


# ---------------------------------------------------------------------------
# Modes, Predicate Kinds, and Typed Errors
# ---------------------------------------------------------------------------


class StateEnforcementMode(str, Enum):
    """Sparrow + SHRINCVM state-enforcement mode selector."""

    FSM_ONLY = "fsm_only"
    ZK_BOUND = "zk_bound"
    HYBRID_ESCALATING = "hybrid_escalating"


class TransitionPredicateKind(str, Enum):
    """Classification of the state-transition predicate being authorized."""

    ENUMERATED_FSM = "enumerated_fsm"
    MISSED_STATE_GAP_BATCH = "missed_state_gap_batch"
    COMPOSITE_CROSS_APP_VM = "composite_cross_app_vm"
    RECOVERY_AUDIT_CHECKPOINT = "recovery_audit_checkpoint"


class StateModeError(ValueError):
    """Base error for dual-mode state management failures."""

    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None) -> None:
        self.code = str(code)
        self.details = dict(details) if details else {}
        super().__init__(f"{self.code}: {message}")


class FsmMissedStateGapError(StateModeError):
    """Raised when FSM_ONLY encounters a missed-state gap without full linear replay."""


class FsmUnenumeratedPredicateError(StateModeError):
    """Raised when FSM_ONLY encounters an unenumerated edge or non-FSM composite predicate."""


class ZkProofRejectedError(StateModeError):
    """Raised when ProofAdmissionGate or cold replay rejects a ZK state proof."""


class StateRollbackError(StateModeError):
    """Raised when a state counter or Merkle root attempts to regress or fork."""


# ---------------------------------------------------------------------------
# Deterministic Finite-State Machine Specification (No-ZK Track)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FiniteStateMachineSpec:
    """Explicit enumerated states & legal edges for non-ZK Sparrow Stateful SHRINCS."""

    spec_id: str
    states: frozenset[str]
    allowed_edges: Mapping[str, frozenset[str]]
    terminal_states: frozenset[str]

    def validate_edge(self, prev_state: str, next_state: str) -> None:
        if prev_state not in self.states:
            raise FsmUnenumeratedPredicateError(
                "FSM_UNKNOWN_PREV_STATE",
                f"prev_state {prev_state!r} not in FSM spec {self.spec_id}",
            )
        if next_state not in self.states:
            raise FsmUnenumeratedPredicateError(
                "FSM_UNKNOWN_NEXT_STATE",
                f"next_state {next_state!r} not in FSM spec {self.spec_id}",
            )
        if prev_state in self.terminal_states:
            raise FsmUnenumeratedPredicateError(
                "FSM_TERMINAL_STATE_LOCKED",
                f"cannot transition out of terminal FSM state {prev_state!r}",
            )
        allowed = self.allowed_edges.get(prev_state, frozenset())
        if next_state not in allowed:
            raise FsmUnenumeratedPredicateError(
                "FSM_UNENUMERATED_EDGE",
                f"edge {prev_state!r} -> {next_state!r} is not pre-enumerated in {self.spec_id}",
                details={"prev_state": prev_state, "next_state": next_state, "allowed": sorted(allowed)},
            )


DEFAULT_SPARROW_FSM_SPEC = FiniteStateMachineSpec(
    spec_id="sparrow-shrincs-fsm-v1",
    states=frozenset(
        {
            "GENESIS",
            "FUNDED",
            "ACTIVE_SPEND",
            "RBF_BUMP",
            "APP_STEP",
            "CRASH_RESERVE",
            "RECOVERY_PENDING_6CONF",
            "SETTLED",
            "SLASHED",
        }
    ),
    allowed_edges={
        "GENESIS": frozenset({"FUNDED", "RECOVERY_PENDING_6CONF"}),
        "FUNDED": frozenset({"ACTIVE_SPEND", "APP_STEP", "CRASH_RESERVE", "SETTLED", "SLASHED"}),
        "ACTIVE_SPEND": frozenset({"ACTIVE_SPEND", "RBF_BUMP", "APP_STEP", "CRASH_RESERVE", "SETTLED", "SLASHED"}),
        "RBF_BUMP": frozenset({"RBF_BUMP", "ACTIVE_SPEND", "APP_STEP", "CRASH_RESERVE", "SETTLED", "SLASHED"}),
        "APP_STEP": frozenset({"APP_STEP", "ACTIVE_SPEND", "RBF_BUMP", "CRASH_RESERVE", "SETTLED", "SLASHED"}),
        "CRASH_RESERVE": frozenset({"ACTIVE_SPEND", "APP_STEP", "CRASH_RESERVE", "RECOVERY_PENDING_6CONF", "SETTLED", "SLASHED"}),
        "RECOVERY_PENDING_6CONF": frozenset({"FUNDED", "ACTIVE_SPEND", "SETTLED"}),
        "SETTLED": frozenset(),
        "SLASHED": frozenset(),
    },
    terminal_states=frozenset({"SETTLED", "SLASHED"}),
)


def compute_state_root(
    *,
    vault_id: str,
    prev_state_root: str,
    seq: int,
    fsm_state: str,
    merkle_root_hex: str,
    payload_digest_hex: str,
    app_id: str,
) -> str:
    """Deterministic domain-separated SHA-256 state root for Sparrow SHRINCS transitions."""
    return canonical_sha256(
        {
            "app_id": app_id,
            "fsm_state": fsm_state,
            "merkle_root_hex": merkle_root_hex,
            "payload_digest_hex": payload_digest_hex,
            "prev_state_root": prev_state_root,
            "seq": int(seq),
            "vault_id": vault_id,
        },
        domain_prefix="SHRINCVM10/SPARROW-STATE-ROOT/v1",
    )


def compute_genesis_state_root(vault_id: str, pk_hex: str) -> str:
    return canonical_sha256(
        {"pk_hex": pk_hex, "vault_id": vault_id},
        domain_prefix="SHRINCVM10/SPARROW-VAULT-GENESIS/v1",
    )


def compute_fsm_edge_digest(
    *,
    spec_id: str,
    vault_id: str,
    prev_seq: int,
    next_seq: int,
    prev_fsm_state: str,
    next_fsm_state: str,
    prev_state_root: str,
    next_state_root: str,
    prev_merkle_root_hex: str,
    next_merkle_root_hex: str,
    app_id: str,
    payload_digest_hex: str,
) -> str:
    return canonical_sha256(
        {
            "app_id": app_id,
            "next_fsm_state": next_fsm_state,
            "next_merkle_root_hex": next_merkle_root_hex,
            "next_seq": int(next_seq),
            "next_state_root": next_state_root,
            "payload_digest_hex": payload_digest_hex,
            "prev_fsm_state": prev_fsm_state,
            "prev_merkle_root_hex": prev_merkle_root_hex,
            "prev_seq": int(prev_seq),
            "prev_state_root": prev_state_root,
            "spec_id": spec_id,
            "vault_id": vault_id,
        },
        domain_prefix="SHRINCVM10/FSM-EDGE-DIGEST/v1",
    )


# ---------------------------------------------------------------------------
# Transition Artifacts & Watch-Only Verification Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StateAdvanceArtifact:
    """Canonical dual-mode state transition artifact (FSM edge and/or ZK proof-bound)."""

    vault_id: str
    configured_mode: StateEnforcementMode
    effective_mode: StateEnforcementMode
    escalation_reason: str | None
    predicate_kind: TransitionPredicateKind
    app_id: str
    prev_seq: int
    next_seq: int
    step_delta: int
    prev_fsm_state: str
    next_fsm_state: str
    prev_state_root: str
    next_state_root: str
    prev_merkle_root_hex: str
    next_merkle_root_hex: str
    payload_digest_hex: str
    statement_digest_hex: str
    fsm_edge_digest_hex: str
    batch_k: int
    active_slots: int
    slot_digests: tuple[str, ...]
    zk_bound: bool
    zk_receipt: VerificationReceipt | None
    zk_artifact: ProofArtifact | None
    bitvm3_receipt: VerificationReceipt | None
    bitvm3_artifact: ProofArtifact | None
    prove_ms: float
    verify_ms: float
    rss_kib: int
    proof_bytes_total: int
    bitvm3_and_gates: int
    boundary_flags: SdkBoundaryFlags = field(default_factory=lambda: DEFAULT_BOUNDARY_FLAGS)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "vault_id": self.vault_id,
            "configured_mode": self.configured_mode.value,
            "effective_mode": self.effective_mode.value,
            "escalation_reason": self.escalation_reason,
            "predicate_kind": self.predicate_kind.value,
            "app_id": self.app_id,
            "prev_seq": self.prev_seq,
            "next_seq": self.next_seq,
            "step_delta": self.step_delta,
            "prev_fsm_state": self.prev_fsm_state,
            "next_fsm_state": self.next_fsm_state,
            "prev_state_root": self.prev_state_root,
            "next_state_root": self.next_state_root,
            "prev_merkle_root_hex": self.prev_merkle_root_hex,
            "next_merkle_root_hex": self.next_merkle_root_hex,
            "payload_digest_hex": self.payload_digest_hex,
            "statement_digest_hex": self.statement_digest_hex,
            "fsm_edge_digest_hex": self.fsm_edge_digest_hex,
            "batch_k": self.batch_k,
            "active_slots": self.active_slots,
            "zk_bound": self.zk_bound,
            "zk_receipt_sha256": self.zk_receipt.content_sha256 if self.zk_receipt else None,
            "zk_profile_id": self.zk_receipt.profile_id if self.zk_receipt else None,
            "zk_proof_bytes": self.zk_receipt.proof_bytes_len if self.zk_receipt else 0,
            "bitvm3_receipt_sha256": self.bitvm3_receipt.content_sha256 if self.bitvm3_receipt else None,
            "bitvm3_and_gates": self.bitvm3_and_gates,
            "bitvm3_proof_bytes": self.bitvm3_receipt.proof_bytes_len if self.bitvm3_receipt else 0,
            "proof_bytes_total": self.proof_bytes_total,
            "prove_ms": round(self.prove_ms, 3),
            "verify_ms": round(self.verify_ms, 3),
            "rss_kib": self.rss_kib,
            "boundary_flags": self.boundary_flags.to_dict(),
        }


@dataclass(frozen=True)
class WatchOnlyVerificationResult:
    """Outcome of a watch-only / recovering Sparrow node verifying a state transition."""

    accepted: bool
    verdict_code: str
    effective_mode: StateEnforcementMode
    anchor_seq: int
    target_seq: int
    step_delta: int
    missed_intermediate_states: int
    used_linear_replay: bool
    used_succinct_zk_unlock: bool
    verify_ms: float
    checks_passed: int
    failure_reason: str | None
    consensus_boundary_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "verdict_code": self.verdict_code,
            "effective_mode": self.effective_mode.value,
            "anchor_seq": self.anchor_seq,
            "target_seq": self.target_seq,
            "step_delta": self.step_delta,
            "missed_intermediate_states": self.missed_intermediate_states,
            "used_linear_replay": self.used_linear_replay,
            "used_succinct_zk_unlock": self.used_succinct_zk_unlock,
            "verify_ms": round(self.verify_ms, 3),
            "checks_passed": self.checks_passed,
            "failure_reason": self.failure_reason,
            "consensus_boundary_note": self.consensus_boundary_note,
        }


# ---------------------------------------------------------------------------
# Dual-Mode State Controller (`FSM_ONLY` vs `ZK_BOUND` vs `HYBRID_ESCALATING`)
# ---------------------------------------------------------------------------


class DualModeStateController:
    """Controls state progression and watch-only verification across FSM, ZK, and Hybrid modes."""

    def __init__(
        self,
        *,
        mode: StateEnforcementMode = StateEnforcementMode.HYBRID_ESCALATING,
        fsm_spec: FiniteStateMachineSpec = DEFAULT_SPARROW_FSM_SPEC,
        zk_escalation_threshold_sat: int = 500_000,
        include_bitvm3_state_increment: bool = False,
        gate: ProofAdmissionGate | None = None,
    ) -> None:
        self.mode = StateEnforcementMode(mode)
        self.fsm_spec = fsm_spec
        self.zk_escalation_threshold_sat = int(zk_escalation_threshold_sat)
        self.include_bitvm3_state_increment = bool(include_bitvm3_state_increment)
        self.policy = ProofAdmissionPolicy(
            min_l1_interactive_bits=STRICT_BETA_L1_INTERACTIVE_BITS,
            enforce_vk_pin=True,
            require_da_bytes=True,
            enforce_zero_cold_swap=True,
            mainnet_allowed=False,
        )
        self.gate = gate if gate is not None else create_default_admission_gate(policy=self.policy)
        self._whir = WhirProofBackend()
        self._bitvm = BitVmProofBackend()

    def resolve_effective_mode(
        self,
        *,
        step_delta: int,
        predicate_kind: TransitionPredicateKind,
        amount_sat: int = 0,
        force_zk_checkpoint: bool = False,
    ) -> tuple[StateEnforcementMode, str | None]:
        """Decide whether this transition runs as FSM_ONLY or ZK_BOUND."""
        if self.mode == StateEnforcementMode.FSM_ONLY:
            return StateEnforcementMode.FSM_ONLY, None
        if self.mode == StateEnforcementMode.ZK_BOUND:
            return StateEnforcementMode.ZK_BOUND, "mode_always_zk_bound"

        # HYBRID_ESCALATING: cheap FSM on routine 1-step enumerated spends; auto-upgrade to ZK!
        if step_delta > 1:
            return StateEnforcementMode.ZK_BOUND, f"missed_state_gap_delta_{step_delta}"
        if predicate_kind != TransitionPredicateKind.ENUMERATED_FSM:
            return StateEnforcementMode.ZK_BOUND, f"predicate_{predicate_kind.value}"
        if force_zk_checkpoint:
            return StateEnforcementMode.ZK_BOUND, "explicit_watch_only_zk_checkpoint"
        if amount_sat >= self.zk_escalation_threshold_sat:
            return StateEnforcementMode.ZK_BOUND, f"value_threshold_{amount_sat}_ge_{self.zk_escalation_threshold_sat}"
        return StateEnforcementMode.FSM_ONLY, None

    def advance_state(
        self,
        *,
        vault_id: str,
        app_id: str,
        prev_seq: int,
        next_seq: int,
        prev_fsm_state: str,
        next_fsm_state: str,
        prev_state_root: str,
        prev_merkle_root_hex: str,
        next_merkle_root_hex: str,
        payload: Mapping[str, Any],
        predicate_kind: TransitionPredicateKind = TransitionPredicateKind.ENUMERATED_FSM,
        amount_sat: int = 0,
        force_zk_checkpoint: bool = False,
        include_bitvm3_override: bool | None = None,
        batch_slot_digests: Sequence[str] | None = None,
    ) -> StateAdvanceArtifact:
        """Advance state under the configured mode, enforcing FSM vs. ZK guarantees fail-closed."""
        if type(prev_seq) is not int or type(next_seq) is not int or prev_seq < 0:
            raise StateRollbackError("BAD_STATE_SEQ", f"invalid seq transition {prev_seq} -> {next_seq}")
        step_delta = next_seq - prev_seq
        if step_delta <= 0:
            raise StateRollbackError(
                "NON_MONOTONIC_STATE_COUNTER",
                f"state counter must strictly increase ({prev_seq} -> {next_seq})",
                details={"prev_seq": prev_seq, "next_seq": next_seq},
            )

        effective_mode, escalation_reason = self.resolve_effective_mode(
            step_delta=step_delta,
            predicate_kind=predicate_kind,
            amount_sat=amount_sat,
            force_zk_checkpoint=force_zk_checkpoint,
        )

        # In pure FSM_ONLY mode, missed-state gaps (>1) and unenumerated composite predicates fail closed!
        if effective_mode == StateEnforcementMode.FSM_ONLY:
            if step_delta != 1:
                raise FsmMissedStateGapError(
                    "FSM_MISSED_STATE_GAP",
                    f"FSM_ONLY requires exact +1 transitions (got delta={step_delta}: {prev_seq}->{next_seq}); "
                    "cannot certify missed intermediate states without O(K) linear replay or ZK_BOUND unlock",
                    details={"prev_seq": prev_seq, "next_seq": next_seq, "step_delta": step_delta},
                )
            if predicate_kind != TransitionPredicateKind.ENUMERATED_FSM:
                raise FsmUnenumeratedPredicateError(
                    "FSM_UNENUMERATED_PREDICATE",
                    f"FSM_ONLY cannot authorize {predicate_kind.value} without pre-enumerating all branches; "
                    "switch to ZK_BOUND or HYBRID_ESCALATING",
                    details={"predicate_kind": predicate_kind.value},
                )
            self.fsm_spec.validate_edge(prev_fsm_state, next_fsm_state)
        else:
            # In ZK_BOUND, states must still belong to known namespace (or be composite VM states),
            # and terminal states remain immutable.
            if prev_fsm_state in self.fsm_spec.terminal_states:
                raise StateRollbackError(
                    "TERMINAL_STATE_IMMUTABLE",
                    f"cannot advance beyond terminal state {prev_fsm_state!r}",
                )

        payload_digest_hex = canonical_sha256(dict(payload), domain_prefix="SHRINCVM10/TRANSITION-PAYLOAD/v1")
        next_state_root = compute_state_root(
            vault_id=vault_id,
            prev_state_root=prev_state_root,
            seq=next_seq,
            fsm_state=next_fsm_state,
            merkle_root_hex=next_merkle_root_hex,
            payload_digest_hex=payload_digest_hex,
            app_id=app_id,
        )
        fsm_edge_digest_hex = compute_fsm_edge_digest(
            spec_id=self.fsm_spec.spec_id,
            vault_id=vault_id,
            prev_seq=prev_seq,
            next_seq=next_seq,
            prev_fsm_state=prev_fsm_state,
            next_fsm_state=next_fsm_state,
            prev_state_root=prev_state_root,
            next_state_root=next_state_root,
            prev_merkle_root_hex=prev_merkle_root_hex,
            next_merkle_root_hex=next_merkle_root_hex,
            app_id=app_id,
            payload_digest_hex=payload_digest_hex,
        )

        # Build canonical batch rung slots (K in {1, 2, 4}) for ZK continuity proof
        if batch_slot_digests is not None and len(batch_slot_digests) > 0:
            active_slots_list = list(batch_slot_digests)
        else:
            active_slots_list = [
                canonical_sha256(
                    {
                        "edge_digest": fsm_edge_digest_hex,
                        "step_offset": idx,
                        "seq": prev_seq + idx + 1,
                    },
                    domain_prefix="SHRINCVM10/BATCH-SLOT/v1",
                )
                for idx in range(min(step_delta, 4))
            ]

        active_slots = len(active_slots_list)
        if active_slots <= 1:
            batch_k = 1
        elif active_slots <= 2:
            batch_k = 2
        elif active_slots <= 4:
            batch_k = 4
        else:
            raise ZkProofRejectedError(
                "ZK_BATCH_RUNG_EXCEEDS_ZERO_SWAP_CAP",
                f"active_slots={active_slots} exceeds zero-cold-swap K<=4 rung cap; split into chained K=4 checkpoints",
            )

        padded_slots = list(active_slots_list) + [CANONICAL_SENTINEL_SLOT_DIGEST] * (batch_k - active_slots)
        statement_digest_hex = compute_batch_statement_digest(
            padded_slots, active_slots=active_slots, batch_k=batch_k
        )

        if effective_mode == StateEnforcementMode.FSM_ONLY:
            t0 = time.perf_counter()
            # FSM verification is purely deterministic hash & edge validation
            re_root = compute_state_root(
                vault_id=vault_id,
                prev_state_root=prev_state_root,
                seq=next_seq,
                fsm_state=next_fsm_state,
                merkle_root_hex=next_merkle_root_hex,
                payload_digest_hex=payload_digest_hex,
                app_id=app_id,
            )
            assert re_root == next_state_root
            verify_ms = (time.perf_counter() - t0) * 1000.0
            return StateAdvanceArtifact(
                vault_id=vault_id,
                configured_mode=self.mode,
                effective_mode=StateEnforcementMode.FSM_ONLY,
                escalation_reason=escalation_reason,
                predicate_kind=predicate_kind,
                app_id=app_id,
                prev_seq=prev_seq,
                next_seq=next_seq,
                step_delta=step_delta,
                prev_fsm_state=prev_fsm_state,
                next_fsm_state=next_fsm_state,
                prev_state_root=prev_state_root,
                next_state_root=next_state_root,
                prev_merkle_root_hex=prev_merkle_root_hex,
                next_merkle_root_hex=next_merkle_root_hex,
                payload_digest_hex=payload_digest_hex,
                statement_digest_hex=statement_digest_hex,
                fsm_edge_digest_hex=fsm_edge_digest_hex,
                batch_k=batch_k,
                active_slots=active_slots,
                slot_digests=tuple(padded_slots),
                zk_bound=False,
                zk_receipt=None,
                zk_artifact=None,
                bitvm3_receipt=None,
                bitvm3_artifact=None,
                prove_ms=0.0,
                verify_ms=verify_ms,
                rss_kib=current_process_rss_kib(),
                proof_bytes_total=0,
                bitvm3_and_gates=0,
            )

        # ZK_BOUND path: suspend tracemalloc so pure-Python WHIR & Half-Gates timings stay authentic!
        include_b3 = (
            self.include_bitvm3_state_increment
            if include_bitvm3_override is None
            else bool(include_bitvm3_override)
        )
        bound_app_id = f"sparrow:{app_id}:{fsm_edge_digest_hex}"
        with suspend_tracemalloc_for_heavy_crypto():
            req = make_batch_proof_request(
                app_id=bound_app_id,
                active_slot_digests=active_slots_list,
                batch_k=batch_k,
            )

            t_prove0 = time.perf_counter()
            zk_artifact = self._whir.prove(req, WHIR_BETA_K124_PROFILE)
            bitvm3_artifact: ProofArtifact | None = None
            if include_b3:
                b3_req = ProofRequest(
                    app_id=bound_app_id,
                    statement_digest_hex=statement_digest_hex,
                    batch_k=1,
                    active_slots=1,
                    payload={"circuit_id": BITVM3_CIRCUIT_STATE_INCREMENT},
                )
                bitvm3_artifact = self._bitvm.prove(b3_req, BITVM3_OBLIVIOUS_240_PROFILE)
            prove_ms = (time.perf_counter() - t_prove0) * 1000.0

            t_ver0 = time.perf_counter()
            zk_receipt = self.gate.verify_and_admit(zk_artifact, WHIR_BETA_K124_PROFILE, request=req)
            bitvm3_receipt: VerificationReceipt | None = None
            bitvm3_and_gates = 0
            if bitvm3_artifact is not None:
                bitvm3_receipt = self.gate.verify_and_admit(
                    bitvm3_artifact, BITVM3_OBLIVIOUS_240_PROFILE, request=b3_req
                )
                if not bitvm3_receipt.admitted:
                    raise ZkProofRejectedError(
                        "BITVM3_STATE_INCREMENT_REJECTED",
                        f"BitVM3 state_leaf_increment failed admission: {bitvm3_receipt.failure_reason}",
                    )
                bitvm3_and_gates = int(bitvm3_artifact.public_metadata.get("and_gates", 45_918))
            verify_ms = (time.perf_counter() - t_ver0) * 1000.0

        if not zk_receipt.admitted:
            raise ZkProofRejectedError(
                "WHIR_ZK_STATE_PROOF_REJECTED",
                f"WHIR state proof rejected: {zk_receipt.verdict.value} ({zk_receipt.failure_reason})",
            )

        proof_bytes_total = len(zk_artifact.proof_bytes) + (
            len(bitvm3_artifact.proof_bytes) if bitvm3_artifact is not None else 0
        )
        return StateAdvanceArtifact(
            vault_id=vault_id,
            configured_mode=self.mode,
            effective_mode=StateEnforcementMode.ZK_BOUND,
            escalation_reason=escalation_reason,
            predicate_kind=predicate_kind,
            app_id=app_id,
            prev_seq=prev_seq,
            next_seq=next_seq,
            step_delta=step_delta,
            prev_fsm_state=prev_fsm_state,
            next_fsm_state=next_fsm_state,
            prev_state_root=prev_state_root,
            next_state_root=next_state_root,
            prev_merkle_root_hex=prev_merkle_root_hex,
            next_merkle_root_hex=next_merkle_root_hex,
            payload_digest_hex=payload_digest_hex,
            statement_digest_hex=statement_digest_hex,
            fsm_edge_digest_hex=fsm_edge_digest_hex,
            batch_k=batch_k,
            active_slots=active_slots,
            slot_digests=tuple(padded_slots),
            zk_bound=True,
            zk_receipt=zk_receipt,
            zk_artifact=zk_artifact,
            bitvm3_receipt=bitvm3_receipt,
            bitvm3_artifact=bitvm3_artifact,
            prove_ms=prove_ms,
            verify_ms=verify_ms,
            rss_kib=current_process_rss_kib(),
            proof_bytes_total=proof_bytes_total,
            bitvm3_and_gates=bitvm3_and_gates,
        )

    def verify_as_watch_only(
        self,
        *,
        anchor_seq: int,
        anchor_state_root: str,
        anchor_fsm_state: str,
        target: StateAdvanceArtifact,
        linear_replay_history: Sequence[StateAdvanceArtifact] = (),
    ) -> WatchOnlyVerificationResult:
        """Verify `target` from a watch-only / recovering Sparrow node holding `(anchor_seq, anchor_state_root)`.

        Demonstrates the core trade-off directly:
        - When `target.prev_seq > anchor_seq` or `target.step_delta > 1` (missed intermediate states):
          * `FSM_ONLY` rejects with `FSM_MISSED_STATE_GAP` unless the FULL linear chain of
            intermediate artifacts is supplied (`O(K)` replay).
          * `ZK_BOUND` unlocks cleanly in O(1) via stateless `cold_replay_verify` on the WHIR
            (and optional BitVM3) proof bound to `anchor_state_root -> target.next_state_root`!
        """
        t0 = time.perf_counter()
        if target.next_seq <= anchor_seq:
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_STATE_ROLLBACK",
                effective_mode=target.effective_mode,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=target.next_seq - anchor_seq,
                missed_intermediate_states=0,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=0,
                failure_reason=f"target.next_seq {target.next_seq} <= anchor_seq {anchor_seq}",
                consensus_boundary_note="stock_consensus_verifies_whir_proof=False",
            )

        total_span = target.next_seq - anchor_seq
        missed = max(0, total_span - 1)

        # Always check internal digest integrity first
        expected_root = compute_state_root(
            vault_id=target.vault_id,
            prev_state_root=target.prev_state_root,
            seq=target.next_seq,
            fsm_state=target.next_fsm_state,
            merkle_root_hex=target.next_merkle_root_hex,
            payload_digest_hex=target.payload_digest_hex,
            app_id=target.app_id,
        )
        if expected_root != target.next_state_root:
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_STATE_ROOT_TAMPER",
                effective_mode=target.effective_mode,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=0,
                failure_reason="target.next_state_root does not match recomputed canonical root",
                consensus_boundary_note="stock_consensus_verifies_whir_proof=False",
            )

        expected_edge = compute_fsm_edge_digest(
            spec_id=self.fsm_spec.spec_id,
            vault_id=target.vault_id,
            prev_seq=target.prev_seq,
            next_seq=target.next_seq,
            prev_fsm_state=target.prev_fsm_state,
            next_fsm_state=target.next_fsm_state,
            prev_state_root=target.prev_state_root,
            next_state_root=target.next_state_root,
            prev_merkle_root_hex=target.prev_merkle_root_hex,
            next_merkle_root_hex=target.next_merkle_root_hex,
            app_id=target.app_id,
            payload_digest_hex=target.payload_digest_hex,
        )
        if expected_edge != target.fsm_edge_digest_hex:
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_FSM_EDGE_DIGEST_TAMPER",
                effective_mode=target.effective_mode,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=1,
                failure_reason="target.fsm_edge_digest_hex mismatch",
                consensus_boundary_note="stock_consensus_verifies_whir_proof=False",
            )

        # Path A: Non-ZK FSM verification
        if not target.zk_bound:
            # Direct 1-step continuity from anchor
            if target.prev_seq == anchor_seq and target.step_delta == 1:
                if target.prev_state_root != anchor_state_root or target.prev_fsm_state != anchor_fsm_state:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="REJECTED_FSM_ANCHOR_MISMATCH",
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=0,
                        used_linear_replay=False,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=2,
                        failure_reason="prev_state_root or prev_fsm_state diverges from watch-only anchor",
                        consensus_boundary_note="FSM_ONLY (0 ZK proofs; off-chain WAL + BitVM2 Tapscript dispute)",
                    )
                try:
                    self.fsm_spec.validate_edge(anchor_fsm_state, target.next_fsm_state)
                except StateModeError as exc:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code=exc.code,
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=0,
                        used_linear_replay=False,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=2,
                        failure_reason=str(exc),
                        consensus_boundary_note="FSM_ONLY (0 ZK proofs)",
                    )
                return WatchOnlyVerificationResult(
                    accepted=True,
                    verdict_code="FSM_SINGLE_STEP_ADMITTED",
                    effective_mode=StateEnforcementMode.FSM_ONLY,
                    anchor_seq=anchor_seq,
                    target_seq=target.next_seq,
                    step_delta=1,
                    missed_intermediate_states=0,
                    used_linear_replay=False,
                    used_succinct_zk_unlock=False,
                    verify_ms=(time.perf_counter() - t0) * 1000.0,
                    checks_passed=4,
                    failure_reason=None,
                    consensus_boundary_note="FSM_ONLY (0 ZK proofs; BitVM2/Tapscript dispute layer on Core 31.1)",
                )

            # Missed intermediate states in FSM_ONLY -> MUST have full O(K) linear replay history!
            if not linear_replay_history:
                return WatchOnlyVerificationResult(
                    accepted=False,
                    verdict_code="FSM_MISSED_STATE_GAP",
                    effective_mode=StateEnforcementMode.FSM_ONLY,
                    anchor_seq=anchor_seq,
                    target_seq=target.next_seq,
                    step_delta=total_span,
                    missed_intermediate_states=missed,
                    used_linear_replay=False,
                    used_succinct_zk_unlock=False,
                    verify_ms=(time.perf_counter() - t0) * 1000.0,
                    checks_passed=2,
                    failure_reason=(
                        f"watch-only node at seq={anchor_seq} missed {missed} intermediate state(s) before "
                        f"seq={target.next_seq}; FSM_ONLY cannot verify gap without O(K) linear history replay"
                    ),
                    consensus_boundary_note="FSM_ONLY requires full intermediate state availability (no succinct ZK unlock)",
                )

            # Attempt full O(K) linear replay of every intermediate step
            cur_seq = anchor_seq
            cur_root = anchor_state_root
            cur_state = anchor_fsm_state
            checks = 2
            full_chain = list(linear_replay_history)
            if not full_chain or full_chain[-1].next_state_root != target.next_state_root:
                full_chain.append(target)
            for step in full_chain:
                if step.vault_id != target.vault_id:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="FSM_LINEAR_REPLAY_VAULT_MISMATCH",
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=True,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason=f"step vault_id {step.vault_id!r} != target vault_id {target.vault_id!r}",
                        consensus_boundary_note="FSM_ONLY linear replay failed",
                    )
                if step.prev_seq != cur_seq or step.next_seq != cur_seq + 1:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="FSM_LINEAR_REPLAY_BROKEN_SEQ",
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=True,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason=f"broken linear replay at seq {cur_seq} -> {step.prev_seq}->{step.next_seq}",
                        consensus_boundary_note="FSM_ONLY linear replay failed",
                    )
                if step.prev_state_root != cur_root or step.prev_fsm_state != cur_state:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="FSM_LINEAR_REPLAY_BROKEN_ROOT",
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=True,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason="broken parent state root during linear replay",
                        consensus_boundary_note="FSM_ONLY linear replay failed",
                    )
                try:
                    self.fsm_spec.validate_edge(cur_state, step.next_fsm_state)
                except StateModeError as exc:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code=exc.code,
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=True,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason=str(exc),
                        consensus_boundary_note="FSM_ONLY linear replay failed",
                    )
                re_step_root = compute_state_root(
                    vault_id=step.vault_id,
                    prev_state_root=step.prev_state_root,
                    seq=step.next_seq,
                    fsm_state=step.next_fsm_state,
                    merkle_root_hex=step.next_merkle_root_hex,
                    payload_digest_hex=step.payload_digest_hex,
                    app_id=step.app_id,
                )
                if re_step_root != step.next_state_root:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="FSM_LINEAR_REPLAY_ROOT_TAMPER",
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=True,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason="replayed step root mismatch",
                        consensus_boundary_note="FSM_ONLY linear replay failed",
                    )
                re_step_edge = compute_fsm_edge_digest(
                    spec_id=self.fsm_spec.spec_id,
                    vault_id=step.vault_id,
                    prev_seq=step.prev_seq,
                    next_seq=step.next_seq,
                    prev_fsm_state=step.prev_fsm_state,
                    next_fsm_state=step.next_fsm_state,
                    prev_state_root=step.prev_state_root,
                    next_state_root=step.next_state_root,
                    prev_merkle_root_hex=step.prev_merkle_root_hex,
                    next_merkle_root_hex=step.next_merkle_root_hex,
                    app_id=step.app_id,
                    payload_digest_hex=step.payload_digest_hex,
                )
                if re_step_edge != step.fsm_edge_digest_hex:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="FSM_LINEAR_REPLAY_EDGE_TAMPER",
                        effective_mode=StateEnforcementMode.FSM_ONLY,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=True,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason="replayed step fsm_edge_digest_hex mismatch",
                        consensus_boundary_note="FSM_ONLY linear replay failed",
                    )
                cur_seq = step.next_seq
                cur_root = step.next_state_root
                cur_state = step.next_fsm_state
                checks += 1
            if (
                cur_seq != target.next_seq
                or cur_root != target.next_state_root
                or cur_state != target.next_fsm_state
            ):
                return WatchOnlyVerificationResult(
                    accepted=False,
                    verdict_code="FSM_LINEAR_REPLAY_FINAL_MISMATCH",
                    effective_mode=StateEnforcementMode.FSM_ONLY,
                    anchor_seq=anchor_seq,
                    target_seq=target.next_seq,
                    step_delta=total_span,
                    missed_intermediate_states=missed,
                    used_linear_replay=True,
                    used_succinct_zk_unlock=False,
                    verify_ms=(time.perf_counter() - t0) * 1000.0,
                    checks_passed=checks,
                    failure_reason=(
                        f"replayed chain terminated at (seq={cur_seq}, state={cur_state!r}) "
                        f"instead of target (seq={target.next_seq}, state={target.next_fsm_state!r})"
                    ),
                    consensus_boundary_note="FSM_ONLY linear replay failed",
                )
            return WatchOnlyVerificationResult(
                accepted=True,
                verdict_code="FSM_LINEAR_REPLAY_RECOVERED",
                effective_mode=StateEnforcementMode.FSM_ONLY,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=True,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=checks,
                failure_reason=None,
                consensus_boundary_note=f"FSM_ONLY recovered via O(K={len(full_chain)}) full linear replay",
            )

        # Path B: ZK_BOUND succinct verification ("unlocks state you can't miss")
        if target.zk_artifact is None or target.zk_receipt is None:
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_MISSING_ZK_ARTIFACT",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason="zk_bound artifact missing WHIR proof bytes or receipt",
                consensus_boundary_note="stock_consensus_verifies_whir_proof=False",
            )

        if (target.bitvm3_artifact is None) != (target.bitvm3_receipt is None):
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_INCOMPLETE_BITVM3_ARTIFACT",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason="bitvm3_artifact and bitvm3_receipt must either both be present or both omitted",
                consensus_boundary_note="stock_consensus_verifies_whir_proof=False",
            )

        if (
            target.prev_seq != anchor_seq
            or target.prev_state_root != anchor_state_root
            or target.prev_fsm_state != anchor_fsm_state
            or target.step_delta != target.next_seq - target.prev_seq
        ):
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_ZK_ANCHOR_MISMATCH",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason=(
                    f"ZK proof binds prev=({target.prev_seq}, {target.prev_fsm_state!r}, {target.prev_state_root[:12]}...) "
                    f"which does not match watch-only anchor ({anchor_seq}, {anchor_fsm_state!r}, {anchor_state_root[:12]}...)"
                ),
                consensus_boundary_note=target.zk_receipt.consensus_boundary_note,
            )

        # Verify target's batch slots, canonical sentinel padding, statement digest, and proof-to-target binding
        expected_flags = (False,) * target.active_slots + (True,) * max(0, target.batch_k - target.active_slots)
        pad_ok, pad_err = validate_sentinel_padding(
            target.batch_k, target.active_slots, target.slot_digests, expected_flags
        )
        if not pad_ok:
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_ZK_STATEMENT_BINDING_MISMATCH",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason=pad_err or "invalid target sentinel padding",
                consensus_boundary_note=target.zk_receipt.consensus_boundary_note,
            )

        recomputed_stmt = compute_batch_statement_digest(
            target.slot_digests,
            active_slots=target.active_slots,
            batch_k=target.batch_k,
        )
        expected_bound_app_id = f"sparrow:{target.app_id}:{target.fsm_edge_digest_hex}"
        if (
            recomputed_stmt != target.statement_digest_hex
            or target.zk_artifact.statement_digest_hex != target.statement_digest_hex
            or target.zk_receipt.statement_digest_hex != target.statement_digest_hex
            or target.zk_artifact.batch_k != target.batch_k
            or target.zk_artifact.active_slots != target.active_slots
        ):
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_ZK_STATEMENT_BINDING_MISMATCH",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason="ZK artifact/receipt statement_digest_hex or batch rung does not match target transition",
                consensus_boundary_note=target.zk_receipt.consensus_boundary_note,
            )

        # Verify SHZW01 envelope header binds exact target edge digest (via app_id) and slot digests
        try:
            whir_hdr, _ = _unpack_whir_envelope(target.zk_artifact.proof_bytes, SHZW01_MAGIC)
        except Exception as exc:
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_ZK_COLD_REPLAY_FAILED",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason=f"SHZW01_ENVELOPE_PARSE_ERROR:{exc}",
                consensus_boundary_note=target.zk_receipt.consensus_boundary_note,
            )
        if (
            whir_hdr.get("app_id") != expected_bound_app_id
            or whir_hdr.get("bind_batch_statement_digest") is not True
            or tuple(whir_hdr.get("slot_digests", ())) != tuple(target.slot_digests)
            or whir_hdr.get("statement_digest_hex") != target.statement_digest_hex
        ):
            return WatchOnlyVerificationResult(
                accepted=False,
                verdict_code="REJECTED_ZK_STATEMENT_BINDING_MISMATCH",
                effective_mode=StateEnforcementMode.ZK_BOUND,
                anchor_seq=anchor_seq,
                target_seq=target.next_seq,
                step_delta=total_span,
                missed_intermediate_states=missed,
                used_linear_replay=False,
                used_succinct_zk_unlock=False,
                verify_ms=(time.perf_counter() - t0) * 1000.0,
                checks_passed=2,
                failure_reason="SHZW01 proof envelope does not cryptographically bind target fsm_edge_digest_hex and slots",
                consensus_boundary_note=target.zk_receipt.consensus_boundary_note,
            )

        with suspend_tracemalloc_for_heavy_crypto():
            ok_whir, replayed_receipt = WhirProofBackend.cold_replay_verify(
                target.zk_artifact,
                target.zk_receipt,
                profile=WHIR_BETA_K124_PROFILE,
                policy=self.policy,
            )
            checks = 3
            if not ok_whir or not replayed_receipt.admitted:
                return WatchOnlyVerificationResult(
                    accepted=False,
                    verdict_code="REJECTED_ZK_COLD_REPLAY_FAILED",
                    effective_mode=StateEnforcementMode.ZK_BOUND,
                    anchor_seq=anchor_seq,
                    target_seq=target.next_seq,
                    step_delta=total_span,
                    missed_intermediate_states=missed,
                    used_linear_replay=False,
                    used_succinct_zk_unlock=False,
                    verify_ms=(time.perf_counter() - t0) * 1000.0,
                    checks_passed=checks,
                    failure_reason=replayed_receipt.failure_reason or replayed_receipt.verdict.value,
                    consensus_boundary_note=replayed_receipt.consensus_boundary_note,
                )
            checks += replayed_receipt.checks_passed

            if target.bitvm3_artifact is not None and target.bitvm3_receipt is not None:
                if (
                    target.bitvm3_artifact.statement_digest_hex != target.statement_digest_hex
                    or target.bitvm3_receipt.statement_digest_hex != target.statement_digest_hex
                ):
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="REJECTED_BITVM3_STATEMENT_BINDING_MISMATCH",
                        effective_mode=StateEnforcementMode.ZK_BOUND,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=False,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason="BitVM3 artifact/receipt statement_digest_hex does not match target transition",
                        consensus_boundary_note=target.bitvm3_receipt.consensus_boundary_note,
                    )
                try:
                    b3_hdr, _ = _unpack_bitvm_envelope(target.bitvm3_artifact.proof_bytes, BITVM3_ENVELOPE_MAGIC)
                except Exception as exc:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="REJECTED_BITVM3_COLD_REPLAY_FAILED",
                        effective_mode=StateEnforcementMode.ZK_BOUND,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=False,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason=f"BITVM3_ENVELOPE_PARSE_ERROR:{exc}",
                        consensus_boundary_note=target.bitvm3_receipt.consensus_boundary_note,
                    )
                if (
                    b3_hdr.get("app_id") != expected_bound_app_id
                    or b3_hdr.get("statement_digest_hex") != target.statement_digest_hex
                ):
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="REJECTED_BITVM3_STATEMENT_BINDING_MISMATCH",
                        effective_mode=StateEnforcementMode.ZK_BOUND,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=False,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason="BitVM3 envelope header does not bind target fsm_edge_digest_hex",
                        consensus_boundary_note=target.bitvm3_receipt.consensus_boundary_note,
                    )
                ok_b3, replayed_b3 = BitVmProofBackend.cold_replay_verify(
                    target.bitvm3_artifact,
                    target.bitvm3_receipt,
                    profile=BITVM3_OBLIVIOUS_240_PROFILE,
                    policy=self.policy,
                )
                if not ok_b3 or not replayed_b3.admitted:
                    return WatchOnlyVerificationResult(
                        accepted=False,
                        verdict_code="REJECTED_BITVM3_COLD_REPLAY_FAILED",
                        effective_mode=StateEnforcementMode.ZK_BOUND,
                        anchor_seq=anchor_seq,
                        target_seq=target.next_seq,
                        step_delta=total_span,
                        missed_intermediate_states=missed,
                        used_linear_replay=False,
                        used_succinct_zk_unlock=False,
                        verify_ms=(time.perf_counter() - t0) * 1000.0,
                        checks_passed=checks,
                        failure_reason=replayed_b3.failure_reason or replayed_b3.verdict.value,
                        consensus_boundary_note=replayed_b3.consensus_boundary_note,
                    )
                checks += replayed_b3.checks_passed

        verdict_code = "ZK_GAP_CONTINUITY_ADMITTED" if missed > 0 else "ZK_SINGLE_STEP_ADMITTED"
        return WatchOnlyVerificationResult(
            accepted=True,
            verdict_code=verdict_code,
            effective_mode=StateEnforcementMode.ZK_BOUND,
            anchor_seq=anchor_seq,
            target_seq=target.next_seq,
            step_delta=total_span,
            missed_intermediate_states=missed,
            used_linear_replay=False,
            used_succinct_zk_unlock=True,
            verify_ms=(time.perf_counter() - t0) * 1000.0,
            checks_passed=checks,
            failure_reason=None,
            consensus_boundary_note=replayed_receipt.consensus_boundary_note,
        )


# ---------------------------------------------------------------------------
# Apples-to-Apples Head-to-Head Mode Comparison Harness
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModeComparisonReport:
    """Comparable measurements across FSM_ONLY, ZK_BOUND (WHIR & WHIR+BitVM3), and HYBRID_ESCALATING."""

    workload_id: str
    modes: dict[str, dict[str, Any]]
    tradeoff_ratios: dict[str, Any]
    boundary_flags: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return {
            "workload_id": self.workload_id,
            "modes": self.modes,
            "tradeoff_ratios": self.tradeoff_ratios,
            "boundary_flags": self.boundary_flags,
        }


def run_head_to_head_mode_comparison(
    *,
    vault_id: str = "sparrow-shrincs-compare-v1",
    include_bitvm3_garbled: bool = True,
) -> ModeComparisonReport:
    """Execute identical 4-step + K=4 missed-state gap + composite-predicate workload across all modes."""
    genesis_pk = hashlib.sha256(b"sparrow-shrincs-mode-compare-pk").hexdigest() + "00" * 16
    genesis_root = compute_genesis_state_root(vault_id, genesis_pk)
    merkle_roots = [
        hashlib.sha256(f"merkle-root-{i}".encode("ascii")).hexdigest()
        for i in range(6)
    ]

    results: dict[str, dict[str, Any]] = {}

    # 1. FSM_ONLY (No ZK)
    fsm_ctrl = DualModeStateController(mode=StateEnforcementMode.FSM_ONLY)
    fsm_chain: list[StateAdvanceArtifact] = []
    cur_root = genesis_root
    cur_state = "GENESIS"
    fsm_seq_plan = [
        ("FUNDED", "wallet", {"event": "fund_utxo", "sats": 1_000_000}),
        ("ACTIVE_SPEND", "wallet", {"event": "spend_primary_leaf0", "sats": 250_000}),
        ("RBF_BUMP", "wallet", {"event": "rbf_bump_leaf1", "sats": 248_000}),
        ("APP_STEP", "rubin_state", {"event": "rubin_wots_step", "sats": 245_000}),
    ]
    for idx, (nxt_state, app_id, payload) in enumerate(fsm_seq_plan):
        art = fsm_ctrl.advance_state(
            vault_id=vault_id,
            app_id=app_id,
            prev_seq=idx,
            next_seq=idx + 1,
            prev_fsm_state=cur_state,
            next_fsm_state=nxt_state,
            prev_state_root=cur_root,
            prev_merkle_root_hex=merkle_roots[idx],
            next_merkle_root_hex=merkle_roots[idx + 1],
            payload=payload,
            amount_sat=payload["sats"],
        )
        fsm_chain.append(art)
        cur_root = art.next_state_root
        cur_state = nxt_state

    # Test missed-state gap on FSM_ONLY watch-only node stuck at seq=0 seeing target seq=4
    fsm_gap_no_history = fsm_ctrl.verify_as_watch_only(
        anchor_seq=0,
        anchor_state_root=genesis_root,
        anchor_fsm_state="GENESIS",
        target=fsm_chain[-1],
    )
    fsm_gap_linear_replay = fsm_ctrl.verify_as_watch_only(
        anchor_seq=0,
        anchor_state_root=genesis_root,
        anchor_fsm_state="GENESIS",
        target=fsm_chain[-1],
        linear_replay_history=fsm_chain,
    )
    fsm_composite_rejected_code: str | None = None
    try:
        fsm_ctrl.advance_state(
            vault_id=vault_id,
            app_id="cross_app_bundle",
            prev_seq=4,
            next_seq=5,
            prev_fsm_state=cur_state,
            next_fsm_state="SETTLED",
            prev_state_root=cur_root,
            prev_merkle_root_hex=merkle_roots[4],
            next_merkle_root_hex=merkle_roots[5],
            payload={"event": "ark_plus_ln_dlc_atomic_netting"},
            predicate_kind=TransitionPredicateKind.COMPOSITE_CROSS_APP_VM,
        )
    except FsmUnenumeratedPredicateError as exc:
        fsm_composite_rejected_code = exc.code

    results["fsm_only"] = {
        "mode": StateEnforcementMode.FSM_ONLY.value,
        "uses_zk": False,
        "sequential_4step_prove_ms": round(sum(a.prove_ms for a in fsm_chain), 3),
        "sequential_4step_verify_ms": round(sum(a.verify_ms for a in fsm_chain), 3),
        "sequential_4step_proof_bytes": sum(a.proof_bytes_total for a in fsm_chain),
        "missed_state_gap_o1_unlocked": fsm_gap_no_history.accepted,
        "missed_state_gap_o1_verdict": fsm_gap_no_history.verdict_code,
        "missed_state_gap_linear_replay_recovered": fsm_gap_linear_replay.accepted,
        "missed_state_gap_linear_replay_ms": round(fsm_gap_linear_replay.verify_ms, 3),
        "unenumerated_composite_predicate_unlocked": fsm_composite_rejected_code is None,
        "unenumerated_composite_rejected_code": fsm_composite_rejected_code,
        "bitvm3_and_gates": 0,
        "rss_kib": max(a.rss_kib for a in fsm_chain),
    }

    # 2. ZK_BOUND (WHIR IOPP r1_f6_4_p16 only — succinct ZK continuity without BitVM3 garbling)
    zk_ctrl = DualModeStateController(
        mode=StateEnforcementMode.ZK_BOUND,
        include_bitvm3_state_increment=False,
    )
    zk_chain: list[StateAdvanceArtifact] = []
    cur_root = genesis_root
    cur_state = "GENESIS"
    for idx, (nxt_state, app_id, payload) in enumerate(fsm_seq_plan):
        art = zk_ctrl.advance_state(
            vault_id=vault_id,
            app_id=app_id,
            prev_seq=idx,
            next_seq=idx + 1,
            prev_fsm_state=cur_state,
            next_fsm_state=nxt_state,
            prev_state_root=cur_root,
            prev_merkle_root_hex=merkle_roots[idx],
            next_merkle_root_hex=merkle_roots[idx + 1],
            payload=payload,
            amount_sat=payload["sats"],
        )
        zk_chain.append(art)
        cur_root = art.next_state_root
        cur_state = nxt_state

    # Missed-state K=4 batch checkpoint directly from anchor seq=0 -> seq=4!
    zk_gap_ckpt = zk_ctrl.advance_state(
        vault_id=vault_id,
        app_id="watch_only_gap_sync",
        prev_seq=0,
        next_seq=4,
        prev_fsm_state="GENESIS",
        next_fsm_state="APP_STEP",
        prev_state_root=genesis_root,
        prev_merkle_root_hex=merkle_roots[0],
        next_merkle_root_hex=merkle_roots[4],
        payload={"event": "k4_missed_state_gap_checkpoint", "covered_steps": 4},
        predicate_kind=TransitionPredicateKind.MISSED_STATE_GAP_BATCH,
        batch_slot_digests=[a.fsm_edge_digest_hex for a in zk_chain],
    )
    zk_gap_watch = zk_ctrl.verify_as_watch_only(
        anchor_seq=0,
        anchor_state_root=genesis_root,
        anchor_fsm_state="GENESIS",
        target=zk_gap_ckpt,
    )
    # 1-bit tamper control on ZK gap proof
    assert zk_gap_ckpt.zk_artifact is not None
    tampered_bytes = bytearray(zk_gap_ckpt.zk_artifact.proof_bytes)
    tampered_bytes[-1] ^= 0x01
    tampered_art = ProofArtifact(
        backend_id=zk_gap_ckpt.zk_artifact.backend_id,
        profile_id=zk_gap_ckpt.zk_artifact.profile_id,
        batch_k=zk_gap_ckpt.zk_artifact.batch_k,
        active_slots=zk_gap_ckpt.zk_artifact.active_slots,
        statement_digest_hex=zk_gap_ckpt.zk_artifact.statement_digest_hex,
        vk_sha256=zk_gap_ckpt.zk_artifact.vk_sha256,
        proof_bytes=bytes(tampered_bytes),
        proof_sha256=hashlib.sha256(tampered_bytes).hexdigest(),
        public_metadata=zk_gap_ckpt.zk_artifact.public_metadata,
    )
    tampered_ckpt = StateAdvanceArtifact(**{**zk_gap_ckpt.__dict__, "zk_artifact": tampered_art})
    zk_tamper_watch = zk_ctrl.verify_as_watch_only(
        anchor_seq=0,
        anchor_state_root=genesis_root,
        anchor_fsm_state="GENESIS",
        target=tampered_ckpt,
    )

    # Unenumerated cross-app composite predicate unlocked by ZK!
    zk_composite = zk_ctrl.advance_state(
        vault_id=vault_id,
        app_id="cross_app_bundle",
        prev_seq=4,
        next_seq=5,
        prev_fsm_state=cur_state,
        next_fsm_state="SETTLED",
        prev_state_root=cur_root,
        prev_merkle_root_hex=merkle_roots[4],
        next_merkle_root_hex=merkle_roots[5],
        payload={"event": "ark_plus_ln_dlc_atomic_netting"},
        predicate_kind=TransitionPredicateKind.COMPOSITE_CROSS_APP_VM,
    )

    results["zk_bound_whir"] = {
        "mode": StateEnforcementMode.ZK_BOUND.value,
        "uses_zk": True,
        "includes_bitvm3_garbled": False,
        "sequential_4step_prove_ms": round(sum(a.prove_ms for a in zk_chain), 3),
        "sequential_4step_verify_ms": round(sum(a.verify_ms for a in zk_chain), 3),
        "sequential_4step_proof_bytes": sum(a.proof_bytes_total for a in zk_chain),
        "k4_gap_checkpoint_prove_ms": round(zk_gap_ckpt.prove_ms, 3),
        "k4_gap_checkpoint_verify_ms": round(zk_gap_watch.verify_ms, 3),
        "k4_gap_checkpoint_proof_bytes": zk_gap_ckpt.proof_bytes_total,
        "missed_state_gap_o1_unlocked": zk_gap_watch.accepted,
        "missed_state_gap_o1_verdict": zk_gap_watch.verdict_code,
        "zk_1bit_tamper_rejected": not zk_tamper_watch.accepted,
        "zk_1bit_tamper_verdict": zk_tamper_watch.verdict_code,
        "unenumerated_composite_predicate_unlocked": zk_composite.zk_bound and zk_composite.zk_receipt is not None and zk_composite.zk_receipt.admitted,
        "bitvm3_and_gates": 0,
        "rss_kib": max(a.rss_kib for a in [*zk_chain, zk_gap_ckpt, zk_composite]),
    }

    # 3. ZK_BOUND + BitVM3 Garbled `state_leaf_increment` (`45,918` AND / `1,469,376 B`)
    if include_bitvm3_garbled:
        zk_b3_ctrl = DualModeStateController(
            mode=StateEnforcementMode.ZK_BOUND,
            include_bitvm3_state_increment=True,
        )
        zk_b3_gap = zk_b3_ctrl.advance_state(
            vault_id=vault_id,
            app_id="watch_only_gap_sync_bitvm3",
            prev_seq=0,
            next_seq=4,
            prev_fsm_state="GENESIS",
            next_fsm_state="APP_STEP",
            prev_state_root=genesis_root,
            prev_merkle_root_hex=merkle_roots[0],
            next_merkle_root_hex=merkle_roots[4],
            payload={"event": "k4_missed_state_gap_with_bitvm3_state_increment"},
            predicate_kind=TransitionPredicateKind.MISSED_STATE_GAP_BATCH,
            batch_slot_digests=[a.fsm_edge_digest_hex for a in zk_chain],
        )
        zk_b3_watch = zk_b3_ctrl.verify_as_watch_only(
            anchor_seq=0,
            anchor_state_root=genesis_root,
            anchor_fsm_state="GENESIS",
            target=zk_b3_gap,
        )
        results["zk_bound_whir_plus_bitvm3"] = {
            "mode": StateEnforcementMode.ZK_BOUND.value,
            "uses_zk": True,
            "includes_bitvm3_garbled": True,
            "k4_gap_checkpoint_prove_ms": round(zk_b3_gap.prove_ms, 3),
            "k4_gap_checkpoint_verify_ms": round(zk_b3_watch.verify_ms, 3),
            "k4_gap_checkpoint_proof_bytes": zk_b3_gap.proof_bytes_total,
            "missed_state_gap_o1_unlocked": zk_b3_watch.accepted,
            "missed_state_gap_o1_verdict": zk_b3_watch.verdict_code,
            "bitvm3_and_gates": zk_b3_gap.bitvm3_and_gates,
            "bitvm3_proof_bytes": zk_b3_gap.bitvm3_receipt.proof_bytes_len if zk_b3_gap.bitvm3_receipt else 0,
            "rss_kib": zk_b3_gap.rss_kib,
        }

    # 4. HYBRID_ESCALATING (FSM on routine 1-step < 500k sat spends, auto-ZK on high-value / gap / composite)
    hyb_ctrl = DualModeStateController(
        mode=StateEnforcementMode.HYBRID_ESCALATING,
        zk_escalation_threshold_sat=500_000,
        include_bitvm3_state_increment=False,
    )
    hyb_chain: list[StateAdvanceArtifact] = []
    cur_root = genesis_root
    cur_state = "GENESIS"
    for idx, (nxt_state, app_id, payload) in enumerate(fsm_seq_plan):
        art = hyb_ctrl.advance_state(
            vault_id=vault_id,
            app_id=app_id,
            prev_seq=idx,
            next_seq=idx + 1,
            prev_fsm_state=cur_state,
            next_fsm_state=nxt_state,
            prev_state_root=cur_root,
            prev_merkle_root_hex=merkle_roots[idx],
            next_merkle_root_hex=merkle_roots[idx + 1],
            payload=payload,
            amount_sat=payload["sats"],
        )
        hyb_chain.append(art)
        cur_root = art.next_state_root
        cur_state = nxt_state

    hyb_composite = hyb_ctrl.advance_state(
        vault_id=vault_id,
        app_id="cross_app_bundle",
        prev_seq=4,
        next_seq=5,
        prev_fsm_state=cur_state,
        next_fsm_state="SETTLED",
        prev_state_root=cur_root,
        prev_merkle_root_hex=merkle_roots[4],
        next_merkle_root_hex=merkle_roots[5],
        payload={"event": "ark_plus_ln_dlc_atomic_netting"},
        predicate_kind=TransitionPredicateKind.COMPOSITE_CROSS_APP_VM,
    )
    fsm_steps = sum(1 for a in hyb_chain if a.effective_mode == StateEnforcementMode.FSM_ONLY)
    zk_steps = sum(1 for a in hyb_chain if a.effective_mode == StateEnforcementMode.ZK_BOUND)
    results["hybrid_escalating"] = {
        "mode": StateEnforcementMode.HYBRID_ESCALATING.value,
        "uses_zk": True,
        "fsm_steps_in_4step_workload": fsm_steps,
        "zk_escalated_steps_in_4step_workload": zk_steps,
        "sequential_4step_prove_ms": round(sum(a.prove_ms for a in hyb_chain), 3),
        "sequential_4step_verify_ms": round(sum(a.verify_ms for a in hyb_chain), 3),
        "sequential_4step_proof_bytes": sum(a.proof_bytes_total for a in hyb_chain),
        "unenumerated_composite_auto_escalated_to_zk": hyb_composite.effective_mode == StateEnforcementMode.ZK_BOUND,
        "escalation_reasons": [a.escalation_reason for a in [*hyb_chain, hyb_composite] if a.escalation_reason],
        "rss_kib": max(a.rss_kib for a in [*hyb_chain, hyb_composite]),
    }

    fsm_total_ms = max(
        0.001,
        results["fsm_only"]["sequential_4step_prove_ms"] + results["fsm_only"]["sequential_4step_verify_ms"],
    )
    zk_total_ms = (
        results["zk_bound_whir"]["sequential_4step_prove_ms"]
        + results["zk_bound_whir"]["sequential_4step_verify_ms"]
    )
    hyb_total_ms = (
        results["hybrid_escalating"]["sequential_4step_prove_ms"]
        + results["hybrid_escalating"]["sequential_4step_verify_ms"]
    )
    tradeoff_ratios = {
        "zk_whir_over_fsm_latency_x": round(zk_total_ms / fsm_total_ms, 2),
        "hybrid_over_zk_whir_latency_ratio": round(hyb_total_ms / max(0.001, zk_total_ms), 3),
        "zk_whir_4step_proof_bytes_overhead": results["zk_bound_whir"]["sequential_4step_proof_bytes"],
        "hybrid_4step_proof_bytes_savings_vs_always_zk": (
            results["zk_bound_whir"]["sequential_4step_proof_bytes"]
            - results["hybrid_escalating"]["sequential_4step_proof_bytes"]
        ),
        "zk_unlocks_missed_state_gap_where_fsm_fails": (
            (not results["fsm_only"]["missed_state_gap_o1_unlocked"])
            and results["zk_bound_whir"]["missed_state_gap_o1_unlocked"]
        ),
        "zk_unlocks_composite_predicate_where_fsm_fails": (
            (not results["fsm_only"]["unenumerated_composite_predicate_unlocked"])
            and results["zk_bound_whir"]["unenumerated_composite_predicate_unlocked"]
        ),
    }

    return ModeComparisonReport(
        workload_id="sparrow_shrincs_4step_plus_k4_gap_plus_composite",
        modes=results,
        tradeoff_ratios=tradeoff_ratios,
        boundary_flags=DEFAULT_BOUNDARY_FLAGS.to_dict(),
    )
