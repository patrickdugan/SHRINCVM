"""Unified SHRINCS wallet, authority lifecycle, crash recovery, and state-transition invariants.

Consolidates SHRINCVM's authorization and state-lifecycle primitives (`state/*` and
`src/shrincvm/*`) into one thread-safe, lock-fenced, domain-separated, crash-safe,
rollback-resistant interface used across all five SHRINCVM protocols (`rubin_state`,
`ark`, `ln_dlc`, `utxoref`, `whir`) plus `core_vm` and `wallet`:

- `UnifiedAuthority` / `UnifiedKeyHandle` / `UnifiedSignRequest` / `UnifiedSignReceipt`:
  - Per-contract `DomainTag` + `ContractScope` isolation and `sf_root` uniqueness.
  - Strict Store-then-Sign ordering via `DurableStateWAL`, in-process `threading.RLock`,
    filesystem `ExclusiveFileLock`, and monotonic `fencing_epoch` tokens.
  - Exact-message idempotent retry cache (zero extra leaf burned on repeat).
  - Automatic primary -> crash-reserve leaf escalation on stranded slots (avoiding the
    5,777 B stateless cliff on crashes).
  - Optional 3-site authenticated `RedundantStateQuorum` checkpoint sync and
    `PackedSparseMerkleState` + `StreamingHardwareStateAnchor` counter offloading.
  - Tamper-evident fsync'd hash-chained `PersistentKeyStateLedger`.
  - Upstream `shrincs_verify` cross-checking whenever `.deps/shrincs-bip` is present.
  - Real 1-step WOTS+C preimage equivocation extraction (`extract_equivocation_preimage_from_sigs`)
    consumable directly by `compile_disprove_shrincs_equivocation` and `eval_tapscript`.
- Protocol-Independent State-Transition Invariants:
  - `UnifiedStateTransition`, `StateTransitionInvariantChecker`, `StateTransitionBatchReceipt`
    enforcing all 7 formal invariants (`INV-1` through `INV-7`) and chaining multi-protocol
    transitions under one auditable `ShrincsStateBatchV1` root.

Zero third-party dependencies (Python 3.11+ stdlib + `src/shrincvm` + `state` only).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsPublicKey, bytes_to_nibbles  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import CompiledTapscript, encode_script_num  # noqa: E402
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    ShrincsStateBatchV1,
    StateTransitionEdge,
    audit_state_batch,
    commit_state_batch,
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
)
from state.caching import FxmsTreeCache  # noqa: E402
from state.merkle_offload import (  # noqa: E402
    COUNTER_EXHAUSTED,
    PackedSparseMerkleState,
    StreamingHardwareStateAnchor,
)
from state.profiles import (  # noqa: E402
    AsymmetricKeypair,
    CONTRACT_BITVM_600,
    FXMSS_HEIGHT,
    FxmssProfile,
    PROFILE_REGISTRY,
    ProfileError,
    SF_WOTS_C_HASH,
    SHRINCS_SL_SIG_SIZE,
    WOTS_C_CHAIN_COUNT,
    WOTS_C_CONSTANT_SUM,
    _h_grind,
    _h_msg_sf,
    _hash_with_mid,
    _midstate_hasher,
    _nibbles,
    _pack_adrs,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_sign_stateless,
    fxmss_profile_verify_stateful,
    parse_stateful_signature_header,
)
from state.storage import (  # noqa: E402
    AuthenticatedReplicaSite,
    ContractScope,
    DurableStateWAL,
    ExclusiveFileLock,
    RedundantStateQuorum,
    SigningLease,
    StorageError,
    WalCheckpoint,
)

from .domain import DomainTag, ProtocolId  # noqa: E402
from .errors import (  # noqa: E402
    ConcurrencyFenceError,
    DomainSeparationError,
    EquivocationDetectedError,
    InvariantViolationError,
    LeafExhaustionError,
    PolicyViolationError,
    QuorumFailureError,
    RollbackDetectedError,
)

# Public alias for callers referencing either `FxmsProfileSpec` or `FxmssProfile`.
FxmsProfileSpec = FxmssProfile

INV_1_MONOTONIC_EPOCH = "INV-1_MONOTONIC_EPOCH"
INV_2_CONSERVATION_OF_VALUE = "INV-2_CONSERVATION_OF_VALUE"
INV_3_UNIQUE_STATEFUL_LEAF = "INV-3_UNIQUE_STATEFUL_LEAF"
INV_4_CANONICAL_DOMAIN_SEPARATION = "INV-4_CANONICAL_DOMAIN_SEPARATION"
INV_5_PARENT_STATE_CONTINUITY = "INV-5_PARENT_STATE_CONTINUITY"
INV_6_NO_SILENT_STATELESS_CLIFF = "INV-6_NO_SILENT_STATELESS_CLIFF"
INV_7_CRYPTOGRAPHIC_AUTHORIZATION = "INV-7_CRYPTOGRAPHIC_AUTHORIZATION"

INVARIANT_IDS: tuple[str, ...] = (
    INV_1_MONOTONIC_EPOCH,
    INV_2_CONSERVATION_OF_VALUE,
    INV_3_UNIQUE_STATEFUL_LEAF,
    INV_4_CANONICAL_DOMAIN_SEPARATION,
    INV_5_PARENT_STATE_CONTINUITY,
    INV_6_NO_SILENT_STATELESS_CLIFF,
    INV_7_CRYPTOGRAPHIC_AUTHORIZATION,
)

HOT_PATH_CONTRACT_BITVM_MAX_BYTES = 600


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256_domain(domain: str, obj: Any) -> str:
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _canonical_json(obj)).hexdigest()


def _is_hex_32(value: Any) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _default_reference_dir() -> Path | None:
    candidate = _REPO_ROOT / ".deps" / "shrincs-bip"
    return candidate if candidate.is_dir() else None


def _derive_default_seed48(domain: DomainTag, scope: ContractScope) -> bytes:
    ctx = domain.to_bytes()
    sd = scope.scope_digest.encode("ascii")
    part_a = hashlib.sha256(b"SHRINCVM/UNIFIED-SEED-A/v8\x00" + ctx + b"\x00" + sd).digest()
    part_b = hashlib.sha256(b"SHRINCVM/UNIFIED-SEED-B/v8\x00" + ctx + b"\x00" + sd).digest()
    return (part_a + part_b)[:48]


def _derive_quorum_auth_key32(master_key32: bytes, domain: DomainTag) -> bytes:
    return hmac.new(
        master_key32,
        b"SHRINCVM/UNIFIED-QUORUM-KEY/v8\x00" + domain.to_bytes(),
        hashlib.sha256,
    ).digest()


def _map_storage_error(exc: StorageError, *, contract_key: str = "") -> Exception:
    text = str(exc)
    details = {"contract_key": contract_key, "storage_error": text}
    if "CONCURRENT_SIGNER_LOCK_HELD" in text:
        return ConcurrencyFenceError("EXCLUSIVE_FILE_LOCK_HELD", text, details=details)
    if "STATEFUL_LEAVES_EXHAUSTED" in text:
        return LeafExhaustionError("STATEFUL_LEAVES_EXHAUSTED", text, details=details)
    if "CROSS_CONTRACT_SCOPE_VIOLATION" in text or "LEASE_SCOPE_MISMATCH" in text:
        return DomainSeparationError("CONTRACT_SCOPE_MISMATCH", text, details=details)
    if (
        "ROLLBACK_BEHIND_TRUSTED_CHECKPOINT" in text
        or "CHECKPOINT_FORK_DETECTED" in text
        or "WAL_HASH_CHAIN_BROKEN" in text
        or "WAL_SEQUENCE_GAP" in text
        or "WAL_CORRUPT_JSON" in text
    ):
        return RollbackDetectedError("WAL_INTEGRITY_OR_ROLLBACK", text, details=details)
    if "QUORUM" in text or "REPLICA_UNAVAILABLE" in text:
        return QuorumFailureError("QUORUM_STORAGE_FAILURE", text, details=details)
    return PolicyViolationError("STORAGE_POLICY_ERROR", text, details=details)


# ---------------------------------------------------------------------------
# Public Request / Handle / Receipt Data Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnifiedKeyHandle:
    """Immutable public handle returned when registering a contract with `UnifiedAuthority`."""

    contract_key: str
    domain: DomainTag
    key_id: str
    public_key: bytes
    profile: FxmssProfile
    scope: ContractScope
    component_policy: str
    fencing_epoch: int
    quorum_sites: int
    merkle_key_index: int | None

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()

    @property
    def sf_root_hex(self) -> str:
        return self.public_key[32:48].hex()

    @property
    def profile_name(self) -> str:
        return self.profile.name

    @property
    def scope_digest(self) -> str:
        return self.scope.scope_digest

    @property
    def total_leaves(self) -> int:
        return self.profile.total_leaves

    @property
    def primary_leaves(self) -> int:
        return len(self.profile.primary_leaves)

    @property
    def reserve_leaves(self) -> int:
        return len(self.profile.reserve_leaves)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_key": self.contract_key,
            "domain": self.domain.to_dict(),
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "sf_root_hex": self.sf_root_hex,
            "profile_name": self.profile_name,
            "scope_digest": self.scope_digest,
            "component_policy": self.component_policy,
            "fencing_epoch": self.fencing_epoch,
            "quorum_sites": self.quorum_sites,
            "merkle_key_index": self.merkle_key_index,
            "total_leaves": self.total_leaves,
            "primary_leaves": self.primary_leaves,
            "reserve_leaves": self.reserve_leaves,
        }


@dataclass(frozen=True)
class UnifiedSignRequest:
    """Protocol-agnostic signing request processed by `UnifiedAuthority.sign`."""

    contract_key: str
    domain: DomainTag
    payload: bytes
    fencing_epoch: int | None = None
    prefer_reserve_tier: bool = False
    allow_delayed_stateless_recovery: bool = False
    purpose: str = ""


@dataclass(frozen=True)
class UnifiedSignReceipt:
    """Self-contained, auditable SHRINCS signing receipt returned by `UnifiedAuthority.sign`."""

    contract_key: str
    domain: DomainTag
    key_id: str
    public_key_hex: str
    sf_root_hex: str
    profile_name: str
    scope_digest: str
    payload_sha256: str
    signing_message_hex: str
    context_bytes_hex: str
    signature_hex: str
    signature_sha256: str
    signature_bytes: int
    component: str  # "stateful" or "stateless"
    tier: str       # "primary", "reserve", or "stateless"
    slot: int       # >= 0 for stateful FXMSS slot, -1 for stateless
    leaf_height: int
    leaf_index: int
    reused_cache: bool
    fencing_epoch: int
    wal_sequence: int
    wal_digest: str
    merkle_root_hex: str | None
    quorum_epoch: int | None
    ledger_sequence: int
    ledger_digest: str
    upstream_verified: bool
    delayed_recovery: bool = False
    purpose: str = ""

    @property
    def signature(self) -> bytes:
        return bytes.fromhex(self.signature_hex)

    @property
    def public_key(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)

    @property
    def signing_message(self) -> bytes:
        return bytes.fromhex(self.signing_message_hex)

    @property
    def context_bytes(self) -> bytes:
        return bytes.fromhex(self.context_bytes_hex)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_key": self.contract_key,
            "domain": self.domain.to_dict(),
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "sf_root_hex": self.sf_root_hex,
            "profile_name": self.profile_name,
            "scope_digest": self.scope_digest,
            "payload_sha256": self.payload_sha256,
            "signing_message_hex": self.signing_message_hex,
            "context_bytes_hex": self.context_bytes_hex,
            "signature_hex": self.signature_hex,
            "signature_sha256": self.signature_sha256,
            "signature_bytes": self.signature_bytes,
            "component": self.component,
            "tier": self.tier,
            "slot": self.slot,
            "leaf_height": self.leaf_height,
            "leaf_index": self.leaf_index,
            "reused_cache": self.reused_cache,
            "fencing_epoch": self.fencing_epoch,
            "wal_sequence": self.wal_sequence,
            "wal_digest": self.wal_digest,
            "merkle_root_hex": self.merkle_root_hex,
            "quorum_epoch": self.quorum_epoch,
            "ledger_sequence": self.ledger_sequence,
            "ledger_digest": self.ledger_digest,
            "upstream_verified": self.upstream_verified,
            "delayed_recovery": self.delayed_recovery,
            "purpose": self.purpose,
        }


# ---------------------------------------------------------------------------
# Tamper-Evident Fsync'd Persistent Key-State Ledger
# ---------------------------------------------------------------------------


class PersistentKeyStateLedger:
    """Append-only, fsync'd, hash-chained key-state ledger tracking every signed leaf.

    Records every contract registration, leaf sign/release, crash strand, recovery,
    fencing epoch advance, and equivocation detection event without storing any secret
    key material or local host paths.
    """

    def __init__(self, ledger_path: Path, *, authority_id: str) -> None:
        self.ledger_path = Path(ledger_path)
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.authority_id = authority_id
        self._lock = threading.RLock()
        self._genesis = _sha256_domain(
            "SHRINCVM/UNIFIED-LEDGER-GENESIS/v8",
            {"authority_id": authority_id, "schema_version": 8},
        )
        self.records: list[dict[str, Any]] = []
        self._load_and_verify()

    @property
    def sequence(self) -> int:
        with self._lock:
            return len(self.records)

    @property
    def head_digest(self) -> str:
        with self._lock:
            return self.records[-1]["digest"] if self.records else self._genesis

    def _load_and_verify(self) -> None:
        with self._lock:
            prev = self._genesis
            self.records.clear()
            if not self.ledger_path.exists():
                return
            lines = self.ledger_path.read_text(encoding="ascii").splitlines()
            for idx, line in enumerate(lines):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise RollbackDetectedError(
                        "LEDGER_CORRUPT_JSON",
                        f"corrupt JSON on line {idx + 1}",
                    ) from exc
                if rec.get("sequence") != len(self.records) + 1:
                    raise RollbackDetectedError(
                        "LEDGER_SEQUENCE_GAP",
                        f"expected sequence {len(self.records) + 1}, got {rec.get('sequence')}",
                    )
                if rec.get("prev_digest") != prev:
                    raise RollbackDetectedError(
                        "LEDGER_PREV_DIGEST_MISMATCH",
                        f"broken chain link at sequence {rec.get('sequence')}",
                    )
                body = {k: v for k, v in rec.items() if k != "digest"}
                expected = _sha256_domain("SHRINCVM/UNIFIED-LEDGER-EVENT/v8", body)
                if rec.get("digest") != expected:
                    raise RollbackDetectedError(
                        "LEDGER_HASH_CHAIN_BROKEN",
                        f"digest mismatch at sequence {rec.get('sequence')}",
                    )
                self.records.append(rec)
                prev = expected

    def append(self, action: str, payload: Mapping[str, Any]) -> tuple[int, str]:
        """Durably append one hash-chained event with `os.fsync`."""
        with self._lock:
            prev = self.records[-1]["digest"] if self.records else self._genesis
            seq = len(self.records) + 1
            body: dict[str, Any] = {
                "sequence": seq,
                "prev_digest": prev,
                "action": action,
                **dict(payload),
            }
            dig = _sha256_domain("SHRINCVM/UNIFIED-LEDGER-EVENT/v8", body)
            rec = {**body, "digest": dig}
            line = _canonical_json(rec) + b"\n"
            fd = os.open(str(self.ledger_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            self.records.append(rec)
            return seq, dig

    def verify_integrity(self) -> dict[str, Any]:
        """Re-read ledger from disk, verify hash-chain continuity, and audit leaf uniqueness."""
        with self._lock:
            prev = self._genesis
            count = 0
            signed_leaves: dict[tuple[str, int, int], tuple[str, str]] = {}
            duplicate_leaves: list[dict[str, Any]] = []
            if self.ledger_path.exists():
                lines = self.ledger_path.read_text(encoding="ascii").splitlines()
                for idx, line in enumerate(lines):
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    count += 1
                    if rec.get("sequence") != count or rec.get("prev_digest") != prev:
                        raise RollbackDetectedError("LEDGER_AUDIT_SEQUENCE_OR_CHAIN_BROKEN")
                    body = {k: v for k, v in rec.items() if k != "digest"}
                    expected = _sha256_domain("SHRINCVM/UNIFIED-LEDGER-EVENT/v8", body)
                    if rec.get("digest") != expected:
                        raise RollbackDetectedError("LEDGER_AUDIT_DIGEST_MISMATCH")
                    prev = expected
                    if rec.get("action") == "sign_release" and rec.get("component") == "stateful":
                        leaf_key = (rec["sf_root_hex"], int(rec["leaf_height"]), int(rec["leaf_index"]))
                        bound = (rec["context_bytes_hex"], rec["signing_message_hex"])
                        existing = signed_leaves.get(leaf_key)
                        if existing is not None and existing != bound:
                            duplicate_leaves.append(
                                {
                                    "sf_root_hex": leaf_key[0],
                                    "leaf_height": leaf_key[1],
                                    "leaf_index": leaf_key[2],
                                    "sequence": count,
                                }
                            )
                        else:
                            signed_leaves[leaf_key] = bound
            return {
                "ok": len(duplicate_leaves) == 0 and count == len(self.records),
                "record_count": count,
                "head_digest": prev,
                "unique_stateful_leaves_recorded": len(signed_leaves),
                "duplicate_leaf_violations": duplicate_leaves,
            }


# ---------------------------------------------------------------------------
# Internal Per-Contract State Record
# ---------------------------------------------------------------------------


@dataclass
class _ContractEntry:
    contract_key: str
    domain: DomainTag
    keypair: AsymmetricKeypair
    profile: FxmssProfile
    scope: ContractScope
    cache: FxmsTreeCache
    wal_dir: Path
    sign_lock_path: Path
    wal: DurableStateWAL | None
    trusted_checkpoint: WalCheckpoint
    quorum: RedundantStateQuorum | None
    merkle_key_index: int | None
    fencing_epoch: int = 1
    needs_recovery: bool = False
    thread_lock: threading.RLock = field(default_factory=threading.RLock)
    receipts_by_slot: dict[int, UnifiedSignReceipt] = field(default_factory=dict)
    quorum_epoch: int | None = None


# ---------------------------------------------------------------------------
# Equivocation Preimage Extraction Helper (Same-Domain & Cross-Domain)
# ---------------------------------------------------------------------------


def _extract_equivocation_preimage_any_context(
    pubkey48: bytes,
    ctx_a: bytes,
    msg_a: bytes,
    sig_a: bytes,
    ctx_b: bytes,
    msg_b: bytes,
    sig_b: bytes,
) -> dict[str, Any]:
    """Extract real 1-step WOTS+C preimage slashing witness for same- or cross-domain leaf reuse."""
    if ctx_a == ctx_b:
        return extract_equivocation_preimage_from_sigs(pubkey48, ctx_a, msg_a, sig_a, msg_b, sig_b)

    if not (
        fxmss_profile_verify_stateful(msg_a, sig_a, ctx_a, pubkey48)
        and fxmss_profile_verify_stateful(msg_b, sig_b, ctx_b, pubkey48)
    ):
        raise ValueError("SIGNATURES_ARE_NOT_VALID_LEAF_REUSE_EQUIVOCATION")

    ha = parse_stateful_signature_header(sig_a)
    hb = parse_stateful_signature_header(sig_b)
    if (
        ha["component"] != "stateful"
        or hb["component"] != "stateful"
        or ha["leaf_height"] != hb["leaf_height"]
        or ha["leaf_index"] != hb["leaf_index"]
    ):
        raise ValueError("SIGNATURES_DO_NOT_SHARE_STATEFUL_LEAF")

    pk_seed, sl_root, sf_root = pubkey48[0:16], pubkey48[16:32], pubkey48[32:48]
    mid = _midstate_hasher(pk_seed)
    bound_a = bytes([0, len(ctx_a)]) + ctx_a + sl_root + msg_a
    bound_b = bytes([0, len(ctx_b)]) + ctx_b + sl_root + msg_b
    dig_a = _h_msg_sf(ha["R"], pk_seed, sf_root, ha["leaf_height"], ha["leaf_index"], bound_a)
    dig_b = _h_msg_sf(hb["R"], pk_seed, sf_root, hb["leaf_height"], hb["leaf_index"], bound_b)
    digits_a = tuple(_nibbles(_h_grind(mid, ha["leaf_height"], ha["leaf_index"], dig_a, ha["grind_counter"])))
    digits_b = tuple(_nibbles(_h_grind(mid, hb["leaf_height"], hb["leaf_index"], dig_b, hb["grind_counter"])))
    if sum(digits_a) != WOTS_C_CONSTANT_SUM or sum(digits_b) != WOTS_C_CONSTANT_SUM:
        raise ValueError("BAD_WOTS_C_CONSTANT_SUM")

    target_c = next(c for c in range(WOTS_C_CHAIN_COUNT) if digits_b[c] < digits_a[c])
    d_a = digits_a[target_c]
    d_b = digits_b[target_c]
    node_a = ha["wots_nodes"][target_c]
    node_b = hb["wots_nodes"][target_c]

    pre = node_b
    for step_j in range(d_b, d_a - 1):
        pre = _hash_with_mid(
            mid,
            _pack_adrs(ha["leaf_height"], ha["leaf_index"], SF_WOTS_C_HASH, 0, target_c, step_j) + pre,
        )
    check = _hash_with_mid(
        mid,
        _pack_adrs(ha["leaf_height"], ha["leaf_index"], SF_WOTS_C_HASH, 0, target_c, d_a - 1) + pre,
    )
    if check != node_a:
        raise ValueError("WOTS_C_PREIMAGE_CHECK_FAILED")

    pre_nibs = bytes_to_nibbles(pre)
    pre_witness_items = [encode_script_num(v) for v in reversed(pre_nibs)]
    return {
        "leaf_height": ha["leaf_height"],
        "leaf_index": ha["leaf_index"],
        "chain_index": target_c,
        "digit_a": d_a,
        "digit_b": d_b,
        "step_prev": d_a - 1,
        "node_a_hex": node_a.hex(),
        "node_b_hex": node_b.hex(),
        "preimage_16B_hex": pre.hex(),
        "preimage_witness_items": pre_witness_items,
    }


# ---------------------------------------------------------------------------
# UnifiedAuthority
# ---------------------------------------------------------------------------


class UnifiedAuthority:
    """Single domain-separated, crash-safe, rollback-resistant SHRINCS signing authority.

    Lock ordering invariant (strictly acyclic -> deadlock-free):
      1. `entry.thread_lock` (per-contract `threading.RLock`)
      2. `ExclusiveFileLock(entry.sign_lock_path)` (cross-process atomic lockfile)
      3. `self._lock` (short in-memory registry lookup/update)
      4. `self._merkle_lock` (`PackedSparseMerkleState` + `StreamingHardwareStateAnchor`)
      5. `self._ledger_lock` (`PersistentKeyStateLedger` append/verify)
    """

    def __init__(
        self,
        state_dir: Path,
        *,
        authority_id: str = "shrincvm08-unified-authority",
        reference_path: Path | None = None,
        reference_module: Any = None,
        enable_merkle_offload: bool = True,
        merkle_height: int = 10,
        merkle_pack_size: int = 32,
        quorum_auth_key32: bytes | None = None,
        strict_quorum_agreement: bool = False,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.authority_id = authority_id

        if reference_module is not None:
            self.reference_module = reference_module
            self.reference_provenance: dict[str, Any] | None = None
        else:
            ref_dir = reference_path or _default_reference_dir()
            if ref_dir is not None and ref_dir.is_dir():
                self.reference_module, self.reference_provenance = load_reference(ref_dir)
            else:
                self.reference_module = None
                self.reference_provenance = None

        self._quorum_master_key32 = (
            quorum_auth_key32
            if quorum_auth_key32 is not None
            else hashlib.sha256(f"SHRINCVM/UNIFIED-QUORUM-MASTER/v8:{authority_id}".encode("ascii")).digest()
        )
        if len(self._quorum_master_key32) != 32:
            raise PolicyViolationError("BAD_QUORUM_MASTER_KEY", "quorum_auth_key32 must be 32 bytes")
        self.strict_quorum_agreement = strict_quorum_agreement

        self._lock = threading.RLock()
        self._merkle_lock = threading.RLock()
        self._ledger_lock = threading.RLock()

        self.host_merkle: PackedSparseMerkleState | None = (
            PackedSparseMerkleState(height=merkle_height, pack_size=merkle_pack_size)
            if enable_merkle_offload
            else None
        )
        self.hw_anchor: StreamingHardwareStateAnchor | None = (
            StreamingHardwareStateAnchor(height=merkle_height, pack_size=merkle_pack_size)
            if enable_merkle_offload
            else None
        )
        self._next_merkle_index = 0

        self.ledger = PersistentKeyStateLedger(
            self.state_dir / "key_state_ledger.jsonl",
            authority_id=authority_id,
        )

        self._contracts: dict[str, _ContractEntry] = {}
        self._sf_root_owners: dict[str, str] = {}  # sf_root_hex -> contract_key
        # Persistent in-memory index of signed stateful leaves:
        # (sf_root_hex, leaf_height, leaf_index) -> UnifiedSignReceipt
        self._leaf_receipts: dict[tuple[str, int, int], UnifiedSignReceipt] = {}

    @property
    def upstream_available(self) -> bool:
        return self.reference_module is not None

    def register_contract(
        self,
        domain: DomainTag,
        funding_txid: str,
        funding_vout: int,
        profile: FxmsProfileSpec = CONTRACT_BITVM_600,
        seed48: bytes | None = None,
        component_policy: str = "stateful_only",
        quorum_sites: int = 3,
    ) -> UnifiedKeyHandle:
        """Register an isolated per-contract SHRINCS FXMSS authority bound to `domain` and UTXO scope."""
        if not isinstance(domain, DomainTag):
            raise DomainSeparationError(
                "INVALID_DOMAIN_TAG",
                f"expected DomainTag, got {type(domain).__name__}",
            )
        if not isinstance(profile, FxmssProfile):
            raise PolicyViolationError(
                "INVALID_PROFILE",
                f"expected FxmssProfile, got {type(profile).__name__}",
            )
        if type(quorum_sites) is not int or not (0 <= quorum_sites <= 15):
            raise PolicyViolationError(
                "BAD_QUORUM_SITES",
                f"quorum_sites must be int in 0..15, got {quorum_sites!r}",
            )
        try:
            scope = ContractScope(
                network=domain.network,
                funding_txid=funding_txid,
                funding_vout=funding_vout,
                contract_id=domain.contract_id,
                component_policy=component_policy,
            )
        except StorageError as exc:
            raise PolicyViolationError("INVALID_CONTRACT_SCOPE", str(exc)) from exc

        contract_key = domain.to_str()
        resolved_seed48 = seed48 if seed48 is not None else _derive_default_seed48(domain, scope)
        if type(resolved_seed48) is not bytes or len(resolved_seed48) != 48:
            raise PolicyViolationError("BAD_SEED48", "seed48 must be exactly 48 bytes")

        enable_stateless = component_policy == "stateful_or_stateless" and self.reference_module is not None
        try:
            kp = fxmss_profile_keygen(
                resolved_seed48,
                profile,
                reference_module=self.reference_module,
                enable_stateless=enable_stateless,
            )
        except ProfileError as exc:
            raise PolicyViolationError("KEYGEN_FAILED", str(exc)) from exc

        sf_root_hex = kp.sf_root.hex()
        contract_dir = self.state_dir / "contracts" / hashlib.sha256(contract_key.encode("ascii")).hexdigest()[:24]
        contract_dir.mkdir(parents=True, exist_ok=True)
        sign_lock_path = contract_dir / f"{kp.key_id[:24]}.sign.lock"

        with self._lock:
            if contract_key in self._contracts:
                raise PolicyViolationError(
                    "CONTRACT_ALREADY_REGISTERED",
                    f"contract_key already registered: {contract_key}",
                    details={"contract_key": contract_key},
                )
            existing_owner = self._sf_root_owners.get(sf_root_hex)
            if existing_owner is not None:
                raise PolicyViolationError(
                    "SHARED_SF_ROOT_ACROSS_CONTRACTS",
                    f"sf_root {sf_root_hex} is already bound to {existing_owner}",
                    details={"sf_root_hex": sf_root_hex, "existing_contract_key": existing_owner},
                )

            try:
                wal = DurableStateWAL(contract_dir, kp.key_id, profile, scope)
            except StorageError as exc:
                raise _map_storage_error(exc, contract_key=contract_key) from exc

            cache = FxmsTreeCache(profile, kp.pk_seed, kp.node_cache)
            if not cache.verify_cache_integrity():
                raise PolicyViolationError("FXMSS_CACHE_INTEGRITY_FAILED", "node cache did not match sf_root")

            quorum: RedundantStateQuorum | None = None
            if quorum_sites > 0:
                sites = [
                    AuthenticatedReplicaSite(f"site-{i}", durable_hardware=(i == 0))
                    for i in range(quorum_sites)
                ]
                auth_key32 = _derive_quorum_auth_key32(self._quorum_master_key32, domain)
                quorum = RedundantStateQuorum(
                    auth_key32,
                    sites,
                    strict_agreement=self.strict_quorum_agreement,
                )

            merkle_idx: int | None = None
            if self.host_merkle is not None and self.hw_anchor is not None:
                merkle_idx = self._next_merkle_index
                self._next_merkle_index += 1

            entry = _ContractEntry(
                contract_key=contract_key,
                domain=domain,
                keypair=kp,
                profile=profile,
                scope=scope,
                cache=cache,
                wal_dir=contract_dir,
                sign_lock_path=sign_lock_path,
                wal=wal,
                trusted_checkpoint=wal.checkpoint,
                quorum=quorum,
                merkle_key_index=merkle_idx,
                fencing_epoch=1,
            )
            self._contracts[contract_key] = entry
            self._sf_root_owners[sf_root_hex] = contract_key

            with self._ledger_lock:
                self.ledger.append(
                    "register",
                    {
                        "contract_key": contract_key,
                        "protocol": domain.protocol.value,
                        "key_id": kp.key_id,
                        "sf_root_hex": sf_root_hex,
                        "profile_name": profile.name,
                        "scope_digest": scope.scope_digest,
                        "component_policy": component_policy,
                        "quorum_sites": quorum_sites,
                        "fencing_epoch": 1,
                        "merkle_key_index": merkle_idx,
                    },
                )

            return self._build_handle(entry)

    def _build_handle(self, entry: _ContractEntry) -> UnifiedKeyHandle:
        return UnifiedKeyHandle(
            contract_key=entry.contract_key,
            domain=entry.domain,
            key_id=entry.keypair.key_id,
            public_key=entry.keypair.public_key,
            profile=entry.profile,
            scope=entry.scope,
            component_policy=entry.scope.component_policy,
            fencing_epoch=entry.fencing_epoch,
            quorum_sites=len(entry.quorum.sites) if entry.quorum is not None else 0,
            merkle_key_index=entry.merkle_key_index,
        )

    def _get_entry(self, contract_key: str) -> _ContractEntry:
        with self._lock:
            entry = self._contracts.get(contract_key)
        if entry is None:
            raise PolicyViolationError(
                "UNKNOWN_CONTRACT_KEY",
                f"unregistered contract_key: {contract_key}",
                details={"contract_key": contract_key},
            )
        return entry

    def get_handle(self, contract_key: str) -> UnifiedKeyHandle:
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            return self._build_handle(entry)

    def list_contracts(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._contracts.keys()))

    def get_quorum(self, contract_key: str) -> RedundantStateQuorum | None:
        return self._get_entry(contract_key).quorum

    def get_wal(self, contract_key: str) -> DurableStateWAL:
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            if entry.wal is None or entry.needs_recovery:
                raise RollbackDetectedError(
                    "CONTRACT_REQUIRES_RECOVERY",
                    f"contract {contract_key} crashed after reserve and must call recover() first",
                    details={"contract_key": contract_key},
                )
            return entry.wal

    def lock_path_for(self, contract_key: str) -> Path:
        return self._get_entry(contract_key).sign_lock_path

    def current_fencing_epoch(self, contract_key: str) -> int:
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            return entry.fencing_epoch

    def advance_fencing_epoch(self, contract_key: str, *, reason: str = "failover") -> int:
        """Monotonically advance fencing epoch, invalidating all prior stale fencing tokens."""
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            entry.fencing_epoch += 1
            new_epoch = entry.fencing_epoch
            with self._ledger_lock:
                self.ledger.append(
                    "fence_advance",
                    {
                        "contract_key": entry.contract_key,
                        "protocol": entry.domain.protocol.value,
                        "key_id": entry.keypair.key_id,
                        "sf_root_hex": entry.keypair.sf_root.hex(),
                        "fencing_epoch": new_epoch,
                        "reason": reason,
                    },
                )
            return new_epoch

    def mark_exhausted(self, contract_key: str, *, reason: str = "manual") -> dict[str, Any]:
        """Durably mark all stateful leaves exhausted for `contract_key`."""
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            if entry.wal is None or entry.needs_recovery:
                raise RollbackDetectedError("CONTRACT_REQUIRES_RECOVERY", "call recover() before mark_exhausted()")
            try:
                with ExclusiveFileLock(entry.sign_lock_path):
                    ckpt = entry.wal.mark_exhausted_durable(reason)
                    entry.trusted_checkpoint = ckpt
                    if entry.quorum is not None:
                        env = entry.quorum.commit_all_sites(entry.keypair.key_id, COUNTER_EXHAUSTED)
                        entry.quorum_epoch = env.epoch
                    if (
                        self.host_merkle is not None
                        and self.hw_anchor is not None
                        and entry.merkle_key_index is not None
                    ):
                        with self._merkle_lock:
                            proof = self.host_merkle.open_key(entry.merkle_key_index)
                            if proof.current_counter != COUNTER_EXHAUSTED:
                                rec = self.hw_anchor.verify_and_advance_stream(
                                    entry.merkle_key_index,
                                    proof.packet_before,
                                    proof.steps,
                                    max_stateful_leaves=entry.profile.total_leaves,
                                    mark_exhausted=True,
                                )
                                self.host_merkle.set_counter(entry.merkle_key_index, rec.new_counter)
            except StorageError as exc:
                raise _map_storage_error(exc, contract_key=entry.contract_key) from exc
            return {
                "contract_key": entry.contract_key,
                "exhausted": True,
                "wal_sequence": ckpt.sequence,
                "wal_digest": ckpt.digest,
            }

    def _audit_quorum_before_sign(self, entry: _ContractEntry, wal: DurableStateWAL) -> dict[str, Any] | None:
        if entry.quorum is None:
            return None
        q_state = entry.quorum.resolve_state(entry.keypair.key_id)
        # If every replica was tampered (0 authentic sites and tampered non-empty), fail closed!
        if not q_state["authentic_sites"] and q_state["tampered_sites"]:
            raise QuorumFailureError(
                "ALL_QUORUM_SITES_TAMPERED",
                "zero authentic quorum replicas available",
                details={"contract_key": entry.contract_key, "tampered_sites": q_state["tampered_sites"]},
            )
        # Check if authentic quorum counter is strictly ahead of local WAL (local WAL rollback!)
        local_counter = COUNTER_EXHAUSTED if wal._exhausted else len(wal._slots)
        q_counter = q_state["counter"]
        if q_counter == COUNTER_EXHAUSTED and not wal._exhausted:
            raise RollbackDetectedError(
                "LOCAL_WAL_BEHIND_EXHAUSTED_QUORUM",
                "authentic quorum marks key exhausted while local WAL is not exhausted",
                details={"contract_key": entry.contract_key, "local_counter": local_counter, "quorum_counter": q_counter},
            )
        if q_counter != COUNTER_EXHAUSTED and local_counter != COUNTER_EXHAUSTED and q_counter > local_counter:
            raise RollbackDetectedError(
                "LOCAL_WAL_BEHIND_QUORUM",
                f"authentic quorum counter ({q_counter}) exceeds local WAL counter ({local_counter})",
                details={"contract_key": entry.contract_key, "local_counter": local_counter, "quorum_counter": q_counter},
            )
        return q_state

    def _advance_merkle_and_quorum(self, entry: _ContractEntry, wal: DurableStateWAL) -> tuple[str | None, int | None]:
        merkle_root_hex: str | None = None
        quorum_epoch: int | None = entry.quorum_epoch
        used_count = len(wal._slots)
        is_exhausted = bool(wal._exhausted or used_count >= entry.profile.total_leaves)

        if self.host_merkle is not None and self.hw_anchor is not None and entry.merkle_key_index is not None:
            with self._merkle_lock:
                proof = self.host_merkle.open_key(entry.merkle_key_index)
                anchor_rec = self.hw_anchor.verify_and_advance_stream(
                    entry.merkle_key_index,
                    proof.packet_before,
                    proof.steps,
                    max_stateful_leaves=entry.profile.total_leaves,
                    mark_exhausted=is_exhausted,
                )
                self.host_merkle.set_counter(entry.merkle_key_index, anchor_rec.new_counter)
                if self.host_merkle.root != self.hw_anchor.root:
                    raise RollbackDetectedError("MERKLE_ANCHOR_DIVERGENCE", "host Merkle root diverged from hardware anchor")
                merkle_root_hex = anchor_rec.new_root_hex

        if entry.quorum is not None:
            next_ctr = COUNTER_EXHAUSTED if is_exhausted else used_count
            try:
                env = entry.quorum.commit_all_sites(entry.keypair.key_id, next_ctr)
            except StorageError as exc:
                raise QuorumFailureError(
                    "QUORUM_COMMIT_FAILED",
                    str(exc),
                    details={"contract_key": entry.contract_key, "next_counter": next_ctr},
                ) from exc
            quorum_epoch = env.epoch
            entry.quorum_epoch = env.epoch

        return merkle_root_hex, quorum_epoch

    def sign(self, request: UnifiedSignRequest) -> UnifiedSignReceipt:
        """Execute Store-then-Sign SHRINCS authorization with lock fencing, idempotent cache & ledger."""
        if not isinstance(request, UnifiedSignRequest):
            raise PolicyViolationError("INVALID_SIGN_REQUEST", "UnifiedSignRequest expected")
        if not isinstance(request.domain, DomainTag):
            raise DomainSeparationError("INVALID_DOMAIN_TAG", "request.domain must be DomainTag")
        if type(request.payload) is not bytes:
            raise DomainSeparationError("PAYLOAD_MUST_BE_BYTES", "request.payload must be bytes")

        entry = self._get_entry(request.contract_key)
        if request.domain != entry.domain:
            raise DomainSeparationError(
                "DOMAIN_TAG_MISMATCH",
                f"request domain {request.domain.to_str()!r} != registered {entry.domain.to_str()!r}",
                details={
                    "contract_key": entry.contract_key,
                    "requested_domain": request.domain.to_str(),
                    "registered_domain": entry.domain.to_str(),
                },
            )

        ctx = entry.domain.to_bytes()
        signing_message = entry.domain.scoped_digest(request.payload, purpose=request.purpose)
        payload_sha256 = hashlib.sha256(request.payload).hexdigest()

        with entry.thread_lock:
            if entry.wal is None or entry.needs_recovery:
                raise RollbackDetectedError(
                    "RECOVERY_REQUIRED_AFTER_CRASH",
                    f"contract {entry.contract_key} crashed after reserve; call recover() before signing",
                    details={"contract_key": entry.contract_key},
                )
            if request.fencing_epoch is not None and request.fencing_epoch != entry.fencing_epoch:
                raise ConcurrencyFenceError(
                    "STALE_FENCING_EPOCH",
                    f"fencing_epoch {request.fencing_epoch} != current {entry.fencing_epoch}",
                    details={
                        "contract_key": entry.contract_key,
                        "supplied_epoch": request.fencing_epoch,
                        "current_epoch": entry.fencing_epoch,
                    },
                )

            try:
                lock = ExclusiveFileLock(entry.sign_lock_path)
                lock.acquire()
            except StorageError as exc:
                raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

            try:
                # Re-check fencing epoch under exclusive lock
                if request.fencing_epoch is not None and request.fencing_epoch != entry.fencing_epoch:
                    raise ConcurrencyFenceError(
                        "STALE_FENCING_EPOCH",
                        f"fencing_epoch {request.fencing_epoch} != current {entry.fencing_epoch}",
                    )

                wal = entry.wal
                q_state = self._audit_quorum_before_sign(entry, wal)
                if q_state is not None and q_state["force_stateless"] and not wal._exhausted:
                    if not (
                        entry.scope.component_policy == "stateful_or_stateless"
                        and request.allow_delayed_stateless_recovery
                    ):
                        raise QuorumFailureError(
                            "QUORUM_REQUIRES_STATELESS_FALLBACK",
                            "quorum requires stateless fallback, which is forbidden on hot path",
                            details={"contract_key": entry.contract_key, "quorum_state": q_state},
                        )

                allow_stateless = (
                    entry.scope.component_policy == "stateful_or_stateless"
                    and request.allow_delayed_stateless_recovery
                    and entry.keypair.stateless_enabled
                    and self.reference_module is not None
                )
                try:
                    lease: SigningLease = wal.reserve_for_sign(
                        signing_message,
                        ctx,
                        entry.scope,
                        allow_stateless_fallback=allow_stateless,
                        prefer_reserve_tier=request.prefer_reserve_tier,
                    )
                except StorageError as exc:
                    raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

                entry.trusted_checkpoint = lease.checkpoint

                # 1. Idempotent exact-message retry cache hit (ZERO leaf burned!)
                if lease.reused_cached_signature is not None:
                    cached = entry.receipts_by_slot.get(lease.slot)
                    sig = lease.reused_cached_signature
                    hdr = parse_stateful_signature_header(sig)
                    up_ok = (
                        bool(self.reference_module.shrincs_verify(signing_message, sig, ctx, entry.keypair.public_key))
                        if self.reference_module is not None
                        else False
                    )
                    if cached is not None:
                        return UnifiedSignReceipt(
                            contract_key=cached.contract_key,
                            domain=cached.domain,
                            key_id=cached.key_id,
                            public_key_hex=cached.public_key_hex,
                            sf_root_hex=cached.sf_root_hex,
                            profile_name=cached.profile_name,
                            scope_digest=cached.scope_digest,
                            payload_sha256=cached.payload_sha256,
                            signing_message_hex=cached.signing_message_hex,
                            context_bytes_hex=cached.context_bytes_hex,
                            signature_hex=cached.signature_hex,
                            signature_sha256=cached.signature_sha256,
                            signature_bytes=cached.signature_bytes,
                            component=cached.component,
                            tier=cached.tier,
                            slot=cached.slot,
                            leaf_height=cached.leaf_height,
                            leaf_index=cached.leaf_index,
                            reused_cache=True,
                            fencing_epoch=entry.fencing_epoch,
                            wal_sequence=lease.checkpoint.sequence,
                            wal_digest=lease.checkpoint.digest,
                            merkle_root_hex=cached.merkle_root_hex,
                            quorum_epoch=cached.quorum_epoch,
                            ledger_sequence=cached.ledger_sequence,
                            ledger_digest=cached.ledger_digest,
                            upstream_verified=up_ok,
                            delayed_recovery=cached.delayed_recovery,
                            purpose=cached.purpose,
                        )
                    return UnifiedSignReceipt(
                        contract_key=entry.contract_key,
                        domain=entry.domain,
                        key_id=entry.keypair.key_id,
                        public_key_hex=entry.keypair.public_key.hex(),
                        sf_root_hex=entry.keypair.sf_root.hex(),
                        profile_name=entry.profile.name,
                        scope_digest=entry.scope.scope_digest,
                        payload_sha256=payload_sha256,
                        signing_message_hex=signing_message.hex(),
                        context_bytes_hex=ctx.hex(),
                        signature_hex=sig.hex(),
                        signature_sha256=hashlib.sha256(sig).hexdigest(),
                        signature_bytes=len(sig),
                        component=hdr["component"],
                        tier=lease.tier,
                        slot=lease.slot,
                        leaf_height=hdr.get("leaf_height", FXMSS_HEIGHT),
                        leaf_index=hdr.get("leaf_index", -1),
                        reused_cache=True,
                        fencing_epoch=entry.fencing_epoch,
                        wal_sequence=lease.checkpoint.sequence,
                        wal_digest=lease.checkpoint.digest,
                        merkle_root_hex=self.hw_anchor.root.hex() if self.hw_anchor is not None else None,
                        quorum_epoch=entry.quorum_epoch,
                        ledger_sequence=self.ledger.sequence,
                        ledger_digest=self.ledger.head_digest,
                        upstream_verified=up_ok,
                        delayed_recovery=False,
                        purpose=request.purpose,
                    )

                # 2. Store-then-Sign auxiliary state updates BEFORE signing
                merkle_root_hex: str | None = self.hw_anchor.root.hex() if self.hw_anchor is not None else None
                quorum_epoch: int | None = entry.quorum_epoch
                if lease.slot >= 0:
                    merkle_root_hex, quorum_epoch = self._advance_merkle_and_quorum(entry, wal)

                # 3. Cryptographic signing + local & upstream verification
                delayed_recovery = False
                if lease.slot >= 0:
                    sig = fxmss_profile_sign_stateful(entry.keypair, lease.slot, signing_message, ctx)
                    if not fxmss_profile_verify_stateful(signing_message, sig, ctx, entry.keypair.public_key):
                        raise PolicyViolationError("LOCAL_SHRINCS_VERIFY_FAILED", "produced stateful signature failed local verify")
                    hdr = parse_stateful_signature_header(sig)
                    leaf_height = int(hdr["leaf_height"])
                    leaf_index = int(hdr["leaf_index"])
                    component = "stateful"
                else:
                    if not request.allow_delayed_stateless_recovery:
                        raise LeafExhaustionError(
                            "STATELESS_DELAYED_RECOVERY_NOT_OPTED_IN",
                            "stateless fallback requires explicit allow_delayed_stateless_recovery=True",
                        )
                    sig = fxmss_profile_sign_stateless(
                        entry.keypair,
                        signing_message,
                        ctx,
                        self.reference_module,
                    )
                    leaf_height = FXMSS_HEIGHT
                    leaf_index = -1
                    component = "stateless"
                    delayed_recovery = True

                up_ok = False
                if self.reference_module is not None:
                    up_ok = bool(self.reference_module.shrincs_verify(signing_message, sig, ctx, entry.keypair.public_key))
                    if not up_ok:
                        raise PolicyViolationError("UPSTREAM_SHRINCS_VERIFY_FAILED", "signature failed upstream shrincs_verify")

                # 4. Guard against any leaf reuse in authority registry
                sf_root_hex = entry.keypair.sf_root.hex()
                if component == "stateful":
                    leaf_id = (sf_root_hex, leaf_height, leaf_index)
                    with self._lock:
                        prior = self._leaf_receipts.get(leaf_id)
                    if prior is not None and (
                        prior.context_bytes_hex != ctx.hex()
                        or prior.signing_message_hex != signing_message.hex()
                    ):
                        slash = _extract_equivocation_preimage_any_context(
                            entry.keypair.public_key,
                            prior.context_bytes,
                            prior.signing_message,
                            prior.signature,
                            ctx,
                            signing_message,
                            sig,
                        )
                        raise EquivocationDetectedError(
                            "STATEFUL_LEAF_REUSE_DETECTED",
                            f"leaf ({sf_root_hex[:12]}, h={leaf_height}, idx={leaf_index}) reused",
                            slash_witness=slash,
                        )

                # 5. Commit release to durable WAL & tamper-evident ledger
                try:
                    ckpt = wal.commit_release(lease, sig)
                except StorageError as exc:
                    raise _map_storage_error(exc, contract_key=entry.contract_key) from exc
                entry.trusted_checkpoint = ckpt

                sig_sha256 = hashlib.sha256(sig).hexdigest()
                with self._ledger_lock:
                    ledger_seq, ledger_dig = self.ledger.append(
                        "sign_release",
                        {
                            "contract_key": entry.contract_key,
                            "protocol": entry.domain.protocol.value,
                            "key_id": entry.keypair.key_id,
                            "sf_root_hex": sf_root_hex,
                            "profile_name": entry.profile.name,
                            "fencing_epoch": entry.fencing_epoch,
                            "slot": lease.slot,
                            "tier": lease.tier,
                            "component": component,
                            "leaf_height": leaf_height,
                            "leaf_index": leaf_index,
                            "signature_bytes": len(sig),
                            "payload_sha256": payload_sha256,
                            "signing_message_hex": signing_message.hex(),
                            "context_bytes_hex": ctx.hex(),
                            "sig_sha256": sig_sha256,
                            "wal_sequence": ckpt.sequence,
                            "wal_digest": ckpt.digest,
                            "merkle_root_hex": merkle_root_hex,
                            "quorum_epoch": quorum_epoch,
                            "delayed_recovery": delayed_recovery,
                        },
                    )

                receipt = UnifiedSignReceipt(
                    contract_key=entry.contract_key,
                    domain=entry.domain,
                    key_id=entry.keypair.key_id,
                    public_key_hex=entry.keypair.public_key.hex(),
                    sf_root_hex=sf_root_hex,
                    profile_name=entry.profile.name,
                    scope_digest=entry.scope.scope_digest,
                    payload_sha256=payload_sha256,
                    signing_message_hex=signing_message.hex(),
                    context_bytes_hex=ctx.hex(),
                    signature_hex=sig.hex(),
                    signature_sha256=sig_sha256,
                    signature_bytes=len(sig),
                    component=component,
                    tier=lease.tier,
                    slot=lease.slot,
                    leaf_height=leaf_height,
                    leaf_index=leaf_index,
                    reused_cache=False,
                    fencing_epoch=entry.fencing_epoch,
                    wal_sequence=ckpt.sequence,
                    wal_digest=ckpt.digest,
                    merkle_root_hex=merkle_root_hex,
                    quorum_epoch=quorum_epoch,
                    ledger_sequence=ledger_seq,
                    ledger_digest=ledger_dig,
                    upstream_verified=up_ok,
                    delayed_recovery=delayed_recovery,
                    purpose=request.purpose,
                )
                if lease.slot >= 0:
                    entry.receipts_by_slot[lease.slot] = receipt
                    with self._lock:
                        self._leaf_receipts[(sf_root_hex, leaf_height, leaf_index)] = receipt
                return receipt
            finally:
                lock.release()

    def verify(
        self,
        receipt: UnifiedSignReceipt,
        *,
        require_upstream: bool = True,
        expected_domain: DomainTag | None = None,
        expected_payload: bytes | None = None,
    ) -> bool:
        """Verify domain binding, payload hash, header consistency, local FXMSS, and upstream `shrincs_verify`."""
        if not isinstance(receipt, UnifiedSignReceipt):
            return False
        try:
            if not isinstance(receipt.domain, DomainTag):
                return False
            ctx_raw = bytes.fromhex(receipt.context_bytes_hex)
            parsed_domain = DomainTag.parse(ctx_raw)
            if parsed_domain != receipt.domain or receipt.domain.to_bytes() != ctx_raw:
                return False
            if receipt.contract_key != receipt.domain.to_str():
                return False
            if expected_domain is not None and receipt.domain != expected_domain:
                return False

            msg_bytes = bytes.fromhex(receipt.signing_message_hex)
            if expected_payload is not None:
                if type(expected_payload) is not bytes:
                    return False
                if hashlib.sha256(expected_payload).hexdigest() != receipt.payload_sha256:
                    return False
                if receipt.domain.scoped_digest(expected_payload, purpose=receipt.purpose) != msg_bytes:
                    return False

            pubkey48 = bytes.fromhex(receipt.public_key_hex)
            sig = bytes.fromhex(receipt.signature_hex)
            if len(pubkey48) != 48:
                return False
            if hashlib.sha256(pubkey48).hexdigest() != receipt.key_id:
                return False
            if pubkey48[32:48].hex() != receipt.sf_root_hex:
                return False
            if len(sig) != receipt.signature_bytes:
                return False
            if hashlib.sha256(sig).hexdigest() != receipt.signature_sha256:
                return False

            hdr = parse_stateful_signature_header(sig)
            if hdr["component"] != receipt.component:
                return False
            if hdr["component"] == "stateful":
                if hdr["leaf_height"] != receipt.leaf_height or hdr["leaf_index"] != receipt.leaf_index:
                    return False
                if not fxmss_profile_verify_stateful(msg_bytes, sig, ctx_raw, pubkey48):
                    return False
            else:
                if receipt.leaf_height != FXMSS_HEIGHT or len(sig) != SHRINCS_SL_SIG_SIZE:
                    return False

            if self.reference_module is not None:
                return bool(self.reference_module.shrincs_verify(msg_bytes, sig, ctx_raw, pubkey48))
            if require_upstream:
                return False
            return hdr["component"] == "stateful"
        except (ValueError, DomainSeparationError, ProfileError):
            return False

    def simulate_crash_after_reserve(
        self,
        contract_key: str,
        *,
        payload: bytes | None = None,
    ) -> dict[str, Any]:
        """Simulate a hard crash immediately after Store-then-Sign WAL reserve (stranding 1 leaf)."""
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            try:
                lock = ExclusiveFileLock(entry.sign_lock_path)
                lock.acquire()
            except StorageError as exc:
                raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

            try:
                wal = entry.wal
                if wal is None:
                    try:
                        wal = DurableStateWAL(
                            entry.wal_dir,
                            entry.keypair.key_id,
                            entry.profile,
                            entry.scope,
                            trusted_checkpoint=entry.trusted_checkpoint,
                        )
                    except StorageError as exc:
                        raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

                raw_payload = (
                    payload
                    if payload is not None
                    else f"crash-after-reserve:{entry.contract_key}:seq={wal.checkpoint.sequence}".encode("ascii")
                )
                ctx = entry.domain.to_bytes()
                signing_message = entry.domain.scoped_digest(raw_payload)

                try:
                    lease = wal.reserve_for_sign(
                        signing_message,
                        ctx,
                        entry.scope,
                        allow_stateless_fallback=False,
                    )
                except StorageError as exc:
                    raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

                if lease.reused_cached_signature is not None:
                    raise PolicyViolationError(
                        "CRASH_SIMULATION_REPLAYED_RELEASED_PAYLOAD",
                        "provide an un-released payload to simulate a crash after reserve",
                    )

                entry.trusted_checkpoint = lease.checkpoint
                merkle_root_hex, quorum_epoch = self._advance_merkle_and_quorum(entry, wal)
                leaf = entry.profile.leaves[lease.slot]

                with self._ledger_lock:
                    ledger_seq, ledger_dig = self.ledger.append(
                        "crash_strand",
                        {
                            "contract_key": entry.contract_key,
                            "protocol": entry.domain.protocol.value,
                            "key_id": entry.keypair.key_id,
                            "sf_root_hex": entry.keypair.sf_root.hex(),
                            "fencing_epoch": entry.fencing_epoch,
                            "slot": lease.slot,
                            "tier": lease.tier,
                            "leaf_height": leaf.leaf_height,
                            "leaf_index": leaf.leaf_index,
                            "wal_sequence": lease.checkpoint.sequence,
                            "wal_digest": lease.checkpoint.digest,
                            "merkle_root_hex": merkle_root_hex,
                            "quorum_epoch": quorum_epoch,
                        },
                    )

                # Simulate process crash: drop in-memory WAL handle and require explicit recover()
                entry.wal = None
                entry.needs_recovery = True

                return {
                    "contract_key": entry.contract_key,
                    "status": "CRASHED_AFTER_RESERVE",
                    "stranded_slot": lease.slot,
                    "stranded_tier": lease.tier,
                    "stranded_leaf_height": leaf.leaf_height,
                    "stranded_leaf_index": leaf.leaf_index,
                    "wal_sequence": lease.checkpoint.sequence,
                    "wal_digest": lease.checkpoint.digest,
                    "fencing_epoch": entry.fencing_epoch,
                    "merkle_root_hex": merkle_root_hex,
                    "quorum_epoch": quorum_epoch,
                    "ledger_sequence": ledger_seq,
                    "ledger_digest": ledger_dig,
                }
            finally:
                lock.release()

    def recover(
        self,
        contract_key: str,
        *,
        checkpoint_seq: int | None = None,
    ) -> dict[str, Any]:
        """Recover from crash, reject stale-checkpoint rollbacks, bump fencing epoch, and escalate to reserve."""
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            if checkpoint_seq is not None:
                if type(checkpoint_seq) is not int or checkpoint_seq < 0:
                    raise RollbackDetectedError(
                        "INVALID_CHECKPOINT_SEQ",
                        f"checkpoint_seq must be non-negative int, got {checkpoint_seq!r}",
                    )
                if checkpoint_seq < entry.trusted_checkpoint.sequence:
                    raise RollbackDetectedError(
                        "STALE_CHECKPOINT_ROLLBACK_REJECTED",
                        f"supplied checkpoint_seq {checkpoint_seq} < trusted monotonic sequence {entry.trusted_checkpoint.sequence}",
                        details={
                            "contract_key": entry.contract_key,
                            "supplied_checkpoint_seq": checkpoint_seq,
                            "trusted_checkpoint_seq": entry.trusted_checkpoint.sequence,
                        },
                    )

            try:
                lock = ExclusiveFileLock(entry.sign_lock_path)
                lock.acquire()
            except StorageError as exc:
                raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

            try:
                try:
                    reopened = DurableStateWAL(
                        entry.wal_dir,
                        entry.keypair.key_id,
                        entry.profile,
                        entry.scope,
                        trusted_checkpoint=entry.trusted_checkpoint,
                    )
                except StorageError as exc:
                    raise _map_storage_error(exc, contract_key=entry.contract_key) from exc

                if checkpoint_seq is not None and reopened.checkpoint.sequence < checkpoint_seq:
                    raise RollbackDetectedError(
                        "WAL_BEHIND_EXPECTED_CHECKPOINT",
                        f"disk WAL sequence {reopened.checkpoint.sequence} < required checkpoint_seq {checkpoint_seq}",
                        details={
                            "contract_key": entry.contract_key,
                            "wal_sequence": reopened.checkpoint.sequence,
                            "required_checkpoint_seq": checkpoint_seq,
                        },
                    )

                # Audit quorum against reopened WAL to catch disk rollback even if checkpoint_seq omitted
                self._audit_quorum_before_sign(entry, reopened)

                entry.wal = reopened
                entry.trusted_checkpoint = reopened.checkpoint
                entry.needs_recovery = False
                entry.fencing_epoch += 1

                next_slot = reopened.next_free_slot
                next_leaf = entry.profile.leaf_for_slot(next_slot) if next_slot is not None else None
                next_tier = next_leaf.tier if next_leaf is not None else "exhausted"
                next_sig_bytes = next_leaf.signature_bytes if next_leaf is not None else None

                with self._ledger_lock:
                    ledger_seq, ledger_dig = self.ledger.append(
                        "recover",
                        {
                            "contract_key": entry.contract_key,
                            "protocol": entry.domain.protocol.value,
                            "key_id": entry.keypair.key_id,
                            "sf_root_hex": entry.keypair.sf_root.hex(),
                            "fencing_epoch": entry.fencing_epoch,
                            "wal_sequence": reopened.checkpoint.sequence,
                            "wal_digest": reopened.checkpoint.digest,
                            "stranded_slots": reopened.stranded_slots,
                            "released_slots": reopened.released_slots,
                            "next_free_slot": next_slot,
                            "next_tier": next_tier,
                            "next_signature_bytes": next_sig_bytes,
                        },
                    )

                return {
                    "contract_key": entry.contract_key,
                    "status": "RECOVERED",
                    "fencing_epoch": entry.fencing_epoch,
                    "wal_sequence": reopened.checkpoint.sequence,
                    "wal_digest": reopened.checkpoint.digest,
                    "stranded_slots": reopened.stranded_slots,
                    "released_slots": reopened.released_slots,
                    "next_free_slot": next_slot,
                    "next_tier": next_tier,
                    "next_signature_bytes": next_sig_bytes,
                    "escalated_to_reserve": next_tier == "reserve",
                    "stateless_avoided": next_slot is not None,
                    "ledger_sequence": ledger_seq,
                    "ledger_digest": ledger_dig,
                }
            finally:
                lock.release()

    def check_equivocation(
        self,
        receipt_a: UnifiedSignReceipt,
        receipt_b: UnifiedSignReceipt,
        *,
        raise_on_equivocation: bool = False,
    ) -> dict[str, Any]:
        """Detect reuse of `(sf_root, leaf_height, leaf_index)` and extract 1-step WOTS+C preimage witness."""
        if not (isinstance(receipt_a, UnifiedSignReceipt) and isinstance(receipt_b, UnifiedSignReceipt)):
            return {"equivocation_detected": False, "reason": "INVALID_RECEIPT_TYPE"}
        if receipt_a.component != "stateful" or receipt_b.component != "stateful":
            return {"equivocation_detected": False, "reason": "NON_STATEFUL_RECEIPT"}
        if receipt_a.sf_root_hex != receipt_b.sf_root_hex or receipt_a.public_key_hex != receipt_b.public_key_hex:
            return {"equivocation_detected": False, "reason": "DIFFERENT_KEY_OR_SF_ROOT"}
        if receipt_a.leaf_height != receipt_b.leaf_height or receipt_a.leaf_index != receipt_b.leaf_index:
            return {"equivocation_detected": False, "reason": "DISTINCT_LEAVES"}
        if (
            receipt_a.context_bytes_hex == receipt_b.context_bytes_hex
            and receipt_a.signing_message_hex == receipt_b.signing_message_hex
        ):
            return {"equivocation_detected": False, "reason": "IDENTICAL_DOMAIN_AND_MESSAGE"}
        if not (
            self.verify(receipt_a, require_upstream=self.upstream_available)
            and self.verify(receipt_b, require_upstream=self.upstream_available)
        ):
            return {"equivocation_detected": False, "reason": "INVALID_SIGNATURE"}

        pubkey48 = receipt_a.public_key
        slash_witness = _extract_equivocation_preimage_any_context(
            pubkey48,
            receipt_a.context_bytes,
            receipt_a.signing_message,
            receipt_a.signature,
            receipt_b.context_bytes,
            receipt_b.signing_message,
            receipt_b.signature,
        )

        with self._ledger_lock:
            ledger_seq, ledger_dig = self.ledger.append(
                "equivocation_detected",
                {
                    "contract_key_a": receipt_a.contract_key,
                    "contract_key_b": receipt_b.contract_key,
                    "sf_root_hex": receipt_a.sf_root_hex,
                    "leaf_height": receipt_a.leaf_height,
                    "leaf_index": receipt_a.leaf_index,
                    "chain_index": slash_witness["chain_index"],
                    "digit_a": slash_witness["digit_a"],
                    "digit_b": slash_witness["digit_b"],
                    "step_prev": slash_witness["step_prev"],
                    "node_a_hex": slash_witness["node_a_hex"],
                    "preimage_16B_hex": slash_witness["preimage_16B_hex"],
                },
            )

        verdict = {
            "equivocation_detected": True,
            "reason": "STATEFUL_LEAF_REUSE_ON_DISTINCT_MESSAGE_OR_DOMAIN",
            "cross_domain": receipt_a.domain != receipt_b.domain,
            "pubkey_hex": receipt_a.public_key_hex,
            "sf_root_hex": receipt_a.sf_root_hex,
            "leaf_height": receipt_a.leaf_height,
            "leaf_index": receipt_a.leaf_index,
            "domain_a": receipt_a.domain.to_str(),
            "domain_b": receipt_b.domain.to_str(),
            "msg_a_hex": receipt_a.signing_message_hex,
            "msg_b_hex": receipt_b.signing_message_hex,
            "slash_witness": slash_witness,
            "preimage_witness_items_hex": [item.hex() for item in slash_witness["preimage_witness_items"]],
            "ledger_sequence": ledger_seq,
            "ledger_digest": ledger_dig,
        }
        if raise_on_equivocation:
            raise EquivocationDetectedError(
                "SHRINCS_LEAF_REUSE_EQUIVOCATION",
                f"reused stateful leaf (h={receipt_a.leaf_height}, idx={receipt_a.leaf_index}) under sf_root {receipt_a.sf_root_hex}",
                slash_witness=slash_witness,
                details={k: v for k, v in verdict.items() if k != "slash_witness"},
            )
        return verdict

    def audit_receipt(self, receipt: UnifiedSignReceipt, *, require_upstream: bool = True) -> dict[str, Any]:
        """Verify an external receipt and raise `EquivocationDetectedError` if its leaf was already used."""
        if not self.verify(receipt, require_upstream=require_upstream):
            raise PolicyViolationError("RECEIPT_VERIFICATION_FAILED", "receipt failed cryptographic verification")
        if receipt.component == "stateful":
            leaf_id = (receipt.sf_root_hex, receipt.leaf_height, receipt.leaf_index)
            with self._lock:
                prior = self._leaf_receipts.get(leaf_id)
            if prior is not None:
                if (
                    prior.context_bytes_hex != receipt.context_bytes_hex
                    or prior.signing_message_hex != receipt.signing_message_hex
                ):
                    self.check_equivocation(prior, receipt, raise_on_equivocation=True)
                return {"ok": True, "replayed_identical_receipt": True}
            with self._lock:
                self._leaf_receipts[leaf_id] = receipt
        return {"ok": True, "replayed_identical_receipt": False}

    @staticmethod
    def compile_equivocation_slash_leaf(
        slash_witness: Mapping[str, Any],
        public_key48: bytes,
        wots_pk_node_a: WotsPublicKey,
    ) -> CompiledTapscript:
        """Compile pure Bitcoin Core 31.1 BIP-342 `DISPROVE_SHRINCS_EQUIVOCATION` Tapscript leaf."""
        mid = pk_seed_midstate(public_key48[:16])
        return compile_disprove_shrincs_equivocation(
            mid,
            int(slash_witness["leaf_height"]),
            int(slash_witness["leaf_index"]),
            int(slash_witness["chain_index"]),
            int(slash_witness["step_prev"]),
            wots_pk_node_a,
        )

    def unsafe_sign_forced_slot_for_equivocation_test(
        self,
        contract_key: str,
        domain: DomainTag,
        payload: bytes,
        forced_slot: int,
    ) -> UnifiedSignReceipt:
        """Adversarial test helper: bypasses WAL to forge a leaf-reuse signature on `forced_slot`."""
        entry = self._get_entry(contract_key)
        ctx = domain.to_bytes()
        signing_message = domain.scoped_digest(payload)
        sig = fxmss_profile_sign_stateful(entry.keypair, forced_slot, signing_message, ctx)
        hdr = parse_stateful_signature_header(sig)
        up_ok = (
            bool(self.reference_module.shrincs_verify(signing_message, sig, ctx, entry.keypair.public_key))
            if self.reference_module is not None
            else False
        )
        return UnifiedSignReceipt(
            contract_key=domain.to_str(),
            domain=domain,
            key_id=entry.keypair.key_id,
            public_key_hex=entry.keypair.public_key.hex(),
            sf_root_hex=entry.keypair.sf_root.hex(),
            profile_name=entry.profile.name,
            scope_digest=entry.scope.scope_digest,
            payload_sha256=hashlib.sha256(payload).hexdigest(),
            signing_message_hex=signing_message.hex(),
            context_bytes_hex=ctx.hex(),
            signature_hex=sig.hex(),
            signature_sha256=hashlib.sha256(sig).hexdigest(),
            signature_bytes=len(sig),
            component="stateful",
            tier=entry.profile.leaves[forced_slot].tier,
            slot=forced_slot,
            leaf_height=int(hdr["leaf_height"]),
            leaf_index=int(hdr["leaf_index"]),
            reused_cache=False,
            fencing_epoch=entry.fencing_epoch,
            wal_sequence=entry.trusted_checkpoint.sequence,
            wal_digest=entry.trusted_checkpoint.digest,
            merkle_root_hex=self.hw_anchor.root.hex() if self.hw_anchor is not None else None,
            quorum_epoch=entry.quorum_epoch,
            ledger_sequence=self.ledger.sequence,
            ledger_digest=self.ledger.head_digest,
            upstream_verified=up_ok,
        )

    def verify_ledger_integrity(self) -> dict[str, Any]:
        return self.ledger.verify_integrity()

    def contract_status(self, contract_key: str) -> dict[str, Any]:
        entry = self._get_entry(contract_key)
        with entry.thread_lock:
            wal = entry.wal
            q_state = entry.quorum.resolve_state(entry.keypair.key_id) if entry.quorum is not None else None
            return {
                "contract_key": entry.contract_key,
                "protocol": entry.domain.protocol.value,
                "profile_name": entry.profile.name,
                "key_id": entry.keypair.key_id,
                "sf_root_hex": entry.keypair.sf_root.hex(),
                "fencing_epoch": entry.fencing_epoch,
                "needs_recovery": entry.needs_recovery,
                "wal_sequence": entry.trusted_checkpoint.sequence,
                "wal_digest": entry.trusted_checkpoint.digest,
                "stranded_slots": wal.stranded_slots if wal is not None else [],
                "released_slots": wal.released_slots if wal is not None else [],
                "next_free_slot": wal.next_free_slot if wal is not None else None,
                "merkle_root_hex": self.hw_anchor.root.hex() if self.hw_anchor is not None else None,
                "quorum_state": q_state,
            }


# ---------------------------------------------------------------------------
# Protocol-Independent State-Transition Invariants (INV-1 .. INV-7)
# ---------------------------------------------------------------------------


def compute_genesis_state_root(chain_id: str) -> str:
    """Deterministic 32-byte genesis state root for a unified transition chain."""
    if type(chain_id) is not str or not chain_id:
        raise PolicyViolationError("BAD_CHAIN_ID", "chain_id must be non-empty str")
    return hashlib.sha256(b"SHRINCVM/STATE-GENESIS/v8\x00" + chain_id.encode("ascii")).hexdigest()


def compute_next_state_root(
    prev_state_root_hex: str,
    domain: DomainTag,
    epoch: int,
    payload: bytes,
    inputs_sat: Sequence[int],
    outputs_sat: Sequence[int],
    fee_sat: int,
) -> str:
    """Deterministic collision-free post-state root binding parent root, domain, epoch, value, and payload."""
    body = _canonical_json(
        {
            "prev_state_root_hex": prev_state_root_hex,
            "domain": domain.to_str(),
            "epoch": epoch,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "inputs_sat": list(inputs_sat),
            "outputs_sat": list(outputs_sat),
            "fee_sat": fee_sat,
        }
    )
    return hashlib.sha256(b"SHRINCVM/STATE-ROOT/v8\x00" + body).hexdigest()


@dataclass(frozen=True)
class UnifiedStateTransition:
    """Protocol-independent state transition audited against formal invariants INV-1..INV-7."""

    epoch: int
    domain: DomainTag
    prev_state_root_hex: str
    next_state_root_hex: str
    inputs_sat: tuple[int, ...]
    outputs_sat: tuple[int, ...]
    fee_sat: int
    payload: bytes
    receipt: UnifiedSignReceipt
    delayed_recovery: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "protocol": self.domain.protocol.value,
            "domain": self.domain.to_str(),
            "prev_state_root_hex": self.prev_state_root_hex,
            "next_state_root_hex": self.next_state_root_hex,
            "total_inputs_sat": sum(self.inputs_sat),
            "total_outputs_sat": sum(self.outputs_sat),
            "fee_sat": self.fee_sat,
            "payload_sha256": hashlib.sha256(self.payload).hexdigest(),
            "key_id": self.receipt.key_id,
            "sf_root_hex": self.receipt.sf_root_hex,
            "profile_name": self.receipt.profile_name,
            "component": self.receipt.component,
            "tier": self.receipt.tier,
            "slot": self.receipt.slot,
            "leaf_height": self.receipt.leaf_height,
            "leaf_index": self.receipt.leaf_index,
            "signature_bytes": self.receipt.signature_bytes,
            "upstream_verified": self.receipt.upstream_verified,
            "delayed_recovery": self.delayed_recovery,
        }


@dataclass(frozen=True)
class StateTransitionBatchReceipt:
    """Multi-protocol transition batch anchored under one auditable `ShrincsStateBatchV1` root."""

    chain_id: str
    wallet_id_hex: str
    batch: ShrincsStateBatchV1
    audit_result: dict[str, Any]
    protocols_covered: tuple[str, ...]
    transition_count: int
    initial_root_hex: str
    final_root_hex: str
    batch_merkle_root_hex: str
    invariants_enforced: tuple[str, ...]
    transitions: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "wallet_id_hex": self.wallet_id_hex,
            "batch": {
                "wallet_id_hex": self.batch.wallet_id_hex,
                "initial_root_hex": self.batch.initial_root_hex,
                "final_root_hex": self.batch.final_root_hex,
                "edge_count": self.batch.edge_count,
                "batch_merkle_root_hex": self.batch.batch_merkle_root_hex,
            },
            "audit_result": dict(self.audit_result),
            "protocols_covered": list(self.protocols_covered),
            "transition_count": self.transition_count,
            "initial_root_hex": self.initial_root_hex,
            "final_root_hex": self.final_root_hex,
            "batch_merkle_root_hex": self.batch_merkle_root_hex,
            "invariants_enforced": list(self.invariants_enforced),
            "transitions": [dict(t) for t in self.transitions],
        }


class StateTransitionInvariantChecker:
    """Enforces all 7 protocol-independent state-transition invariants and builds `ShrincsStateBatchV1`."""

    def __init__(
        self,
        authority: UnifiedAuthority,
        *,
        chain_id: str = "shrincvm08-unified-chain",
        initial_root_hex: str | None = None,
        require_upstream: bool = True,
        allowed_protocols: frozenset[ProtocolId] | None = None,
        network: str | None = None,
    ) -> None:
        self.authority = authority
        self.chain_id = chain_id
        self.wallet_id_hex = hashlib.sha256(
            b"SHRINCVM/UNIFIED-CHAIN-WALLET/v8\x00" + chain_id.encode("ascii")
        ).hexdigest()
        self.initial_root_hex = initial_root_hex if initial_root_hex is not None else compute_genesis_state_root(chain_id)
        if not _is_hex_32(self.initial_root_hex):
            raise PolicyViolationError("BAD_INITIAL_ROOT", "initial_root_hex must be 32-byte lowercase hex")
        self.current_head_root_hex: str = self.initial_root_hex
        self.current_epoch: int = 0
        self.require_upstream = require_upstream
        self.allowed_protocols = allowed_protocols
        self.network = network

        self._lock = threading.RLock()
        self._seen_leaves: dict[tuple[str, int, int], tuple[str, str]] = {}
        self._edges: list[StateTransitionEdge] = []
        self._transitions: list[UnifiedStateTransition] = []

    @property
    def edges(self) -> tuple[StateTransitionEdge, ...]:
        with self._lock:
            return tuple(self._edges)

    @property
    def transitions(self) -> tuple[UnifiedStateTransition, ...]:
        with self._lock:
            return tuple(self._transitions)

    def propose_transition(
        self,
        contract_key: str,
        domain: DomainTag,
        payload: bytes,
        *,
        inputs_sat: Sequence[int],
        outputs_sat: Sequence[int],
        fee_sat: int = 0,
        epoch: int | None = None,
        fencing_epoch: int | None = None,
        prefer_reserve_tier: bool = False,
        delayed_recovery: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> UnifiedStateTransition:
        """Sign and package a protocol transition anchored to the current head state root."""
        with self._lock:
            target_epoch = (self.current_epoch + 1) if epoch is None else epoch
            prev_root = self.current_head_root_hex

        next_root = compute_next_state_root(
            prev_root,
            domain,
            target_epoch,
            payload,
            inputs_sat,
            outputs_sat,
            fee_sat,
        )
        receipt = self.authority.sign(
            UnifiedSignRequest(
                contract_key=contract_key,
                domain=domain,
                payload=payload,
                fencing_epoch=fencing_epoch,
                prefer_reserve_tier=prefer_reserve_tier,
                allow_delayed_stateless_recovery=delayed_recovery,
            )
        )
        return UnifiedStateTransition(
            epoch=target_epoch,
            domain=domain,
            prev_state_root_hex=prev_root,
            next_state_root_hex=next_root,
            inputs_sat=tuple(inputs_sat),
            outputs_sat=tuple(outputs_sat),
            fee_sat=fee_sat,
            payload=payload,
            receipt=receipt,
            delayed_recovery=delayed_recovery,
            metadata=dict(metadata) if metadata else {},
        )

    def _validate_locked(self, transition: UnifiedStateTransition) -> StateTransitionEdge:
        if not isinstance(transition, UnifiedStateTransition):
            raise InvariantViolationError(INV_4_CANONICAL_DOMAIN_SEPARATION, "UnifiedStateTransition expected")

        # INV-1: Monotonic epoch
        if type(transition.epoch) is not int or transition.epoch <= self.current_epoch:
            raise InvariantViolationError(
                INV_1_MONOTONIC_EPOCH,
                f"epoch {transition.epoch!r} is not strictly greater than current epoch {self.current_epoch}",
                details={"epoch": transition.epoch, "current_epoch": self.current_epoch},
            )

        # INV-2: Conservation of value
        if (
            not isinstance(transition.inputs_sat, (tuple, list))
            or not isinstance(transition.outputs_sat, (tuple, list))
            or type(transition.fee_sat) is not int
        ):
            raise InvariantViolationError(
                INV_2_CONSERVATION_OF_VALUE,
                "inputs_sat, outputs_sat, and fee_sat must be integer sequences/values",
            )
        if any(type(v) is not int or v < 0 for v in transition.inputs_sat):
            raise InvariantViolationError(
                INV_2_CONSERVATION_OF_VALUE,
                "negative or non-integer input satoshi amount",
            )
        if any(type(v) is not int or v < 0 for v in transition.outputs_sat):
            raise InvariantViolationError(
                INV_2_CONSERVATION_OF_VALUE,
                "negative or non-integer output satoshi amount",
            )
        if transition.fee_sat < 0:
            raise InvariantViolationError(
                INV_2_CONSERVATION_OF_VALUE,
                f"negative fee_sat: {transition.fee_sat}",
            )
        total_in = sum(transition.inputs_sat)
        total_out = sum(transition.outputs_sat)
        if total_out + transition.fee_sat != total_in:
            raise InvariantViolationError(
                INV_2_CONSERVATION_OF_VALUE,
                f"sum(outputs) + fee ({total_out} + {transition.fee_sat}) != sum(inputs) ({total_in})",
                details={"total_inputs_sat": total_in, "total_outputs_sat": total_out, "fee_sat": transition.fee_sat},
            )

        receipt = transition.receipt
        if not isinstance(receipt, UnifiedSignReceipt):
            raise InvariantViolationError(INV_7_CRYPTOGRAPHIC_AUTHORIZATION, "missing UnifiedSignReceipt")

        # INV-3: Unique stateful leaf across all prior transitions (zero reuse across messages/domains)
        if receipt.component == "stateful":
            leaf_key = (receipt.sf_root_hex, receipt.leaf_height, receipt.leaf_index)
            if leaf_key in self._seen_leaves:
                prior_ctx, prior_msg = self._seen_leaves[leaf_key]
                raise InvariantViolationError(
                    INV_3_UNIQUE_STATEFUL_LEAF,
                    f"stateful leaf ({receipt.sf_root_hex[:12]}, h={receipt.leaf_height}, idx={receipt.leaf_index}) already consumed",
                    details={
                        "sf_root_hex": receipt.sf_root_hex,
                        "leaf_height": receipt.leaf_height,
                        "leaf_index": receipt.leaf_index,
                        "prior_context_hex": prior_ctx,
                        "prior_message_hex": prior_msg,
                        "new_context_hex": receipt.context_bytes_hex,
                        "new_message_hex": receipt.signing_message_hex,
                    },
                )

        # INV-4: Canonical domain separation & exact protocol/contract binding
        if not isinstance(transition.domain, DomainTag):
            raise InvariantViolationError(INV_4_CANONICAL_DOMAIN_SEPARATION, "transition.domain must be DomainTag")
        try:
            ctx_bytes = transition.domain.to_bytes()
            reparsed = DomainTag.parse(ctx_bytes)
        except DomainSeparationError as exc:
            raise InvariantViolationError(INV_4_CANONICAL_DOMAIN_SEPARATION, str(exc)) from exc
        if reparsed != transition.domain:
            raise InvariantViolationError(INV_4_CANONICAL_DOMAIN_SEPARATION, "domain tag failed canonical round-trip")
        if receipt.domain != transition.domain:
            raise InvariantViolationError(
                INV_4_CANONICAL_DOMAIN_SEPARATION,
                f"receipt domain {receipt.domain.to_str()!r} != transition domain {transition.domain.to_str()!r}",
            )
        if receipt.context_bytes_hex != ctx_bytes.hex() or receipt.contract_key != transition.domain.to_str():
            raise InvariantViolationError(
                INV_4_CANONICAL_DOMAIN_SEPARATION,
                "receipt context_bytes or contract_key does not match transition domain",
            )
        if self.allowed_protocols is not None and transition.domain.protocol not in self.allowed_protocols:
            raise InvariantViolationError(
                INV_4_CANONICAL_DOMAIN_SEPARATION,
                f"protocol {transition.domain.protocol.value!r} not in allowed_protocols",
            )
        if self.network is not None and transition.domain.network != self.network:
            raise InvariantViolationError(
                INV_4_CANONICAL_DOMAIN_SEPARATION,
                f"network {transition.domain.network!r} != expected {self.network!r}",
            )

        # INV-5: Parent state continuity & deterministic distinct next_state_root backed by ShrincsStateBatchV1
        if not (_is_hex_32(transition.prev_state_root_hex) and _is_hex_32(transition.next_state_root_hex)):
            raise InvariantViolationError(
                INV_5_PARENT_STATE_CONTINUITY,
                "prev_state_root_hex and next_state_root_hex must be 32-byte lowercase hex",
            )
        if transition.prev_state_root_hex != self.current_head_root_hex:
            raise InvariantViolationError(
                INV_5_PARENT_STATE_CONTINUITY,
                f"prev_state_root {transition.prev_state_root_hex[:16]} != head {self.current_head_root_hex[:16]}",
                details={
                    "prev_state_root_hex": transition.prev_state_root_hex,
                    "expected_head_root_hex": self.current_head_root_hex,
                },
            )
        expected_next = compute_next_state_root(
            transition.prev_state_root_hex,
            transition.domain,
            transition.epoch,
            transition.payload,
            transition.inputs_sat,
            transition.outputs_sat,
            transition.fee_sat,
        )
        if transition.next_state_root_hex != expected_next:
            raise InvariantViolationError(
                INV_5_PARENT_STATE_CONTINUITY,
                "next_state_root_hex does not match deterministic state commitment",
                details={"claimed": transition.next_state_root_hex, "expected": expected_next},
            )
        if transition.next_state_root_hex == transition.prev_state_root_hex:
            raise InvariantViolationError(
                INV_5_PARENT_STATE_CONTINUITY,
                "next_state_root_hex must be distinct from prev_state_root_hex",
            )

        # INV-6: No silent stateless cliff on hot path
        is_delayed = bool(transition.delayed_recovery and receipt.delayed_recovery)
        if not is_delayed:
            if receipt.component != "stateful":
                raise InvariantViolationError(
                    INV_6_NO_SILENT_STATELESS_CLIFF,
                    f"silent stateless signature ({receipt.signature_bytes} B) rejected without delayed_recovery=True",
                    details={"component": receipt.component, "signature_bytes": receipt.signature_bytes},
                )
            if (
                receipt.profile_name == CONTRACT_BITVM_600.name
                and receipt.signature_bytes >= HOT_PATH_CONTRACT_BITVM_MAX_BYTES
            ):
                raise InvariantViolationError(
                    INV_6_NO_SILENT_STATELESS_CLIFF,
                    f"CONTRACT_BITVM_600 hot-path signature {receipt.signature_bytes} B >= {HOT_PATH_CONTRACT_BITVM_MAX_BYTES} B",
                    details={"profile_name": receipt.profile_name, "signature_bytes": receipt.signature_bytes},
                )
            if receipt.signature_bytes >= SHRINCS_SL_SIG_SIZE:
                raise InvariantViolationError(
                    INV_6_NO_SILENT_STATELESS_CLIFF,
                    f"signature {receipt.signature_bytes} B reached stateless cliff ({SHRINCS_SL_SIG_SIZE} B)",
                )
            known_prof = PROFILE_REGISTRY.get(receipt.profile_name)
            if known_prof is not None and receipt.signature_bytes > known_prof.max_signature_bytes:
                raise InvariantViolationError(
                    INV_6_NO_SILENT_STATELESS_CLIFF,
                    f"signature {receipt.signature_bytes} B exceeds profile {receipt.profile_name} max {known_prof.max_signature_bytes} B",
                )

        # INV-7: Cryptographic authorization verified against local + upstream shrincs_verify
        if not self.authority.verify(
            receipt,
            require_upstream=self.require_upstream,
            expected_domain=transition.domain,
            expected_payload=transition.payload,
        ):
            raise InvariantViolationError(
                INV_7_CRYPTOGRAPHIC_AUTHORIZATION,
                "SHRINCS signature failed cryptographic authorization verification",
                details={"contract_key": receipt.contract_key, "require_upstream": self.require_upstream},
            )

        # Construct ShrincsStateBatchV1 edge and pre-verify batch continuity before committing!
        edge_idx = len(self._edges)
        old_ctr = min(edge_idx, COUNTER_EXHAUSTED - 1)
        new_ctr = COUNTER_EXHAUSTED if old_ctr + 1 >= COUNTER_EXHAUSTED else (old_ctr + 1)
        edge_leaf_height = receipt.leaf_height if receipt.component == "stateful" else FXMSS_HEIGHT
        edge_leaf_index = receipt.leaf_index if receipt.component == "stateful" else (edge_idx + 1)
        candidate_edge = StateTransitionEdge(
            epoch=edge_idx + 1,
            wallet_id_hex=self.wallet_id_hex,
            key_id=receipt.key_id,
            leaf_height=edge_leaf_height,
            leaf_index=edge_leaf_index,
            old_counter=old_ctr,
            new_counter=new_ctr,
            old_state_root_hex=transition.prev_state_root_hex,
            new_state_root_hex=transition.next_state_root_hex,
            msg_sha256=receipt.payload_sha256,
            sig_sha256=receipt.signature_sha256,
        )
        candidate_edges = [*self._edges, candidate_edge]
        batch = commit_state_batch(self.wallet_id_hex, candidate_edges)
        audit = audit_state_batch(batch, candidate_edges)
        if not audit["ok"]:
            raise InvariantViolationError(
                INV_5_PARENT_STATE_CONTINUITY,
                f"ShrincsStateBatchV1 audit failed: {audit['reason']}",
                details={"audit": audit},
            )
        return candidate_edge

    def validate_transition(self, transition: UnifiedStateTransition) -> dict[str, Any]:
        """Dry-run validation of all 7 formal invariants without mutating checker state."""
        with self._lock:
            self._validate_locked(transition)
            return {
                "ok": True,
                "epoch": transition.epoch,
                "protocol": transition.domain.protocol.value,
                "invariants_passed": list(INVARIANT_IDS),
            }

    def apply_transition(self, transition: UnifiedStateTransition) -> dict[str, Any]:
        """Atomically validate INV-1..INV-7 and commit `transition` to the state batch."""
        with self._lock:
            edge = self._validate_locked(transition)
            self._edges.append(edge)
            self._transitions.append(transition)
            self.current_epoch = transition.epoch
            self.current_head_root_hex = transition.next_state_root_hex
            if transition.receipt.component == "stateful":
                leaf_key = (
                    transition.receipt.sf_root_hex,
                    transition.receipt.leaf_height,
                    transition.receipt.leaf_index,
                )
                self._seen_leaves[leaf_key] = (
                    transition.receipt.context_bytes_hex,
                    transition.receipt.signing_message_hex,
                )
            return {
                "ok": True,
                "epoch": transition.epoch,
                "batch_edge_epoch": edge.epoch,
                "protocol": transition.domain.protocol.value,
                "head_root_hex": self.current_head_root_hex,
                "invariants_passed": list(INVARIANT_IDS),
            }

    def export_batch_receipt(self) -> StateTransitionBatchReceipt:
        """Export one auditable `ShrincsStateBatchV1` receipt chaining all applied transitions."""
        with self._lock:
            if not self._edges:
                raise PolicyViolationError("EMPTY_TRANSITION_CHAIN", "no transitions applied yet")
            batch = commit_state_batch(self.wallet_id_hex, self._edges)
            audit = audit_state_batch(batch, self._edges)
            if not audit["ok"]:
                raise InvariantViolationError(INV_5_PARENT_STATE_CONTINUITY, f"batch audit failed: {audit['reason']}")
            seen_protos: list[str] = []
            for tr in self._transitions:
                p = tr.domain.protocol.value
                if p not in seen_protos:
                    seen_protos.append(p)
            return StateTransitionBatchReceipt(
                chain_id=self.chain_id,
                wallet_id_hex=self.wallet_id_hex,
                batch=batch,
                audit_result=audit,
                protocols_covered=tuple(seen_protos),
                transition_count=len(self._transitions),
                initial_root_hex=batch.initial_root_hex,
                final_root_hex=batch.final_root_hex,
                batch_merkle_root_hex=batch.batch_merkle_root_hex,
                invariants_enforced=INVARIANT_IDS,
                transitions=tuple(tr.to_summary_dict() for tr in self._transitions),
            )


__all__ = [
    "FxmsProfileSpec",
    "HOT_PATH_CONTRACT_BITVM_MAX_BYTES",
    "INVARIANT_IDS",
    "INV_1_MONOTONIC_EPOCH",
    "INV_2_CONSERVATION_OF_VALUE",
    "INV_3_UNIQUE_STATEFUL_LEAF",
    "INV_4_CANONICAL_DOMAIN_SEPARATION",
    "INV_5_PARENT_STATE_CONTINUITY",
    "INV_6_NO_SILENT_STATELESS_CLIFF",
    "INV_7_CRYPTOGRAPHIC_AUTHORIZATION",
    "PersistentKeyStateLedger",
    "StateTransitionBatchReceipt",
    "StateTransitionInvariantChecker",
    "UnifiedAuthority",
    "UnifiedKeyHandle",
    "UnifiedSignReceipt",
    "UnifiedSignRequest",
    "UnifiedStateTransition",
    "compute_genesis_state_root",
    "compute_next_state_root",
]
