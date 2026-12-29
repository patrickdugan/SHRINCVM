"""Core VM runtime, durable signing-state lifecycle, DA store, crash recovery & 9 invariants.

Implements the shared SHRINCVM-09 application runtime layer above SHRINCVM-08
(`unified.lifecycle`, `unified.domain`, `unified.errors`, `state.profiles`):

- `TransitionHandler` Protocol + `SchemaTransitionHandler`: pluggable application interface
  consumed by Rubin state scripts, Ark, UTXORef, LN settlement, Lightninger BETA-01, and
  third-party applications on the exact same VM runtime.
- `DurableDaStore`: atomic `os.fsync` + `os.replace` content-addressed Data Availability
  store (`da_store/<sha256>.blob`) with fail-closed byte-for-byte startup verification
  (`verify_all()` raising `DaIntegrityError` on a 1-bit flip — matching `LIGHTNINGER-BETA-01`
  `SVC6`).
- `AppWal`: tamper-evident, fsync'd hash-chained JSONL write-ahead log (`app_wal.jsonl`)
  paired with an atomic monotonic checkpoint anchor (`vm_checkpoint.json`).
- `ShrincsAppVm` & `VmSession`:
  - Enforces all 9 formal invariants (`INV-1`..`INV-7` delegated to
    `StateTransitionInvariantChecker`, `INV-8_TYPED_SCHEMA_CONFORMANCE` including canonical
    zero-effect sentinel pad checks matching `AB5`, and `INV-9_REPLAY_NONCE_AND_BUDGET_GUARD`
    covering cross-restart replay nonces, per-outpoint causal binding & lane serialization,
    value/fee budget ceilings, bounded queue backpressure, and fail-closed policy enforcement).
  - Full abrupt-crash and fresh-restart recovery lifecycle (`admit_pending`, `commit_pending`,
    `simulate_abrupt_crash`, `restart_and_recover`) escalating stranded primary leaves to
    `< 600 B` asymmetric reserve leaves (zero `5,777 B` stateless cliff!), draining pending
    WAL items without loss or duplication, preserving cross-restart replay protection, and
    rejecting stale-checkpoint rollbacks (`RollbackDetectedError`).
  - `detect_and_build_slash`: equivocation detection & `DISPROVE_SHRINCS_EQUIVOCATION`
    Tapscript slashing bridge (`eval_tapscript` positive & forged negative control).
  - `VmResourceSnapshot` telemetry (`tracemalloc` peak KiB, WAL/ledger/DA disk bytes,
    signature bytes, latency ms).

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import tracemalloc
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence, TypeVar, runtime_checkable

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from shrincvm.bitvm.chunked_protocol import WotsKeypair, bytes_to_nibbles  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    encode_script_num,
    eval_tapscript,
    wots_witness_items,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    PROFILE_REGISTRY,
    FxmssProfile,
)
from unified.domain import DomainTag  # noqa: E402
from unified.errors import (  # noqa: E402
    InvariantViolationError,
    PolicyViolationError,
    RollbackDetectedError,
)
from unified.lifecycle import (  # noqa: E402
    INV_1_MONOTONIC_EPOCH,
    INV_2_CONSERVATION_OF_VALUE,
    INV_4_CANONICAL_DOMAIN_SEPARATION,
    INV_5_PARENT_STATE_CONTINUITY,
    INV_6_NO_SILENT_STATELESS_CLIFF,
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedKeyHandle,
    UnifiedSignReceipt,
    UnifiedSignRequest,
    UnifiedStateTransition,
    compute_next_state_root,
)

from .types import (  # noqa: E402
    CANONICAL_SENTINEL_ACTION,
    DEFAULT_BOUNDARY_FLAGS,
    INV_8_TYPED_SCHEMA_CONFORMANCE,
    INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
    SDK_INVARIANT_IDS,
    AppAuthorizationPolicy,
    AppId,
    AppTransition,
    AssetFlow,
    BackpressureQueueFullError,
    BatchCommitResult,
    BrokenStateBindingError,
    DaIntegrityError,
    HostilePolicyError,
    OutpointConcurrencyError,
    RecoveryReport,
    ReplayRejectedError,
    SchemaViolationError,
    SdkBoundaryFlags,
    SdkError,
    TransitionEnvelope,
    TransitionResult,
    TypedStateSchema,
    VmResourceSnapshot,
    canonical_json_bytes,
    canonical_sha256,
    is_hex_32,
    make_canonical_sentinel_state,
    parse_funding_outpoint,
)

T = TypeVar("T")

APP_WAL_SCHEMA_VERSION = 9


def compute_outpoint_genesis_root(chain_id: str, funding_outpoint: str) -> str:
    """Deterministic 32-byte genesis state root for one per-outpoint causal lane."""
    if type(chain_id) is not str or not chain_id:
        raise HostilePolicyError("BAD_CHAIN_ID", "chain_id must be non-empty str")
    parse_funding_outpoint(funding_outpoint)
    return hashlib.sha256(
        b"SHRINCVM/OUTPOINT-GENESIS/v9\x00"
        + chain_id.encode("ascii")
        + b"\x00"
        + funding_outpoint.encode("ascii")
    ).hexdigest()


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Durably write `data` to `target` using exclusive temp file + `os.fsync` + `os.replace`."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{target.name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
    tmp_path = target.parent / tmp_name
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except BaseException:
        try:
            os.close(fd)
        finally:
            try:
                tmp_path.unlink()
            except FileNotFoundError:
                pass
        raise
    else:
        os.close(fd)
    os.replace(str(tmp_path), str(target))


def _append_fsync_line(path: Path, line_bytes: bytes) -> None:
    """Append one canonical JSONL line and `os.fsync` it to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(line_bytes)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Pluggable Application Handler Protocol (`TransitionHandler`)
# ---------------------------------------------------------------------------


@runtime_checkable
class TransitionHandler(Protocol):
    """Protocol implemented by every SHRINCVM-09 application plugging into `ShrincsAppVm`."""

    @property
    def app_id(self) -> AppId:
        """Application identifier owned by this handler."""
        ...

    @property
    def schema(self) -> TypedStateSchema:
        """Declarative state schema validated under `INV-8`."""
        ...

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
        """Construct a typed `AppTransition` from application-level state inputs."""
        ...

    def validate_domain_rules(
        self,
        transition: AppTransition,
        *,
        prior_state: Mapping[str, Any] | None = None,
    ) -> None:
        """Validate application-specific transition rules beyond generic schema typing."""
        ...


class SchemaTransitionHandler:
    """Reusable `TransitionHandler` backed by a `TypedStateSchema` and optional rule validator."""

    def __init__(
        self,
        schema: TypedStateSchema,
        *,
        domain_rule_validator: Callable[[AppTransition, Mapping[str, Any] | None], None] | None = None,
    ) -> None:
        if not isinstance(schema, TypedStateSchema):
            raise SchemaViolationError(
                "HANDLER_BAD_SCHEMA",
                "TypedStateSchema expected",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        self._schema = schema
        self._domain_rule_validator = domain_rule_validator

    @property
    def app_id(self) -> AppId:
        return self._schema.app_id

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
            app_id=self._schema.app_id,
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
        if self._domain_rule_validator is not None:
            self._domain_rule_validator(transition, prior_state)


# ---------------------------------------------------------------------------
# Content-Addressed Fsync'd Data Availability Store (`DurableDaStore`)
# ---------------------------------------------------------------------------


class DurableDaStore:
    """Atomic fsync'd content-addressed DA blob store (`da_store/<sha256>.blob`).

    Verifies every stored blob byte-for-byte against its `<sha256>.blob` filename and
    hash-chained `da_index.jsonl` on startup (`verify_all()`), failing closed with
    `DaIntegrityError` on any 1-bit flip, missing blob, or corrupt index (matching
    `LIGHTNINGER-BETA-01` `SVC6`).
    """

    def __init__(self, store_dir: Path | str, *, verify_on_startup: bool = True) -> None:
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.store_dir / "da_index.jsonl"
        self._lock = threading.RLock()
        self._index_genesis = canonical_sha256(
            {"schema_version": APP_WAL_SCHEMA_VERSION, "store": "da_index"},
            domain_prefix="SHRINCVM/DA-INDEX-GENESIS/v9",
        )
        self._indexed_digests: set[str] = set()
        self._index_count: int = 0
        self._index_head: str = self._index_genesis
        self._load_index()
        if verify_on_startup:
            self.verify_all()

    def _load_index(self) -> None:
        with self._lock:
            self._indexed_digests.clear()
            self._index_count = 0
            prev = self._index_genesis
            if not self.index_path.exists():
                self._index_head = prev
                return
            try:
                raw_text = self.index_path.read_text(encoding="ascii")
            except (OSError, UnicodeDecodeError) as exc:
                raise DaIntegrityError("DA_INDEX_UNREADABLE", f"failed reading DA index: {exc}") from exc
            for line_no, line in enumerate(raw_text.splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise DaIntegrityError(
                        "DA_INDEX_CORRUPT_JSON",
                        f"corrupt JSON in da_index.jsonl line {line_no}",
                    ) from exc
                if not isinstance(rec, dict):
                    raise DaIntegrityError("DA_INDEX_BAD_RECORD", f"non-object record on line {line_no}")
                seq = rec.get("sequence")
                if seq != self._index_count + 1 or rec.get("prev_digest") != prev:
                    raise DaIntegrityError(
                        "DA_INDEX_CHAIN_BROKEN",
                        f"broken DA index sequence/link at line {line_no}",
                    )
                blob_sha = rec.get("blob_sha256")
                if not is_hex_32(blob_sha):
                    raise DaIntegrityError("DA_INDEX_BAD_DIGEST", f"invalid blob digest on line {line_no}")
                body = {k: v for k, v in rec.items() if k != "digest"}
                expected = canonical_sha256(body, domain_prefix="SHRINCVM/DA-INDEX-EVENT/v9")
                if rec.get("digest") != expected:
                    raise DaIntegrityError(
                        "DA_INDEX_DIGEST_MISMATCH",
                        f"DA index tamper detected at sequence {seq}",
                    )
                self._indexed_digests.add(blob_sha)
                self._index_count += 1
                prev = expected
            self._index_head = prev

    def _append_index(self, blob_sha256: str, size_bytes: int) -> None:
        if blob_sha256 in self._indexed_digests:
            return
        body = {
            "blob_bytes": size_bytes,
            "blob_sha256": blob_sha256,
            "prev_digest": self._index_head,
            "sequence": self._index_count + 1,
        }
        dig = canonical_sha256(body, domain_prefix="SHRINCVM/DA-INDEX-EVENT/v9")
        rec = {**body, "digest": dig}
        _append_fsync_line(self.index_path, canonical_json_bytes(rec) + b"\n")
        self._indexed_digests.add(blob_sha256)
        self._index_count += 1
        self._index_head = dig

    def blob_path(self, digest: str) -> Path:
        """Return validated content-addressed blob path (`<sha256>.blob`), rejecting traversal."""
        if not is_hex_32(digest):
            raise DaIntegrityError(
                "DA_INVALID_DIGEST",
                f"DA digest must be 64-char lowercase hex, got {digest!r}",
            )
        return self.store_dir / f"{digest}.blob"

    def put(self, data: bytes) -> str:
        """Atomically write & fsync `data` to `da_store/<sha256>.blob`, returning hex SHA-256."""
        if type(data) is not bytes:
            raise DaIntegrityError("DA_PAYLOAD_NOT_BYTES", f"expected bytes, got {type(data).__name__}")
        digest = hashlib.sha256(data).hexdigest()
        target = self.blob_path(digest)
        with self._lock:
            if target.exists():
                existing = target.read_bytes()
                actual = hashlib.sha256(existing).hexdigest()
                if actual != digest:
                    raise DaIntegrityError(
                        "DA_EXISTING_BLOB_CORRUPTED",
                        f"existing DA blob {digest} failed byte-for-byte hash check (actual {actual})",
                        details={"expected_sha256": digest, "actual_sha256": actual},
                    )
            else:
                _atomic_write_bytes(target, data)
            self._append_index(digest, len(data))
            return digest

    def put_json(self, obj: Any) -> str:
        """Serialize `obj` canonically and store it durably, returning hex SHA-256."""
        return self.put(canonical_json_bytes(obj))

    def get(self, digest: str) -> bytes:
        """Read and verify `da_store/<digest>.blob` byte-for-byte, raising `DaIntegrityError` on tamper."""
        target = self.blob_path(digest)
        with self._lock:
            if not target.is_file():
                raise DaIntegrityError(
                    "DA_BLOB_MISSING",
                    f"DA blob {digest} missing from store",
                    details={"expected_sha256": digest},
                )
            raw = target.read_bytes()
            actual = hashlib.sha256(raw).hexdigest()
            if actual != digest:
                raise DaIntegrityError(
                    "DA_BLOB_HASH_MISMATCH",
                    f"DA blob {digest} corrupted on disk (actual sha256 {actual})",
                    details={
                        "expected_sha256": digest,
                        "actual_sha256": actual,
                        "blob_bytes": len(raw),
                    },
                )
            return raw

    def exists(self, digest: str) -> bool:
        return self.blob_path(digest).is_file()

    def verify_all(self, expected_digests: Sequence[str] | None = None) -> dict[str, Any]:
        """Verify every `.blob` file on disk and every indexed/expected digest byte-for-byte."""
        with self._lock:
            self._load_index()
            verified_digests: set[str] = set()
            total_bytes = 0

            # 1. Verify every .blob file physically present in store_dir
            for entry in sorted(self.store_dir.iterdir(), key=lambda p: p.name):
                if entry.name == self.index_path.name or entry.name.endswith(".tmp"):
                    continue
                if entry.suffix != ".blob" or not entry.is_file():
                    raise DaIntegrityError(
                        "DA_UNEXPECTED_STORE_ENTRY",
                        f"unexpected entry in da_store: {entry.name}",
                    )
                stem = entry.stem
                if not is_hex_32(stem):
                    raise DaIntegrityError(
                        "DA_BAD_BLOB_FILENAME",
                        f"DA blob filename is not a 64-char lowercase hex sha256: {entry.name}",
                    )
                raw = entry.read_bytes()
                actual = hashlib.sha256(raw).hexdigest()
                if actual != stem:
                    raise DaIntegrityError(
                        "DA_BLOB_HASH_MISMATCH",
                        f"DA blob {stem} failed startup integrity check (actual sha256 {actual})",
                        details={
                            "expected_sha256": stem,
                            "actual_sha256": actual,
                            "blob_bytes": len(raw),
                        },
                    )
                verified_digests.add(stem)
                total_bytes += len(raw)

            # 2. Verify every indexed digest is present and verified
            missing_indexed = sorted(self._indexed_digests - verified_digests)
            if missing_indexed:
                raise DaIntegrityError(
                    "DA_INDEXED_BLOB_MISSING",
                    f"missing {len(missing_indexed)} indexed DA blob(s): {missing_indexed[0]}",
                    details={"missing_digests": missing_indexed},
                )

            # 3. Verify caller-required digests
            if expected_digests is not None:
                for dig in expected_digests:
                    if not is_hex_32(dig):
                        raise DaIntegrityError("DA_INVALID_EXPECTED_DIGEST", f"bad digest {dig!r}")
                    if dig not in verified_digests:
                        raise DaIntegrityError(
                            "DA_EXPECTED_BLOB_MISSING",
                            f"required DA blob {dig} missing from store",
                            details={"missing_digest": dig},
                        )

            return {
                "blobs_verified": len(verified_digests),
                "digests": sorted(verified_digests),
                "ok": True,
                "total_bytes": total_bytes,
            }

    def disk_bytes(self) -> int:
        with self._lock:
            total = 0
            if self.store_dir.is_dir():
                for p in self.store_dir.iterdir():
                    if p.is_file():
                        total += p.stat().st_size
            return total


# ---------------------------------------------------------------------------
# Tamper-Evident Fsync'd Application WAL (`AppWal`)
# ---------------------------------------------------------------------------


class AppWal:
    """Append-only, fsync'd, hash-chained `app_wal.jsonl` + atomic `vm_checkpoint.json`."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        authority_id: str,
        chain_id: str,
        checkpoint_seq: int | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.wal_path = self.state_dir / "app_wal.jsonl"
        self.checkpoint_path = self.state_dir / "vm_checkpoint.json"
        self.authority_id = authority_id
        self.chain_id = chain_id
        self._lock = threading.RLock()
        self._genesis = canonical_sha256(
            {
                "authority_id": authority_id,
                "chain_id": chain_id,
                "schema_version": APP_WAL_SCHEMA_VERSION,
            },
            domain_prefix="SHRINCVM/SDK-APP-WAL-GENESIS/v9",
        )
        self.records: list[dict[str, Any]] = []
        self._load_and_verify(checkpoint_seq=checkpoint_seq)

    @property
    def sequence(self) -> int:
        with self._lock:
            return len(self.records)

    @property
    def head_digest(self) -> str:
        with self._lock:
            return self.records[-1]["digest"] if self.records else self._genesis

    def _load_and_verify(self, *, checkpoint_seq: int | None = None) -> None:
        with self._lock:
            if checkpoint_seq is not None:
                if type(checkpoint_seq) is not int or checkpoint_seq < 0:
                    raise RollbackDetectedError(
                        "INVALID_CHECKPOINT_SEQ",
                        f"checkpoint_seq must be non-negative int, got {checkpoint_seq!r}",
                    )

            prev = self._genesis
            self.records.clear()
            if self.wal_path.exists():
                try:
                    raw_lines = self.wal_path.read_text(encoding="ascii").splitlines()
                except (OSError, UnicodeDecodeError) as exc:
                    raise RollbackDetectedError("APP_WAL_UNREADABLE", str(exc)) from exc
                for idx, line in enumerate(raw_lines, start=1):
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise RollbackDetectedError(
                            "APP_WAL_CORRUPT_JSON",
                            f"corrupt JSON on app_wal.jsonl line {idx}",
                        ) from exc
                    if not isinstance(rec, dict):
                        raise RollbackDetectedError("APP_WAL_BAD_RECORD", f"non-object record on line {idx}")
                    if rec.get("sequence") != len(self.records) + 1:
                        raise RollbackDetectedError(
                            "APP_WAL_SEQUENCE_GAP",
                            f"expected sequence {len(self.records) + 1}, got {rec.get('sequence')}",
                        )
                    if rec.get("prev_digest") != prev:
                        raise RollbackDetectedError(
                            "APP_WAL_PREV_DIGEST_MISMATCH",
                            f"broken hash link at app_wal sequence {rec.get('sequence')}",
                        )
                    body = {k: v for k, v in rec.items() if k != "digest"}
                    expected = canonical_sha256(body, domain_prefix="SHRINCVM/SDK-APP-WAL-EVENT/v9")
                    if rec.get("digest") != expected:
                        raise RollbackDetectedError(
                            "APP_WAL_HASH_CHAIN_BROKEN",
                            f"digest mismatch at app_wal sequence {rec.get('sequence')}",
                        )
                    self.records.append(rec)
                    prev = expected

            trusted_seq = len(self.records)
            if self.checkpoint_path.exists():
                try:
                    ckpt = json.loads(self.checkpoint_path.read_text(encoding="ascii"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise RollbackDetectedError("VM_CHECKPOINT_CORRUPT", str(exc)) from exc
                if not isinstance(ckpt, dict):
                    raise RollbackDetectedError("VM_CHECKPOINT_BAD_FORMAT", "checkpoint must be JSON object")
                if ckpt.get("authority_id") != self.authority_id or ckpt.get("chain_id") != self.chain_id:
                    raise RollbackDetectedError(
                        "VM_CHECKPOINT_IDENTITY_MISMATCH",
                        "vm_checkpoint.json authority_id/chain_id mismatch",
                    )
                ckpt_seq = ckpt.get("wal_sequence")
                ckpt_dig = ckpt.get("wal_digest")
                if type(ckpt_seq) is not int or ckpt_seq < 0 or not is_hex_32(ckpt_dig):
                    raise RollbackDetectedError("VM_CHECKPOINT_BAD_FIELDS", "malformed checkpoint sequence/digest")
                if len(self.records) < ckpt_seq:
                    raise RollbackDetectedError(
                        "APP_WAL_ROLLED_BACK_BEHIND_CHECKPOINT",
                        f"app_wal sequence {len(self.records)} < durable checkpoint {ckpt_seq}",
                        details={"wal_sequence": len(self.records), "checkpoint_sequence": ckpt_seq},
                    )
                observed_dig = self._genesis if ckpt_seq == 0 else self.records[ckpt_seq - 1]["digest"]
                if observed_dig != ckpt_dig:
                    raise RollbackDetectedError(
                        "APP_WAL_CHECKPOINT_FORK_DETECTED",
                        f"app_wal digest at sequence {ckpt_seq} diverges from vm_checkpoint.json",
                    )
                trusted_seq = max(trusted_seq, ckpt_seq)

            if checkpoint_seq is not None:
                if checkpoint_seq < trusted_seq:
                    raise RollbackDetectedError(
                        "STALE_CHECKPOINT_ROLLBACK_REJECTED",
                        f"supplied checkpoint_seq {checkpoint_seq} < trusted monotonic sequence {trusted_seq}",
                        details={
                            "supplied_checkpoint_seq": checkpoint_seq,
                            "trusted_checkpoint_seq": trusted_seq,
                        },
                    )
                if len(self.records) < checkpoint_seq:
                    raise RollbackDetectedError(
                        "APP_WAL_BEHIND_REQUIRED_CHECKPOINT",
                        f"disk app_wal sequence {len(self.records)} < required checkpoint_seq {checkpoint_seq}",
                        details={
                            "wal_sequence": len(self.records),
                            "required_checkpoint_seq": checkpoint_seq,
                        },
                    )

    def append(
        self,
        action: str,
        payload: Mapping[str, Any],
        *,
        committed_count: int = 0,
        highest_epoch: int = 0,
    ) -> tuple[int, str]:
        """Durably append one hash-chained event and advance `vm_checkpoint.json`."""
        with self._lock:
            prev = self.records[-1]["digest"] if self.records else self._genesis
            seq = len(self.records) + 1
            body = {
                "action": str(action),
                "payload": dict(payload),
                "prev_digest": prev,
                "sequence": seq,
            }
            dig = canonical_sha256(body, domain_prefix="SHRINCVM/SDK-APP-WAL-EVENT/v9")
            rec = {**body, "digest": dig}
            _append_fsync_line(self.wal_path, canonical_json_bytes(rec) + b"\n")
            self.records.append(rec)
            ckpt = {
                "authority_id": self.authority_id,
                "chain_id": self.chain_id,
                "committed_count": int(committed_count),
                "highest_epoch": int(highest_epoch),
                "schema_version": APP_WAL_SCHEMA_VERSION,
                "wal_digest": dig,
                "wal_sequence": seq,
            }
            _atomic_write_bytes(self.checkpoint_path, canonical_json_bytes(ckpt) + b"\n")
            return seq, dig

    def disk_bytes(self) -> int:
        with self._lock:
            total = 0
            for p in (self.wal_path, self.checkpoint_path):
                if p.is_file():
                    total += p.stat().st_size
            return total


# ---------------------------------------------------------------------------
# Internal VM State Structures
# ---------------------------------------------------------------------------


@dataclass
class _RegisteredContract:
    app_id: AppId
    contract_id: str
    role: str
    network: str
    funding_outpoint: str
    funding_txid: str
    funding_vout: int
    contract_key: str
    domain: DomainTag
    handle: UnifiedKeyHandle
    profile_name: str
    component_policy: str
    quorum_sites: int


@dataclass
class _OutpointLane:
    funding_outpoint: str
    seq: int
    tip_root: str
    last_state: dict[str, Any] | None = None
    pending_id: str | None = None


@dataclass
class _PendingEntry:
    pending_id: str
    contract_key: str
    transition: AppTransition
    state_canonical_bytes: bytes
    state_payload_sha256: str
    canonical_payload: bytes
    expected_lane_next_root: str
    proof_receipt_digest: str | None
    pending_da_sha256: str


# ---------------------------------------------------------------------------
# Core VM Runtime (`ShrincsAppVm`) & Per-Contract Session (`VmSession`)
# ---------------------------------------------------------------------------


class ShrincsAppVm:
    """Unified SHRINCVM-09 Core VM runtime above SHRINCVM-08 `UnifiedAuthority`."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        policy: AppAuthorizationPolicy | None = None,
        handlers: Mapping[AppId, TransitionHandler] | Sequence[TransitionHandler] | None = None,
        authority_id: str = "shrincvm09-app-vm",
        chain_id: str = "shrincvm09-app-chain",
        reference_path: Path | None = None,
        reference_module: Any = None,
        proof_verifier: Callable[[AppTransition, bytes], str] | None = None,
        verify_da_on_startup: bool = True,
        checkpoint_seq: int | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.policy: AppAuthorizationPolicy = policy if policy is not None else AppAuthorizationPolicy()
        if not isinstance(self.policy, AppAuthorizationPolicy):
            raise HostilePolicyError("INVALID_POLICY_TYPE", "AppAuthorizationPolicy expected")
        # Re-verify boundary flags fail-closed
        self.boundary_flags: SdkBoundaryFlags = SdkBoundaryFlags(
            custody_authorized=self.policy.boundary_flags.custody_authorized,
            mainnet_allowed=self.policy.boundary_flags.mainnet_allowed,
            testnet4_deployment_approved=self.policy.boundary_flags.testnet4_deployment_approved,
            stock_consensus_verifies_whir_proof=self.policy.boundary_flags.stock_consensus_verifies_whir_proof,
        )
        self.authority_id = str(authority_id)
        self.chain_id = str(chain_id)
        self._proof_verifier = proof_verifier

        self._lock = threading.RLock()
        self._crashed: bool = False

        # 1. Verify DA store byte-for-byte first (fail-closed on 1-bit flip — SVC6!)
        self.da_store = DurableDaStore(self.state_dir / "da_store", verify_on_startup=verify_da_on_startup)

        # 2. Verify app_wal.jsonl & vm_checkpoint.json
        self.app_wal = AppWal(
            self.state_dir,
            authority_id=self.authority_id,
            chain_id=self.chain_id,
            checkpoint_seq=checkpoint_seq,
        )

        # 3. Initialize SHRINCVM-08 UnifiedAuthority & StateTransitionInvariantChecker
        self.authority = UnifiedAuthority(
            self.state_dir / "authority",
            authority_id=self.authority_id,
            reference_path=reference_path,
            reference_module=reference_module,
        )
        if self.policy.require_upstream_verify and not self.authority.upstream_available:
            raise HostilePolicyError(
                "UPSTREAM_SHRINCS_REFERENCE_REQUIRED",
                "pinned upstream .deps/shrincs-bip reference is required by policy",
            )
        self.checker = StateTransitionInvariantChecker(
            self.authority,
            chain_id=self.chain_id,
            require_upstream=self.policy.require_upstream_verify,
        )

        # Registries & runtime state
        self._handlers: dict[AppId, TransitionHandler] = {}
        self._contracts_by_key: dict[str, _RegisteredContract] = {}
        self._contracts_by_app_cid: dict[tuple[AppId, str], str] = {}
        self._lanes: dict[str, _OutpointLane] = {}
        self._outpoint_locks: dict[str, threading.RLock] = {}
        self._committed_nonces: set[str] = set()
        self._pending_nonces: set[str] = set()
        self._pending_queue: deque[_PendingEntry] = deque()
        self._committed_envelopes: list[TransitionEnvelope] = []

        if handlers is not None:
            if isinstance(handlers, Mapping):
                for h in handlers.values():
                    self.register_handler(h)
            else:
                for h in handlers:
                    self.register_handler(h)

    # ------------------------------------------------------------------
    # Properties & Introspection
    # ------------------------------------------------------------------

    @property
    def crashed(self) -> bool:
        return self._crashed

    @property
    def current_epoch(self) -> int:
        with self._lock:
            return self.checker.current_epoch

    @property
    def next_epoch(self) -> int:
        with self._lock:
            max_pending = max((p.transition.epoch for p in self._pending_queue), default=0)
            return max(self.checker.current_epoch, max_pending) + 1

    @property
    def pending_queue_depth(self) -> int:
        with self._lock:
            return len(self._pending_queue)

    @property
    def committed_envelopes(self) -> tuple[TransitionEnvelope, ...]:
        with self._lock:
            return tuple(self._committed_envelopes)

    @property
    def committed_nonces(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._committed_nonces)

    def _require_not_crashed(self) -> None:
        if self._crashed:
            raise RollbackDetectedError(
                "VM_CRASHED_RECOVERY_REQUIRED",
                "VM simulated abrupt crash; call ShrincsAppVm.restart_and_recover() on state_dir",
            )

    def _ensure_lane(self, funding_outpoint: str) -> _OutpointLane:
        parse_funding_outpoint(funding_outpoint)
        lane = self._lanes.get(funding_outpoint)
        if lane is None:
            lane = _OutpointLane(
                funding_outpoint=funding_outpoint,
                seq=0,
                tip_root=compute_outpoint_genesis_root(self.chain_id, funding_outpoint),
                last_state=None,
                pending_id=None,
            )
            self._lanes[funding_outpoint] = lane
            self._outpoint_locks[funding_outpoint] = threading.RLock()
        return lane

    def lane_tip(self, funding_outpoint: str) -> tuple[int, str]:
        """Return `(lane_seq, tip_state_root_hex)` for `funding_outpoint`."""
        with self._lock:
            lane = self._ensure_lane(funding_outpoint)
            return lane.seq, lane.tip_root

    def outpoint_state(self, funding_outpoint: str) -> dict[str, Any] | None:
        """Return the last committed non-sentinel state dict for `funding_outpoint`, if any."""
        with self._lock:
            lane = self._ensure_lane(funding_outpoint)
            return dict(lane.last_state) if lane.last_state is not None else None

    # ------------------------------------------------------------------
    # Handler & Contract Registration
    # ------------------------------------------------------------------

    def register_handler(self, handler: TransitionHandler) -> None:
        """Register a `TransitionHandler` for its `app_id`."""
        if not isinstance(handler, TransitionHandler):
            raise SchemaViolationError(
                "INVALID_TRANSITION_HANDLER",
                "handler must satisfy the TransitionHandler protocol",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not isinstance(handler.app_id, AppId) or not isinstance(handler.schema, TypedStateSchema):
            raise SchemaViolationError(
                "INVALID_HANDLER_METADATA",
                "handler.app_id must be AppId and handler.schema must be TypedStateSchema",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if handler.schema.app_id != handler.app_id:
            raise SchemaViolationError(
                "HANDLER_SCHEMA_APP_MISMATCH",
                f"handler.app_id {handler.app_id.value!r} != schema.app_id {handler.schema.app_id.value!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        with self._lock:
            self._handlers[handler.app_id] = handler

    def get_handler(self, app_id: AppId) -> TransitionHandler:
        with self._lock:
            handler = self._handlers.get(app_id)
        if handler is None:
            raise PolicyViolationError(
                "MISSING_APP_HANDLER",
                f"no TransitionHandler registered for app_id={app_id.value!r}",
                details={"app_id": app_id.value},
            )
        return handler

    def register_contract(
        self,
        app_id: AppId,
        contract_id: str,
        funding_outpoint: str,
        *,
        role: str = "operator",
        network: str = "regtest",
        profile: FxmssProfile = CONTRACT_BITVM_600,
        seed48: bytes | None = None,
        component_policy: str | None = None,
        quorum_sites: int | None = None,
    ) -> UnifiedKeyHandle:
        """Register a domain-separated contract on `UnifiedAuthority` and durably log it."""
        with self._lock:
            self._require_not_crashed()
            if not isinstance(app_id, AppId):
                raise SchemaViolationError(
                    "CONTRACT_BAD_APP_ID",
                    f"app_id must be AppId, got {type(app_id).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            self.policy.validate_network(network)
            txid, vout = parse_funding_outpoint(funding_outpoint)
            resolved_comp = component_policy if component_policy is not None else self.policy.component_policy
            if resolved_comp not in ("stateful_only", "stateful_or_stateless"):
                raise HostilePolicyError("INVALID_COMPONENT_POLICY", f"bad component_policy: {resolved_comp!r}")
            if self.policy.component_policy == "stateful_only" and resolved_comp != "stateful_only":
                raise HostilePolicyError(
                    "COMPONENT_POLICY_ESCALATION_REJECTED",
                    "cannot register stateful_or_stateless under stateful_only VM policy",
                )
            resolved_quorum = quorum_sites if quorum_sites is not None else self.policy.quorum_sites
            if type(resolved_quorum) is not int or resolved_quorum < self.policy.quorum_sites:
                raise HostilePolicyError(
                    "INSUFFICIENT_QUORUM_SITES",
                    f"quorum_sites {resolved_quorum!r} below policy minimum {self.policy.quorum_sites}",
                )
            if not isinstance(profile, FxmssProfile):
                raise HostilePolicyError("INVALID_FXMSS_PROFILE", "FxmssProfile expected")
            if profile.min_signature_bytes > self.policy.max_hot_sig_bytes:
                raise HostilePolicyError(
                    "PROFILE_EXCEEDS_HOT_SIG_BUDGET",
                    f"profile {profile.name} min_signature_bytes={profile.min_signature_bytes} "
                    f"> policy max_hot_sig_bytes={self.policy.max_hot_sig_bytes}",
                )

            domain = app_id.build_domain_tag(role=role, network=network, contract_id=contract_id)
            if (app_id, contract_id) in self._contracts_by_app_cid:
                raise PolicyViolationError(
                    "APP_CONTRACT_ALREADY_REGISTERED",
                    f"contract ({app_id.value}, {contract_id}) already registered",
                )

            handle = self.authority.register_contract(
                domain=domain,
                funding_txid=txid,
                funding_vout=vout,
                profile=profile,
                seed48=seed48,
                component_policy=resolved_comp,
                quorum_sites=resolved_quorum,
            )
            reg = _RegisteredContract(
                app_id=app_id,
                contract_id=contract_id,
                role=role,
                network=network,
                funding_outpoint=funding_outpoint,
                funding_txid=txid,
                funding_vout=vout,
                contract_key=handle.contract_key,
                domain=domain,
                handle=handle,
                profile_name=profile.name,
                component_policy=resolved_comp,
                quorum_sites=resolved_quorum,
            )
            self._contracts_by_key[handle.contract_key] = reg
            self._contracts_by_app_cid[(app_id, contract_id)] = handle.contract_key
            self._ensure_lane(funding_outpoint)

            self.app_wal.append(
                "register_contract",
                {
                    "app_id": app_id.value,
                    "component_policy": resolved_comp,
                    "contract_id": contract_id,
                    "contract_key": handle.contract_key,
                    "funding_outpoint": funding_outpoint,
                    "funding_txid": txid,
                    "funding_vout": vout,
                    "key_id": handle.key_id,
                    "network": network,
                    "profile_name": profile.name,
                    "quorum_sites": resolved_quorum,
                    "role": role,
                    "sf_root_hex": handle.sf_root_hex,
                },
                committed_count=len(self._committed_envelopes),
                highest_epoch=self.checker.current_epoch,
            )
            return handle

    def get_contract_handle(self, app_id: AppId, contract_id: str) -> UnifiedKeyHandle:
        with self._lock:
            key = self._contracts_by_app_cid.get((app_id, contract_id))
            if key is None:
                raise PolicyViolationError(
                    "UNKNOWN_APP_CONTRACT",
                    f"contract ({app_id.value}, {contract_id}) is not registered",
                )
            return self.authority.get_handle(key)

    def _get_contract(self, app_id: AppId, contract_id: str) -> _RegisteredContract:
        key = self._contracts_by_app_cid.get((app_id, contract_id))
        if key is None:
            raise PolicyViolationError(
                "UNKNOWN_APP_CONTRACT",
                f"contract ({app_id.value}, {contract_id}) is not registered",
            )
        return self._contracts_by_key[key]

    def open_session(self, app_id: AppId, contract_id: str) -> "VmSession":
        """Open a typed `VmSession` bound to a registered `(app_id, contract_id)`."""
        with self._lock:
            self._require_not_crashed()
            reg = self._get_contract(app_id, contract_id)
            return VmSession(
                vm=self,
                app_id=reg.app_id,
                contract_id=reg.contract_id,
                funding_outpoint=reg.funding_outpoint,
                contract_key=reg.contract_key,
                handle=self.authority.get_handle(reg.contract_key),
            )

    # ------------------------------------------------------------------
    # INV-8 & INV-9 Validation Helpers
    # ------------------------------------------------------------------

    def _validate_inv8_schema_and_sentinel(
        self,
        transition: AppTransition,
        handler: TransitionHandler,
        *,
        prior_state: Mapping[str, Any] | None,
    ) -> tuple[bytes, str]:
        """Enforce `INV-8_TYPED_SCHEMA_CONFORMANCE` including canonical sentinel pad checks (`AB5`)."""
        if transition.is_sentinel_pad:
            if transition.action != CANONICAL_SENTINEL_ACTION:
                raise SchemaViolationError(
                    "FORGED_SENTINEL_PAD_ACTION",
                    f"sentinel pad action must be {CANONICAL_SENTINEL_ACTION!r}, got {transition.action!r}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            if not transition.asset_flow.is_zero_effect:
                raise SchemaViolationError(
                    "FORGED_SENTINEL_PAD_NONZERO_FLOW",
                    "sentinel pad slot must have strictly zero asset flow (inputs=outputs=fees=0)",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                    details=transition.asset_flow.to_dict(),
                )
            canonical_bytes, state_sha = handler.schema.validate(
                transition.next_state,
                is_sentinel_pad=True,
            )
        else:
            if transition.action == CANONICAL_SENTINEL_ACTION:
                raise SchemaViolationError(
                    "DISGUISED_SENTINEL_ACTION",
                    "action 'sentinel_pad' requires is_sentinel_pad=True",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            canonical_bytes, state_sha = handler.schema.validate(
                transition.next_state,
                is_sentinel_pad=False,
            )

        handler.validate_domain_rules(transition, prior_state=prior_state)
        return canonical_bytes, state_sha

    def _resolve_proof_digest(
        self,
        transition: AppTransition,
        state_canonical_bytes: bytes,
        proof_receipt_digest: str | None,
    ) -> str | None:
        if proof_receipt_digest is not None:
            if not is_hex_32(proof_receipt_digest):
                raise SchemaViolationError(
                    "BAD_PROOF_RECEIPT_DIGEST",
                    "proof_receipt_digest must be 64-char lowercase hex",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            return proof_receipt_digest
        if transition.require_proof:
            if self._proof_verifier is None:
                raise SchemaViolationError(
                    "PROOF_RECEIPT_REQUIRED",
                    "transition requires proof_receipt_digest or a configured proof_verifier",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            computed = self._proof_verifier(transition, state_canonical_bytes)
            if not is_hex_32(computed):
                raise SchemaViolationError(
                    "PROOF_VERIFIER_BAD_DIGEST",
                    "proof_verifier returned non-32B hex digest",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            return computed
        return None

    # ------------------------------------------------------------------
    # Admission, Commit, and Execution Lifecycle
    # ------------------------------------------------------------------

    def admit_pending(
        self,
        transition: AppTransition,
        *,
        proof_receipt_digest: str | None = None,
    ) -> TransitionResult:
        """Validate schema/policy/budget/nonce/queue/causal-binding & durably enqueue (`202`)."""
        with self._lock:
            self._require_not_crashed()
            if not isinstance(transition, AppTransition):
                raise SchemaViolationError(
                    "ADMIT_BAD_TRANSITION",
                    "AppTransition expected",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )

            handler = self.get_handler(transition.app_id)
            reg = self._get_contract(transition.app_id, transition.contract_id)
            self.policy.validate_network(reg.network)

            if transition.funding_outpoint != reg.funding_outpoint:
                raise BrokenStateBindingError(
                    "OUTPOINT_CONTRACT_MISMATCH",
                    f"transition outpoint {transition.funding_outpoint!r} != registered {reg.funding_outpoint!r}",
                    invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                )

            lane = self._ensure_lane(transition.funding_outpoint)
            outpoint_lock = self._outpoint_locks[transition.funding_outpoint]
            with outpoint_lock:
                # 1. INV-8: Typed schema + canonical sentinel pad validation
                state_canonical_bytes, state_sha256 = self._validate_inv8_schema_and_sentinel(
                    transition,
                    handler,
                    prior_state=lane.last_state,
                )

                # 2. INV-2: Exact value conservation (outputs + anchor_fee + fee == inputs)
                if not transition.asset_flow.is_conserved:
                    raise InvariantViolationError(
                        INV_2_CONSERVATION_OF_VALUE,
                        f"outputs ({transition.asset_flow.total_out}) + anchor_fee "
                        f"({transition.asset_flow.anchor_fee_sat}) + fee ({transition.asset_flow.fee_sat}) "
                        f"!= inputs ({transition.asset_flow.total_in})",
                        details=transition.asset_flow.to_dict(),
                    )

                # 3. INV-9: Value & fee budget ceilings (distinguishing value vs fee cap)
                self.policy.validate_asset_flow_budget(transition.asset_flow)

                # 4. INV-9: Cross-restart replay nonce uniqueness (409)
                if transition.replay_nonce in self._committed_nonces or transition.replay_nonce in self._pending_nonces:
                    raise ReplayRejectedError(
                        "REPLAY_NONCE_REJECTED",
                        f"replay_nonce {transition.replay_nonce!r} already committed or pending",
                        invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                        details={"replay_nonce": transition.replay_nonce},
                    )

                # 5. INV-9: Bounded queue depth backpressure (429)
                if len(self._pending_queue) >= self.policy.max_queue_depth:
                    raise BackpressureQueueFullError(
                        "BACKPRESSURE_QUEUE_FULL",
                        f"pending admission queue depth {len(self._pending_queue)} reached "
                        f"max_queue_depth={self.policy.max_queue_depth}",
                        invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                        details={
                            "queue_depth": len(self._pending_queue),
                            "max_queue_depth": self.policy.max_queue_depth,
                        },
                    )

                # 6. INV-9: Per-outpoint lane serialization (409 on overlapping pending spend)
                if lane.pending_id is not None:
                    raise OutpointConcurrencyError(
                        "OUTPOINT_PENDING_CONFLICT",
                        f"funding_outpoint {transition.funding_outpoint} already has pending item {lane.pending_id}",
                        invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                        details={
                            "funding_outpoint": transition.funding_outpoint,
                            "active_pending_id": lane.pending_id,
                        },
                    )

                # 7. INV-9: Per-outpoint causal state continuity (422)
                if transition.prev_state_root != lane.tip_root:
                    raise BrokenStateBindingError(
                        "BROKEN_OUTPOINT_STATE_BINDING",
                        f"prev_state_root {transition.prev_state_root[:16]} != outpoint tip {lane.tip_root[:16]}",
                        invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                        details={
                            "funding_outpoint": transition.funding_outpoint,
                            "lane_seq": lane.seq,
                            "expected_tip_root": lane.tip_root,
                            "observed_prev_state_root": transition.prev_state_root,
                        },
                    )

                # 8. INV-1: Monotonic epoch guard against committed + queued epochs
                max_seen_epoch = max(
                    self.checker.current_epoch,
                    max((p.transition.epoch for p in self._pending_queue), default=0),
                )
                if transition.epoch <= max_seen_epoch:
                    raise InvariantViolationError(
                        INV_1_MONOTONIC_EPOCH,
                        f"epoch {transition.epoch} is not strictly greater than highest epoch {max_seen_epoch}",
                        details={"epoch": transition.epoch, "highest_epoch": max_seen_epoch},
                    )

                # 9. Proof admission digest check
                resolved_proof_digest = self._resolve_proof_digest(
                    transition,
                    state_canonical_bytes,
                    proof_receipt_digest,
                )

                canonical_payload = transition.canonical_payload_bytes(state_sha256)
                expected_lane_next_root = compute_next_state_root(
                    transition.prev_state_root,
                    reg.domain,
                    transition.epoch,
                    canonical_payload,
                    transition.asset_flow.inputs_sat,
                    transition.asset_flow.outputs_sat,
                    transition.asset_flow.total_fees,
                )

                # Persist validated admission DA blob atomically before WAL append
                pending_da_sha = self.da_store.put_json(
                    {
                        "contract_key": reg.contract_key,
                        "expected_lane_next_root": expected_lane_next_root,
                        "kind": "pending_admission_v9",
                        "proof_receipt_digest": resolved_proof_digest,
                        "state_canonical_b16": state_canonical_bytes.hex(),
                        "state_payload_sha256": state_sha256,
                        "transition": transition.to_dict(),
                    }
                )

                pending_id = canonical_sha256(
                    {
                        "contract_key": reg.contract_key,
                        "epoch": transition.epoch,
                        "funding_outpoint": transition.funding_outpoint,
                        "replay_nonce": transition.replay_nonce,
                    },
                    domain_prefix="SHRINCVM/SDK-PENDING-ID/v9",
                )[:24]

                self.app_wal.append(
                    "admit_pending",
                    {
                        "contract_key": reg.contract_key,
                        "expected_lane_next_root": expected_lane_next_root,
                        "pending_da_sha256": pending_da_sha,
                        "pending_id": pending_id,
                        "proof_receipt_digest": resolved_proof_digest,
                        "state_payload_sha256": state_sha256,
                        "transition": transition.to_dict(),
                    },
                    committed_count=len(self._committed_envelopes),
                    highest_epoch=self.checker.current_epoch,
                )

                entry = _PendingEntry(
                    pending_id=pending_id,
                    contract_key=reg.contract_key,
                    transition=transition,
                    state_canonical_bytes=state_canonical_bytes,
                    state_payload_sha256=state_sha256,
                    canonical_payload=canonical_payload,
                    expected_lane_next_root=expected_lane_next_root,
                    proof_receipt_digest=resolved_proof_digest,
                    pending_da_sha256=pending_da_sha,
                )
                self._pending_queue.append(entry)
                self._pending_nonces.add(transition.replay_nonce)
                lane.pending_id = pending_id

                return TransitionResult(
                    accepted=True,
                    status="ADMITTED_PENDING",
                    http_status=202,
                    app_id=transition.app_id,
                    contract_id=transition.contract_id,
                    funding_outpoint=transition.funding_outpoint,
                    epoch=transition.epoch,
                    lane_seq=lane.seq + 1,
                    replay_nonce=transition.replay_nonce,
                    pending_id=pending_id,
                    envelope=None,
                    invariants_passed=(
                        INV_1_MONOTONIC_EPOCH,
                        INV_2_CONSERVATION_OF_VALUE,
                        INV_4_CANONICAL_DOMAIN_SEPARATION,
                        INV_8_TYPED_SCHEMA_CONFORMANCE,
                        INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                    ),
                    da_blob_sha256=pending_da_sha,
                )

    def _commit_one_pending_locked(
        self,
        entry: _PendingEntry,
        *,
        prefer_reserve_tier: bool = False,
        recovered_mode: bool = False,
    ) -> TransitionResult:
        tr = entry.transition
        reg = self._contracts_by_key[entry.contract_key]
        handler = self.get_handler(tr.app_id)
        lane = self._ensure_lane(tr.funding_outpoint)
        outpoint_lock = self._outpoint_locks[tr.funding_outpoint]

        with outpoint_lock:
            # Re-verify invariants before signing (zero wasted leaves on stale state!)
            self._validate_inv8_schema_and_sentinel(tr, handler, prior_state=lane.last_state)
            if not tr.asset_flow.is_conserved:
                raise InvariantViolationError(INV_2_CONSERVATION_OF_VALUE, "asset flow not conserved")
            self.policy.validate_asset_flow_budget(tr.asset_flow)
            if tr.replay_nonce in self._committed_nonces:
                raise ReplayRejectedError(
                    "REPLAY_NONCE_ALREADY_COMMITTED",
                    f"replay_nonce {tr.replay_nonce!r} already committed",
                    invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                )
            if tr.prev_state_root != lane.tip_root:
                raise BrokenStateBindingError(
                    "BROKEN_OUTPOINT_STATE_BINDING",
                    f"prev_state_root {tr.prev_state_root[:16]} != lane tip {lane.tip_root[:16]}",
                    invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                )

            fencing_epoch = self.authority.current_fencing_epoch(reg.contract_key)
            sign_receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=reg.contract_key,
                    domain=reg.domain,
                    payload=entry.canonical_payload,
                    fencing_epoch=fencing_epoch,
                    prefer_reserve_tier=prefer_reserve_tier,
                    allow_delayed_stateless_recovery=tr.delayed_recovery,
                    purpose=tr.action,
                )
            )

            # Enforce policy hot-path signature size ceiling (< 600 B)
            if not (tr.delayed_recovery and sign_receipt.delayed_recovery):
                if sign_receipt.signature_bytes > self.policy.max_hot_sig_bytes:
                    raise InvariantViolationError(
                        INV_6_NO_SILENT_STATELESS_CLIFF,
                        f"hot-path signature {sign_receipt.signature_bytes} B > "
                        f"policy max_hot_sig_bytes {self.policy.max_hot_sig_bytes} B",
                        details={
                            "signature_bytes": sign_receipt.signature_bytes,
                            "max_hot_sig_bytes": self.policy.max_hot_sig_bytes,
                        },
                    )

            batch_prev_root = self.checker.current_head_root_hex
            batch_next_root = compute_next_state_root(
                batch_prev_root,
                reg.domain,
                tr.epoch,
                entry.canonical_payload,
                tr.asset_flow.inputs_sat,
                tr.asset_flow.outputs_sat,
                tr.asset_flow.total_fees,
            )
            unified_tr = UnifiedStateTransition(
                epoch=tr.epoch,
                domain=reg.domain,
                prev_state_root_hex=batch_prev_root,
                next_state_root_hex=batch_next_root,
                inputs_sat=tr.asset_flow.inputs_sat,
                outputs_sat=tr.asset_flow.outputs_sat,
                fee_sat=tr.asset_flow.total_fees,
                payload=entry.canonical_payload,
                receipt=sign_receipt,
                delayed_recovery=tr.delayed_recovery,
                metadata={
                    "app_id": tr.app_id.value,
                    "action": tr.action,
                    "anchor_fee_sat": tr.asset_flow.anchor_fee_sat,
                    "funding_outpoint": tr.funding_outpoint,
                    "is_sentinel_pad": tr.is_sentinel_pad,
                    "replay_nonce": tr.replay_nonce,
                },
            )
            # Delegates INV-1..INV-7 + ShrincsStateBatchV1 audit + upstream shrincs_verify
            apply_res = self.checker.apply_transition(unified_tr)

            # Store full canonical committed envelope + state in DurableDaStore
            pre_da_envelope = TransitionEnvelope(
                transition=tr,
                next_state_root=entry.expected_lane_next_root,
                domain_tag=reg.domain,
                sign_receipt=sign_receipt,
                proof_receipt_digest=entry.proof_receipt_digest,
                da_blob_sha256=None,
                state_payload_sha256=entry.state_payload_sha256,
            )
            da_blob_bytes = canonical_json_bytes(
                {
                    "batch_next_root_hex": batch_next_root,
                    "batch_prev_root_hex": batch_prev_root,
                    "envelope_body": pre_da_envelope.to_dict(include_da_digest=False),
                    "kind": "committed_envelope_v9",
                    "state_canonical_b16": entry.state_canonical_bytes.hex(),
                }
            )
            da_blob_sha = self.da_store.put(da_blob_bytes)
            envelope = TransitionEnvelope(
                transition=tr,
                next_state_root=entry.expected_lane_next_root,
                domain_tag=reg.domain,
                sign_receipt=sign_receipt,
                proof_receipt_digest=entry.proof_receipt_digest,
                da_blob_sha256=da_blob_sha,
                state_payload_sha256=entry.state_payload_sha256,
            )

            # Commit lane, nonce, queue, and durable WAL state
            lane.seq += 1
            lane.tip_root = entry.expected_lane_next_root
            if not tr.is_sentinel_pad:
                lane.last_state = dict(tr.next_state)
            lane.pending_id = None

            self._pending_nonces.discard(tr.replay_nonce)
            self._committed_nonces.add(tr.replay_nonce)
            self._committed_envelopes.append(envelope)

            self.app_wal.append(
                "commit_envelope",
                {
                    "batch_next_root_hex": batch_next_root,
                    "batch_prev_root_hex": batch_prev_root,
                    "contract_key": reg.contract_key,
                    "contract_wal_digest": sign_receipt.wal_digest,
                    "contract_wal_sequence": sign_receipt.wal_sequence,
                    "da_blob_sha256": da_blob_sha,
                    "envelope": envelope.to_dict(),
                    "lane_seq": lane.seq,
                    "pending_id": entry.pending_id,
                    "recovered_mode": recovered_mode,
                },
                committed_count=len(self._committed_envelopes),
                highest_epoch=self.checker.current_epoch,
            )

            return TransitionResult(
                accepted=True,
                status="RECOVERED_COMMITTED" if recovered_mode else "COMMITTED",
                http_status=200,
                app_id=tr.app_id,
                contract_id=tr.contract_id,
                funding_outpoint=tr.funding_outpoint,
                epoch=tr.epoch,
                lane_seq=lane.seq,
                replay_nonce=tr.replay_nonce,
                pending_id=entry.pending_id,
                envelope=envelope,
                invariants_passed=SDK_INVARIANT_IDS,
                da_blob_sha256=da_blob_sha,
                batch_head_root_hex=apply_res["head_root_hex"],
                reused_cache=sign_receipt.reused_cache,
            )

    def commit_pending(
        self,
        *,
        limit: int | None = None,
        prefer_reserve_tier: bool = False,
    ) -> list[TransitionResult]:
        """Drain and commit up to `limit` (or all) pending transitions in FIFO order."""
        with self._lock:
            self._require_not_crashed()
            results: list[TransitionResult] = []
            count = 0
            while self._pending_queue and (limit is None or count < limit):
                entry = self._pending_queue[0]
                res = self._commit_one_pending_locked(
                    entry,
                    prefer_reserve_tier=prefer_reserve_tier,
                    recovered_mode=False,
                )
                self._pending_queue.popleft()
                results.append(res)
                count += 1
            return results

    def execute_transition(
        self,
        transition: AppTransition,
        *,
        proof_receipt_digest: str | None = None,
        prefer_reserve_tier: bool = False,
    ) -> TransitionResult:
        """Admit and commit `transition` atomically through all 9 invariants."""
        with self._lock:
            admitted = self.admit_pending(transition, proof_receipt_digest=proof_receipt_digest)
            drained = self.commit_pending(prefer_reserve_tier=prefer_reserve_tier)
            for res in drained:
                if res.pending_id == admitted.pending_id:
                    return res
            raise SdkError("COMMIT_MISSING_TARGET", "admitted transition was not committed")

    def verify_and_apply_external_envelope(
        self,
        envelope: TransitionEnvelope,
        *,
        batch_prev_root_override: str | None = None,
        batch_next_root_override: str | None = None,
    ) -> TransitionResult:
        """Strictly validate an externally constructed `TransitionEnvelope` against all 9 invariants.

        Leaves VM and checker state completely untouched on any invariant failure.
        """
        with self._lock:
            self._require_not_crashed()
            if not isinstance(envelope, TransitionEnvelope):
                raise SchemaViolationError(
                    "BAD_EXTERNAL_ENVELOPE",
                    "TransitionEnvelope expected",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            tr = envelope.transition
            handler = self.get_handler(tr.app_id)
            reg = self._get_contract(tr.app_id, tr.contract_id)
            self.policy.validate_network(reg.network)

            if tr.funding_outpoint != reg.funding_outpoint:
                raise BrokenStateBindingError(
                    "OUTPOINT_CONTRACT_MISMATCH",
                    f"transition outpoint {tr.funding_outpoint!r} != registered {reg.funding_outpoint!r}",
                    invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                )
            lane = self._ensure_lane(tr.funding_outpoint)

            # INV-8: typed schema & sentinel conformance
            state_canonical_bytes, state_sha256 = self._validate_inv8_schema_and_sentinel(
                tr,
                handler,
                prior_state=lane.last_state,
            )
            if envelope.state_payload_sha256 and envelope.state_payload_sha256 != state_sha256:
                raise SchemaViolationError(
                    "STATE_PAYLOAD_DIGEST_MISMATCH",
                    "envelope state_payload_sha256 does not match validated schema digest",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )

            resolved_proof_digest = self._resolve_proof_digest(
                tr,
                state_canonical_bytes,
                envelope.proof_receipt_digest,
            )

            # INV-9: replay nonce, budget, causal lane binding
            if tr.replay_nonce in self._committed_nonces or tr.replay_nonce in self._pending_nonces:
                raise ReplayRejectedError(
                    "REPLAY_NONCE_REJECTED",
                    f"replay_nonce {tr.replay_nonce!r} already used",
                    invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                )
            self.policy.validate_asset_flow_budget(tr.asset_flow)
            if tr.prev_state_root != lane.tip_root:
                raise BrokenStateBindingError(
                    "BROKEN_OUTPOINT_STATE_BINDING",
                    f"prev_state_root {tr.prev_state_root[:16]} != lane tip {lane.tip_root[:16]}",
                    invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
                )

            # INV-4: contract domain binding (checked before lane next_root so domain tampering maps to INV-4)
            if envelope.domain_tag != reg.domain or envelope.sign_receipt.domain != envelope.domain_tag:
                raise InvariantViolationError(
                    INV_4_CANONICAL_DOMAIN_SEPARATION,
                    f"envelope domain {envelope.domain_tag.to_str()!r} != contract domain {reg.domain.to_str()!r}",
                )

            canonical_payload = tr.canonical_payload_bytes(state_sha256)
            expected_lane_next = compute_next_state_root(
                tr.prev_state_root,
                envelope.domain_tag,
                tr.epoch,
                canonical_payload,
                tr.asset_flow.inputs_sat,
                tr.asset_flow.outputs_sat,
                tr.asset_flow.total_fees,
            )
            if envelope.next_state_root != expected_lane_next:
                raise InvariantViolationError(
                    INV_5_PARENT_STATE_CONTINUITY,
                    "envelope next_state_root does not match deterministic lane root",
                )

            # Policy hot-path sig cap (< 600 B)
            if not (tr.delayed_recovery and envelope.sign_receipt.delayed_recovery):
                if envelope.sign_receipt.signature_bytes > self.policy.max_hot_sig_bytes:
                    raise InvariantViolationError(
                        INV_6_NO_SILENT_STATELESS_CLIFF,
                        f"signature {envelope.sign_receipt.signature_bytes} B > "
                        f"policy max_hot_sig_bytes {self.policy.max_hot_sig_bytes} B",
                    )

            batch_prev = (
                batch_prev_root_override
                if batch_prev_root_override is not None
                else self.checker.current_head_root_hex
            )
            batch_next = (
                batch_next_root_override
                if batch_next_root_override is not None
                else compute_next_state_root(
                    batch_prev,
                    envelope.domain_tag,
                    tr.epoch,
                    canonical_payload,
                    tr.asset_flow.inputs_sat,
                    tr.asset_flow.outputs_sat,
                    tr.asset_flow.total_fees,
                )
            )
            unified_tr = UnifiedStateTransition(
                epoch=tr.epoch,
                domain=envelope.domain_tag,
                prev_state_root_hex=batch_prev,
                next_state_root_hex=batch_next,
                inputs_sat=tr.asset_flow.inputs_sat,
                outputs_sat=tr.asset_flow.outputs_sat,
                fee_sat=tr.asset_flow.total_fees,
                payload=canonical_payload,
                receipt=envelope.sign_receipt,
                delayed_recovery=tr.delayed_recovery,
            )
            apply_res = self.checker.apply_transition(unified_tr)

            da_blob_bytes = canonical_json_bytes(
                {
                    "batch_next_root_hex": batch_next,
                    "batch_prev_root_hex": batch_prev,
                    "envelope_body": envelope.to_dict(include_da_digest=False),
                    "kind": "committed_envelope_v9",
                    "state_canonical_b16": state_canonical_bytes.hex(),
                }
            )
            da_sha = self.da_store.put(da_blob_bytes)
            stored_env = TransitionEnvelope(
                transition=tr,
                next_state_root=envelope.next_state_root,
                domain_tag=envelope.domain_tag,
                sign_receipt=envelope.sign_receipt,
                proof_receipt_digest=resolved_proof_digest,
                da_blob_sha256=da_sha,
                state_payload_sha256=state_sha256,
            )

            lane.seq += 1
            lane.tip_root = expected_lane_next
            if not tr.is_sentinel_pad:
                lane.last_state = dict(tr.next_state)
            self._committed_nonces.add(tr.replay_nonce)
            self._committed_envelopes.append(stored_env)

            ext_id = f"ext-{stored_env.envelope_sha256[:20]}"
            self.app_wal.append(
                "commit_envelope",
                {
                    "batch_next_root_hex": batch_next,
                    "batch_prev_root_hex": batch_prev,
                    "contract_key": reg.contract_key,
                    "contract_wal_digest": envelope.sign_receipt.wal_digest,
                    "contract_wal_sequence": envelope.sign_receipt.wal_sequence,
                    "da_blob_sha256": da_sha,
                    "envelope": stored_env.to_dict(),
                    "lane_seq": lane.seq,
                    "pending_id": ext_id,
                    "recovered_mode": False,
                },
                committed_count=len(self._committed_envelopes),
                highest_epoch=self.checker.current_epoch,
            )
            return TransitionResult(
                accepted=True,
                status="COMMITTED",
                http_status=200,
                app_id=tr.app_id,
                contract_id=tr.contract_id,
                funding_outpoint=tr.funding_outpoint,
                epoch=tr.epoch,
                lane_seq=lane.seq,
                replay_nonce=tr.replay_nonce,
                pending_id=ext_id,
                envelope=stored_env,
                invariants_passed=SDK_INVARIANT_IDS,
                da_blob_sha256=da_sha,
                batch_head_root_hex=apply_res["head_root_hex"],
            )

    # ------------------------------------------------------------------
    # Crash Simulation & Fresh Restart Recovery Lifecycle
    # ------------------------------------------------------------------

    def simulate_abrupt_crash(
        self,
        *,
        strand_contract_keys: Sequence[str] = (),
        reason: str = "abrupt_crash",
    ) -> dict[str, Any]:
        """Halt the VM abruptly after WAL fsync and optional `UnifiedAuthority` leaf reserve."""
        with self._lock:
            self._require_not_crashed()
            stranded_records: list[dict[str, Any]] = []
            for ckey in strand_contract_keys:
                crash_info = self.authority.simulate_crash_after_reserve(ckey)
                stranded_records.append(
                    {
                        "contract_key": ckey,
                        "fencing_epoch": crash_info["fencing_epoch"],
                        "stranded_leaf_height": crash_info["stranded_leaf_height"],
                        "stranded_leaf_index": crash_info["stranded_leaf_index"],
                        "stranded_slot": crash_info["stranded_slot"],
                        "stranded_tier": crash_info["stranded_tier"],
                        "wal_digest": crash_info["wal_digest"],
                        "wal_sequence": crash_info["wal_sequence"],
                    }
                )
            wal_seq, wal_dig = self.app_wal.append(
                "crash_marker",
                {
                    "pending_queue_depth": len(self._pending_queue),
                    "reason": str(reason),
                    "stranded_contracts": stranded_records,
                },
                committed_count=len(self._committed_envelopes),
                highest_epoch=self.checker.current_epoch,
            )
            self._crashed = True
            return {
                "app_wal_digest": wal_dig,
                "app_wal_sequence": wal_seq,
                "pending_queue_depth": len(self._pending_queue),
                "reason": str(reason),
                "status": "CRASHED_ABRUPTLY",
                "stranded_contracts": stranded_records,
            }

    @classmethod
    def restart_and_recover(
        cls,
        state_dir: Path | str,
        *,
        handlers: Mapping[AppId, TransitionHandler] | Sequence[TransitionHandler],
        policy: AppAuthorizationPolicy | None = None,
        authority_id: str = "shrincvm09-app-vm",
        chain_id: str = "shrincvm09-app-chain",
        reference_path: Path | None = None,
        reference_module: Any = None,
        proof_verifier: Callable[[AppTransition, bytes], str] | None = None,
        checkpoint_seq: int | None = None,
        contract_seeds: Mapping[str, bytes] | None = None,
        drain_pending: bool = True,
    ) -> tuple["ShrincsAppVm", RecoveryReport]:
        """Reload a fresh `ShrincsAppVm` from disk, verify DA & WALs, recover leases, and drain pending."""
        vm = cls(
            state_dir=state_dir,
            policy=policy,
            handlers=handlers,
            authority_id=authority_id,
            chain_id=chain_id,
            reference_path=reference_path,
            reference_module=reference_module,
            proof_verifier=proof_verifier,
            verify_da_on_startup=True,
            checkpoint_seq=checkpoint_seq,
        )

        # Verify DA store integrity explicitly and capture verified count
        da_audit = vm.da_store.verify_all()

        # Scan SHRINCVM-08 ledger to collect highest durable WAL seq and fencing epoch per contract
        ledger_audit_pre = vm.authority.verify_ledger_integrity()
        if not ledger_audit_pre["ok"]:
            raise RollbackDetectedError(
                "KEY_STATE_LEDGER_AUDIT_FAILED",
                "PersistentKeyStateLedger failed integrity audit on restart",
            )
        ledger_max_wal_seq: dict[str, int] = {}
        ledger_max_fence: dict[str, int] = {}
        for lrec in vm.authority.ledger.records:
            ck = lrec.get("contract_key")
            if type(ck) is str:
                if "wal_sequence" in lrec and type(lrec["wal_sequence"]) is int:
                    ledger_max_wal_seq[ck] = max(ledger_max_wal_seq.get(ck, 0), lrec["wal_sequence"])
                if "fencing_epoch" in lrec and type(lrec["fencing_epoch"]) is int:
                    ledger_max_fence[ck] = max(ledger_max_fence.get(ck, 0), lrec["fencing_epoch"])

        # Replay app_wal.jsonl deterministically
        records = list(vm.app_wal.records)
        contract_specs: dict[str, dict[str, Any]] = {}
        app_wal_max_contract_seq: dict[str, int] = {}
        pending_by_id: dict[str, dict[str, Any]] = {}
        pending_order: list[str] = []
        committed_pending_ids: set[str] = set()
        committed_records: list[dict[str, Any]] = []
        expected_da_digests: list[str] = []

        for rec in records:
            action = rec["action"]
            payload = rec["payload"]
            if action == "register_contract":
                contract_specs[payload["contract_key"]] = payload
            elif action == "admit_pending":
                pid = payload["pending_id"]
                pending_by_id[pid] = payload
                pending_order.append(pid)
                if payload.get("pending_da_sha256"):
                    expected_da_digests.append(payload["pending_da_sha256"])
            elif action == "commit_envelope":
                pid = payload["pending_id"]
                committed_pending_ids.add(pid)
                committed_records.append(payload)
                ck = payload["contract_key"]
                cseq = int(payload.get("contract_wal_sequence", 0))
                app_wal_max_contract_seq[ck] = max(app_wal_max_contract_seq.get(ck, 0), cseq)
                if payload.get("da_blob_sha256"):
                    expected_da_digests.append(payload["da_blob_sha256"])
            elif action == "crash_marker":
                for sc in payload.get("stranded_contracts", []):
                    ck = sc["contract_key"]
                    cseq = int(sc.get("wal_sequence", 0))
                    app_wal_max_contract_seq[ck] = max(app_wal_max_contract_seq.get(ck, 0), cseq)

        # Verify every DA digest referenced by app_wal.jsonl exists and matches byte-for-byte
        da_audit = vm.da_store.verify_all(expected_digests=expected_da_digests)

        # Re-register every contract on the fresh UnifiedAuthority and recover stranded leases
        contracts_recovered: list[str] = []
        stranded_slots_by_contract: dict[str, list[int]] = {}
        escalated_contracts: list[str] = []
        fencing_epochs: dict[str, int] = {}
        stateless_cliff_avoided = True

        for ck, spec in sorted(contract_specs.items()):
            app_id = AppId(spec["app_id"])
            network = spec["network"]
            vm.policy.validate_network(network)
            if vm.policy.component_policy == "stateful_only" and spec["component_policy"] != "stateful_only":
                raise HostilePolicyError(
                    "RECOVERED_COMPONENT_POLICY_VIOLATION",
                    f"recovered contract {ck} component_policy {spec['component_policy']!r} violates stateful_only policy",
                )
            profile = PROFILE_REGISTRY.get(spec["profile_name"])
            if profile is None:
                raise HostilePolicyError("UNKNOWN_RECOVERED_PROFILE", f"unknown profile {spec['profile_name']!r}")
            domain = app_id.build_domain_tag(
                role=spec["role"],
                network=network,
                contract_id=spec["contract_id"],
            )
            seed48 = contract_seeds.get(ck) if contract_seeds is not None else None
            handle = vm.authority.register_contract(
                domain=domain,
                funding_txid=spec["funding_txid"],
                funding_vout=int(spec["funding_vout"]),
                profile=profile,
                seed48=seed48,
                component_policy=spec["component_policy"],
                quorum_sites=int(spec["quorum_sites"]),
            )
            if handle.key_id != spec["key_id"] or handle.sf_root_hex != spec["sf_root_hex"]:
                raise RollbackDetectedError(
                    "RECOVERED_KEY_IDENTITY_MISMATCH",
                    f"re-registered contract {ck} key_id/sf_root diverged from app_wal",
                )

            # Verify contract's DurableStateWAL was not rolled back behind ledger or app_wal!
            disk_wal = vm.authority.get_wal(ck)
            min_expected_cseq = max(ledger_max_wal_seq.get(ck, 0), app_wal_max_contract_seq.get(ck, 0))
            if disk_wal.checkpoint.sequence < min_expected_cseq:
                raise RollbackDetectedError(
                    "CONTRACT_WAL_ROLLED_BACK_BEHIND_LEDGER",
                    f"contract {ck} WAL sequence {disk_wal.checkpoint.sequence} < recorded {min_expected_cseq}",
                    details={
                        "contract_key": ck,
                        "disk_wal_sequence": disk_wal.checkpoint.sequence,
                        "expected_min_sequence": min_expected_cseq,
                    },
                )

            # Advance fencing epoch strictly above pre-crash max before calling recover()
            prev_fence = ledger_max_fence.get(ck, 1)
            while vm.authority.current_fencing_epoch(ck) < prev_fence:
                vm.authority.advance_fencing_epoch(ck, reason="restart_sync")

            rec_info = vm.authority.recover(ck, checkpoint_seq=min_expected_cseq)
            contracts_recovered.append(ck)
            stranded_slots_by_contract[ck] = list(rec_info["stranded_slots"])
            if rec_info["escalated_to_reserve"]:
                escalated_contracts.append(ck)
            if not rec_info["stateless_avoided"]:
                stateless_cliff_avoided = False
            fencing_epochs[ck] = int(rec_info["fencing_epoch"])

            reg = _RegisteredContract(
                app_id=app_id,
                contract_id=spec["contract_id"],
                role=spec["role"],
                network=network,
                funding_outpoint=spec["funding_outpoint"],
                funding_txid=spec["funding_txid"],
                funding_vout=int(spec["funding_vout"]),
                contract_key=ck,
                domain=domain,
                handle=vm.authority.get_handle(ck),
                profile_name=profile.name,
                component_policy=spec["component_policy"],
                quorum_sites=int(spec["quorum_sites"]),
            )
            vm._contracts_by_key[ck] = reg
            vm._contracts_by_app_cid[(app_id, spec["contract_id"])] = ck
            vm._ensure_lane(spec["funding_outpoint"])

        # Replay all committed envelopes into UnifiedAuthority & StateTransitionInvariantChecker
        for crec in committed_records:
            env = TransitionEnvelope.from_dict(crec["envelope"])
            tr = env.transition
            handler = vm.get_handler(tr.app_id)
            lane = vm._ensure_lane(tr.funding_outpoint)
            state_canonical_bytes, state_sha256 = vm._validate_inv8_schema_and_sentinel(
                tr,
                handler,
                prior_state=lane.last_state,
            )
            if env.state_payload_sha256 and env.state_payload_sha256 != state_sha256:
                raise RollbackDetectedError("REPLAYED_STATE_DIGEST_MISMATCH", "state digest mismatch on replay")
            if tr.prev_state_root != lane.tip_root:
                raise RollbackDetectedError(
                    "REPLAYED_LANE_CONTINUITY_BROKEN",
                    f"replayed outpoint {tr.funding_outpoint} prev_state_root mismatch",
                )
            if tr.replay_nonce in vm._committed_nonces:
                raise RollbackDetectedError(
                    "REPLAYED_DUPLICATE_NONCE_IN_WAL",
                    f"duplicate committed nonce {tr.replay_nonce!r} found in app_wal",
                )

            canonical_payload = tr.canonical_payload_bytes(state_sha256)
            vm.authority.audit_receipt(env.sign_receipt, require_upstream=vm.policy.require_upstream_verify)

            expected_batch_prev = vm.checker.current_head_root_hex
            if expected_batch_prev != crec["batch_prev_root_hex"]:
                raise RollbackDetectedError(
                    "REPLAYED_BATCH_PREV_MISMATCH",
                    "batch_prev_root_hex diverged during app_wal replay",
                )
            expected_batch_next = compute_next_state_root(
                expected_batch_prev,
                env.domain_tag,
                tr.epoch,
                canonical_payload,
                tr.asset_flow.inputs_sat,
                tr.asset_flow.outputs_sat,
                tr.asset_flow.total_fees,
            )
            if expected_batch_next != crec["batch_next_root_hex"]:
                raise RollbackDetectedError(
                    "REPLAYED_BATCH_NEXT_MISMATCH",
                    "batch_next_root_hex diverged during app_wal replay",
                )

            unified_tr = UnifiedStateTransition(
                epoch=tr.epoch,
                domain=env.domain_tag,
                prev_state_root_hex=expected_batch_prev,
                next_state_root_hex=expected_batch_next,
                inputs_sat=tr.asset_flow.inputs_sat,
                outputs_sat=tr.asset_flow.outputs_sat,
                fee_sat=tr.asset_flow.total_fees,
                payload=canonical_payload,
                receipt=env.sign_receipt,
                delayed_recovery=tr.delayed_recovery,
            )
            vm.checker.apply_transition(unified_tr)

            lane.seq += 1
            lane.tip_root = env.next_state_root
            if not tr.is_sentinel_pad:
                lane.last_state = dict(tr.next_state)
            vm._committed_nonces.add(tr.replay_nonce)
            vm._committed_envelopes.append(env)

        committed_nonces_restored = len(vm._committed_nonces)

        # Reconstruct uncommitted pending WAL queue in exact FIFO admission order
        for pid in pending_order:
            if pid in committed_pending_ids:
                continue
            prec = pending_by_id[pid]
            tr = AppTransition.from_dict(prec["transition"])
            if tr.replay_nonce in vm._committed_nonces:
                continue
            handler = vm.get_handler(tr.app_id)
            lane = vm._ensure_lane(tr.funding_outpoint)
            state_canonical_bytes, state_sha256 = vm._validate_inv8_schema_and_sentinel(
                tr,
                handler,
                prior_state=lane.last_state,
            )
            canonical_payload = tr.canonical_payload_bytes(state_sha256)
            p_entry = _PendingEntry(
                pending_id=pid,
                contract_key=prec["contract_key"],
                transition=tr,
                state_canonical_bytes=state_canonical_bytes,
                state_payload_sha256=state_sha256,
                canonical_payload=canonical_payload,
                expected_lane_next_root=prec["expected_lane_next_root"],
                proof_receipt_digest=prec.get("proof_receipt_digest"),
                pending_da_sha256=prec["pending_da_sha256"],
            )
            vm._pending_queue.append(p_entry)
            vm._pending_nonces.add(tr.replay_nonce)
            lane.pending_id = pid

        # Automatically drain pending WAL items without loss or duplication
        drained_results: list[TransitionResult] = []
        if drain_pending:
            with vm._lock:
                while vm._pending_queue:
                    p_entry = vm._pending_queue[0]
                    res = vm._commit_one_pending_locked(p_entry, recovered_mode=True)
                    vm._pending_queue.popleft()
                    if (
                        res.envelope is not None
                        and res.envelope.sign_receipt.component != "stateful"
                        and not p_entry.transition.delayed_recovery
                    ):
                        stateless_cliff_avoided = False
                    drained_results.append(res)

        ledger_post = vm.authority.verify_ledger_integrity()
        lanes_summary = {
            op: {"seq": ln.seq, "tip_root": ln.tip_root}
            for op, ln in sorted(vm._lanes.items())
        }

        vm.app_wal.append(
            "recovery_complete",
            {
                "committed_nonces_restored": committed_nonces_restored,
                "contracts_recovered": contracts_recovered,
                "fencing_epochs": fencing_epochs,
                "pending_drained_count": len(drained_results),
            },
            committed_count=len(vm._committed_envelopes),
            highest_epoch=vm.checker.current_epoch,
        )

        report = RecoveryReport(
            status="RECOVERED",
            replayed_wal_records=len(records),
            da_blobs_verified=int(da_audit["blobs_verified"]),
            contracts_recovered=tuple(contracts_recovered),
            stranded_slots_by_contract=stranded_slots_by_contract,
            escalated_contracts=tuple(escalated_contracts),
            pending_drained_count=len(drained_results),
            drained_results=tuple(drained_results),
            committed_nonces_restored=committed_nonces_restored,
            outpoint_lanes_restored=lanes_summary,
            fencing_epochs=fencing_epochs,
            ledger_integrity_ok=bool(ledger_post["ok"]),
            stateless_cliff_avoided=stateless_cliff_avoided,
            boundary_flags=vm.boundary_flags,
        )
        return vm, report

    # ------------------------------------------------------------------
    # Batch Export, Equivocation Slashing Bridge & Telemetry
    # ------------------------------------------------------------------

    def export_batch_receipt(self) -> BatchCommitResult:
        """Export one auditable `BatchCommitResult` backed by `ShrincsStateBatchV1` & verified DA."""
        with self._lock:
            self._require_not_crashed()
            batch_receipt = self.checker.export_batch_receipt()
            da_digests = [
                env.da_blob_sha256
                for env in self._committed_envelopes
                if env.da_blob_sha256 is not None
            ]
            da_audit = self.da_store.verify_all(expected_digests=da_digests)
            sentinel_count = sum(1 for env in self._committed_envelopes if env.transition.is_sentinel_pad)
            all_under_600 = all(
                env.sign_receipt.signature_bytes < 600
                for env in self._committed_envelopes
                if not env.transition.delayed_recovery
            )
            all_upstream = all(env.sign_receipt.upstream_verified for env in self._committed_envelopes)
            return BatchCommitResult(
                chain_id=self.chain_id,
                batch_receipt=batch_receipt,
                envelopes=tuple(self._committed_envelopes),
                committed_count=len(self._committed_envelopes),
                sentinel_pad_count=sentinel_count,
                initial_root_hex=batch_receipt.initial_root_hex,
                final_root_hex=batch_receipt.final_root_hex,
                batch_merkle_root_hex=batch_receipt.batch_merkle_root_hex,
                invariants_enforced=SDK_INVARIANT_IDS,
                all_sigs_under_600_bytes=all_under_600,
                all_upstream_verified=all_upstream,
                da_blobs_verified=int(da_audit["blobs_verified"]),
                boundary_flags=self.boundary_flags,
            )

    def detect_and_build_slash(
        self,
        item_a: TransitionEnvelope | UnifiedSignReceipt,
        item_b: TransitionEnvelope | UnifiedSignReceipt,
        *,
        wots_seed32: bytes | None = None,
        evaluate_tapscript: bool = True,
        raise_on_no_equivocation: bool = False,
    ) -> dict[str, Any]:
        """Detect SHRINCS leaf-reuse equivocation and compile a `DISPROVE_SHRINCS_EQUIVOCATION` Tapscript."""
        receipt_a = item_a.sign_receipt if isinstance(item_a, TransitionEnvelope) else item_a
        receipt_b = item_b.sign_receipt if isinstance(item_b, TransitionEnvelope) else item_b
        verdict = self.authority.check_equivocation(receipt_a, receipt_b, raise_on_equivocation=False)
        if not verdict.get("equivocation_detected"):
            if raise_on_no_equivocation:
                raise SdkError(
                    "NO_EQUIVOCATION_DETECTED",
                    str(verdict.get("reason", "no equivocation detected")),
                    http_status=400,
                    details=verdict,
                )
            return verdict

        sw = verdict["slash_witness"]
        seed32 = (
            wots_seed32
            if wots_seed32 is not None
            else hashlib.sha256(
                b"SHRINCVM09/SYNTH-SLASH-WOTS\x00"
                + receipt_a.sf_root_hex.encode("ascii")
                + b"\x00"
                + sw["node_a_hex"].encode("ascii")
            ).digest()
        )
        wots_kp = WotsKeypair(seed32, "node_a", 16)
        wots_sig = wots_kp.sign(bytes.fromhex(sw["node_a_hex"]))
        leaf = UnifiedAuthority.compile_equivocation_slash_leaf(
            sw,
            receipt_a.public_key,
            wots_kp.public_key,
        )
        witness_stack = list(sw["preimage_witness_items"]) + wots_witness_items(wots_sig)

        ok_pos: bool | None = None
        stats_pos: dict[str, Any] | None = None
        ok_neg: bool | None = None
        if evaluate_tapscript:
            from sdk.types import suspend_tracemalloc_for_heavy_crypto

            with suspend_tracemalloc_for_heavy_crypto():
                ok_pos, stats_pos = eval_tapscript(leaf.script, witness_stack)
                pre_nibs = bytes_to_nibbles(bytes.fromhex(sw["preimage_16B_hex"]))
                forged = list(sw["preimage_witness_items"])
                forged[-1] = encode_script_num(pre_nibs[0] ^ 1)
                ok_neg, _ = eval_tapscript(leaf.script, forged + wots_witness_items(wots_sig))

        return {
            "chain_index": int(sw["chain_index"]),
            "cross_domain": bool(verdict["cross_domain"]),
            "digit_a": int(sw["digit_a"]),
            "digit_b": int(sw["digit_b"]),
            "domain_a": verdict["domain_a"],
            "domain_b": verdict["domain_b"],
            "equivocation_detected": True,
            "eval_tapscript_forged_preimage_ok": ok_neg,
            "eval_tapscript_positive_ok": ok_pos,
            "eval_tapscript_positive_stats": stats_pos,
            "leaf_height": int(sw["leaf_height"]),
            "leaf_index": int(sw["leaf_index"]),
            "ledger_digest": verdict["ledger_digest"],
            "ledger_sequence": int(verdict["ledger_sequence"]),
            "node_a_hex": sw["node_a_hex"],
            "preimage_16B_hex": sw["preimage_16B_hex"],
            "sf_root_hex": receipt_a.sf_root_hex,
            "slash_witness": sw,
            "step_prev": int(sw["step_prev"]),
            "tapscript_bytes": len(leaf.script),
            "tapscript_leaf": leaf,
            "tapscript_leaf_name": leaf.name,
            "tapscript_peak_stack": int(stats_pos["peak_stack"]) if stats_pos else None,
            "witness_stack": witness_stack,
            "wots_public_key": wots_kp.public_key,
        }

    def disk_usage_bytes(self) -> dict[str, int]:
        """Return exact on-disk storage breakdown across WALs, ledger, and DA store."""
        with self._lock:
            app_wal_b = self.app_wal.disk_bytes()
            contract_wal_b = 0
            contracts_dir = self.state_dir / "authority" / "contracts"
            if contracts_dir.is_dir():
                for p in contracts_dir.rglob("*.wal.jsonl"):
                    if p.is_file():
                        contract_wal_b += p.stat().st_size
            wal_total = app_wal_b + contract_wal_b
            ledger_p = self.authority.ledger.ledger_path
            ledger_b = ledger_p.stat().st_size if ledger_p.is_file() else 0
            da_b = self.da_store.disk_bytes()
            return {
                "da_disk_bytes": da_b,
                "ledger_disk_bytes": ledger_b,
                "total_disk_bytes": wal_total + ledger_b + da_b,
                "wal_disk_bytes": wal_total,
            }

    def snapshot_resources(
        self,
        *,
        label: str = "snapshot",
        signature_bytes: int = 0,
        latency_ms: float = 0.0,
        peak_memory_kib: float = 0.0,
        current_memory_kib: float = 0.0,
    ) -> VmResourceSnapshot:
        """Capture an instantaneous disk & resource telemetry snapshot."""
        disk = self.disk_usage_bytes()
        return VmResourceSnapshot(
            label=str(label),
            peak_memory_kib=round(float(peak_memory_kib), 3),
            current_memory_kib=round(float(current_memory_kib), 3),
            wal_disk_bytes=disk["wal_disk_bytes"],
            ledger_disk_bytes=disk["ledger_disk_bytes"],
            da_disk_bytes=disk["da_disk_bytes"],
            total_disk_bytes=disk["total_disk_bytes"],
            signature_bytes=int(signature_bytes),
            latency_ms=round(float(latency_ms), 4),
        )

    def measure_operation(
        self,
        label: str,
        fn: Callable[[], T],
    ) -> tuple[T, VmResourceSnapshot]:
        """Run `fn()` under comparable `tracemalloc`, disk, sig-byte, and latency telemetry."""
        already_tracing = tracemalloc.is_tracing()
        if not already_tracing:
            tracemalloc.start()
        else:
            tracemalloc.reset_peak()
        t0 = time.perf_counter()
        try:
            result = fn()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            cur_b, peak_b = tracemalloc.get_traced_memory()
        finally:
            if not already_tracing:
                tracemalloc.stop()

        sig_bytes = 0
        if isinstance(result, TransitionResult) and result.envelope is not None:
            sig_bytes = result.envelope.sign_receipt.signature_bytes
        elif isinstance(result, TransitionEnvelope):
            sig_bytes = result.sign_receipt.signature_bytes
        elif isinstance(result, UnifiedSignReceipt):
            sig_bytes = result.signature_bytes
        elif isinstance(result, BatchCommitResult):
            sig_bytes = sum(e.sign_receipt.signature_bytes for e in result.envelopes)
        elif isinstance(result, list) and all(isinstance(x, TransitionResult) for x in result):
            sig_bytes = sum(
                x.envelope.sign_receipt.signature_bytes for x in result if x.envelope is not None
            )

        snap = self.snapshot_resources(
            label=label,
            signature_bytes=sig_bytes,
            latency_ms=elapsed_ms,
            peak_memory_kib=peak_b / 1024.0,
            current_memory_kib=cur_b / 1024.0,
        )
        return result, snap


class VmSession:
    """Ergonomic per-contract session binding an application contract to `ShrincsAppVm`."""

    def __init__(
        self,
        *,
        vm: ShrincsAppVm,
        app_id: AppId,
        contract_id: str,
        funding_outpoint: str,
        contract_key: str,
        handle: UnifiedKeyHandle,
    ) -> None:
        self.vm = vm
        self.app_id = app_id
        self.contract_id = contract_id
        self.funding_outpoint = funding_outpoint
        self.contract_key = contract_key
        self.handle = handle
        self._closed = False

    def __enter__(self) -> "VmSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        self._closed = True

    def _require_open(self) -> None:
        if self._closed:
            raise SdkError("SESSION_CLOSED", f"VmSession for {self.contract_key} is closed", http_status=409)

    @property
    def fencing_epoch(self) -> int:
        return self.vm.authority.current_fencing_epoch(self.contract_key)

    def lane_tip(self) -> tuple[int, str]:
        return self.vm.lane_tip(self.funding_outpoint)

    def next_epoch(self) -> int:
        return self.vm.next_epoch

    def prepare(
        self,
        action: str,
        state_input: Mapping[str, Any],
        asset_flow: AssetFlow,
        replay_nonce: str,
        *,
        metadata: Mapping[str, Any] | None = None,
        require_proof: bool = False,
        delayed_recovery: bool = False,
        is_sentinel_pad: bool = False,
        epoch: int | None = None,
        prev_state_root: str | None = None,
    ) -> AppTransition:
        """Prepare a typed `AppTransition` anchored to this session's current lane tip."""
        self._require_open()
        handler = self.vm.get_handler(self.app_id)
        _, tip = self.lane_tip()
        return handler.prepare_transition(
            contract_id=self.contract_id,
            funding_outpoint=self.funding_outpoint,
            epoch=self.next_epoch() if epoch is None else epoch,
            action=action,
            prev_state_root=tip if prev_state_root is None else prev_state_root,
            state_input=state_input,
            asset_flow=asset_flow,
            replay_nonce=replay_nonce,
            metadata=metadata,
            require_proof=require_proof,
            delayed_recovery=delayed_recovery,
            is_sentinel_pad=is_sentinel_pad,
        )

    def admit(
        self,
        transition: AppTransition,
        *,
        proof_receipt_digest: str | None = None,
    ) -> TransitionResult:
        self._require_open()
        return self.vm.admit_pending(transition, proof_receipt_digest=proof_receipt_digest)

    def commit_pending(
        self,
        *,
        limit: int | None = None,
        prefer_reserve_tier: bool = False,
    ) -> list[TransitionResult]:
        self._require_open()
        return self.vm.commit_pending(limit=limit, prefer_reserve_tier=prefer_reserve_tier)

    def submit(
        self,
        action: str,
        state_input: Mapping[str, Any],
        asset_flow: AssetFlow,
        replay_nonce: str,
        *,
        metadata: Mapping[str, Any] | None = None,
        require_proof: bool = False,
        delayed_recovery: bool = False,
        is_sentinel_pad: bool = False,
        proof_receipt_digest: str | None = None,
        prefer_reserve_tier: bool = False,
    ) -> TransitionResult:
        """Prepare, admit, and commit one transition in a single call."""
        self._require_open()
        tr = self.prepare(
            action=action,
            state_input=state_input,
            asset_flow=asset_flow,
            replay_nonce=replay_nonce,
            metadata=metadata,
            require_proof=require_proof,
            delayed_recovery=delayed_recovery,
            is_sentinel_pad=is_sentinel_pad,
        )
        return self.vm.execute_transition(
            tr,
            proof_receipt_digest=proof_receipt_digest,
            prefer_reserve_tier=prefer_reserve_tier,
        )

    def submit_sentinel_pad(
        self,
        replay_nonce: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> TransitionResult:
        """Prepare and commit a canonical zero-effect sentinel padding slot (`AB5`)."""
        self._require_open()
        handler = self.vm.get_handler(self.app_id)
        return self.submit(
            action=CANONICAL_SENTINEL_ACTION,
            state_input=handler.schema.expected_sentinel_state,
            asset_flow=AssetFlow(inputs_sat=(), outputs_sat=(), anchor_fee_sat=0, fee_sat=0),
            replay_nonce=replay_nonce,
            metadata=metadata,
            is_sentinel_pad=True,
        )

    def status(self) -> dict[str, Any]:
        seq, tip = self.lane_tip()
        return {
            "app_id": self.app_id.value,
            "closed": self._closed,
            "contract_id": self.contract_id,
            "contract_key": self.contract_key,
            "contract_status": self.vm.authority.contract_status(self.contract_key),
            "funding_outpoint": self.funding_outpoint,
            "lane_seq": seq,
            "lane_tip_root": tip,
        }


__all__ = [
    "APP_WAL_SCHEMA_VERSION",
    "AppWal",
    "DEFAULT_BOUNDARY_FLAGS",
    "DurableDaStore",
    "SchemaTransitionHandler",
    "ShrincsAppVm",
    "TransitionHandler",
    "VmSession",
    "compute_outpoint_genesis_root",
    "make_canonical_sentinel_state",
]
