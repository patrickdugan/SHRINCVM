"""Typed transition, schema, policy, boundary, and error API for SHRINCVM-09 Core VM SDK.

Provides the shared, zero-dependency type layer above SHRINCVM-08 (`unified.domain`,
`unified.errors`, `unified.lifecycle`) consumed by the Core VM runtime (`sdk.runtime`),
proof backends (`sdk.proofs`), and migrated applications (`sdk.apps`):

- `AppId`: canonical application namespace enum mapping injectively onto `ProtocolId`.
- `AssetFlow`: strict non-negative satoshi input/output/anchor-fee/fee conservation container.
- `TypedStateSchema`: declarative application-state validator producing canonical JSON
  bytes and SHA-256 digests, plus strict canonical zero-effect sentinel pad validation
  (matching `LIGHTNINGER-BETA-01` `AB5`).
- `AppTransition` & `TransitionEnvelope`: immutable typed transitions and signed,
  schema-validated, domain-tagged envelopes with deterministic canonical serialization.
- `AppAuthorizationPolicy` & `SdkBoundaryFlags`: fail-closed authorization policy and
  hard-enforced non-custodial / non-mainnet / non-testnet4 / non-consensus boundary flags.
- `TransitionResult`, `BatchCommitResult`, `RecoveryReport`, `VmResourceSnapshot`:
  structured execution, batching, crash-recovery, and comparable telemetry records.
- `SdkError` hierarchy extending `unified.errors.UnifiedStateError`.

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import math
import re
import tracemalloc
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterator, Mapping, Sequence

from unified.domain import ALLOWED_NETWORKS, DomainTag, ProtocolId
from unified.errors import UnifiedStateError
from unified.lifecycle import (
    INVARIANT_IDS,
    StateTransitionBatchReceipt,
    UnifiedSignReceipt,
)

# ---------------------------------------------------------------------------
# SDK Invariant Identifiers (INV-1..INV-7 from SHRINCVM-08 + INV-8..INV-9)
# ---------------------------------------------------------------------------

INV_8_TYPED_SCHEMA_CONFORMANCE = "INV-8_TYPED_SCHEMA_CONFORMANCE"
INV_9_REPLAY_NONCE_AND_BUDGET_GUARD = "INV-9_REPLAY_NONCE_AND_BUDGET_GUARD"

SDK_INVARIANT_IDS: tuple[str, ...] = (
    *INVARIANT_IDS,
    INV_8_TYPED_SCHEMA_CONFORMANCE,
    INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
)

# ---------------------------------------------------------------------------
# Canonical Sentinel Padding Constants (`LIGHTNINGER-BETA-01` AB5 conformance)
# ---------------------------------------------------------------------------

CANONICAL_SENTINEL_ACTION = "sentinel_pad"
CANONICAL_SENTINEL_PAD_TAG = "SHRINCVM09_CANONICAL_ZERO_EFFECT_SENTINEL_V1"
CANONICAL_SENTINEL_STATE: dict[str, Any] = {
    "active": False,
    "delta_sat": 0,
    "pad_tag": CANONICAL_SENTINEL_PAD_TAG,
    "sentinel": True,
}

# Policy bounds (fail-closed ceilings)
MAX_POLICY_VALUE_SAT = 2_100_000_000_000_000  # 21M BTC in satoshis
MAX_POLICY_QUEUE_DEPTH = 1024
MIN_HOT_SIG_BYTES = 548
MAX_HOT_SIG_BYTES = 599
MIN_QUORUM_SITES = 1
MAX_QUORUM_SITES = 15

_HEX_32_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_NONCE_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_SAFE_ACTION_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SAFE_CONTRACT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


# ---------------------------------------------------------------------------
# Deterministic Canonical Serialization & Validation Helpers
# ---------------------------------------------------------------------------


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` to strict, deterministic, ASCII canonical JSON bytes."""
    try:
        rendered = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SchemaViolationError(
            "NON_CANONICAL_JSON_VALUE",
            f"value cannot be deterministically JSON-encoded: {exc}",
            invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
        ) from exc
    return rendered.encode("ascii")


def canonical_sha256(obj: Any, *, domain_prefix: str = "") -> str:
    """Compute SHA-256 hex digest over optional ASCII domain prefix + canonical JSON bytes."""
    raw = canonical_json_bytes(obj)
    if domain_prefix:
        return hashlib.sha256(domain_prefix.encode("ascii") + b"\x00" + raw).hexdigest()
    return hashlib.sha256(raw).hexdigest()


def is_hex_32(value: Any) -> bool:
    """Return True iff `value` is a 32-byte lowercase hex string (64 chars)."""
    return type(value) is str and bool(_HEX_32_RE.match(value))


def parse_funding_outpoint(outpoint: str) -> tuple[str, int]:
    """Strictly parse `<64-lower-hex-txid>:<u32-vout>` into `(txid, vout)`."""
    if type(outpoint) is not str:
        raise BrokenStateBindingError(
            "INVALID_OUTPOINT_TYPE",
            f"funding_outpoint must be str, got {type(outpoint).__name__}",
            invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
        )
    parts = outpoint.split(":")
    if len(parts) != 2:
        raise BrokenStateBindingError(
            "INVALID_OUTPOINT_FORMAT",
            f"funding_outpoint must have format '<txid>:<vout>', got {outpoint!r}",
            invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
        )
    txid, vout_str = parts
    if not is_hex_32(txid):
        raise BrokenStateBindingError(
            "INVALID_OUTPOINT_TXID",
            "funding_outpoint txid must be 64 lowercase hex chars",
            invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
        )
    if not vout_str.isdigit() or (len(vout_str) > 1 and vout_str.startswith("0")):
        raise BrokenStateBindingError(
            "INVALID_OUTPOINT_VOUT",
            f"funding_outpoint vout must be canonical non-negative integer, got {vout_str!r}",
            invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
        )
    vout = int(vout_str)
    if not (0 <= vout < (1 << 32)):
        raise BrokenStateBindingError(
            "OUTPOINT_VOUT_RANGE",
            f"funding_outpoint vout {vout} outside u32 range",
            invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
        )
    return txid, vout


def make_canonical_sentinel_state() -> dict[str, Any]:
    """Return a fresh copy of the canonical zero-effect sentinel padding state."""
    return dict(CANONICAL_SENTINEL_STATE)


def _validate_json_value(value: Any, path: str) -> Any:
    """Recursively verify `value` uses strictly deterministic JSON-safe types."""
    if value is None or type(value) is bool or type(value) is int or type(value) is str:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise SchemaViolationError(
                "SCHEMA_NON_FINITE_FLOAT",
                f"non-finite float at {path}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                details={"path": path},
            )
        return value
    if isinstance(value, (list, tuple)):
        return [_validate_json_value(item, f"{path}[{idx}]") for idx, item in enumerate(value)]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if type(k) is not str:
                raise SchemaViolationError(
                    "SCHEMA_NON_STRING_KEY",
                    f"mapping key at {path} must be str, got {type(k).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                    details={"path": path},
                )
            out[k] = _validate_json_value(v, f"{path}.{k}")
        return out
    raise SchemaViolationError(
        "SCHEMA_UNSUPPORTED_VALUE_TYPE",
        f"unsupported value type {type(value).__name__} at {path}",
        invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
        details={"path": path, "type": type(value).__name__},
    )


def _matches_expected_type(value: Any, expected: type | tuple[type, ...]) -> bool:
    """Strict runtime type check ensuring Python `bool` is never treated as `int`."""
    expected_types = expected if isinstance(expected, tuple) else (expected,)
    for tp in expected_types:
        if tp is bool:
            if type(value) is bool:
                return True
        elif tp is int:
            if type(value) is int:
                return True
        elif tp is float:
            if type(value) is float and math.isfinite(value):
                return True
        elif tp is dict:
            if isinstance(value, Mapping):
                return True
        elif tp is list:
            if type(value) is list:
                return True
        else:
            if isinstance(value, tp) and not (type(value) is bool and tp is int):
                return True
    return False


# ---------------------------------------------------------------------------
# Typed SDK Error Hierarchy (extending `unified.errors.UnifiedStateError`)
# ---------------------------------------------------------------------------


class SdkError(UnifiedStateError):
    """Base error for all SHRINCVM-09 SDK validation, policy, queue, replay, and DA failures."""

    default_http_status: int = 400

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        http_status: int | None = None,
        invariant_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        resolved_status = self.default_http_status if http_status is None else int(http_status)
        merged = dict(details) if details else {}
        merged.setdefault("http_status", resolved_status)
        if invariant_id is not None:
            merged.setdefault("invariant_id", str(invariant_id))
        self.http_status: int = resolved_status
        self.invariant_id: str | None = str(invariant_id) if invariant_id is not None else None
        super().__init__(code, message, details=merged)

    def to_dict(self) -> dict[str, Any]:
        base = super().to_dict()
        base["http_status"] = self.http_status
        if self.invariant_id is not None:
            base["invariant_id"] = self.invariant_id
        return base


class SchemaViolationError(SdkError):
    """Raised when application state or canonical sentinel padding violates `INV-8`."""

    default_http_status: int = 422


class BudgetExceededError(SdkError):
    """Raised when transition value or fee exceeds `AppAuthorizationPolicy` ceilings (`INV-9`)."""

    default_http_status: int = 422

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        budget_kind: str = "value",
        observed_sat: int = 0,
        limit_sat: int = 0,
        http_status: int | None = None,
        invariant_id: str | None = INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
        details: dict[str, Any] | None = None,
    ) -> None:
        if budget_kind not in ("value", "fee"):
            budget_kind = "value"
        merged = dict(details) if details else {}
        merged.update(
            {
                "budget_kind": budget_kind,
                "observed_sat": int(observed_sat),
                "limit_sat": int(limit_sat),
            }
        )
        self.budget_kind: str = budget_kind
        self.observed_sat: int = int(observed_sat)
        self.limit_sat: int = int(limit_sat)
        super().__init__(
            code,
            message,
            http_status=http_status,
            invariant_id=invariant_id,
            details=merged,
        )


class BackpressureQueueFullError(SdkError):
    """Raised when the bounded pending admission queue reaches `policy.max_queue_depth` (`429`)."""

    default_http_status: int = 429


class ReplayRejectedError(SdkError):
    """Raised when a duplicate/replayed `replay_nonce` is submitted live or post-restart (`409`)."""

    default_http_status: int = 409


class BrokenStateBindingError(SdkError):
    """Raised when `funding_outpoint` or `prev_state_root` breaks causal lane continuity (`422`)."""

    default_http_status: int = 422


class DaIntegrityError(SdkError):
    """Raised fail-closed when a Data Availability blob is missing, malformed, or tampered."""

    default_http_status: int = 500


class HostilePolicyError(SdkError):
    """Raised fail-closed on mainnet, unapproved testnet4, custody, or hostile policy configs."""

    default_http_status: int = 403


class OutpointConcurrencyError(SdkError):
    """Raised when concurrent/overlapping pending transitions collide on the same outpoint (`409`)."""

    default_http_status: int = 409


# ---------------------------------------------------------------------------
# Application Namespace (`AppId`) -> SHRINCVM-08 `ProtocolId`
# ---------------------------------------------------------------------------


class AppId(str, Enum):
    """Canonical SHRINCVM-09 application identifiers mapping injectively onto `ProtocolId`."""

    RUBIN_STATE = "rubin_state"
    ARK = "ark"
    UTXOREF = "utxoref"
    LN_SETTLEMENT = "ln_settlement"
    LIGHTNINGER_BETA = "lightninger_beta"
    CUSTOM = "custom"

    def to_protocol_id(self) -> ProtocolId:
        """Map this `AppId` injectively onto its canonical SHRINCVM-08 `ProtocolId`."""
        return APP_ID_TO_PROTOCOL_ID[self]

    def build_domain_tag(
        self,
        *,
        role: str,
        network: str,
        contract_id: str,
    ) -> DomainTag:
        """Construct a validated canonical v8 `DomainTag` for this application."""
        return DomainTag(
            protocol=self.to_protocol_id(),
            role=role,
            network=network,
            contract_id=contract_id,
        )


APP_ID_TO_PROTOCOL_ID: dict[AppId, ProtocolId] = {
    AppId.RUBIN_STATE: ProtocolId.RUBIN_STATE,
    AppId.ARK: ProtocolId.ARK,
    AppId.UTXOREF: ProtocolId.UTXOREF,
    AppId.LN_SETTLEMENT: ProtocolId.LN_DLC,
    AppId.LIGHTNINGER_BETA: ProtocolId.WHIR,
    AppId.CUSTOM: ProtocolId.CORE_VM,
}


# ---------------------------------------------------------------------------
# Hard-Enforced SDK Boundary Flags
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SdkBoundaryFlags:
    """Fail-closed research/qualification boundary flags for SHRINCVM-09.

    Every flag is hard-enforced to `False`: any attempt to enable custody,
    mainnet, unapproved testnet4 deployment, or stock-consensus WHIR verification
    fails closed with `HostilePolicyError`.
    """

    custody_authorized: bool = False
    mainnet_allowed: bool = False
    testnet4_deployment_approved: bool = False
    stock_consensus_verifies_whir_proof: bool = False

    def __post_init__(self) -> None:
        violations: list[str] = []
        if self.custody_authorized is not False:
            violations.append("custody_authorized_must_be_false")
        if self.mainnet_allowed is not False:
            violations.append("mainnet_allowed_must_be_false")
        if self.testnet4_deployment_approved is not False:
            violations.append("testnet4_deployment_approved_must_be_false")
        if self.stock_consensus_verifies_whir_proof is not False:
            violations.append("stock_consensus_verifies_whir_proof_must_be_false")
        if violations:
            raise HostilePolicyError(
                "BOUNDARY_FLAG_VIOLATION",
                f"unapproved SDK boundary flags enabled: {', '.join(violations)}",
                details={"violations": violations},
            )

    def to_dict(self) -> dict[str, bool]:
        return {
            "custody_authorized": self.custody_authorized,
            "mainnet_allowed": self.mainnet_allowed,
            "testnet4_deployment_approved": self.testnet4_deployment_approved,
            "stock_consensus_verifies_whir_proof": self.stock_consensus_verifies_whir_proof,
        }


DEFAULT_BOUNDARY_FLAGS = SdkBoundaryFlags()


# ---------------------------------------------------------------------------
# Value Flow (`AssetFlow`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AssetFlow:
    """Immutable satoshi value-flow specification with strict non-negativity & conservation helpers."""

    inputs_sat: tuple[int, ...]
    outputs_sat: tuple[int, ...]
    anchor_fee_sat: int = 0
    fee_sat: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.inputs_sat, tuple):
            if isinstance(self.inputs_sat, list):
                object.__setattr__(self, "inputs_sat", tuple(self.inputs_sat))
            else:
                raise SchemaViolationError(
                    "ASSET_FLOW_BAD_INPUTS_TYPE",
                    f"inputs_sat must be tuple[int, ...], got {type(self.inputs_sat).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        if not isinstance(self.outputs_sat, tuple):
            if isinstance(self.outputs_sat, list):
                object.__setattr__(self, "outputs_sat", tuple(self.outputs_sat))
            else:
                raise SchemaViolationError(
                    "ASSET_FLOW_BAD_OUTPUTS_TYPE",
                    f"outputs_sat must be tuple[int, ...], got {type(self.outputs_sat).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        for idx, amount in enumerate(self.inputs_sat):
            if type(amount) is not int or amount < 0:
                raise SchemaViolationError(
                    "ASSET_FLOW_NEGATIVE_OR_BAD_INPUT",
                    f"inputs_sat[{idx}] must be non-negative int, got {amount!r}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        for idx, amount in enumerate(self.outputs_sat):
            if type(amount) is not int or amount < 0:
                raise SchemaViolationError(
                    "ASSET_FLOW_NEGATIVE_OR_BAD_OUTPUT",
                    f"outputs_sat[{idx}] must be non-negative int, got {amount!r}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        if type(self.anchor_fee_sat) is not int or self.anchor_fee_sat < 0:
            raise SchemaViolationError(
                "ASSET_FLOW_NEGATIVE_OR_BAD_ANCHOR_FEE",
                f"anchor_fee_sat must be non-negative int, got {self.anchor_fee_sat!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if type(self.fee_sat) is not int or self.fee_sat < 0:
            raise SchemaViolationError(
                "ASSET_FLOW_NEGATIVE_OR_BAD_FEE",
                f"fee_sat must be non-negative int, got {self.fee_sat!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )

    @property
    def total_in(self) -> int:
        return sum(self.inputs_sat)

    @property
    def total_out(self) -> int:
        return sum(self.outputs_sat)

    @property
    def total_fees(self) -> int:
        return self.anchor_fee_sat + self.fee_sat

    @property
    def is_conserved(self) -> bool:
        return self.total_out + self.anchor_fee_sat + self.fee_sat == self.total_in

    @property
    def is_zero_effect(self) -> bool:
        return (
            self.total_in == 0
            and self.total_out == 0
            and self.anchor_fee_sat == 0
            and self.fee_sat == 0
            and all(v == 0 for v in self.inputs_sat)
            and all(v == 0 for v in self.outputs_sat)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchor_fee_sat": self.anchor_fee_sat,
            "fee_sat": self.fee_sat,
            "inputs_sat": list(self.inputs_sat),
            "outputs_sat": list(self.outputs_sat),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AssetFlow":
        if not isinstance(data, Mapping):
            raise SchemaViolationError(
                "ASSET_FLOW_BAD_DICT",
                "AssetFlow mapping expected",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        return cls(
            inputs_sat=tuple(data.get("inputs_sat", ())),
            outputs_sat=tuple(data.get("outputs_sat", ())),
            anchor_fee_sat=data.get("anchor_fee_sat", 0),
            fee_sat=data.get("fee_sat", 0),
        )


# ---------------------------------------------------------------------------
# Declarative Application State Schema (`TypedStateSchema`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TypedStateSchema:
    """Declarative typed schema validator for application state payloads (`INV-8`).

    Validates required/optional fields with strict runtime types (`bool` never passes
    as `int`), rejects unknown fields by default, enforces canonical zero-effect sentinel
    padding slots (`is_sentinel_pad=True`), and produces deterministic canonical JSON
    bytes plus their exact SHA-256 hex digest.
    """

    app_id: AppId
    schema_version: int
    required_fields: Mapping[str, type | tuple[type, ...]]
    optional_fields: Mapping[str, type | tuple[type, ...]] = field(default_factory=dict)
    allow_extra_fields: bool = False
    sentinel_pad_state: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.app_id, AppId):
            raise SchemaViolationError(
                "SCHEMA_BAD_APP_ID",
                f"app_id must be AppId enum, got {type(self.app_id).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if type(self.schema_version) is not int or self.schema_version < 1:
            raise SchemaViolationError(
                "SCHEMA_BAD_VERSION",
                f"schema_version must be positive int, got {self.schema_version!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not isinstance(self.required_fields, Mapping):
            raise SchemaViolationError(
                "SCHEMA_BAD_REQUIRED_FIELDS",
                "required_fields must be a mapping",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not isinstance(self.optional_fields, Mapping):
            raise SchemaViolationError(
                "SCHEMA_BAD_OPTIONAL_FIELDS",
                "optional_fields must be a mapping",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        overlap = set(self.required_fields.keys()) & set(self.optional_fields.keys())
        if overlap:
            raise SchemaViolationError(
                "SCHEMA_OVERLAPPING_FIELDS",
                f"fields cannot be both required and optional: {sorted(overlap)}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        for field_name, spec in [*self.required_fields.items(), *self.optional_fields.items()]:
            if type(field_name) is not str or not field_name:
                raise SchemaViolationError(
                    "SCHEMA_BAD_FIELD_NAME",
                    f"field name must be non-empty str, got {field_name!r}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            specs = spec if isinstance(spec, tuple) else (spec,)
            if not specs or not all(isinstance(tp, type) for tp in specs):
                raise SchemaViolationError(
                    "SCHEMA_BAD_FIELD_TYPE_SPEC",
                    f"field {field_name!r} type spec must be type or tuple[type, ...]",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        object.__setattr__(self, "required_fields", dict(self.required_fields))
        object.__setattr__(self, "optional_fields", dict(self.optional_fields))
        if self.sentinel_pad_state is not None:
            if not isinstance(self.sentinel_pad_state, Mapping):
                raise SchemaViolationError(
                    "SCHEMA_BAD_SENTINEL_TEMPLATE",
                    "sentinel_pad_state must be a mapping",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            object.__setattr__(
                self,
                "sentinel_pad_state",
                _validate_json_value(dict(self.sentinel_pad_state), "sentinel_pad_state"),
            )

    @property
    def expected_sentinel_state(self) -> dict[str, Any]:
        if self.sentinel_pad_state is not None:
            return dict(self.sentinel_pad_state)
        return make_canonical_sentinel_state()

    def validate_sentinel_pad(self, state_dict: Mapping[str, Any]) -> tuple[bytes, str]:
        """Strictly validate a canonical zero-effect sentinel padding slot (`AB5`)."""
        if not isinstance(state_dict, Mapping):
            raise SchemaViolationError(
                "FORGED_SENTINEL_PAD_TYPE",
                f"sentinel state must be a mapping, got {type(state_dict).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        normalized = _validate_json_value(dict(state_dict), "sentinel_state")
        expected = self.expected_sentinel_state
        # Strict key and type-exact equality (rejecting True == 1 / False == 0 coercions!)
        if set(normalized.keys()) != set(expected.keys()):
            raise SchemaViolationError(
                "FORGED_SENTINEL_PAD_KEYS",
                "sentinel pad state keys do not match canonical zero-effect template",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                details={
                    "expected_keys": sorted(expected.keys()),
                    "observed_keys": sorted(normalized.keys()),
                },
            )
        for k, exp_v in expected.items():
            obs_v = normalized[k]
            if type(obs_v) is not type(exp_v) or obs_v != exp_v:
                raise SchemaViolationError(
                    "FORGED_SENTINEL_PAD_STATE",
                    f"forged sentinel field {k!r}: expected {exp_v!r} ({type(exp_v).__name__}), "
                    f"got {obs_v!r} ({type(obs_v).__name__})",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                    details={"field": k, "expected": exp_v, "observed": obs_v},
                )
        envelope = {
            "app_id": self.app_id.value,
            "is_sentinel_pad": True,
            "schema_version": self.schema_version,
            "state": normalized,
        }
        raw = canonical_json_bytes(envelope)
        return raw, hashlib.sha256(raw).hexdigest()

    def validate(
        self,
        state_dict: Mapping[str, Any],
        *,
        is_sentinel_pad: bool = False,
    ) -> tuple[bytes, str]:
        """Validate `state_dict` and return `(canonical_json_bytes, sha256_hex)`."""
        if is_sentinel_pad:
            return self.validate_sentinel_pad(state_dict)

        if not isinstance(state_dict, Mapping):
            raise SchemaViolationError(
                "SCHEMA_STATE_NOT_MAPPING",
                f"state_dict must be a mapping, got {type(state_dict).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )

        for req_name, req_type in self.required_fields.items():
            if req_name not in state_dict:
                raise SchemaViolationError(
                    "SCHEMA_MISSING_FIELD",
                    f"missing required field {req_name!r} for {self.app_id.value} v{self.schema_version}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                    details={"app_id": self.app_id.value, "field": req_name},
                )
            val = state_dict[req_name]
            if not _matches_expected_type(val, req_type):
                raise SchemaViolationError(
                    "SCHEMA_FIELD_TYPE_MISMATCH",
                    f"field {req_name!r} expected {req_type}, got {type(val).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                    details={"app_id": self.app_id.value, "field": req_name, "observed_type": type(val).__name__},
                )

        allowed_keys = set(self.required_fields.keys()) | set(self.optional_fields.keys())
        for k, val in state_dict.items():
            if type(k) is not str:
                raise SchemaViolationError(
                    "SCHEMA_NON_STRING_FIELD",
                    f"state field name must be str, got {type(k).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
            if k not in allowed_keys:
                if not self.allow_extra_fields:
                    raise SchemaViolationError(
                        "SCHEMA_UNKNOWN_FIELD",
                        f"unknown extra field {k!r} rejected for {self.app_id.value} v{self.schema_version}",
                        invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                        details={"app_id": self.app_id.value, "field": k},
                    )
                continue
            if k in self.optional_fields and val is not None:
                opt_type = self.optional_fields[k]
                if not _matches_expected_type(val, opt_type):
                    raise SchemaViolationError(
                        "SCHEMA_OPTIONAL_FIELD_TYPE_MISMATCH",
                        f"optional field {k!r} expected {opt_type}, got {type(val).__name__}",
                        invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                        details={"app_id": self.app_id.value, "field": k, "observed_type": type(val).__name__},
                    )

        normalized = _validate_json_value(dict(state_dict), "state")
        envelope = {
            "app_id": self.app_id.value,
            "is_sentinel_pad": False,
            "schema_version": self.schema_version,
            "state": normalized,
        }
        raw = canonical_json_bytes(envelope)
        return raw, hashlib.sha256(raw).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        def _fmt(tp: type | tuple[type, ...]) -> Any:
            if isinstance(tp, tuple):
                return [t.__name__ for t in tp]
            return tp.__name__

        return {
            "allow_extra_fields": self.allow_extra_fields,
            "app_id": self.app_id.value,
            "optional_fields": {k: _fmt(v) for k, v in sorted(self.optional_fields.items())},
            "required_fields": {k: _fmt(v) for k, v in sorted(self.required_fields.items())},
            "schema_version": self.schema_version,
        }


# ---------------------------------------------------------------------------
# Fail-Closed Authorization Policy (`AppAuthorizationPolicy`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AppAuthorizationPolicy:
    """Fail-closed authorization, budget, queue, and boundary policy for `ShrincsAppVm`.

    Rejects mainnet, unapproved testnet4, disabled upstream verification, hot-path
    signatures >= 600 B, unbounded/negative budgets, or zero quorum sites immediately
    at construction time with `HostilePolicyError`.
    """

    allowed_networks: tuple[str, ...] = ("regtest",)
    max_value_sat: int = 10_000_000
    max_fee_sat: int = 10_000
    max_queue_depth: int = 16
    max_hot_sig_bytes: int = 599
    component_policy: str = "stateful_only"
    quorum_sites: int = 3
    require_upstream_verify: bool = True
    reject_mainnet: bool = True
    boundary_flags: SdkBoundaryFlags = field(default_factory=lambda: DEFAULT_BOUNDARY_FLAGS)

    def __post_init__(self) -> None:
        if not isinstance(self.boundary_flags, SdkBoundaryFlags):
            raise HostilePolicyError(
                "BAD_BOUNDARY_FLAGS",
                "boundary_flags must be an instance of SdkBoundaryFlags",
            )
        if self.reject_mainnet is not True:
            raise HostilePolicyError(
                "MAINNET_REJECTION_DISABLED",
                "reject_mainnet=False is forbidden in SHRINCVM-09 SDK policy",
            )
        if not isinstance(self.allowed_networks, tuple):
            if isinstance(self.allowed_networks, list):
                object.__setattr__(self, "allowed_networks", tuple(self.allowed_networks))
            else:
                raise HostilePolicyError(
                    "BAD_ALLOWED_NETWORKS_TYPE",
                    "allowed_networks must be tuple[str, ...]",
                )
        if not self.allowed_networks:
            raise HostilePolicyError("EMPTY_ALLOWED_NETWORKS", "allowed_networks must be non-empty")
        for net in self.allowed_networks:
            if type(net) is not str:
                raise HostilePolicyError("BAD_NETWORK_ENTRY", f"network must be str, got {type(net).__name__}")
            if net == "mainnet":
                raise HostilePolicyError(
                    "MAINNET_NOT_ALLOWED",
                    "mainnet is strictly forbidden (mainnet_allowed=False)",
                    details={"network": net},
                )
            if net == "testnet4":
                raise HostilePolicyError(
                    "TESTNET4_NOT_APPROVED",
                    "testnet4 is not approved for deployment (testnet4_deployment_approved=False)",
                    details={"network": net},
                )
            if net not in ALLOWED_NETWORKS:
                raise HostilePolicyError(
                    "UNSUPPORTED_NETWORK",
                    f"network {net!r} is not a supported non-mainnet network",
                    details={"network": net},
                )

        if type(self.max_value_sat) is not int or not (1 <= self.max_value_sat <= MAX_POLICY_VALUE_SAT):
            raise HostilePolicyError(
                "INVALID_MAX_VALUE_SAT",
                f"max_value_sat must be int in 1..{MAX_POLICY_VALUE_SAT}, got {self.max_value_sat!r}",
            )
        if type(self.max_fee_sat) is not int or not (0 <= self.max_fee_sat <= self.max_value_sat):
            raise HostilePolicyError(
                "INVALID_MAX_FEE_SAT",
                f"max_fee_sat must be int in 0..max_value_sat ({self.max_value_sat}), got {self.max_fee_sat!r}",
            )
        if type(self.max_queue_depth) is not int or not (1 <= self.max_queue_depth <= MAX_POLICY_QUEUE_DEPTH):
            raise HostilePolicyError(
                "INVALID_MAX_QUEUE_DEPTH",
                f"max_queue_depth must be int in 1..{MAX_POLICY_QUEUE_DEPTH}, got {self.max_queue_depth!r}",
            )
        if type(self.max_hot_sig_bytes) is not int or not (
            MIN_HOT_SIG_BYTES <= self.max_hot_sig_bytes <= MAX_HOT_SIG_BYTES
        ):
            raise HostilePolicyError(
                "HOT_SIG_BUDGET_EXCEEDS_600B",
                f"max_hot_sig_bytes must be int in {MIN_HOT_SIG_BYTES}..{MAX_HOT_SIG_BYTES}, "
                f"got {self.max_hot_sig_bytes!r}",
                details={"max_hot_sig_bytes": self.max_hot_sig_bytes},
            )
        if self.component_policy not in ("stateful_only", "stateful_or_stateless"):
            raise HostilePolicyError(
                "INVALID_COMPONENT_POLICY",
                f"unsupported component_policy: {self.component_policy!r}",
            )
        if type(self.quorum_sites) is not int or not (MIN_QUORUM_SITES <= self.quorum_sites <= MAX_QUORUM_SITES):
            raise HostilePolicyError(
                "INVALID_QUORUM_SITES",
                f"quorum_sites must be int in {MIN_QUORUM_SITES}..{MAX_QUORUM_SITES}, got {self.quorum_sites!r}",
            )
        if self.require_upstream_verify is not True:
            raise HostilePolicyError(
                "UPSTREAM_VERIFY_DISABLED",
                "require_upstream_verify=False is forbidden in SHRINCVM-09 SDK policy",
            )

    def validate_network(self, network: str) -> None:
        """Fail closed if `network` is mainnet, testnet4, or outside `allowed_networks`."""
        if type(network) is not str:
            raise HostilePolicyError("INVALID_NETWORK_TYPE", f"network must be str, got {type(network).__name__}")
        if network == "mainnet" and self.reject_mainnet:
            raise HostilePolicyError(
                "MAINNET_NOT_ALLOWED",
                "mainnet operations are rejected fail-closed",
                details={"network": network},
            )
        if network == "testnet4":
            raise HostilePolicyError(
                "TESTNET4_NOT_APPROVED",
                "testnet4 operations are rejected fail-closed",
                details={"network": network},
            )
        if network not in self.allowed_networks:
            raise HostilePolicyError(
                "NETWORK_NOT_IN_POLICY",
                f"network {network!r} not in policy allowed_networks={self.allowed_networks}",
                details={"network": network, "allowed_networks": list(self.allowed_networks)},
            )

    def validate_asset_flow_budget(self, asset_flow: AssetFlow) -> None:
        """Enforce value and fee ceilings (`INV-9`), distinguishing value vs fee cap errors."""
        if not isinstance(asset_flow, AssetFlow):
            raise SchemaViolationError(
                "BAD_ASSET_FLOW",
                "AssetFlow expected",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        observed_value = max(asset_flow.total_in, asset_flow.total_out)
        if observed_value > self.max_value_sat:
            raise BudgetExceededError(
                "VALUE_BUDGET_EXCEEDED",
                f"transition value {observed_value} sat exceeds policy max_value_sat {self.max_value_sat} sat",
                budget_kind="value",
                observed_sat=observed_value,
                limit_sat=self.max_value_sat,
            )
        observed_fee = asset_flow.total_fees
        if observed_fee > self.max_fee_sat:
            raise BudgetExceededError(
                "FEE_BUDGET_EXCEEDED",
                f"transition fees (anchor+fee={observed_fee} sat) exceed policy max_fee_sat {self.max_fee_sat} sat",
                budget_kind="fee",
                observed_sat=observed_fee,
                limit_sat=self.max_fee_sat,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_networks": list(self.allowed_networks),
            "boundary_flags": self.boundary_flags.to_dict(),
            "component_policy": self.component_policy,
            "max_fee_sat": self.max_fee_sat,
            "max_hot_sig_bytes": self.max_hot_sig_bytes,
            "max_queue_depth": self.max_queue_depth,
            "max_value_sat": self.max_value_sat,
            "quorum_sites": self.quorum_sites,
            "reject_mainnet": self.reject_mainnet,
            "require_upstream_verify": self.require_upstream_verify,
        }


# ---------------------------------------------------------------------------
# Typed Transition & Signed Envelope (`AppTransition`, `TransitionEnvelope`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AppTransition:
    """Immutable typed application state transition submitted to `ShrincsAppVm`."""

    app_id: AppId
    contract_id: str
    funding_outpoint: str
    epoch: int
    action: str
    prev_state_root: str
    next_state: Mapping[str, Any]
    asset_flow: AssetFlow
    replay_nonce: str
    metadata: Mapping[str, Any] = field(default_factory=dict)
    require_proof: bool = False
    delayed_recovery: bool = False
    is_sentinel_pad: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.app_id, AppId):
            raise SchemaViolationError(
                "TRANSITION_BAD_APP_ID",
                f"app_id must be AppId, got {type(self.app_id).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if type(self.contract_id) is not str or not _SAFE_CONTRACT_RE.match(self.contract_id):
            raise SchemaViolationError(
                "TRANSITION_BAD_CONTRACT_ID",
                f"contract_id must match [a-z0-9][a-z0-9._-]{{0,63}}, got {self.contract_id!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        parse_funding_outpoint(self.funding_outpoint)
        if type(self.epoch) is not int or self.epoch < 0:
            raise SchemaViolationError(
                "TRANSITION_BAD_EPOCH",
                f"epoch must be non-negative int, got {self.epoch!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if type(self.action) is not str or not _SAFE_ACTION_RE.match(self.action):
            raise SchemaViolationError(
                "TRANSITION_BAD_ACTION",
                f"action must match [a-z0-9][a-z0-9._-]{{0,63}}, got {self.action!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not is_hex_32(self.prev_state_root):
            raise BrokenStateBindingError(
                "TRANSITION_BAD_PREV_STATE_ROOT",
                "prev_state_root must be 64-char lowercase hex",
                invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
            )
        if not isinstance(self.next_state, Mapping):
            raise SchemaViolationError(
                "TRANSITION_BAD_NEXT_STATE",
                f"next_state must be a mapping, got {type(self.next_state).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not isinstance(self.asset_flow, AssetFlow):
            raise SchemaViolationError(
                "TRANSITION_BAD_ASSET_FLOW",
                f"asset_flow must be AssetFlow, got {type(self.asset_flow).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if type(self.replay_nonce) is not str or not _SAFE_NONCE_RE.match(self.replay_nonce):
            raise SchemaViolationError(
                "TRANSITION_BAD_REPLAY_NONCE",
                f"replay_nonce must be 1..128 safe ASCII chars, got {self.replay_nonce!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not isinstance(self.metadata, Mapping):
            raise SchemaViolationError(
                "TRANSITION_BAD_METADATA",
                f"metadata must be a mapping, got {type(self.metadata).__name__}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        for flag_name, flag_val in (
            ("require_proof", self.require_proof),
            ("delayed_recovery", self.delayed_recovery),
            ("is_sentinel_pad", self.is_sentinel_pad),
        ):
            if type(flag_val) is not bool:
                raise SchemaViolationError(
                    "TRANSITION_BAD_BOOL_FLAG",
                    f"{flag_name} must be bool, got {type(flag_val).__name__}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        object.__setattr__(self, "next_state", _validate_json_value(dict(self.next_state), "next_state"))
        object.__setattr__(self, "metadata", _validate_json_value(dict(self.metadata), "metadata"))

    @property
    def funding_txid(self) -> str:
        return parse_funding_outpoint(self.funding_outpoint)[0]

    @property
    def funding_vout(self) -> int:
        return parse_funding_outpoint(self.funding_outpoint)[1]

    def canonical_payload_bytes(self, state_payload_sha256: str) -> bytes:
        """Deterministic signing payload binding transition metadata, flow, nonce, and state hash."""
        if not is_hex_32(state_payload_sha256):
            raise SchemaViolationError(
                "BAD_STATE_PAYLOAD_SHA256",
                "state_payload_sha256 must be 64-char lowercase hex",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        body = {
            "action": self.action,
            "anchor_fee_sat": self.asset_flow.anchor_fee_sat,
            "app_id": self.app_id.value,
            "contract_id": self.contract_id,
            "delayed_recovery": self.delayed_recovery,
            "epoch": self.epoch,
            "fee_sat": self.asset_flow.fee_sat,
            "funding_outpoint": self.funding_outpoint,
            "inputs_sat": list(self.asset_flow.inputs_sat),
            "is_sentinel_pad": self.is_sentinel_pad,
            "metadata": dict(self.metadata),
            "outputs_sat": list(self.asset_flow.outputs_sat),
            "prev_state_root": self.prev_state_root,
            "replay_nonce": self.replay_nonce,
            "require_proof": self.require_proof,
            "state_payload_sha256": state_payload_sha256,
        }
        return b"SHRINCVM/SDK-TRANSITION/v9\x00" + canonical_json_bytes(body)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "app_id": self.app_id.value,
            "asset_flow": self.asset_flow.to_dict(),
            "contract_id": self.contract_id,
            "delayed_recovery": self.delayed_recovery,
            "epoch": self.epoch,
            "funding_outpoint": self.funding_outpoint,
            "is_sentinel_pad": self.is_sentinel_pad,
            "metadata": dict(self.metadata),
            "next_state": dict(self.next_state),
            "prev_state_root": self.prev_state_root,
            "replay_nonce": self.replay_nonce,
            "require_proof": self.require_proof,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AppTransition":
        if not isinstance(data, Mapping):
            raise SchemaViolationError(
                "TRANSITION_BAD_DICT",
                "AppTransition mapping expected",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        raw_app = data.get("app_id")
        try:
            app_id = raw_app if isinstance(raw_app, AppId) else AppId(str(raw_app))
        except ValueError as exc:
            raise SchemaViolationError(
                "TRANSITION_UNKNOWN_APP_ID",
                f"unknown app_id {raw_app!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            ) from exc
        return cls(
            app_id=app_id,
            contract_id=data.get("contract_id", ""),
            funding_outpoint=data.get("funding_outpoint", ""),
            epoch=data.get("epoch", -1),
            action=data.get("action", ""),
            prev_state_root=data.get("prev_state_root", ""),
            next_state=data.get("next_state", {}),
            asset_flow=AssetFlow.from_dict(data.get("asset_flow", {})),
            replay_nonce=data.get("replay_nonce", ""),
            metadata=data.get("metadata", {}),
            require_proof=data.get("require_proof", False),
            delayed_recovery=data.get("delayed_recovery", False),
            is_sentinel_pad=data.get("is_sentinel_pad", False),
        )


def _sign_receipt_from_dict(data: Mapping[str, Any]) -> UnifiedSignReceipt:
    """Reconstruct a `UnifiedSignReceipt` from its canonical `to_dict()` mapping."""
    if not isinstance(data, Mapping):
        raise SchemaViolationError(
            "RECEIPT_BAD_DICT",
            "UnifiedSignReceipt mapping expected",
            invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
        )
    dom = DomainTag.from_dict(data["domain"])
    return UnifiedSignReceipt(
        contract_key=str(data["contract_key"]),
        domain=dom,
        key_id=str(data["key_id"]),
        public_key_hex=str(data["public_key_hex"]),
        sf_root_hex=str(data["sf_root_hex"]),
        profile_name=str(data["profile_name"]),
        scope_digest=str(data["scope_digest"]),
        payload_sha256=str(data["payload_sha256"]),
        signing_message_hex=str(data["signing_message_hex"]),
        context_bytes_hex=str(data["context_bytes_hex"]),
        signature_hex=str(data["signature_hex"]),
        signature_sha256=str(data["signature_sha256"]),
        signature_bytes=int(data["signature_bytes"]),
        component=str(data["component"]),
        tier=str(data["tier"]),
        slot=int(data["slot"]),
        leaf_height=int(data["leaf_height"]),
        leaf_index=int(data["leaf_index"]),
        reused_cache=bool(data["reused_cache"]),
        fencing_epoch=int(data["fencing_epoch"]),
        wal_sequence=int(data["wal_sequence"]),
        wal_digest=str(data["wal_digest"]),
        merkle_root_hex=data.get("merkle_root_hex"),
        quorum_epoch=data.get("quorum_epoch"),
        ledger_sequence=int(data["ledger_sequence"]),
        ledger_digest=str(data["ledger_digest"]),
        upstream_verified=bool(data["upstream_verified"]),
        delayed_recovery=bool(data.get("delayed_recovery", False)),
        purpose=str(data.get("purpose", "")),
    )


@dataclass(frozen=True)
class TransitionEnvelope:
    """Signed, schema-validated, domain-tagged transition with deterministic canonical digest."""

    transition: AppTransition
    next_state_root: str
    domain_tag: DomainTag
    sign_receipt: UnifiedSignReceipt
    proof_receipt_digest: str | None = None
    da_blob_sha256: str | None = None
    state_payload_sha256: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.transition, AppTransition):
            raise SchemaViolationError(
                "ENVELOPE_BAD_TRANSITION",
                "transition must be AppTransition",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not is_hex_32(self.next_state_root):
            raise BrokenStateBindingError(
                "ENVELOPE_BAD_NEXT_STATE_ROOT",
                "next_state_root must be 64-char lowercase hex",
                invariant_id=INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
            )
        if not isinstance(self.domain_tag, DomainTag):
            raise SchemaViolationError(
                "ENVELOPE_BAD_DOMAIN_TAG",
                "domain_tag must be DomainTag",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not isinstance(self.sign_receipt, UnifiedSignReceipt):
            raise SchemaViolationError(
                "ENVELOPE_BAD_SIGN_RECEIPT",
                "sign_receipt must be UnifiedSignReceipt",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if self.proof_receipt_digest is not None and not is_hex_32(self.proof_receipt_digest):
            raise SchemaViolationError(
                "ENVELOPE_BAD_PROOF_DIGEST",
                "proof_receipt_digest must be None or 64-char lowercase hex",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if self.da_blob_sha256 is not None and not is_hex_32(self.da_blob_sha256):
            raise DaIntegrityError(
                "ENVELOPE_BAD_DA_DIGEST",
                "da_blob_sha256 must be None or 64-char lowercase hex",
            )
        if self.state_payload_sha256 and not is_hex_32(self.state_payload_sha256):
            raise SchemaViolationError(
                "ENVELOPE_BAD_STATE_PAYLOAD_DIGEST",
                "state_payload_sha256 must be empty or 64-char lowercase hex",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )

    def to_dict(self, *, include_da_digest: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "domain_tag": self.domain_tag.to_dict(),
            "next_state_root": self.next_state_root,
            "proof_receipt_digest": self.proof_receipt_digest,
            "sign_receipt": self.sign_receipt.to_dict(),
            "state_payload_sha256": self.state_payload_sha256,
            "transition": self.transition.to_dict(),
        }
        if include_da_digest:
            out["da_blob_sha256"] = self.da_blob_sha256
        return out

    def to_canonical_bytes(self, *, include_da_digest: bool = True) -> bytes:
        return canonical_json_bytes(self.to_dict(include_da_digest=include_da_digest))

    @property
    def envelope_sha256(self) -> str:
        """Deterministic domain-separated SHA-256 digest of the canonical envelope."""
        return hashlib.sha256(
            b"SHRINCVM/SDK-ENVELOPE/v9\x00" + self.to_canonical_bytes(include_da_digest=True)
        ).hexdigest()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TransitionEnvelope":
        if not isinstance(data, Mapping):
            raise SchemaViolationError(
                "ENVELOPE_BAD_DICT",
                "TransitionEnvelope mapping expected",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        return cls(
            transition=AppTransition.from_dict(data["transition"]),
            next_state_root=str(data["next_state_root"]),
            domain_tag=DomainTag.from_dict(data["domain_tag"]),
            sign_receipt=_sign_receipt_from_dict(data["sign_receipt"]),
            proof_receipt_digest=data.get("proof_receipt_digest"),
            da_blob_sha256=data.get("da_blob_sha256"),
            state_payload_sha256=str(data.get("state_payload_sha256", "")),
        )


# ---------------------------------------------------------------------------
# Resource Telemetry, Execution, Batch, and Recovery Result Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VmResourceSnapshot:
    """Comparable host-memory, on-disk storage, signature-size, and latency telemetry."""

    label: str
    peak_memory_kib: float
    current_memory_kib: float
    wal_disk_bytes: int
    ledger_disk_bytes: int
    da_disk_bytes: int
    total_disk_bytes: int
    signature_bytes: int
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_memory_kib": self.current_memory_kib,
            "da_disk_bytes": self.da_disk_bytes,
            "label": self.label,
            "latency_ms": self.latency_ms,
            "ledger_disk_bytes": self.ledger_disk_bytes,
            "peak_memory_kib": self.peak_memory_kib,
            "signature_bytes": self.signature_bytes,
            "total_disk_bytes": self.total_disk_bytes,
            "wal_disk_bytes": self.wal_disk_bytes,
        }


@dataclass(frozen=True)
class TransitionResult:
    """Structured result emitted by `admit_pending`, `commit_pending`, or session submit."""

    accepted: bool
    status: str  # "ADMITTED_PENDING", "COMMITTED", "RECOVERED_COMMITTED"
    http_status: int  # 202 for pending admission, 200 for committed
    app_id: AppId
    contract_id: str
    funding_outpoint: str
    epoch: int
    lane_seq: int
    replay_nonce: str
    pending_id: str
    envelope: TransitionEnvelope | None = None
    invariants_passed: tuple[str, ...] = ()
    da_blob_sha256: str | None = None
    batch_head_root_hex: str | None = None
    reused_cache: bool = False
    resource_snapshot: VmResourceSnapshot | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "app_id": self.app_id.value,
            "batch_head_root_hex": self.batch_head_root_hex,
            "contract_id": self.contract_id,
            "da_blob_sha256": self.da_blob_sha256,
            "envelope_sha256": self.envelope.envelope_sha256 if self.envelope is not None else None,
            "epoch": self.epoch,
            "funding_outpoint": self.funding_outpoint,
            "http_status": self.http_status,
            "invariants_passed": list(self.invariants_passed),
            "lane_seq": self.lane_seq,
            "next_state_root": self.envelope.next_state_root if self.envelope is not None else None,
            "pending_id": self.pending_id,
            "replay_nonce": self.replay_nonce,
            "resource_snapshot": self.resource_snapshot.to_dict() if self.resource_snapshot is not None else None,
            "reused_cache": self.reused_cache,
            "signature_bytes": self.envelope.sign_receipt.signature_bytes if self.envelope is not None else None,
            "status": self.status,
            "tier": self.envelope.sign_receipt.tier if self.envelope is not None else None,
            "upstream_verified": self.envelope.sign_receipt.upstream_verified if self.envelope is not None else None,
        }


@dataclass(frozen=True)
class BatchCommitResult:
    """Auditable multi-application commit receipt anchored under one `ShrincsStateBatchV1` root."""

    chain_id: str
    batch_receipt: StateTransitionBatchReceipt
    envelopes: tuple[TransitionEnvelope, ...]
    committed_count: int
    sentinel_pad_count: int
    initial_root_hex: str
    final_root_hex: str
    batch_merkle_root_hex: str
    invariants_enforced: tuple[str, ...]
    all_sigs_under_600_bytes: bool
    all_upstream_verified: bool
    da_blobs_verified: int
    boundary_flags: SdkBoundaryFlags = field(default_factory=lambda: DEFAULT_BOUNDARY_FLAGS)

    def to_dict(self) -> dict[str, Any]:
        return {
            "all_sigs_under_600_bytes": self.all_sigs_under_600_bytes,
            "all_upstream_verified": self.all_upstream_verified,
            "batch_merkle_root_hex": self.batch_merkle_root_hex,
            "batch_receipt": self.batch_receipt.to_dict(),
            "boundary_flags": self.boundary_flags.to_dict(),
            "chain_id": self.chain_id,
            "committed_count": self.committed_count,
            "da_blobs_verified": self.da_blobs_verified,
            "envelope_digests": [env.envelope_sha256 for env in self.envelopes],
            "final_root_hex": self.final_root_hex,
            "initial_root_hex": self.initial_root_hex,
            "invariants_enforced": list(self.invariants_enforced),
            "sentinel_pad_count": self.sentinel_pad_count,
        }


@dataclass(frozen=True)
class RecoveryReport:
    """Deterministic crash/restart recovery audit report emitted by `restart_and_recover()`."""

    status: str
    replayed_wal_records: int
    da_blobs_verified: int
    contracts_recovered: tuple[str, ...]
    stranded_slots_by_contract: dict[str, list[int]]
    escalated_contracts: tuple[str, ...]
    pending_drained_count: int
    drained_results: tuple[TransitionResult, ...]
    committed_nonces_restored: int
    outpoint_lanes_restored: dict[str, dict[str, Any]]
    fencing_epochs: dict[str, int]
    ledger_integrity_ok: bool
    stateless_cliff_avoided: bool
    boundary_flags: SdkBoundaryFlags = field(default_factory=lambda: DEFAULT_BOUNDARY_FLAGS)

    def to_dict(self) -> dict[str, Any]:
        return {
            "boundary_flags": self.boundary_flags.to_dict(),
            "committed_nonces_restored": self.committed_nonces_restored,
            "contracts_recovered": list(self.contracts_recovered),
            "da_blobs_verified": self.da_blobs_verified,
            "drained_results": [r.to_dict() for r in self.drained_results],
            "escalated_contracts": list(self.escalated_contracts),
            "fencing_epochs": dict(sorted(self.fencing_epochs.items())),
            "ledger_integrity_ok": self.ledger_integrity_ok,
            "outpoint_lanes_restored": {
                k: dict(v) for k, v in sorted(self.outpoint_lanes_restored.items())
            },
            "pending_drained_count": self.pending_drained_count,
            "replayed_wal_records": self.replayed_wal_records,
            "stateless_cliff_avoided": self.stateless_cliff_avoided,
            "status": self.status,
            "stranded_slots_by_contract": {
                k: list(v) for k, v in sorted(self.stranded_slots_by_contract.items())
            },
        }


_PEAK_TRACED_WATERMARK_BYTES: int = 0


def reset_peak_traced_bytes() -> None:
    """Reset both the saved watermark and active `tracemalloc` peak."""
    global _PEAK_TRACED_WATERMARK_BYTES
    _PEAK_TRACED_WATERMARK_BYTES = 0
    if tracemalloc.is_tracing():
        tracemalloc.reset_peak()


def get_peak_traced_bytes() -> int:
    """Return peak traced bytes across active `tracemalloc` and suspended heavy-crypto spans."""
    if tracemalloc.is_tracing():
        _, pk = tracemalloc.get_traced_memory()
        return max(_PEAK_TRACED_WATERMARK_BYTES, pk)
    return _PEAK_TRACED_WATERMARK_BYTES


@contextmanager
def suspend_tracemalloc_for_heavy_crypto() -> Iterator[None]:
    """Pause `tracemalloc` around pure-Python WHIR / 126k-op Tapscript loops while preserving peak watermark.

    Prevents `tracemalloc`'s ~27x allocation-hook slowdown on pure-Python finite-field and SHA-256 loops
    without losing the SDK VM / signing / TapTree heap peak measurement.
    """
    global _PEAK_TRACED_WATERMARK_BYTES
    was_tracing = tracemalloc.is_tracing()
    if was_tracing:
        _, pk = tracemalloc.get_traced_memory()
        if pk > _PEAK_TRACED_WATERMARK_BYTES:
            _PEAK_TRACED_WATERMARK_BYTES = pk
        tracemalloc.stop()
    try:
        yield
    finally:
        if was_tracing and not tracemalloc.is_tracing():
            tracemalloc.start()


__all__ = [
    "APP_ID_TO_PROTOCOL_ID",
    "AppAuthorizationPolicy",
    "AppId",
    "AppTransition",
    "AssetFlow",
    "BackpressureQueueFullError",
    "BatchCommitResult",
    "BrokenStateBindingError",
    "BudgetExceededError",
    "CANONICAL_SENTINEL_ACTION",
    "CANONICAL_SENTINEL_PAD_TAG",
    "CANONICAL_SENTINEL_STATE",
    "DEFAULT_BOUNDARY_FLAGS",
    "DaIntegrityError",
    "HostilePolicyError",
    "INV_8_TYPED_SCHEMA_CONFORMANCE",
    "INV_9_REPLAY_NONCE_AND_BUDGET_GUARD",
    "MAX_HOT_SIG_BYTES",
    "MAX_POLICY_QUEUE_DEPTH",
    "MAX_POLICY_VALUE_SAT",
    "MAX_QUORUM_SITES",
    "MIN_HOT_SIG_BYTES",
    "MIN_QUORUM_SITES",
    "OutpointConcurrencyError",
    "RecoveryReport",
    "ReplayRejectedError",
    "SDK_INVARIANT_IDS",
    "SchemaViolationError",
    "SdkBoundaryFlags",
    "SdkError",
    "TransitionEnvelope",
    "TransitionResult",
    "TypedStateSchema",
    "VmResourceSnapshot",
    "canonical_json_bytes",
    "canonical_sha256",
    "get_peak_traced_bytes",
    "is_hex_32",
    "make_canonical_sentinel_state",
    "parse_funding_outpoint",
    "reset_peak_traced_bytes",
    "suspend_tracemalloc_for_heavy_crypto",
]
