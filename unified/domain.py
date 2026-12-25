"""Canonical cross-protocol domain separation for SHRINCVM-08.

Enforces injective, collision-free BIP-363 SHRINCS signing contexts across all SHRINCVM
protocols (`core_vm`, `rubin_state`, `ark`, `ln_dlc`, `utxoref`, `whir`, `wallet`):
- Canonical wire format (`<= 128 B`, strict ASCII):
    `SHRINCVM:<version>:<protocol>:<role>:<network>:<contract_id>`
- Strict field validation (lowercase safe ASCII `[a-z0-9._-]`, zero separator injection,
  zero path-traversal tokens, version strictly `>= v8`, zero collision with SHRINCVM-01..07
  legacy contexts).
- Injective length-prefixed `scoped_digest(payload)` binding the wire context, optional
  purpose, and raw payload length into SHA-256.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from .errors import DomainSeparationError

WIRE_PREFIX = "SHRINCVM"
DEFAULT_DOMAIN_VERSION = "v8"
MAX_WIRE_CONTEXT_BYTES = 128
MAX_ROLE_LEN = 32
MAX_CONTRACT_ID_LEN = 64
MAX_PURPOSE_LEN = 32

ALLOWED_NETWORKS: frozenset[str] = frozenset({"mainnet", "testnet", "signet", "regtest"})

# Complete catalog of SHRINCVM-01..07 legacy signing contexts; unified v8 tags are
# structurally disjoint from every entry below.
LEGACY_SHRINCVM_CONTEXTS: frozenset[bytes] = frozenset(
    {
        b"SHRINCVM:reference:v1",
        b"SHRINCVM:admission:v1",
        b"SHRINCVM:other:v1",
        b"SHRINCVM:claim:v2",
        b"SHRINCVM06:state:v1",
        b"SHRINCVM06:bitvm:v1",
        b"SHRINCVM07:rubin-state:v1",
        b"SHRINCVM07:ark:v1",
        b"SHZ/SHRINCVM/LnDlcChannel/v1",
        b"SHZ/SHRINCVM/OracleVote/v1",
        b"UTXOREF:V2:STATE-CHECKPOINT:SHRINCS",
        b"SHRINCVM07:whir-bitvm:v1",
        b"SHRINCS:test:v1",
    }
)

_SAFE_FIELD_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_VERSION_RE = re.compile(r"^v(?:[89]|[1-9][0-9]{1,2})$")
_DIGEST_DOMAIN_PREFIX = b"SHRINCVM/DOMAIN-SCOPED-DIGEST/v8\x00"


class ProtocolId(str, Enum):
    """Canonical protocol namespace identifiers for SHRINCVM-08."""

    CORE_VM = "core_vm"
    RUBIN_STATE = "rubin_state"
    ARK = "ark"
    LN_DLC = "ln_dlc"
    UTXOREF = "utxoref"
    WHIR = "whir"
    WALLET = "wallet"


def _validate_safe_field(value: Any, field_name: str, max_len: int) -> str:
    if type(value) is not str:
        raise DomainSeparationError(
            "DOMAIN_FIELD_TYPE",
            f"{field_name} must be str",
            details={"field": field_name, "type": type(value).__name__},
        )
    if not (1 <= len(value) <= max_len):
        raise DomainSeparationError(
            "DOMAIN_FIELD_LENGTH",
            f"{field_name} length {len(value)} outside 1..{max_len}",
            details={"field": field_name, "length": len(value), "max_length": max_len},
        )
    if ":" in value or "/" in value or "\\" in value or "\x00" in value or ".." in value:
        raise DomainSeparationError(
            "DOMAIN_SEPARATOR_INJECTION",
            f"{field_name} contains forbidden separator or traversal sequence",
            details={"field": field_name},
        )
    if not _SAFE_FIELD_RE.match(value):
        raise DomainSeparationError(
            "DOMAIN_FIELD_CHARSET",
            f"{field_name} must be lowercase safe ASCII matching [a-z0-9][a-z0-9._-]*",
            details={"field": field_name, "value": value},
        )
    return value


def is_legacy_context(raw: bytes) -> bool:
    """Return True iff `raw` matches a known SHRINCVM-01..07 legacy context format."""
    if type(raw) is not bytes:
        return False
    if raw in LEGACY_SHRINCVM_CONTEXTS:
        return True
    legacy_prefixes = (
        b"SHRINCVM06:",
        b"SHRINCVM07:",
        b"SHZ/SHRINCVM/",
        b"UTXOREF:",
        b"SHRINCS:",
    )
    if any(raw.startswith(p) for p in legacy_prefixes):
        return True
    if raw.startswith(b"SHRINCVM:"):
        parts = raw.split(b":")
        if len(parts) != 6:
            return True
        try:
            ver = parts[1].decode("ascii")
        except UnicodeDecodeError:
            return True
        if not _VERSION_RE.match(ver):
            return True
    return False


@dataclass(frozen=True)
class DomainTag:
    """Immutable canonical SHRINCVM-08 domain tag for cross-protocol isolation.

    Serializes injectively to:
        `SHRINCVM:<version>:<protocol>:<role>:<network>:<contract_id>` (`<= 128 B`).
    No two distinct `(version, protocol, role, network, contract_id)` tuples can serialize
    to identical bytes or collide with any legacy SHRINCVM-01..07 signing context.
    """

    protocol: ProtocolId
    role: str
    network: str
    contract_id: str
    version: str = DEFAULT_DOMAIN_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.protocol, ProtocolId):
            raise DomainSeparationError(
                "INVALID_PROTOCOL_ID",
                f"protocol must be a ProtocolId enum member, got {type(self.protocol).__name__}",
            )
        if type(self.version) is not str or not _VERSION_RE.match(self.version):
            raise DomainSeparationError(
                "INVALID_DOMAIN_VERSION",
                f"version must match v8+ (e.g. 'v8'), got {self.version!r}",
                details={"version": self.version},
            )
        _validate_safe_field(self.role, "role", MAX_ROLE_LEN)
        if type(self.network) is not str or self.network not in ALLOWED_NETWORKS:
            raise DomainSeparationError(
                "INVALID_NETWORK",
                f"network must be one of {sorted(ALLOWED_NETWORKS)}, got {self.network!r}",
                details={"network": self.network},
            )
        _validate_safe_field(self.contract_id, "contract_id", MAX_CONTRACT_ID_LEN)

        wire = self.to_bytes()
        if len(wire) > MAX_WIRE_CONTEXT_BYTES:
            raise DomainSeparationError(
                "DOMAIN_CONTEXT_TOO_LONG",
                f"wire context {len(wire)} B exceeds maximum {MAX_WIRE_CONTEXT_BYTES} B",
                details={"wire_bytes": len(wire), "max_bytes": MAX_WIRE_CONTEXT_BYTES},
            )
        if is_legacy_context(wire):
            raise DomainSeparationError(
                "LEGACY_CONTEXT_COLLISION",
                "wire context collided with legacy SHRINCVM-01..07 namespace",
            )

    def to_str(self) -> str:
        """Canonical ASCII wire representation."""
        return (
            f"{WIRE_PREFIX}:{self.version}:{self.protocol.value}:"
            f"{self.role}:{self.network}:{self.contract_id}"
        )

    def to_bytes(self) -> bytes:
        """Canonical ASCII wire context bytes (`<= 128 B`) passed as BIP-363 SHRINCS `ctx`."""
        return self.to_str().encode("ascii")

    def scoped_digest(self, payload: bytes, *, purpose: str = "") -> bytes:
        """Collision-free, length-prefixed domain-separated SHA-256 digest of `payload`."""
        if type(payload) is not bytes:
            raise DomainSeparationError(
                "PAYLOAD_MUST_BE_BYTES",
                f"payload must be bytes, got {type(payload).__name__}",
            )
        if purpose != "":
            _validate_safe_field(purpose, "purpose", MAX_PURPOSE_LEN)
        ctx_bytes = self.to_bytes()
        purpose_bytes = purpose.encode("ascii")
        framed = (
            _DIGEST_DOMAIN_PREFIX
            + struct.pack(">H", len(ctx_bytes))
            + ctx_bytes
            + struct.pack(">H", len(purpose_bytes))
            + purpose_bytes
            + struct.pack(">Q", len(payload))
            + payload
        )
        return hashlib.sha256(framed).digest()

    def scoped_digest_hex(self, payload: bytes, *, purpose: str = "") -> str:
        """Hex-encoded `scoped_digest(payload, purpose=purpose)`."""
        return self.scoped_digest(payload, purpose=purpose).hex()

    def to_dict(self) -> dict[str, str]:
        return {
            "version": self.version,
            "protocol": self.protocol.value,
            "role": self.role,
            "network": self.network,
            "contract_id": self.contract_id,
            "wire": self.to_str(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DomainTag":
        if not isinstance(data, Mapping):
            raise DomainSeparationError("BAD_DOMAIN_DICT", "domain mapping expected")
        raw_proto = data.get("protocol")
        if isinstance(raw_proto, ProtocolId):
            proto = raw_proto
        elif type(raw_proto) is str:
            try:
                proto = ProtocolId(raw_proto)
            except ValueError as exc:
                raise DomainSeparationError(
                    "UNKNOWN_PROTOCOL_ID",
                    f"unknown protocol {raw_proto!r}",
                ) from exc
        else:
            raise DomainSeparationError("UNKNOWN_PROTOCOL_ID", "missing or invalid protocol")
        return cls(
            protocol=proto,
            role=data.get("role", ""),
            network=data.get("network", ""),
            contract_id=data.get("contract_id", ""),
            version=data.get("version", DEFAULT_DOMAIN_VERSION),
        )

    @classmethod
    def parse(cls, raw: bytes) -> "DomainTag":
        """Strictly parse and validate canonical SHRINCVM-08 wire context bytes."""
        if type(raw) is not bytes:
            raise DomainSeparationError(
                "RAW_DOMAIN_NOT_BYTES",
                f"expected bytes, got {type(raw).__name__}",
            )
        if not (1 <= len(raw) <= MAX_WIRE_CONTEXT_BYTES):
            raise DomainSeparationError(
                "RAW_DOMAIN_LENGTH",
                f"raw context length {len(raw)} outside 1..{MAX_WIRE_CONTEXT_BYTES}",
            )
        if is_legacy_context(raw):
            raise DomainSeparationError(
                "LEGACY_CONTEXT_REJECTED",
                "legacy SHRINCVM-01..07 signing context rejected by v8 parser",
            )
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise DomainSeparationError("NON_ASCII_DOMAIN", "wire context must be strict ASCII") from exc

        parts = text.split(":")
        if len(parts) != 6:
            raise DomainSeparationError(
                "MALFORMED_DOMAIN_SEGMENTS",
                f"expected 6 colon-separated fields, got {len(parts)}",
                details={"segment_count": len(parts)},
            )
        prefix, version, proto_str, role, network, contract_id = parts
        if prefix != WIRE_PREFIX:
            raise DomainSeparationError(
                "BAD_DOMAIN_PREFIX",
                f"expected prefix {WIRE_PREFIX!r}, got {prefix!r}",
            )
        try:
            proto = ProtocolId(proto_str)
        except ValueError as exc:
            raise DomainSeparationError(
                "UNKNOWN_PROTOCOL_ID",
                f"unknown protocol {proto_str!r}",
                details={"protocol": proto_str},
            ) from exc

        tag = cls(
            protocol=proto,
            role=role,
            network=network,
            contract_id=contract_id,
            version=version,
        )
        if tag.to_bytes() != raw:
            raise DomainSeparationError("NON_CANONICAL_DOMAIN", "parsed domain did not round-trip byte-identically")
        return tag


__all__ = [
    "ALLOWED_NETWORKS",
    "DEFAULT_DOMAIN_VERSION",
    "DomainTag",
    "LEGACY_SHRINCVM_CONTEXTS",
    "MAX_CONTRACT_ID_LEN",
    "MAX_PURPOSE_LEN",
    "MAX_ROLE_LEN",
    "MAX_WIRE_CONTEXT_BYTES",
    "ProtocolId",
    "WIRE_PREFIX",
    "is_legacy_context",
]
