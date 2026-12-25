"""Structured typed exception hierarchy for SHRINCVM-08 unified authorization & state lifecycle.

Every error inherits from `UnifiedStateError` (a `ValueError` subclass for ergonomic
compatibility with existing `src/shrincvm`, `state`, and `protocols/*` callers) and carries
a deterministic machine-readable `code`, human-readable `message`, and structured `details`.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

from typing import Any


class UnifiedStateError(ValueError):
    """Base error for all SHRINCVM-08 unified domain, lifecycle, and invariant failures."""

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.code: str = str(code)
        self.message: str = str(message)
        self.details: dict[str, Any] = dict(details) if details else {}
        rendered = f"{self.code}: {self.message}" if self.message else self.code
        super().__init__(rendered)

    def to_dict(self) -> dict[str, Any]:
        return {
            "error_type": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "details": dict(self.details),
        }


class DomainSeparationError(UnifiedStateError):
    """Raised on malformed, oversized, injected, legacy-colliding, or mismatched `DomainTag`s."""


class RollbackDetectedError(UnifiedStateError):
    """Raised when a WAL, checkpoint sequence, or quorum counter detects state rollback or fork."""


class ConcurrencyFenceError(UnifiedStateError):
    """Raised on concurrent file-lock contention or stale/invalid monotonic fencing epochs."""


class LeafExhaustionError(UnifiedStateError):
    """Raised when all stateful FXMSS leaves are consumed and stateless fallback is disallowed."""


class EquivocationDetectedError(UnifiedStateError):
    """Raised when a stateful `(sf_root, leaf_height, leaf_index)` is reused on distinct messages/domains."""

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        slash_witness: dict[str, Any] | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(details) if details else {}
        if slash_witness is not None:
            merged["slash_witness"] = slash_witness
        self.slash_witness: dict[str, Any] | None = slash_witness
        super().__init__(code, message, details=merged)


class InvariantViolationError(UnifiedStateError):
    """Raised when a protocol-independent state transition violates one of INV-1..INV-7."""

    def __init__(
        self,
        invariant_id: str,
        message: str = "",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(details) if details else {}
        merged.setdefault("invariant_id", str(invariant_id))
        self.invariant_id: str = str(invariant_id)
        super().__init__(str(invariant_id), message, details=merged)


class QuorumFailureError(UnifiedStateError):
    """Raised when authenticated n-site redundancy cannot safely resolve or commit state."""


class PolicyViolationError(UnifiedStateError):
    """Raised on contract registration, profile, component policy, or key-isolation violations."""


__all__ = [
    "ConcurrencyFenceError",
    "DomainSeparationError",
    "EquivocationDetectedError",
    "InvariantViolationError",
    "LeafExhaustionError",
    "PolicyViolationError",
    "QuorumFailureError",
    "RollbackDetectedError",
    "UnifiedStateError",
]
