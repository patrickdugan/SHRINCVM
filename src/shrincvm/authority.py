"""Finite model of a stateful signer's public burn journal.

The model stores public artifact digests. It never computes a signature. The
caller must treat NEW_BURN as the sole permission for a signing attempt and
persist each returned snapshot before invoking a signer. A trusted checkpoint
is external to the journal; a copied journal alone cannot detect rollback.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


class JournalError(ValueError):
    """A journal transition or recovered history violates the model."""


MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024


def _encoded(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _strict_json_loads(raw: bytes) -> Any:
    if type(raw) is not bytes or len(raw) > MAX_SNAPSHOT_BYTES:
        raise ValueError("invalid snapshot buffer")

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out

    def _reject_float(token: str) -> Any:
        raise ValueError(f"JSON float forbidden: {token}")

    def _reject_const(token: str) -> Any:
        raise ValueError(f"JSON constant forbidden: {token}")

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_duplicate_keys,
        parse_float=_reject_float,
        parse_constant=_reject_const,
    )


def _digest(domain: str, value: Any) -> str:
    return hashlib.sha256(domain.encode() + b"\x00" + _encoded(value)).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    """History position held by an independently trusted monotonic service."""

    sequence: int
    digest: str


class LeafJournal:
    """Single-process state model; neither storage nor hardware enforcement."""

    def __init__(self, key_id: str, leaf_count: int) -> None:
        if not isinstance(key_id, str) or not key_id or len(key_id) > 128:
            raise JournalError("BAD_KEY_ID")
        if type(leaf_count) is not int or not 1 <= leaf_count <= 65536:
            raise JournalError("BAD_LEAF_COUNT")
        self.key_id = key_id
        self.leaf_count = leaf_count
        self.events: list[dict[str, Any]] = []
        self._states: dict[int, dict[str, str]] = {}
        self._genesis = _digest(
            "SHRINCVM/journal/genesis/v1",
            {"key_id": key_id, "leaf_count": leaf_count},
        )

    @property
    def checkpoint(self) -> Checkpoint:
        return Checkpoint(
            len(self.events), self.events[-1]["digest"] if self.events else self._genesis
        )

    def _binding(self, leaf: int, message: bytes, context: bytes) -> str:
        if type(leaf) is not int or not 0 <= leaf < self.leaf_count:
            raise JournalError("LEAF_OUT_OF_RANGE")
        if not isinstance(message, bytes) or not isinstance(context, bytes):
            raise JournalError("MESSAGE_AND_CONTEXT_MUST_BE_BYTES")
        return _digest(
            "SHRINCVM/journal/binding/v1",
            {
                "key_id": self.key_id,
                "leaf": leaf,
                "message": message.hex(),
                "context": context.hex(),
            },
        )

    def _append(self, action: str, leaf: int, binding: str, artifact: str = "") -> None:
        event = {
            "sequence": len(self.events) + 1,
            "action": action,
            "leaf": leaf,
            "binding": binding,
            "artifact_digest": artifact,
        }
        previous = self.checkpoint.digest
        digest = _digest("SHRINCVM/journal/event/v1", {"previous": previous, "event": event})
        self.events.append({**event, "digest": digest})

    def burn(self, leaf: int, message: bytes, context: bytes) -> str:
        """Return NEW_BURN once; all recovery retries consume the existing leaf.

        A crash after NEW_BURN creates an uncertain leaf. Recovered callers must
        never interpret ALREADY_BURNED as permission to invoke signing again.
        """
        binding = self._binding(leaf, message, context)
        state = self._states.get(leaf)
        if state is not None:
            if state["binding"] != binding:
                raise JournalError("LEAF_ALREADY_BOUND")
            return "CACHED_RELEASE" if state["status"] == "released" else "ALREADY_BURNED"
        self._append("burn", leaf, binding)
        self._states[leaf] = {"binding": binding, "status": "burned", "artifact_digest": ""}
        return "NEW_BURN"

    def release(self, leaf: int, message: bytes, context: bytes, artifact: bytes) -> str:
        """Record a public fixture output only after its leaf has been burned.

        This transition models a successful single invocation. The model assumes
        a serialized caller. Multiple secret-key copies can bypass this API.
        """
        binding = self._binding(leaf, message, context)
        if not isinstance(artifact, bytes) or not artifact:
            raise JournalError("EMPTY_ARTIFACT")
        state = self._states.get(leaf)
        if state is None:
            raise JournalError("RELEASE_WITHOUT_BURN")
        if state["binding"] != binding:
            raise JournalError("LEAF_ALREADY_BOUND")
        artifact_digest = _digest("SHRINCVM/journal/artifact/v1", artifact.hex())
        if state["status"] == "released":
            if state["artifact_digest"] != artifact_digest:
                raise JournalError("CONFLICTING_RELEASE")
            return "CACHED_RELEASE"
        self._append("release", leaf, binding, artifact_digest)
        state.update(status="released", artifact_digest=artifact_digest)
        return "NEW_RELEASE"

    def state(self, leaf: int) -> dict[str, str] | None:
        """Expose a copy for audit receipts."""
        state = self._states.get(leaf)
        return dict(state) if state is not None else None

    def snapshot(self) -> bytes:
        return _encoded(
            {
                "version": 1,
                "key_id": self.key_id,
                "leaf_count": self.leaf_count,
                "events": self.events,
            }
        )

    @classmethod
    def recover(cls, snapshot: bytes, checkpoint: Checkpoint) -> "LeafJournal":
        """Reject truncation and divergent history against a trusted checkpoint."""
        if (
            not isinstance(checkpoint, Checkpoint)
            or type(checkpoint.sequence) is not int
            or checkpoint.sequence < 0
            or not _hex_digest(checkpoint.digest)
        ):
            raise JournalError("BAD_CHECKPOINT")
        if type(snapshot) is not bytes or len(snapshot) > MAX_SNAPSHOT_BYTES:
            raise JournalError("BAD_SNAPSHOT")
        try:
            payload = _strict_json_loads(snapshot)
            if not isinstance(payload, dict) or set(payload) != {"version", "key_id", "leaf_count", "events"}:
                raise JournalError("BAD_SNAPSHOT")
            if type(payload["version"]) is not int or payload["version"] != 1 or not isinstance(payload["events"], list):
                raise JournalError("BAD_SNAPSHOT")
            journal = cls(payload["key_id"], payload["leaf_count"])
            if len(payload["events"]) > 2 * journal.leaf_count:
                raise JournalError("BAD_EVENT_COUNT")
            if checkpoint.sequence > len(payload["events"]):
                raise JournalError("ROLLBACK_BEHIND_CHECKPOINT")
            checkpoint_seen = checkpoint.sequence == 0 and checkpoint.digest == journal._genesis
            for supplied in payload["events"]:
                if not isinstance(supplied, dict) or set(supplied) != {
                    "sequence", "action", "leaf", "binding", "artifact_digest", "digest"
                }:
                    raise JournalError("BAD_EVENT")
                leaf, binding = supplied["leaf"], supplied["binding"]
                if type(leaf) is not int or not 0 <= leaf < journal.leaf_count:
                    raise JournalError("BAD_EVENT")
                if (
                    not _hex_digest(binding)
                    or type(supplied["sequence"]) is not int
                    or supplied["sequence"] != len(journal.events) + 1
                ):
                    raise JournalError("BAD_EVENT")
                state = journal._states.get(leaf)
                if supplied["action"] == "burn":
                    if state is not None or supplied["artifact_digest"] != "":
                        raise JournalError("INVALID_BURN_HISTORY")
                    journal._states[leaf] = {
                        "binding": binding, "status": "burned", "artifact_digest": ""
                    }
                elif supplied["action"] == "release":
                    if (
                        state is None
                        or state["status"] != "burned"
                        or state["binding"] != binding
                        or not _hex_digest(supplied["artifact_digest"])
                    ):
                        raise JournalError("INVALID_RELEASE_HISTORY")
                    state.update(status="released", artifact_digest=supplied["artifact_digest"])
                else:
                    raise JournalError("BAD_EVENT_ACTION")
                journal._append(supplied["action"], leaf, binding, supplied["artifact_digest"])
                if journal.events[-1] != supplied:
                    raise JournalError("HISTORY_HASH_MISMATCH")
                if journal.checkpoint.sequence == checkpoint.sequence:
                    checkpoint_seen = journal.checkpoint.digest == checkpoint.digest
            if not checkpoint_seen:
                raise JournalError("CHECKPOINT_FORK")
            return journal
        except (TypeError, KeyError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            if isinstance(exc, JournalError):
                raise
            raise JournalError("BAD_SNAPSHOT") from exc


def _hex_digest(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _error(call: Any) -> str:
    try:
        observed = call()
        return observed if isinstance(observed, str) else "ACCEPTED"
    except JournalError as exc:
        return str(exc)


def run_cases() -> dict[str, Any]:
    """Reproduce the journal threat fixtures with public, nonsecret values."""
    cases: list[dict[str, Any]] = []

    def record(case_id: str, expected: Any, observed: Any) -> None:
        cases.append({"case_id": case_id, "expected": expected, "observed": observed, "pass": observed == expected})

    journal = LeafJournal("synthetic-key-A", 16)
    old_snapshot, old_checkpoint = journal.snapshot(), journal.checkpoint
    record("burn_before_release", "RELEASE_WITHOUT_BURN", _error(lambda: journal.release(0, b"m", b"game-A", b"public-output")))
    record("first_attempt", "NEW_BURN", journal.burn(0, b"m", b"game-A"))
    burned_checkpoint = journal.checkpoint
    recovered = LeafJournal.recover(journal.snapshot(), burned_checkpoint)
    record("crash_after_burn", "ALREADY_BURNED", recovered.burn(0, b"m", b"game-A"))
    record("conflicting_message", "LEAF_ALREADY_BOUND", _error(lambda: recovered.burn(0, b"m2", b"game-A")))
    record("transcript_substitution", "LEAF_ALREADY_BOUND", _error(lambda: recovered.burn(0, b"m", b"game-B")))
    record("successful_output", "NEW_RELEASE", journal.release(0, b"m", b"game-A", b"public-output"))
    before = journal.checkpoint
    record("duplicate_release", "CACHED_RELEASE", journal.release(0, b"m", b"game-A", b"public-output"))
    record("duplicate_has_no_event", before, journal.checkpoint)
    record("conflicting_output", "CONFLICTING_RELEASE", _error(lambda: journal.release(0, b"m", b"game-A", b"different-output")))
    record("trusted_checkpoint_blocks_rollback", "ROLLBACK_BEHIND_CHECKPOINT", _error(lambda: LeafJournal.recover(old_snapshot, burned_checkpoint)))
    fork = LeafJournal("synthetic-key-A", 16)
    fork.burn(0, b"different-message", b"game-A")
    record("same_length_fork", "CHECKPOINT_FORK", _error(lambda: LeafJournal.recover(fork.snapshot(), burned_checkpoint)))
    restored_without_freshness = LeafJournal.recover(old_snapshot, old_checkpoint)
    record("stale_checkpoint_allows_reuse_negative_control", "NEW_BURN", restored_without_freshness.burn(0, b"m2", b"game-B"))
    record("leaf_exhaustion_boundary", "LEAF_OUT_OF_RANGE", _error(lambda: journal.burn(16, b"m", b"game-A")))
    # Dataclasses become ordinary JSON values in the receipt.
    for case in cases:
        for key in ("expected", "observed"):
            if isinstance(case[key], Checkpoint):
                case[key] = {"sequence": case[key].sequence, "digest": case[key].digest}
    return {
        "status": "PASS" if all(case["pass"] for case in cases) else "FAIL",
        "evidence_class": "model-only",
        "scope": "Serialized public burn journal with externally trusted checkpoint; signing and durable storage are outside the model.",
        "assumptions": [
            "Persist burn and trusted checkpoint before a single secret signing invocation.",
            "Only NEW_BURN allows that invocation; a crash can strand a leaf.",
            "Caller serialization, secret non-clonability and checkpoint freshness require enforcement.",
        ],
        "cases": cases,
        "final_checkpoint": {"sequence": journal.checkpoint.sequence, "digest": journal.checkpoint.digest},
        "production_qualified": False,
    }
