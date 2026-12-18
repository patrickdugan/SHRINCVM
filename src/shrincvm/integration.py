"""Real SHRINCS verification at the bounded host dispute's admission boundary.

The caller provisions the expected key, context and clock. Challenger transport
and Bitcoin spending conditions remain outside this host API.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .dispute import Dispute, authorization_statement
from .reference import load_reference
from .transcript import Transcript, TranscriptError

SIGNING_CONTEXT = b"SHRINCVM:admission:v1"


class AdmissionError(ValueError):
    """The candidate has failed the configured admission policy."""


class ShrincsAdapter:
    def __init__(self, reference: Path):
        self.reference, self.provenance = load_reference(reference)

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        if type(message) is not bytes or type(signature) is not bytes or type(public_key) is not bytes:
            return False
        if not 1 <= len(signature) <= 5777 or len(public_key) != 48:
            return False
        return self.reference.shrincs_verify(message, signature, SIGNING_CONTEXT, public_key)


def signature_component(signature: bytes) -> str:
    if type(signature) is not bytes or not 1 <= len(signature) <= 5777:
        raise AdmissionError("SIGNATURE_ENCODING")
    return "stateless" if signature[0] == 255 else "stateful"


def policy_bytes(transcript: Transcript) -> bytes:
    fields = transcript.to_dict()
    del fields["trace_root"]
    del fields["claimed_output"]
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Admission:
    transcript: Transcript
    game: Dispute
    component: str
    signature_sha256: str


class AdmissionGate:
    """One independently provisioned session, with idempotent exact claim replay."""

    def __init__(self, adapter: ShrincsAdapter, expected: Transcript,
                 expected_public_key: bytes, minimum_challenge_ticks: int = 10):
        if type(expected_public_key) is not bytes or len(expected_public_key) != 48:
            raise AdmissionError("POLICY_PUBLIC_KEY")
        if expected.signing_key != expected_public_key.hex():
            raise AdmissionError("POLICY_PUBLIC_KEY")
        if type(minimum_challenge_ticks) is not int or not 1 <= minimum_challenge_ticks < 2**63:
            raise AdmissionError("POLICY_WINDOW")
        self._adapter = adapter
        self._public_key = expected_public_key
        self._policy = policy_bytes(expected)
        self._minimum_ticks = minimum_challenge_ticks
        self._admission: Admission | None = None

    def snapshot(self) -> dict:
        current = self._admission
        return {
            "policy_sha256": hashlib.sha256(self._policy).hexdigest(),
            "admissions": 0 if current is None else 1,
            "transcript_sha256": None if current is None else current.transcript.digest,
            "verdict": None if current is None else current.game.verdict,
        }

    def admit(self, encoded: bytes, signature: bytes, *, now: int) -> Admission:
        try:
            transcript = Transcript.decode(encoded)
        except TranscriptError as exc:
            raise AdmissionError("TRANSCRIPT:" + str(exc)) from exc
        if policy_bytes(transcript) != self._policy:
            raise AdmissionError("POLICY_CONTEXT_MISMATCH")
        if type(now) is not int or not 0 <= now < 2**63:
            raise AdmissionError("BAD_CLOCK")
        component = signature_component(signature)
        if component == "stateless" and transcript.component_policy != "stateful_or_stateless":
            raise AdmissionError("STATELESS_FORBIDDEN")
        if not self._adapter.verify(encoded, signature, self._public_key):
            raise AdmissionError("SIGNATURE_INVALID")
        # Verification precedes the replay branch. Invalid bytes cannot obtain a
        # prior successful admission through a digest-only cache lookup.
        if self._admission is not None:
            if self._admission.transcript.encode() != encoded:
                raise AdmissionError("SESSION_ALREADY_ADMITTED")
            return self._admission
        if transcript.deadline - now < self._minimum_ticks:
            raise AdmissionError("INSUFFICIENT_CHALLENGE_WINDOW")
        context = transcript.context()
        statement = authorization_statement(context, transcript.trace_root, transcript.claimed_output)
        game = Dispute(context, transcript.trace_root, transcript.claimed_output, frozenset([statement]))
        admission = Admission(transcript, game, component, hashlib.sha256(signature).hexdigest())
        self._admission = admission
        return admission
