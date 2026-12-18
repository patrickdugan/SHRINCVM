"""Frozen SHRINCVM-02 transcript codec for a bounded host protocol.

Every accepted transcript has one ASCII JSON representation. Signature validity
and execution validity belong to the caller. This codec only establishes the
meaning and canonical bytes of a public statement.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, fields as dataclass_fields
from pathlib import Path
from typing import Any

from .dispute import Context, TraceTree, execute

PROTOCOL = "SHRINCVM"
VERSION = 1
PROFILE = "shrincs-v0.2.0-9a04e765-balanced2"
MAX_TRANSCRIPT_BYTES = 16384
CONTEXT_DOMAIN = b"SHRINCVM/transcript/context/v1\x00"
FIELDS = frozenset({
    "protocol", "version", "profile", "component_policy", "network",
    "funding_txid", "funding_vout", "destination_script", "amount_sat",
    "sequence", "contract_id", "session_id", "claimant", "challengers",
    "input_value", "program", "claimed_output", "trace_root", "deadline",
    "signing_key",
})
TAG_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/-")


class TranscriptError(ValueError):
    """A public statement fails the frozen transcript contract."""


def _integer(value: Any, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _hex(value: Any, minimum_bytes: int, maximum_bytes: int) -> bool:
    return (
        type(value) is str
        and minimum_bytes * 2 <= len(value) <= maximum_bytes * 2
        and len(value) % 2 == 0
        and all(c in "0123456789abcdef" for c in value)
    )


def _tag(value: Any) -> bool:
    return type(value) is str and 1 <= len(value) <= 64 and all(c in TAG_CHARS for c in value)


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _validate(value: Any) -> None:
    if type(value) is not dict or set(value) != FIELDS:
        raise TranscriptError("FIELD_SET")
    if value["protocol"] != PROTOCOL or type(value["protocol"]) is not str:
        raise TranscriptError("PROTOCOL")
    if type(value["version"]) is not int or value["version"] != VERSION:
        raise TranscriptError("VERSION")
    if type(value["profile"]) is not str or value["profile"] != PROFILE:
        raise TranscriptError("PROFILE")
    if type(value["component_policy"]) is not str or value["component_policy"] not in ("stateful_only", "stateful_or_stateless"):
        raise TranscriptError("COMPONENT_POLICY")
    if type(value["network"]) is not str or value["network"] not in ("regtest", "signet", "testnet", "mainnet"):
        raise TranscriptError("NETWORK")
    for name in ("funding_txid", "trace_root"):
        if not _hex(value[name], 32, 32):
            raise TranscriptError("HASH_FIELD")
    if not _hex(value["signing_key"], 48, 48):
        raise TranscriptError("SIGNING_KEY")
    if not _hex(value["destination_script"], 1, 256):
        raise TranscriptError("DESTINATION_SCRIPT")
    for name in ("funding_vout", "sequence"):
        if not _integer(value[name], 0, 2**32 - 1):
            raise TranscriptError("UINT32")
    if not _integer(value["amount_sat"], 0, 2100000000000000):
        raise TranscriptError("AMOUNT")
    for name in ("contract_id", "session_id", "claimant"):
        if not _tag(value[name]):
            raise TranscriptError("IDENTITY_TAG")
    actors = value["challengers"]
    if type(actors) is not list or not 1 <= len(actors) <= 16 or not all(_tag(x) for x in actors):
        raise TranscriptError("CHALLENGERS")
    if actors != sorted(set(actors)) or value["claimant"] in actors:
        raise TranscriptError("CHALLENGER_ORDER_OR_ROLES")
    for name in ("input_value", "claimed_output"):
        if not _integer(value[name], -(2**63), 2**63 - 1):
            raise TranscriptError("INT64")
    if not _integer(value["deadline"], 1, 2**63 - 1):
        raise TranscriptError("DEADLINE")
    program = value["program"]
    if type(program) is not list or not 1 <= len(program) <= 16:
        raise TranscriptError("PROGRAM")
    for instruction in program:
        if type(instruction) is not list or len(instruction) != 2:
            raise TranscriptError("INSTRUCTION")
        operation, operand = instruction
        if type(operation) is not str or operation not in ("ADD", "MUL") or not _integer(operand, -(2**63), 2**63 - 1):
            raise TranscriptError("INSTRUCTION")
    if len(_canonical(value)) > MAX_TRANSCRIPT_BYTES:
        raise TranscriptError("TRANSCRIPT_SIZE")


def _object(pairs: list[tuple[str, Any]]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise TranscriptError("DUPLICATE_FIELD")
        value[key] = item
    return value


def _forbidden_number(value: str):
    raise TranscriptError("NONINTEGER_JSON_NUMBER")


@dataclass(frozen=True)
class Transcript:
    protocol: str
    version: int
    profile: str
    component_policy: str
    network: str
    funding_txid: str
    funding_vout: int
    destination_script: str
    amount_sat: int
    sequence: int
    contract_id: str
    session_id: str
    claimant: str
    challengers: tuple[str, ...]
    input_value: int
    program: tuple[tuple[str, int], ...]
    claimed_output: int
    trace_root: str
    deadline: int
    signing_key: str

    def __post_init__(self) -> None:
        if type(self.challengers) is not tuple or type(self.program) is not tuple:
            raise TranscriptError("MUTABLE_TRANSCRIPT_FIELD")
        if any(type(instruction) is not tuple for instruction in self.program):
            raise TranscriptError("MUTABLE_TRANSCRIPT_FIELD")
        _validate(self.to_dict())

    @classmethod
    def from_dict(cls, value: dict) -> "Transcript":
        _validate(value)
        fields = dict(value)
        fields["challengers"] = tuple(value["challengers"])
        fields["program"] = tuple(tuple(instruction) for instruction in value["program"])
        return cls(**fields)

    @classmethod
    def decode(cls, encoded: bytes) -> "Transcript":
        if type(encoded) is not bytes or not 1 <= len(encoded) <= MAX_TRANSCRIPT_BYTES:
            raise TranscriptError("TRANSCRIPT_SIZE_OR_TYPE")
        try:
            value = json.loads(encoded.decode("ascii"), object_pairs_hook=_object,
                               parse_float=_forbidden_number, parse_constant=_forbidden_number)
        except TranscriptError:
            raise
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise TranscriptError("JSON_ENCODING") from exc
        transcript = cls.from_dict(value)
        if encoded != transcript.encode():
            raise TranscriptError("NONCANONICAL_ENCODING")
        return transcript

    def to_dict(self) -> dict:
        fields = {field.name: getattr(self, field.name) for field in dataclass_fields(self)}
        fields["challengers"] = list(self.challengers)
        fields["program"] = [list(instruction) for instruction in self.program]
        return fields

    def encode(self) -> bytes:
        return _canonical(self.to_dict())

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.encode()).hexdigest()

    def context(self) -> Context:
        fields = self.to_dict()
        del fields["trace_root"]
        del fields["claimed_output"]
        game_id = hashlib.sha256(CONTEXT_DOMAIN + _canonical(fields)).hexdigest()
        return Context(game_id, self.claimant, self.challengers, self.input_value, self.program, self.deadline)


def fixture_transcript(faulty: bool = False, session_id: str = "svm02-session-01") -> Transcript:
    """Build a public unsigned fixture using campaign-01's published test key."""
    root = Path(__file__).resolve().parents[2]
    baseline = json.loads((root / "research/shrincvm01/fixtures/reference_vectors.json").read_text())
    fields = {
        "protocol": PROTOCOL, "version": VERSION, "profile": PROFILE,
        "component_policy": "stateful_or_stateless", "network": "regtest",
        "funding_txid": "11" * 32, "funding_vout": 0,
        "destination_script": "0014" + "22" * 20, "amount_sat": 100000,
        "sequence": 4294967293, "contract_id": "svm02-contract-01",
        "session_id": session_id, "claimant": "claimant-A", "challengers": ["watcher-B"],
        "input_value": 2, "program": [["ADD", 3], ["MUL", 2], ["ADD", -1], ["MUL", 5]],
        "claimed_output": 0, "trace_root": "00" * 32, "deadline": 100,
        "signing_key": baseline["public_key_hex"],
    }
    provisional = Transcript.from_dict(fields)
    context = provisional.context()
    trace = (2, 5, 11, 10, 50) if faulty else execute(context)
    tree = TraceTree(context, trace)
    fields.update(trace_root=tree.root, claimed_output=trace[-1])
    return Transcript.from_dict(fields)


def fixture_vectors() -> dict:
    vectors = []
    for name, faulty in (("honest", False), ("false_transition", True)):
        transcript = fixture_transcript(faulty)
        vectors.append({
            "name": name, "transcript": transcript.to_dict(),
            "encoded_hex": transcript.encode().hex(), "sha256": transcript.digest,
            "encoded_bytes": len(transcript.encode()), "game_id": transcript.context().game_id,
            "context_digest": transcript.context().digest,
        })
    return {
        "schema_version": 1,
        "scope": "Public unsigned transcript fixtures frozen before the signature adapter; execution validity is checked by the dispute relation.",
        "encoding": "ASCII JSON; sorted keys; separators comma and colon; exact field set; no duplicate fields; canonical byte equality",
        "context_domain_hex": CONTEXT_DOMAIN.hex(),
        "max_transcript_bytes": MAX_TRANSCRIPT_BYTES,
        "vectors": vectors,
    }
