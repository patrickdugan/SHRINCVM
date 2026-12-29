"""Public-fixture signer with a modeled store and external current checkpoint.

Memory objects represent ordered storage writes. The model provides no durable
hardware, distributed coordination or secret isolation. Each test schedule has
its own state history for the deliberately public fixture key.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .authority import Checkpoint, JournalError, LeafJournal, _strict_json_loads
from .integration import SIGNING_CONTEXT, ShrincsAdapter
from .transcript import PROFILE, Transcript

STATELESS_BUDGET = 2**40
MAX_OUTPUTS = 64


class SigningError(ValueError):
    """A fixture signing request violates the state or profile contract."""


@dataclass(frozen=True)
class StorageCheckpoint:
    version: int
    digest: str
    journal_checkpoint: Checkpoint


@dataclass
class MemoryStore:
    image: bytes | None = None


@dataclass
class TrustedAnchor:
    """Externally current state is assumed by the recovery experiment."""
    checkpoint: StorageCheckpoint | None = None


def _encoded(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class GuardedSigner:
    def __init__(self, adapter: ShrincsAdapter, secret_key: bytes, public_key: bytes,
                 store: MemoryStore, anchor: TrustedAnchor):
        ref = adapter.reference
        if (type(secret_key) is not bytes or len(secret_key) != 82
                or type(public_key) is not bytes or len(public_key) != 48
                or ref.shrincs_pubkey_from_seckey(secret_key) != public_key
                or secret_key[64:66] != bytes([ref.FXMSS_SHAPE_BALANCED, 2])):
            raise SigningError("KEY_PROFILE_MISMATCH")
        self.adapter, self._secret_key, self.public_key = adapter, secret_key, public_key
        self.store, self.anchor = store, anchor
        self.key_id = hashlib.sha256(public_key).hexdigest()
        self.reference_calls = 0
        self.events: list[dict] = []
        if store.image is None and anchor.checkpoint is None:
            journal = LeafJournal(self.key_id, 4)
            self._save({"version": -1, "key_id": self.key_id, "profile": PROFILE,
                        "journal": {}, "outputs": {}, "stateless_calls": 0}, journal)
        self._load()

    def _load(self) -> tuple[dict, LeafJournal]:
        image, checkpoint = self.store.image, self.anchor.checkpoint
        if type(image) is not bytes or not isinstance(checkpoint, StorageCheckpoint):
            raise SigningError("STORAGE_UNAVAILABLE")
        if len(image) > 4 * 1024 * 1024 or hashlib.sha256(image).hexdigest() != checkpoint.digest:
            raise SigningError("STORAGE_CHECKPOINT_MISMATCH")
        try:
            state = _strict_json_loads(image)
            if not isinstance(state, dict) or set(state) != {"version", "key_id", "profile", "journal", "outputs", "stateless_calls"}:
                raise SigningError("STORAGE_SCHEMA")
            if type(state["version"]) is not int or state["version"] != checkpoint.version:
                raise SigningError("STORAGE_VERSION")
            if type(state["key_id"]) is not str or type(state["profile"]) is not str or state["key_id"] != self.key_id or state["profile"] != PROFILE:
                raise SigningError("STORAGE_KEY_SCOPE")
            if type(state["journal"]) is not dict:
                raise SigningError("STORAGE_SCHEMA")
            if type(state["outputs"]) is not dict or len(state["outputs"]) > MAX_OUTPUTS:
                raise SigningError("STORAGE_OUTPUTS")
            if type(state["stateless_calls"]) is not int or not 0 <= state["stateless_calls"] <= STATELESS_BUDGET:
                raise SigningError("STATELESS_BUDGET")
            journal = LeafJournal.recover(_encoded(state["journal"]), checkpoint.journal_checkpoint)
            if journal.key_id != self.key_id or journal.leaf_count != 4:
                raise SigningError("JOURNAL_KEY_SCOPE")
            return state, journal
        except (TypeError, KeyError, ValueError, UnicodeDecodeError) as exc:
            if isinstance(exc, SigningError):
                raise
            raise SigningError("STORAGE_PARSE:" + str(exc)) from exc

    def _save(self, state: dict, journal: LeafJournal) -> None:
        state["version"] += 1
        state["journal"] = json.loads(journal.snapshot())
        image = _encoded(state)
        checkpoint = StorageCheckpoint(state["version"], hashlib.sha256(image).hexdigest(), journal.checkpoint)
        # A crash between these assignments makes the image disagree with its
        # anchor and recovery rejects. Freshness of the anchor is a premise.
        self.store.image = image
        self.anchor.checkpoint = checkpoint

    def snapshot(self) -> dict:
        state, journal = self._load()
        return {"store_version": state["version"], "store_digest": self.anchor.checkpoint.digest,
                "journal_sequence": journal.checkpoint.sequence,
                "consumed_leaves": [i for i in range(4) if journal.state(i) is not None],
                "cached_outputs": len(state["outputs"]), "stateless_calls": state["stateless_calls"]}

    def sign(self, transcript: Transcript, counter: int, *, stop_at: str | None = None) -> bytes:
        if type(counter) is not int or not 0 <= counter <= 4:
            raise SigningError("COUNTER_RANGE")
        if stop_at not in (None, "after_burn", "after_sign"):
            raise SigningError("FAULT_POINT")
        if transcript.profile != PROFILE or transcript.signing_key != self.public_key.hex():
            raise SigningError("REQUEST_KEY_SCOPE")
        message = transcript.encode()
        request_id = hashlib.sha256(SIGNING_CONTEXT + b"\x00" + message).hexdigest()
        state, journal = self._load()
        cached = state["outputs"].get(request_id)
        if cached is not None:
            try:
                if not isinstance(cached, dict) or set(cached) != {"counter", "message_hex", "signature_hex"}:
                    raise SigningError("CACHE_SCHEMA")
                if (
                    type(cached["counter"]) is not int
                    or cached["counter"] != counter
                    or type(cached["message_hex"]) is not str
                    or type(cached["signature_hex"]) is not str
                    or cached["message_hex"] != message.hex()
                ):
                    raise SigningError("CACHE_REQUEST_MISMATCH")
                signature = bytes.fromhex(cached["signature_hex"])
                if not self.adapter.verify(message, signature, self.public_key):
                    raise SigningError("CACHE_SIGNATURE_INVALID")
                if counter < 4:
                    if len(signature) != 564 or signature[0] != 253 or signature[17] != counter:
                        raise SigningError("CACHE_COMPONENT_MISMATCH")
                    leaf_state = journal.state(counter)
                    if leaf_state is None or leaf_state["status"] != "released":
                        raise SigningError("CACHE_JOURNAL_MISMATCH")
                    if journal.release(counter, message, SIGNING_CONTEXT, signature) != "CACHED_RELEASE":
                        raise SigningError("CACHE_JOURNAL_MISMATCH")
                else:
                    if transcript.component_policy != "stateful_or_stateless":
                        raise SigningError("STATELESS_FORBIDDEN")
                    if not signature or signature[0] != 255:
                        raise SigningError("CACHE_COMPONENT_MISMATCH")
                self.events.append({"event": "cached_release", "counter": counter})
                return signature
            except (TypeError, ValueError, KeyError) as exc:
                if isinstance(exc, SigningError):
                    raise
                raise SigningError("CACHE_INVALID:" + str(exc)) from exc
        if len(state["outputs"]) >= MAX_OUTPUTS:
            raise SigningError("FIXTURE_CACHE_LIMIT")
        if counter < 4:
            try:
                permission = journal.burn(counter, message, SIGNING_CONTEXT)
            except JournalError as exc:
                raise SigningError(str(exc)) from exc
            if permission != "NEW_BURN":
                raise SigningError("UNCERTAIN_OR_RELEASED_LEAF")
        else:
            if transcript.component_policy != "stateful_or_stateless":
                raise SigningError("STATELESS_FORBIDDEN")
            if any(journal.state(i) is None for i in range(4)):
                raise SigningError("STATEFUL_LEAVES_REMAIN")
            if state["stateless_calls"] >= STATELESS_BUDGET:
                raise SigningError("STATELESS_BUDGET")
            state["stateless_calls"] += 1
        self._save(state, journal)
        self.events.append({"event": "persist_attempt", "counter": counter, "version": state["version"]})
        if stop_at == "after_burn":
            raise SigningError("INJECTED_AFTER_BURN")
        self.events.append({"event": "invoke_reference", "counter": counter})
        self.reference_calls += 1
        signature = self.adapter.reference.shrincs_sign(message, SIGNING_CONTEXT, self._secret_key, counter, None)
        if isinstance(signature, self.adapter.reference.Err):
            raise SigningError("REFERENCE_SIGNING_ERROR")
        if type(signature) is not bytes or not self.adapter.verify(message, signature, self.public_key):
            raise SigningError("REFERENCE_OUTPUT_INVALID")
        if counter < 4:
            if len(signature) != 564 or signature[0] != 253 or signature[17] != counter:
                raise SigningError("REFERENCE_COMPONENT_MISMATCH")
        elif not signature or signature[0] != 255:
            raise SigningError("REFERENCE_COMPONENT_MISMATCH")
        if stop_at == "after_sign":
            raise SigningError("INJECTED_AFTER_SIGN")
        if counter < 4:
            journal.release(counter, message, SIGNING_CONTEXT, signature)
        state["outputs"][request_id] = {"counter": counter, "message_hex": message.hex(), "signature_hex": signature.hex()}
        self._save(state, journal)
        self.events.append({"event": "persist_output", "counter": counter, "version": state["version"]})
        return signature
