"""Independent admission/recovery checks against committed public signatures.

The suite generates the public fixture key once. It reuses stored signatures and
injects pre-invocation interruptions without generating additional signatures.
"""

import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.authority import LeafJournal
from shrincvm.dispute import TraceTree, execute
from shrincvm.integration import AdmissionError, AdmissionGate, SIGNING_CONTEXT, ShrincsAdapter
from shrincvm.signing import GuardedSigner, MemoryStore, SigningError, StorageCheckpoint, TrustedAnchor
from shrincvm.transcript import PROFILE, Transcript


class IntegrationReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reference = Path(os.environ.get("SHRINCVM_REFERENCE", ROOT / ".deps/shrincs-bip"))
        vectors = ROOT / "research/shrincvm02/fixtures/signed_transcripts.json"
        if not (reference / "impl/shrincs.py").is_file() or not vectors.is_file():
            raise unittest.SkipTest("review checks require pinned source and campaign-02 signature fixtures")
        data = json.loads(vectors.read_text())
        cls.adapter = ShrincsAdapter(reference)
        cls.vectors = {v["name"]: v for v in data["vectors"]}
        cls.pk = bytes.fromhex(data["public_key_hex"])
        cls.other_key = data["other_key"]
        result = cls.adapter.reference.shrincs_keygen(
            bytes.fromhex(data["public_test_seed_hex"]),
            bytes([cls.adapter.reference.FXMSS_SHAPE_BALANCED, 2]),
        )
        if isinstance(result, cls.adapter.reference.Err):
            raise AssertionError("public fixture key generation failed")
        cls.sk, regenerated_pk = result
        if regenerated_pk != cls.pk:
            raise AssertionError("committed signing fixture key differs from its published seed")

    def vector(self, name="honest"):
        value = self.vectors[name]
        encoded = bytes.fromhex(value["encoded_hex"])
        return Transcript.decode(encoded), encoded, bytes.fromhex(value["signature_hex"])

    def gate(self):
        transcript, _, _ = self.vector()
        return AdmissionGate(self.adapter, transcript, self.pk)

    def stored_fixture(self, *, wrong_journal_key=False):
        """Construct an authenticated public store fixture without signing.

        Tests which deliberately change this fixture's trusted checkpoint model
        a malformed producer record, rather than an attacker changing a fresh
        trusted anchor.
        """
        transcript, encoded, signature = self.vector()
        key_id = hashlib.sha256(self.pk).hexdigest()
        journal = LeafJournal("different-public-key" if wrong_journal_key else key_id, 4)
        journal.burn(0, encoded, SIGNING_CONTEXT)
        journal.release(0, encoded, SIGNING_CONTEXT, signature)
        request_id = hashlib.sha256(SIGNING_CONTEXT + b"\x00" + encoded).hexdigest()
        state = {
            "version": 2, "key_id": key_id, "profile": PROFILE,
            "journal": json.loads(journal.snapshot()), "stateless_calls": 0,
            "outputs": {request_id: {"counter": 0, "message_hex": encoded.hex(), "signature_hex": signature.hex()}},
        }
        return state, journal, request_id, transcript, signature

    def provision(self, state, journal):
        image = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        store = MemoryStore(image)
        anchor = TrustedAnchor(StorageCheckpoint(state["version"], hashlib.sha256(image).hexdigest(), journal.checkpoint))
        return store, anchor

    def test_signed_false_claim_keeps_execution_challenge(self):
        transcript, encoded, signature = self.vector("false_transition")
        self.assertNotEqual(execute(transcript.context())[-1], transcript.claimed_output)
        admission = self.gate().admit(encoded, signature, now=0)
        faulty_tree = TraceTree(transcript.context(), (2, 5, 11, 10, 50))
        self.assertEqual(faulty_tree.root, transcript.trace_root)
        self.assertEqual(admission.game.challenge_step("watcher-B", faulty_tree.witness(1), faulty_tree.witness(2), 20), "FRAUD_PROVED")
        self.assertEqual(admission.game.settle(20), "SETTLED_CHALLENGER")

    def test_replay_after_settlement_returns_existing_game(self):
        _, encoded, signature = self.vector()
        gate = self.gate()
        first = gate.admit(encoded, signature, now=0)
        self.assertEqual(first.game.settle(100), "SETTLED_CLAIMANT")
        before = gate.snapshot()
        repeated = gate.admit(encoded, signature, now=101)
        self.assertIs(repeated, first)
        self.assertEqual(gate.snapshot(), before)

    def test_invalid_signature_cannot_borrow_an_admission(self):
        _, encoded, signature = self.vector()
        gate = self.gate()
        gate.admit(encoded, signature, now=0)
        before = gate.snapshot()
        invalid = [b"", signature[:-1], signature + b"\x00", signature[:-1] + bytes([signature[-1] ^ 1])]
        for candidate in invalid:
            with self.subTest(length=len(candidate)), self.assertRaises(AdmissionError):
                gate.admit(encoded, candidate, now=101)
            self.assertEqual(gate.snapshot(), before)

    def test_valid_conflicting_claim_cannot_replace_session(self):
        _, encoded, signature = self.vector()
        _, false_encoded, false_signature = self.vector("false_transition")
        gate = self.gate()
        gate.admit(encoded, signature, now=0)
        before = gate.snapshot()
        with self.assertRaisesRegex(AdmissionError, "SESSION_ALREADY_ADMITTED"):
            gate.admit(false_encoded, false_signature, now=1)
        self.assertEqual(gate.snapshot(), before)

    def test_first_admission_requires_complete_remaining_window(self):
        _, encoded, signature = self.vector()
        self.gate().admit(encoded, signature, now=90)
        for now in [91, 100, 101, True, -1, 1.5, 2**63]:
            gate = self.gate()
            before = gate.snapshot()
            with self.subTest(now=now), self.assertRaises(AdmissionError):
                gate.admit(encoded, signature, now=now)
            self.assertEqual(gate.snapshot(), before)

    def test_trusted_policy_copies_mutable_caller_containers(self):
        original, encoded, signature = self.vector()
        supplied = original.to_dict()
        expected = Transcript.from_dict(supplied)
        gate = AdmissionGate(self.adapter, expected, self.pk)
        supplied["amount_sat"] += 1
        supplied["program"][0][1] += 1
        gate.admit(encoded, signature, now=0)
        before = gate.snapshot()
        altered = Transcript.from_dict(supplied)
        with self.assertRaisesRegex(AdmissionError, "POLICY_CONTEXT_MISMATCH"):
            gate.admit(altered.encode(), signature, now=1)
        self.assertEqual(gate.snapshot(), before)

    def test_valid_signature_from_another_session_rejects(self):
        _, encoded, signature = self.vector("session2")
        self.assertTrue(self.adapter.verify(encoded, signature, self.pk))
        gate = self.gate()
        before = gate.snapshot()
        with self.assertRaisesRegex(AdmissionError, "POLICY_CONTEXT_MISMATCH"):
            gate.admit(encoded, signature, now=0)
        self.assertEqual(gate.snapshot(), before)

    def test_public_key_requires_independent_policy_agreement(self):
        expected, _, _ = self.vector()
        altered_key = bytes([self.pk[0] ^ 1]) + self.pk[1:]
        with self.assertRaisesRegex(AdmissionError, "POLICY_PUBLIC_KEY"):
            AdmissionGate(self.adapter, expected, altered_key)

    def test_valid_foreign_key_signature_cannot_self_authorize(self):
        foreign = self.other_key
        encoded = bytes.fromhex(foreign["encoded_hex"])
        signature = bytes.fromhex(foreign["signature_hex"])
        public_key = bytes.fromhex(foreign["public_key_hex"])
        self.assertTrue(self.adapter.verify(encoded, signature, public_key))
        gate = self.gate()
        before = gate.snapshot()
        with self.assertRaisesRegex(AdmissionError, "POLICY_CONTEXT_MISMATCH"):
            gate.admit(encoded, signature, now=0)
        self.assertEqual(gate.snapshot(), before)

    def test_stored_signature_survives_recovery_without_signing(self):
        state, journal, _, transcript, signature = self.stored_fixture()
        store, anchor = self.provision(state, journal)
        for _ in range(2):
            recovered = GuardedSigner(self.adapter, self.sk, self.pk, store, anchor)
            before = recovered.snapshot()
            self.assertEqual(recovered.sign(transcript, 0), signature)
            self.assertEqual(recovered.reference_calls, 0)
            self.assertEqual(recovered.snapshot(), before)

    def test_changed_output_image_rejects_under_current_checkpoint(self):
        state, journal, request_id, _, _ = self.stored_fixture()
        store, anchor = self.provision(state, journal)
        state["outputs"][request_id]["signature_hex"] = "00"
        store.image = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
        with self.assertRaisesRegex(SigningError, "STORAGE_CHECKPOINT_MISMATCH"):
            GuardedSigner(self.adapter, self.sk, self.pk, store, anchor)

    def test_recovery_rechecks_cached_signature_relation(self):
        state, journal, request_id, transcript, _ = self.stored_fixture()
        state["outputs"][request_id]["signature_hex"] = self.vectors["false_transition"]["signature_hex"]
        store, anchor = self.provision(state, journal)
        recovered = GuardedSigner(self.adapter, self.sk, self.pk, store, anchor)
        before = recovered.snapshot()
        with self.assertRaisesRegex(SigningError, "CACHE_SIGNATURE_INVALID"):
            recovered.sign(transcript, 0)
        self.assertEqual(recovered.reference_calls, 0)
        self.assertEqual(recovered.snapshot(), before)

    def test_recovered_journal_must_belong_to_same_key(self):
        state, journal, _, _, _ = self.stored_fixture(wrong_journal_key=True)
        store, anchor = self.provision(state, journal)
        with self.assertRaisesRegex(SigningError, "JOURNAL_KEY_SCOPE"):
            GuardedSigner(self.adapter, self.sk, self.pk, store, anchor)

    def test_leaf_scope_spans_sessions_with_shared_store(self):
        transcript, _, _ = self.vector()
        other, _, _ = self.vector("session2")
        store, anchor = MemoryStore(), TrustedAnchor()
        first = GuardedSigner(self.adapter, self.sk, self.pk, store, anchor)
        with self.assertRaisesRegex(SigningError, "INJECTED_AFTER_BURN"):
            first.sign(transcript, 0, stop_at="after_burn")
        recovered = GuardedSigner(self.adapter, self.sk, self.pk, store, anchor)
        before = recovered.snapshot()
        with self.assertRaisesRegex(SigningError, "LEAF_ALREADY_BOUND"):
            recovered.sign(other, 0)
        self.assertEqual(first.reference_calls + recovered.reference_calls, 0)
        self.assertEqual(recovered.snapshot(), before)

    def test_stateless_attempts_are_counted_before_invocation(self):
        transcript, _, _ = self.vector()
        signer = GuardedSigner(self.adapter, self.sk, self.pk, MemoryStore(), TrustedAnchor())
        before = signer.snapshot()
        with self.assertRaisesRegex(SigningError, "STATEFUL_LEAVES_REMAIN"):
            signer.sign(transcript, 4)
        self.assertEqual(signer.snapshot(), before)
        for counter in range(4):
            with self.assertRaisesRegex(SigningError, "INJECTED_AFTER_BURN"):
                signer.sign(transcript, counter, stop_at="after_burn")
        for attempt in range(1, 3):
            with self.assertRaisesRegex(SigningError, "INJECTED_AFTER_BURN"):
                signer.sign(transcript, 4, stop_at="after_burn")
            self.assertEqual(signer.snapshot()["stateless_calls"], attempt)
        self.assertEqual(signer.reference_calls, 0)


if __name__ == "__main__":
    unittest.main()
