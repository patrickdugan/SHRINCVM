"""Threat-model checks for the public burn-journal fixture."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shrincvm.authority import Checkpoint, JournalError, LeafJournal, run_cases


class AuthorityTests(unittest.TestCase):
    def test_release_requires_preceding_burn(self):
        journal = LeafJournal("key", 2)
        with self.assertRaisesRegex(JournalError, "RELEASE_WITHOUT_BURN"):
            journal.release(0, b"message", b"context", b"public-artifact")
        self.assertEqual(journal.checkpoint.sequence, 0)

    def test_single_permission_survives_recovery(self):
        journal = LeafJournal("key", 2)
        self.assertEqual(journal.burn(0, b"m", b"c"), "NEW_BURN")
        recovered = LeafJournal.recover(journal.snapshot(), journal.checkpoint)
        self.assertEqual(recovered.burn(0, b"m", b"c"), "ALREADY_BURNED")
        with self.assertRaisesRegex(JournalError, "LEAF_ALREADY_BOUND"):
            recovered.burn(0, b"different", b"c")

    def test_cached_release_is_idempotent_across_restart(self):
        journal = LeafJournal("key", 2)
        journal.burn(0, b"m", b"c")
        journal.release(0, b"m", b"c", b"output")
        snapshot, checkpoint = journal.snapshot(), journal.checkpoint
        recovered = LeafJournal.recover(snapshot, checkpoint)
        self.assertEqual(recovered.release(0, b"m", b"c", b"output"), "CACHED_RELEASE")
        self.assertEqual(recovered.burn(0, b"m", b"c"), "CACHED_RELEASE")
        self.assertEqual(recovered.snapshot(), snapshot)
        with self.assertRaisesRegex(JournalError, "CONFLICTING_RELEASE"):
            recovered.release(0, b"m", b"c", b"replacement")

    def test_binding_covers_context_and_leaf(self):
        journal = LeafJournal("key", 2)
        journal.burn(0, b"m", b"game-A")
        with self.assertRaisesRegex(JournalError, "LEAF_ALREADY_BOUND"):
            journal.burn(0, b"m", b"game-B")
        self.assertEqual(journal.burn(1, b"m", b"game-A"), "NEW_BURN")
        self.assertNotEqual(journal.state(0)["binding"], journal.state(1)["binding"])

    def test_checkpoint_prevents_truncation_and_same_length_fork(self):
        journal = LeafJournal("key", 2)
        stale = journal.snapshot()
        journal.burn(0, b"m", b"c")
        trusted = journal.checkpoint
        with self.assertRaisesRegex(JournalError, "ROLLBACK_BEHIND_CHECKPOINT"):
            LeafJournal.recover(stale, trusted)
        alternate = LeafJournal("key", 2)
        alternate.burn(0, b"other", b"c")
        with self.assertRaisesRegex(JournalError, "CHECKPOINT_FORK"):
            LeafJournal.recover(alternate.snapshot(), trusted)

    def test_stale_checkpoint_cannot_protect_against_rollback(self):
        journal = LeafJournal("key", 2)
        snapshot, old_trust = journal.snapshot(), journal.checkpoint
        journal.burn(0, b"first", b"c")
        rolled_back = LeafJournal.recover(snapshot, old_trust)
        self.assertEqual(rolled_back.burn(0, b"second", b"c"), "NEW_BURN")

    def test_checkpoint_accepts_extension_of_trusted_history(self):
        journal = LeafJournal("key", 2)
        journal.burn(0, b"m", b"c")
        checkpoint = journal.checkpoint
        journal.release(0, b"m", b"c", b"output")
        journal.burn(1, b"m", b"c")
        recovered = LeafJournal.recover(journal.snapshot(), checkpoint)
        self.assertEqual(recovered.checkpoint, journal.checkpoint)

    def test_history_tampering_and_key_swap_are_rejected(self):
        journal = LeafJournal("key", 2)
        journal.burn(0, b"m", b"c")
        payload = json.loads(journal.snapshot())
        payload["events"][0]["binding"] = "0" * 64
        with self.assertRaisesRegex(JournalError, "HISTORY_HASH_MISMATCH"):
            LeafJournal.recover(json.dumps(payload).encode(), journal.checkpoint)
        different_key = LeafJournal("other-key", 2)
        different_key.burn(0, b"m", b"c")
        with self.assertRaisesRegex(JournalError, "CHECKPOINT_FORK"):
            LeafJournal.recover(different_key.snapshot(), journal.checkpoint)

    def test_exhaustion_and_invalid_ranges(self):
        journal = LeafJournal("key", 1)
        journal.burn(0, b"m", b"c")
        for leaf in (-1, 1, True):
            with self.subTest(leaf=leaf), self.assertRaisesRegex(JournalError, "LEAF_OUT_OF_RANGE"):
                journal.burn(leaf, b"m", b"c")

    def test_malformed_checkpoint_and_sequence_are_rejected(self):
        journal = LeafJournal("key", 2)
        journal.burn(0, b"m", b"c")
        for checkpoint in (None, Checkpoint(True, journal.checkpoint.digest), Checkpoint(1, "bad")):
            with self.assertRaisesRegex(JournalError, "BAD_CHECKPOINT"):
                LeafJournal.recover(journal.snapshot(), checkpoint)
        payload = json.loads(journal.snapshot())
        payload["events"][0]["sequence"] = True
        with self.assertRaisesRegex(JournalError, "BAD_EVENT"):
            LeafJournal.recover(json.dumps(payload).encode(), journal.checkpoint)

    def test_receipt_is_deterministic_json(self):
        first, second = run_cases(), run_cases()
        self.assertEqual(first, second)
        json.dumps(first)
        self.assertEqual(first["status"], "PASS")
        self.assertFalse(first["production_qualified"])
        self.assertTrue(all(case["pass"] for case in first["cases"]))


if __name__ == "__main__":
    unittest.main()
