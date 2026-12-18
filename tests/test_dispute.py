"""Adversarial transcript checks for the finite dispute fixture."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shrincvm.dispute import (
    Context,
    Dispute,
    DisputeError,
    TraceTree,
    Witness,
    accepts_spend,
    authorization_statement,
    execute,
    fixture,
    run_cases,
    verify_membership,
)


def game(context, tree, output=None):
    output = tree.trace[-1] if output is None else output
    ledger = frozenset([authorization_statement(context, tree.root, output)])
    return Dispute(context, tree.root, output, ledger)


class DisputeTests(unittest.TestCase):
    def setUp(self):
        self.context, self.honest, self.faulty = fixture()

    def test_malformed_context_is_rejected_before_hashing(self):
        valid = {
            "game_id": "game-A",
            "claimant": "A",
            "challengers": ("B",),
            "input_value": 0,
            "program": (("ADD", 1),),
            "deadline": 10,
        }
        mutations = (
            {"game_id": 5},
            {"claimant": 6},
            {"game_id": ""},
            {"claimant": "A" * 129},
            {"game_id": "game A"},
            {"game_id": "game\u0301"},
            {"challengers": ["B"]},
            {"challengers": (["B"],)},
            {"challengers": (None,)},
            {"challengers": ("B", "B")},
            {"challengers": ("A",)},
            {"challengers": tuple(f"B{i}" for i in range(65))},
            {"program": [["ADD", 1]]},
            {"program": (["ADD", 1],)},
            {"deadline": 2**63},
        )
        for change in mutations:
            with self.subTest(change=change), self.assertRaises(DisputeError):
                Context(**{**valid, **change})

    def test_honest_trace_and_all_authentication_paths(self):
        self.assertEqual(execute(self.context), (2, 5, 10, 9, 45))
        for i in range(len(self.honest.trace)):
            self.assertTrue(verify_membership(self.context, self.honest.root, self.honest.witness(i)))
        instance = game(self.context, self.honest)
        for i in range(len(self.context.program)):
            self.assertEqual(instance.challenge_step("watcher-B", self.honest.witness(i), self.honest.witness(i + 1), 1), "STEP_VALID")
        self.assertEqual(instance.settle(100), "SETTLED_CLAIMANT")

    def test_one_false_transition_yields_challenger_verdict(self):
        instance = game(self.context, self.faulty)
        self.assertEqual(instance.challenge_step("watcher-B", self.faulty.witness(1), self.faulty.witness(2), 1), "FRAUD_PROVED")
        self.assertEqual(instance.settle(1), "SETTLED_CHALLENGER")
        self.assertEqual(instance.settle(100), "SETTLED_CHALLENGER")

    def test_witness_mutations_cannot_create_fraud(self):
        valid = self.honest.witness(2)
        mutations = (
            Witness(valid.index, valid.value + 1, valid.siblings),
            Witness(valid.index + 1, valid.value, valid.siblings),
            Witness(valid.index, valid.value, valid.siblings[:-1]),
            Witness(valid.index, valid.value, ("0" * 64,) + valid.siblings[1:]),
        )
        for witness in mutations:
            self.assertFalse(verify_membership(self.context, self.honest.root, witness))
        with self.assertRaisesRegex(DisputeError, "BAD_MEMBERSHIP"):
            game(self.context, self.honest).challenge_step("watcher-B", self.honest.witness(1), mutations[0], 1)

    def test_challenges_require_adjacent_states(self):
        with self.assertRaisesRegex(DisputeError, "NONADJACENT_WITNESS"):
            game(self.context, self.faulty).challenge_step("watcher-B", self.faulty.witness(0), self.faulty.witness(2), 1)

    def test_context_substitution_changes_authority_and_membership(self):
        other = Context("other-game", self.context.claimant, self.context.challengers, self.context.input_value, self.context.program, self.context.deadline)
        statement = authorization_statement(self.context, self.honest.root, 45)
        with self.assertRaisesRegex(DisputeError, "AUTHORIZATION_MISSING"):
            Dispute(other, self.honest.root, 45, frozenset([statement]))
        self.assertFalse(verify_membership(other, self.honest.root, self.honest.witness(0)))

    def test_root_and_declared_output_are_authenticated(self):
        statement = authorization_statement(self.context, self.honest.root, 45)
        for root, output in ((self.faulty.root, 45), (self.honest.root, 46)):
            with self.assertRaisesRegex(DisputeError, "AUTHORIZATION_MISSING"):
                Dispute(self.context, root, output, frozenset([statement]))

    def test_input_and_output_boundaries(self):
        invalid_start = TraceTree(self.context, (3, 6, 12, 11, 55))
        self.assertEqual(game(self.context, invalid_start).challenge_boundary("watcher-B", invalid_start.witness(0), 1), "FRAUD_PROVED")
        self.assertEqual(game(self.context, self.honest, 999).challenge_boundary("watcher-B", self.honest.witness(4), 1), "FRAUD_PROVED")

    def test_watcher_role_and_exact_deadline(self):
        instance = game(self.context, self.faulty)
        with self.assertRaisesRegex(DisputeError, "UNAUTHORIZED_CHALLENGER"):
            instance.challenge_step("outsider", self.faulty.witness(1), self.faulty.witness(2), 1)
        with self.assertRaisesRegex(DisputeError, "CHALLENGE_EXPIRED"):
            instance.challenge_step("watcher-B", self.faulty.witness(1), self.faulty.witness(2), 100)
        with self.assertRaisesRegex(DisputeError, "SETTLEMENT_TOO_EARLY"):
            instance.settle(99)
        self.assertEqual(instance.settle(100), "SETTLED_CLAIMANT")

    def test_absent_watcher_allows_false_claim_in_model(self):
        self.assertNotEqual(self.faulty.trace[-1], execute(self.context)[-1])
        self.assertEqual(game(self.context, self.faulty).settle(100), "SETTLED_CLAIMANT")

    def test_ecc_alternative_branch_bypasses_pq_requirement(self):
        self.assertTrue(accepts_spend(False, True, "pq_or_ecc"))
        self.assertFalse(accepts_spend(False, True, "pq_required"))
        self.assertFalse(accepts_spend(False, True, "pq_and_ecc"))

    def test_integer_bounds_reject_oversized_execution(self):
        context = Context("overflow", "A", ("B",), 2**62, (("MUL", 4),), 2)
        with self.assertRaisesRegex(DisputeError, "INTEGER_OVERFLOW"):
            execute(context)

    def test_receipt_contains_complete_fraud_openings(self):
        receipt = run_cases()
        self.assertEqual(receipt, run_cases())
        json.dumps(receipt)
        self.assertEqual(receipt["status"], "PASS")
        self.assertFalse(receipt["bitcoin_enforcement"])
        self.assertFalse(receipt["production_qualified"])
        for side in ("left", "right"):
            data = receipt["fraud_witness"][side]
            witness = Witness(data["index"], data["value"], tuple(data["siblings"]))
            self.assertTrue(verify_membership(self.context, self.faulty.root, witness))


if __name__ == "__main__":
    unittest.main()
