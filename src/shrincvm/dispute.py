"""Small committed-trace dispute model for the SHRINCVM curriculum.

SHA-256 hashes bind public toy data. Authentication is an explicit prevalidated
ledger assumption. There is no SHRINCS verification, Bitcoin script execution,
garbling, bisection, collateral accounting or cryptographic security reduction.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any


class DisputeError(ValueError):
    """Rejected public transcript."""


def _hash(domain: str, value: Any) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(domain.encode() + b"\x00" + data).hexdigest()


def _integer(value: Any) -> bool:
    return type(value) is int and -(2**63) <= value < 2**63


def _identifier(value: Any) -> bool:
    """Identity tags have one spelling: 1..128 ASCII letters, digits or ._:/-."""
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/-" for c in value)
    )


@dataclass(frozen=True)
class Context:
    game_id: str
    claimant: str
    challengers: tuple[str, ...]
    input_value: int
    program: tuple[tuple[str, int], ...]
    deadline: int

    def __post_init__(self) -> None:
        if not _identifier(self.game_id) or not _identifier(self.claimant):
            raise DisputeError("BAD_IDENTITY_TAG")
        if (
            type(self.challengers) is not tuple
            or not 1 <= len(self.challengers) <= 64
            or not all(_identifier(actor) for actor in self.challengers)
        ):
            raise DisputeError("BAD_CHALLENGER_SET")
        if len(set(self.challengers)) != len(self.challengers) or self.claimant in self.challengers:
            raise DisputeError("AMBIGUOUS_ROLES")
        if not _integer(self.input_value) or not _integer(self.deadline) or self.deadline <= 0:
            raise DisputeError("BAD_CONTEXT")
        if type(self.program) is not tuple or not 1 <= len(self.program) <= 16:
            raise DisputeError("PROGRAM_OUT_OF_BOUNDS")
        for instruction in self.program:
            if type(instruction) is not tuple or len(instruction) != 2:
                raise DisputeError("BAD_INSTRUCTION")
            operation, operand = instruction
            if operation not in ("ADD", "MUL") or not _integer(operand):
                raise DisputeError("BAD_INSTRUCTION")

    @property
    def digest(self) -> str:
        return _hash("SHRINCVM/dispute/context/v1", asdict(self))


def step(value: int, instruction: tuple[str, int]) -> int:
    operation, operand = instruction
    if operation not in ("ADD", "MUL") or not _integer(value) or not _integer(operand):
        raise DisputeError("BAD_INSTRUCTION")
    result = value + operand if operation == "ADD" else value * operand
    if not _integer(result):
        raise DisputeError("INTEGER_OVERFLOW")
    return result


def execute(context: Context) -> tuple[int, ...]:
    trace = [context.input_value]
    for instruction in context.program:
        trace.append(step(trace[-1], instruction))
    return tuple(trace)


@dataclass(frozen=True)
class Witness:
    index: int
    value: int
    siblings: tuple[str, ...]


def _leaf(context: Context, index: int, value: int) -> str:
    return _hash("SHRINCVM/dispute/leaf/v1", [context.digest, index, value])


def _node(left: str, right: str) -> str:
    return _hash("SHRINCVM/dispute/node/v1", [left, right])


class TraceTree:
    def __init__(self, context: Context, trace: tuple[int, ...]) -> None:
        if len(trace) != len(context.program) + 1 or not all(_integer(x) for x in trace):
            raise DisputeError("BAD_TRACE_SHAPE")
        self.context, self.trace = context, trace
        width = 1 << (len(trace) - 1).bit_length()
        leaves = [_leaf(context, i, value) for i, value in enumerate(trace)]
        leaves.extend(_hash("SHRINCVM/dispute/padding/v1", [context.digest, i]) for i in range(len(trace), width))
        self.levels = [leaves]
        while len(self.levels[-1]) > 1:
            level = self.levels[-1]
            self.levels.append([_node(level[i], level[i + 1]) for i in range(0, len(level), 2)])
        self.root = self.levels[-1][0]

    def witness(self, index: int) -> Witness:
        if type(index) is not int or not 0 <= index < len(self.trace):
            raise DisputeError("BAD_WITNESS_INDEX")
        offset, siblings = index, []
        for level in self.levels[:-1]:
            siblings.append(level[offset ^ 1])
            offset //= 2
        return Witness(index, self.trace[index], tuple(siblings))


def verify_membership(context: Context, root: str, witness: Witness) -> bool:
    count = len(context.program) + 1
    if type(witness.index) is not int or not 0 <= witness.index < count or not _integer(witness.value):
        return False
    if len(witness.siblings) != (count - 1).bit_length():
        return False
    node, offset = _leaf(context, witness.index, witness.value), witness.index
    for sibling in witness.siblings:
        if not isinstance(sibling, str) or len(sibling) != 64 or any(c not in "0123456789abcdef" for c in sibling):
            return False
        node = _node(sibling, node) if offset & 1 else _node(node, sibling)
        offset //= 2
    return node == root


def authorization_statement(context: Context, root: str, claimed_output: int) -> str:
    """Public statement digest; a ledger entry is a model premise, not a signature."""
    return _hash("SHRINCVM/dispute/authorization/v1", [context.digest, root, claimed_output])


class Dispute:
    def __init__(
        self, context: Context, root: str, claimed_output: int, authenticated_statements: frozenset[str]
    ) -> None:
        if not isinstance(root, str) or len(root) != 64 or any(c not in "0123456789abcdef" for c in root):
            raise DisputeError("BAD_ROOT")
        if not _integer(claimed_output):
            raise DisputeError("BAD_OUTPUT")
        statement = authorization_statement(context, root, claimed_output)
        if statement not in authenticated_statements:
            raise DisputeError("AUTHORIZATION_MISSING")
        self.context, self.root, self.claimed_output = context, root, claimed_output
        self.verdict = "OPEN"

    def _eligible(self, actor: str, now: int) -> None:
        if actor not in self.context.challengers:
            raise DisputeError("UNAUTHORIZED_CHALLENGER")
        if type(now) is not int or now < 0:
            raise DisputeError("BAD_TIME")
        if self.verdict != "OPEN":
            raise DisputeError("GAME_CLOSED")
        if now >= self.context.deadline:
            raise DisputeError("CHALLENGE_EXPIRED")

    def challenge_step(self, actor: str, left: Witness, right: Witness, now: int) -> str:
        self._eligible(actor, now)
        if right.index != left.index + 1 or not 0 <= left.index < len(self.context.program):
            raise DisputeError("NONADJACENT_WITNESS")
        if not verify_membership(self.context, self.root, left) or not verify_membership(self.context, self.root, right):
            raise DisputeError("BAD_MEMBERSHIP")
        try:
            valid = step(left.value, self.context.program[left.index]) == right.value
        except DisputeError:
            valid = False
        if valid:
            return "STEP_VALID"
        self.verdict = "FRAUD"
        return "FRAUD_PROVED"

    def challenge_boundary(self, actor: str, witness: Witness, now: int) -> str:
        self._eligible(actor, now)
        if witness.index not in (0, len(self.context.program)):
            raise DisputeError("NOT_A_BOUNDARY")
        if not verify_membership(self.context, self.root, witness):
            raise DisputeError("BAD_MEMBERSHIP")
        expected = self.context.input_value if witness.index == 0 else self.claimed_output
        if witness.value == expected:
            return "BOUNDARY_VALID"
        self.verdict = "FRAUD"
        return "FRAUD_PROVED"

    def settle(self, now: int) -> str:
        if type(now) is not int or now < 0:
            raise DisputeError("BAD_TIME")
        if self.verdict.startswith("SETTLED_"):
            return self.verdict
        if self.verdict == "FRAUD":
            self.verdict = "SETTLED_CHALLENGER"
        elif now >= self.context.deadline:
            self.verdict = "SETTLED_CLAIMANT"
        else:
            raise DisputeError("SETTLEMENT_TOO_EARLY")
        return self.verdict


def accepts_spend(pq_authorized: bool, ecc_authorized: bool, policy: str) -> bool:
    """Explicit Boolean authority fixture; models no deployed Bitcoin opcode."""
    if type(pq_authorized) is not bool or type(ecc_authorized) is not bool:
        raise DisputeError("BAD_AUTHORIZATION_VALUE")
    if policy == "pq_required":
        return pq_authorized
    if policy == "pq_and_ecc":
        return pq_authorized and ecc_authorized
    if policy == "pq_or_ecc":
        return pq_authorized or ecc_authorized
    raise DisputeError("UNKNOWN_POLICY")


def fixture() -> tuple[Context, TraceTree, TraceTree]:
    context = Context("synthetic-game-A", "claimant-A", ("watcher-B",), 2, (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5)), 100)
    honest = TraceTree(context, execute(context))
    faulty = TraceTree(context, (2, 5, 11, 10, 50))
    return context, honest, faulty


def _game(context: Context, tree: TraceTree, output: int | None = None) -> Dispute:
    claimed_output = tree.trace[-1] if output is None else output
    ledger = frozenset([authorization_statement(context, tree.root, claimed_output)])
    return Dispute(context, tree.root, claimed_output, ledger)


def _error(call: Any) -> Any:
    try:
        observed = call()
        return observed if isinstance(observed, (str, bool, int)) else "ACCEPTED"
    except DisputeError as exc:
        return str(exc)


def run_cases() -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    def record(case_id: str, expected: Any, observed: Any) -> None:
        cases.append({"case_id": case_id, "expected": expected, "observed": observed, "pass": observed == expected})

    context, honest, faulty = fixture()
    game = _game(context, honest)
    record("honest_step", "STEP_VALID", game.challenge_step("watcher-B", honest.witness(1), honest.witness(2), 20))
    record("early_settlement", "SETTLEMENT_TOO_EARLY", _error(lambda: game.settle(99)))
    record("honest_expiry", "SETTLED_CLAIMANT", game.settle(100))
    game = _game(context, faulty)
    record("invalid_step", "FRAUD_PROVED", game.challenge_step("watcher-B", faulty.witness(1), faulty.witness(2), 20))
    record("fraud_settlement", "SETTLED_CHALLENGER", game.settle(20))
    altered = Witness(2, 12, faulty.witness(2).siblings)
    record("modified_witness", "BAD_MEMBERSHIP", _error(lambda: _game(context, faulty).challenge_step("watcher-B", faulty.witness(1), altered, 20)))
    record("unauthorized_watcher", "UNAUTHORIZED_CHALLENGER", _error(lambda: _game(context, faulty).challenge_step("outsider", faulty.witness(1), faulty.witness(2), 20)))
    record("late_challenge", "CHALLENGE_EXPIRED", _error(lambda: _game(context, faulty).challenge_step("watcher-B", faulty.witness(1), faulty.witness(2), 100)))
    record("watcher_absence_negative_control", "SETTLED_CLAIMANT", _game(context, faulty).settle(100))
    other = Context("synthetic-game-B", context.claimant, context.challengers, context.input_value, context.program, context.deadline)
    original_ledger = frozenset([authorization_statement(context, honest.root, honest.trace[-1])])
    record("authorization_rebinding", "AUTHORIZATION_MISSING", _error(lambda: Dispute(other, honest.root, honest.trace[-1], original_ledger)))
    other_tree = TraceTree(other, execute(other))
    record("membership_rebinding", "BAD_MEMBERSHIP", _error(lambda: _game(other, other_tree).challenge_step("watcher-B", honest.witness(1), honest.witness(2), 20)))
    wrong_start = TraceTree(context, (3, 6, 12, 11, 55))
    record("wrong_input", "FRAUD_PROVED", _game(context, wrong_start).challenge_boundary("watcher-B", wrong_start.witness(0), 20))
    record("wrong_declared_output", "FRAUD_PROVED", _game(context, honest, 46).challenge_boundary("watcher-B", honest.witness(4), 20))
    record("legacy_ecc_branch_negative_control", True, accepts_spend(False, True, "pq_or_ecc"))
    record("required_pq_gate", False, accepts_spend(False, True, "pq_required"))
    return {
        "status": "PASS" if all(case["pass"] for case in cases) else "FAIL",
        "evidence_class": "model-only",
        "scope": "Finite committed integer trace and assumed authenticated statement ledger; host verdicts have no Bitcoin enforcement.",
        "context": asdict(context),
        "honest_trace": list(honest.trace),
        "faulty_trace": list(faulty.trace),
        "roots": {"honest": honest.root, "faulty": faulty.root},
        "fraud_witness": {"left": asdict(faulty.witness(1)), "right": asdict(faulty.witness(2))},
        "witness_knowledge": {
            "claimant": "Full proposed trace and every path; public program and context.",
            "watcher": "Public trace and paths supplied by this fixture; availability is assumed.",
            "verifier": "Context, authorized statement, commitment root and the two opened values with paths.",
        },
        "assumptions": [
            "The authenticated statement ledger is supplied as a premise.",
            "A permitted watcher obtains the trace and acts before the deadline.",
            "Root binding uses SHA-256 with no quantified security reduction here.",
        ],
        "cases": cases,
        "bitcoin_enforcement": False,
        "production_qualified": False,
    }
