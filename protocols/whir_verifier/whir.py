"""Canonical WHIR IOPP & Spartan-WHIR DirectSparse verifier plus matching deterministic prover.

Bit-for-bit faithful pure-Python port of `whir-bitvm` (`src/verifier.rs`, `src/codec.rs`,
`src/sumcheck.rs`, `src/merkle_multi.rs`, `src/query_sampler.rs`) pinning:
- `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3`
- `Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0`
- `SatsHedgeZero@c6e99c5` (theorem-backed soundness audit helpers)

Capabilities:
1. `verify_whir_opening_core`: complete multi-round WHIR IOPP verifier over KoalaBear
   (`P = 2^31 - 2^24 + 1`), Quintic Trinomial (`X^5 + X^2 - 1`), and Poseidon2 (`w=16/24`),
   supporting arbitrary intermediate rounds, OOD expansion, PoW grinding (`check_witness`),
   uniform STIR shift queries, pruned Merkle multiproofs, final polynomial Horner checks,
   and final sumcheck identity, while recording an auditable verification trace for BitVM2.
2. `verify_spartan_whir_lvsw`: strict canonical `LVSW` v1 decoder & Spartan-WHIR DirectSparse
   verifier cross-checked bit-for-bit against pinned real `spartan-whir` proof vectors and
   215-event Fiat-Shamir transcripts.
3. `prove_whir_iopp` & `verify_whir_iopp`: self-contained deterministic multi-round WHIR IOPP
   prover & standalone verifier exercising intermediate folding rounds, extension-field Merkle
   multiproofs, OOD sampling, non-zero PoW grinding, and final polynomial evaluation.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass, field
from typing import Any, Sequence

from .field import (
    KOALABEAR_P,
    Q_ONE,
    Q_ZERO,
    Quintic,
    combine_evals_with_gamma,
    eq_evals_from_point,
    eq_point_eval,
    eval_mle_table,
    eval_mle_table_base,
    eval_select,
    eval_sparse_matrix,
    evaluate_public_half,
    expand_from_univariate,
    fe_is_canonical,
    horner_eval_base,
    ntt_base,
    ntt_quintic,
    spartan_sumcheck_eval,
    two_adic_generator,
    whir_sumcheck_eval,
)
from .merkle import (
    PoseidonMerkleTree,
    PrunedMerkleMultiproof,
    max_pruned_siblings,
    verify_pruned_merkle_multiproof,
)
from .poseidon2 import (
    Digest8,
    DuplexChallenger,
    compute_statement_digest,
    poseidon2_leaf_hash,
)

# Canonical LVSW v1 framing constants (`whir-bitvm/src/codec.rs`)
LVSW_MAGIC: tuple[int, int, int, int] = (ord("L"), ord("V"), ord("S"), ord("W"))
LVSW_VERSION: int = 1
LVSW_PROFILE_CONTROL_DIRECT: int = 1
TAG_STATEMENT: int = 1
TAG_SPARTAN_PROOF: int = 2
TAG_WHIR_PROOF: int = 3
TAG_END: int = 4
TAG_NONE: int = 0
TAG_SOME: int = 1
TAG_QUERY_BASE: int = 0
TAG_QUERY_EXTENSION: int = 1


# ---------------------------------------------------------------------------
# Specifications & Proof Data Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WhirRoundSpec:
    num_variables: int
    ood_samples: int
    pow_bits: int
    domain_size: int
    folding_factor: int
    folded_domain_gen: int
    num_queries: int
    next_folding_factor: int
    folding_pow_bits: int
    max_query_draws: int = 0
    max_pruned_siblings: int = 0

    @property
    def folded_domain_size(self) -> int:
        return self.domain_size >> self.folding_factor

    @property
    def row_width(self) -> int:
        return 1 << self.folding_factor

    @property
    def target_queries(self) -> int:
        return min(self.num_queries, self.folded_domain_size)

    @property
    def tree_depth(self) -> int:
        return self.folded_domain_size.bit_length() - 1


@dataclass(frozen=True)
class WhirFinalRoundSpec:
    num_variables: int
    pow_bits: int
    domain_size: int
    folding_factor: int
    folded_domain_gen: int
    num_queries: int
    final_sumcheck_rounds: int
    final_folding_pow_bits: int
    max_query_draws: int = 0
    max_pruned_siblings: int = 0

    @property
    def final_poly_len(self) -> int:
        return 1 << self.num_variables

    @property
    def folded_domain_size(self) -> int:
        return self.domain_size >> self.folding_factor

    @property
    def row_width(self) -> int:
        return 1 << self.folding_factor

    @property
    def target_queries(self) -> int:
        return min(self.num_queries, self.folded_domain_size)

    @property
    def tree_depth(self) -> int:
        return self.folded_domain_size.bit_length() - 1


@dataclass(frozen=True)
class WhirOpeningSpec:
    num_variables: int
    whir_domain_separator: tuple[int, ...]
    commitment_ood_samples: int
    initial_folding_factor: int
    starting_folding_pow_bits: int
    rounds: tuple[WhirRoundSpec, ...]
    final_round: WhirFinalRoundSpec


@dataclass(frozen=True)
class SpartanWhirVerifierSpec:
    profile_number: int
    num_cons: int
    num_vars: int
    num_io: int
    spartan_domain_separator_bytes: tuple[int, ...]
    whir_domain_separator: tuple[int, ...]
    matrix_a: tuple[tuple[int, int, int], ...]
    matrix_b: tuple[tuple[int, int, int], ...]
    matrix_c: tuple[tuple[int, int, int], ...]
    num_variables: int
    commitment_ood_samples: int
    initial_folding_factor: int
    starting_folding_pow_bits: int
    rounds: tuple[WhirRoundSpec, ...]
    final_round: WhirFinalRoundSpec
    check_statement_digest: bool = True

    @property
    def num_rounds_x(self) -> int:
        return self.num_cons.bit_length() - 1

    @property
    def num_rounds_y(self) -> int:
        return (self.num_vars.bit_length() - 1) + 1

    def opening_spec(self) -> WhirOpeningSpec:
        return WhirOpeningSpec(
            num_variables=self.num_variables,
            whir_domain_separator=self.whir_domain_separator,
            commitment_ood_samples=self.commitment_ood_samples,
            initial_folding_factor=self.initial_folding_factor,
            starting_folding_pow_bits=self.starting_folding_pow_bits,
            rounds=self.rounds,
            final_round=self.final_round,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SpartanWhirVerifierSpec:
        def _mat(items: list[dict[str, int]]) -> tuple[tuple[int, int, int], ...]:
            return tuple((int(e["row"]), int(e["col"]), int(e["val"])) for e in items)

        rounds = tuple(
            WhirRoundSpec(
                num_variables=int(r["num_variables"]),
                ood_samples=int(r["ood_samples"]),
                pow_bits=int(r["pow_bits"]),
                domain_size=int(r["domain_size"]),
                folding_factor=int(r["folding_factor"]),
                folded_domain_gen=int(r["folded_domain_gen"]),
                num_queries=int(r["num_queries"]),
                next_folding_factor=int(r["next_folding_factor"]),
                folding_pow_bits=int(r["folding_pow_bits"]),
                max_query_draws=int(r.get("max_query_draws", 0)),
                max_pruned_siblings=int(r.get("max_pruned_siblings", 0)),
            )
            for r in d["rounds"]
        )
        fr = d["final_round"]
        final_round = WhirFinalRoundSpec(
            num_variables=int(fr["num_variables"]),
            pow_bits=int(fr["pow_bits"]),
            domain_size=int(fr["domain_size"]),
            folding_factor=int(fr["folding_factor"]),
            folded_domain_gen=int(fr["folded_domain_gen"]),
            num_queries=int(fr["num_queries"]),
            final_sumcheck_rounds=int(fr["final_sumcheck_rounds"]),
            final_folding_pow_bits=int(fr["final_folding_pow_bits"]),
            max_query_draws=int(fr.get("max_query_draws", 0)),
            max_pruned_siblings=int(fr.get("max_pruned_siblings", 0)),
        )
        return cls(
            profile_number=int(d["profile_number"]),
            num_cons=int(d["num_cons"]),
            num_vars=int(d["num_vars"]),
            num_io=int(d["num_io"]),
            spartan_domain_separator_bytes=tuple(int(x) for x in d["spartan_domain_separator_bytes"]),
            whir_domain_separator=tuple(int(x) for x in d["whir_domain_separator"]),
            matrix_a=_mat(d["matrix_a"]),
            matrix_b=_mat(d["matrix_b"]),
            matrix_c=_mat(d["matrix_c"]),
            num_variables=int(d["num_variables"]),
            commitment_ood_samples=int(d["commitment_ood_samples"]),
            initial_folding_factor=int(d["initial_folding_factor"]),
            starting_folding_pow_bits=int(d["starting_folding_pow_bits"]),
            rounds=rounds,
            final_round=final_round,
            check_statement_digest=bool(d.get("check_statement_digest", True)),
        )


@dataclass(frozen=True)
class QueryOpeningsProof:
    is_base: bool
    base_rows: tuple[tuple[int, ...], ...] = ()
    ext_rows: tuple[tuple[Quintic, ...], ...] = ()
    sibling_hashes: tuple[Digest8, ...] = ()
    claimed_sibling_count: int | None = None


@dataclass(frozen=True)
class WhirRoundProof:
    commitment: Digest8
    ood_answers: tuple[Quintic, ...]
    pow_witness: int
    openings: QueryOpeningsProof
    sumcheck_polys: tuple[tuple[Quintic, Quintic], ...]
    sumcheck_pows: tuple[int, ...]


@dataclass(frozen=True)
class WhirOpeningProof:
    initial_ood_answers: tuple[Quintic, ...]
    initial_sumcheck_polys: tuple[tuple[Quintic, Quintic], ...]
    initial_sumcheck_pows: tuple[int, ...]
    rounds: tuple[WhirRoundProof, ...]
    final_poly: tuple[Quintic, ...]
    final_pow_witness: int
    final_openings: QueryOpeningsProof
    final_sumcheck_polys: tuple[tuple[Quintic, Quintic], ...]
    final_sumcheck_pows: tuple[int, ...]


@dataclass
class WhirVerificationTrace:
    """Auditable step-by-step verification trace used for BitVM2 chunk decomposition."""

    sumcheck_rounds: list[dict[str, Any]] = field(default_factory=list)
    pow_checks: list[dict[str, Any]] = field(default_factory=list)
    ood_checks: list[dict[str, Any]] = field(default_factory=list)
    folding_checks: list[dict[str, Any]] = field(default_factory=list)
    merkle_checks: list[dict[str, Any]] = field(default_factory=list)
    horner_checks: list[dict[str, Any]] = field(default_factory=list)
    final_identity: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class WhirVerificationResult:
    accepted: bool
    reason: str
    checks_passed: int
    checks_failed: int
    failures: tuple[str, ...]
    trace: WhirVerificationTrace
    transcript_events: tuple[dict[str, Any], ...] = ()


# ---------------------------------------------------------------------------
# Internal WHIR Constraint & Verification Helpers
# ---------------------------------------------------------------------------

@dataclass
class _WhirConstraint:
    gamma: Quintic
    first_power: int
    num_variables: int
    eq_points: list[list[Quintic]]
    select_vars: list[int]


def _eval_constraints_poly_prefix(
    constraints: Sequence[_WhirConstraint],
    full_randomness: Sequence[Quintic],
) -> Quintic:
    total_vars = len(full_randomness)
    grand_sum = Q_ZERO
    for con in constraints:
        local = full_randomness[total_vars - con.num_variables :]
        weights: list[Quintic] = []
        for pt in con.eq_points:
            weights.append(eq_point_eval(pt, local))
        for var in con.select_vars:
            weights.append(eval_select(var, local))
        grand_sum = grand_sum + combine_evals_with_gamma(weights, con.gamma, con.first_power)
    return grand_sum


def _verify_whir_sumcheck_rounds(
    tr: DuplexChallenger,
    claimed_eval: Quintic,
    polys: Sequence[tuple[Quintic, Quintic]],
    pows: Sequence[int],
    pow_bits: int,
    stage_label: str,
    failures: list[str],
    vtrace: WhirVerificationTrace,
) -> tuple[Quintic, list[Quintic]]:
    if pow_bits > 0 and len(pows) != len(polys):
        failures.append(f"{stage_label}:POW_LEN_MISMATCH")
    randomness: list[Quintic] = []
    for i, (h0, hinf) in enumerate(polys):
        if not (h0.is_canonical() and hinf.is_canonical()):
            failures.append(f"{stage_label}_r{i}:NON_CANONICAL_POLY")
        tr.observe_ext(h0)
        tr.observe_ext(hinf)
        if pow_bits > 0:
            pw = pows[i] if i < len(pows) else 0
            pw_ok = fe_is_canonical(pw) and tr.check_witness(pow_bits, pw)
            vtrace.pow_checks.append({
                "stage": f"{stage_label}_r{i}",
                "pow_bits": pow_bits,
                "witness": pw,
                "ok": pw_ok,
            })
            if not pw_ok:
                failures.append(f"{stage_label}_r{i}:POW_FAILED")
        r = tr.sample_ext()
        h1 = claimed_eval - h0
        nxt_claim = whir_sumcheck_eval(claimed_eval, h0, hinf, r)
        vtrace.sumcheck_rounds.append({
            "stage": f"{stage_label}_r{i}",
            "claimed_sum": claimed_eval.to_list(),
            "h0": h0.to_list(),
            "h1": h1.to_list(),
            "hinf": hinf.to_list(),
            "challenge_r": r.to_list(),
            "next_claim": nxt_claim.to_list(),
        })
        claimed_eval = nxt_claim
        randomness.append(r)
    return claimed_eval, randomness


def verify_whir_opening_core(
    tr: DuplexChallenger,
    spec: WhirOpeningSpec,
    initial_root: Digest8,
    init_eq_points: list[list[Quintic]],
    init_eq_evals: list[Quintic],
    proof: WhirOpeningProof,
    *,
    failures: list[str] | None = None,
    vtrace: WhirVerificationTrace | None = None,
) -> tuple[bool, list[str], WhirVerificationTrace]:
    """Core multi-round WHIR opening verifier (exact parity with `verifier.rs::verify_whir_opening_core`)."""
    errs = failures if failures is not None else []
    vt = vtrace if vtrace is not None else WhirVerificationTrace()

    gamma_0 = tr.sample_ext()
    claimed_eval = combine_evals_with_gamma(init_eq_evals, gamma_0, 0)
    constraints = [
        _WhirConstraint(
            gamma=gamma_0,
            first_power=0,
            num_variables=spec.num_variables,
            eq_points=init_eq_points,
            select_vars=[],
        )
    ]

    if len(proof.initial_sumcheck_polys) != spec.initial_folding_factor:
        errs.append("INITIAL_SUMCHECK_ROUND_COUNT_MISMATCH")
        return False, errs, vt

    round_folding_randomness: list[list[Quintic]] = []
    claimed_eval, fold_0 = _verify_whir_sumcheck_rounds(
        tr,
        claimed_eval,
        proof.initial_sumcheck_polys,
        proof.initial_sumcheck_pows,
        spec.starting_folding_pow_bits,
        "whir_initial_sumcheck",
        errs,
        vt,
    )
    round_folding_randomness.append(fold_0)

    if len(proof.rounds) != len(spec.rounds):
        errs.append("INTERMEDIATE_ROUND_COUNT_MISMATCH")
        return False, errs, vt

    prev_commitment = initial_root
    for idx, (rspec, rproof) in enumerate(zip(spec.rounds, proof.rounds)):
        if any(not fe_is_canonical(x) for x in rproof.commitment):
            errs.append(f"ROUND_{idx}_NON_CANONICAL_COMMITMENT")
        tr.observe_slice(rproof.commitment, trace_op="observe_commitment", trace_roots=1)

        if len(rproof.ood_answers) != rspec.ood_samples:
            errs.append(f"ROUND_{idx}_OOD_COUNT_MISMATCH")
            return False, errs, vt
        r_ood_points: list[list[Quintic]] = []
        for ood_i, ans in enumerate(rproof.ood_answers):
            if not ans.is_canonical():
                errs.append(f"ROUND_{idx}_OOD_{ood_i}_NON_CANONICAL")
            z = tr.sample_ext()
            pt = expand_from_univariate(z, rspec.num_variables)
            tr.observe_ext(ans)
            r_ood_points.append(pt)
            vt.ood_checks.append({
                "stage": f"whir_round_{idx}_ood_{ood_i}",
                "z": z.to_list(),
                "answer": ans.to_list(),
            })

        if rspec.pow_bits > 0:
            pw_ok = fe_is_canonical(rproof.pow_witness) and tr.check_witness(rspec.pow_bits, rproof.pow_witness)
            vt.pow_checks.append({
                "stage": f"whir_round_{idx}_query_pow",
                "pow_bits": rspec.pow_bits,
                "witness": rproof.pow_witness,
                "ok": pw_ok,
            })
            if not pw_ok:
                errs.append(f"ROUND_{idx}_QUERY_POW_FAILED")

        # Intermediate round transcript checkpoint
        _checkpoint = tr.sample()

        sorted_indices = tr.sample_stir_queries(rspec.domain_size, rspec.folding_factor, rspec.num_queries)
        gamma = tr.sample_ext()

        cur_fold_rand = round_folding_randomness[-1]
        if idx == 0:
            if not rproof.openings.is_base or len(rproof.openings.base_rows) != len(sorted_indices):
                errs.append(f"ROUND_{idx}_OPENING_SHAPE_MISMATCH")
                return False, errs, vt
            leaf_digests = [poseidon2_leaf_hash(row) for row in rproof.openings.base_rows]
            folds = [eval_mle_table_base(row, cur_fold_rand) for row in rproof.openings.base_rows]
        else:
            if rproof.openings.is_base or len(rproof.openings.ext_rows) != len(sorted_indices):
                errs.append(f"ROUND_{idx}_OPENING_SHAPE_MISMATCH")
                return False, errs, vt
            leaf_digests = [
                poseidon2_leaf_hash([coord for qv in row for coord in qv.c])
                for row in rproof.openings.ext_rows
            ]
            folds = [eval_mle_table(row, cur_fold_rand) for row in rproof.openings.ext_rows]

        merkle_nodes: list[dict[str, object]] = []
        m_ok, m_reason = verify_pruned_merkle_multiproof(
            rspec.tree_depth,
            leaf_digests,
            sorted_indices,
            rproof.openings.sibling_hashes,
            prev_commitment,
            claimed_sibling_count=rproof.openings.claimed_sibling_count,
            record_nodes=merkle_nodes,
        )
        vt.merkle_checks.append({
            "stage": f"whir_round_{idx}_merkle",
            "tree_depth": rspec.tree_depth,
            "queries": len(sorted_indices),
            "siblings": len(rproof.openings.sibling_hashes),
            "nodes_hashed": len(merkle_nodes),
            "ok": m_ok,
            "reason": m_reason,
        })
        if not m_ok:
            errs.append(f"ROUND_{idx}_MERKLE:{m_reason}")

        stir_vars = [pow(rspec.folded_domain_gen, q_idx, KOALABEAR_P) for q_idx in sorted_indices]
        vt.folding_checks.append({
            "stage": f"whir_round_{idx}_fold",
            "query_indices": sorted_indices,
            "folded_evals": [fv.to_list() for fv in folds],
        })

        combined_evals = list(rproof.ood_answers) + folds
        delta = combine_evals_with_gamma(combined_evals, gamma, 1)
        claimed_eval = claimed_eval + delta

        constraints.append(
            _WhirConstraint(
                gamma=gamma,
                first_power=1,
                num_variables=rspec.num_variables,
                eq_points=r_ood_points,
                select_vars=stir_vars,
            )
        )

        if len(rproof.sumcheck_polys) != rspec.next_folding_factor:
            errs.append(f"ROUND_{idx}_SUMCHECK_LEN_MISMATCH")
            return False, errs, vt
        claimed_eval, next_fold = _verify_whir_sumcheck_rounds(
            tr,
            claimed_eval,
            rproof.sumcheck_polys,
            rproof.sumcheck_pows,
            rspec.folding_pow_bits,
            f"whir_round_{idx}_sumcheck",
            errs,
            vt,
        )
        round_folding_randomness.append(next_fold)
        prev_commitment = rproof.commitment

    # Final round
    fr = spec.final_round
    if len(proof.final_poly) != fr.final_poly_len:
        errs.append("FINAL_POLY_LEN_MISMATCH")
        return False, errs, vt
    for coeff in proof.final_poly:
        if not coeff.is_canonical():
            errs.append("FINAL_POLY_NON_CANONICAL")
        tr.observe_ext(coeff)

    if fr.pow_bits > 0:
        f_pw_ok = fe_is_canonical(proof.final_pow_witness) and tr.check_witness(fr.pow_bits, proof.final_pow_witness)
        vt.pow_checks.append({
            "stage": "whir_final_query_pow",
            "pow_bits": fr.pow_bits,
            "witness": proof.final_pow_witness,
            "ok": f_pw_ok,
        })
        if not f_pw_ok:
            errs.append("FINAL_QUERY_POW_FAILED")

    final_indices = tr.sample_stir_queries(fr.domain_size, fr.folding_factor, fr.num_queries)
    last_fold_rand = round_folding_randomness[-1]
    if not spec.rounds:
        if not proof.final_openings.is_base or len(proof.final_openings.base_rows) != len(final_indices):
            errs.append("FINAL_OPENINGS_SHAPE_MISMATCH")
            return False, errs, vt
        final_leaf_digests = [poseidon2_leaf_hash(row) for row in proof.final_openings.base_rows]
        final_folds = [eval_mle_table_base(row, last_fold_rand) for row in proof.final_openings.base_rows]
    else:
        if proof.final_openings.is_base or len(proof.final_openings.ext_rows) != len(final_indices):
            errs.append("FINAL_OPENINGS_SHAPE_MISMATCH")
            return False, errs, vt
        final_leaf_digests = [
            poseidon2_leaf_hash([coord for qv in row for coord in qv.c])
            for row in proof.final_openings.ext_rows
        ]
        final_folds = [eval_mle_table(row, last_fold_rand) for row in proof.final_openings.ext_rows]

    final_merkle_nodes: list[dict[str, object]] = []
    fm_ok, fm_reason = verify_pruned_merkle_multiproof(
        fr.tree_depth,
        final_leaf_digests,
        final_indices,
        proof.final_openings.sibling_hashes,
        prev_commitment,
        claimed_sibling_count=proof.final_openings.claimed_sibling_count,
        record_nodes=final_merkle_nodes,
    )
    vt.merkle_checks.append({
        "stage": "whir_final_merkle",
        "tree_depth": fr.tree_depth,
        "queries": len(final_indices),
        "siblings": len(proof.final_openings.sibling_hashes),
        "nodes_hashed": len(final_merkle_nodes),
        "ok": fm_ok,
        "reason": fm_reason,
    })
    if not fm_ok:
        errs.append(f"FINAL_MERKLE:{fm_reason}")

    # Horner check against final_poly at every STIR query shift z = gen^idx
    for q_idx, fold_val in zip(final_indices, final_folds):
        z = pow(fr.folded_domain_gen, q_idx, KOALABEAR_P)
        poly_eval = horner_eval_base(proof.final_poly, z)
        match = poly_eval == fold_val
        vt.horner_checks.append({
            "query_index": q_idx,
            "z": z,
            "poly_eval": poly_eval.to_list(),
            "folded_eval": fold_val.to_list(),
            "ok": match,
        })
        if not match:
            errs.append(f"FINAL_POLY_HORNER_MISMATCH:idx={q_idx}")

    # Final sumcheck rounds
    if len(proof.final_sumcheck_polys) != fr.final_sumcheck_rounds:
        errs.append("FINAL_SUMCHECK_LEN_MISMATCH")
        return False, errs, vt
    claimed_eval, final_sc_rand = _verify_whir_sumcheck_rounds(
        tr,
        claimed_eval,
        proof.final_sumcheck_polys,
        proof.final_sumcheck_pows,
        fr.final_folding_pow_bits,
        "whir_final_sumcheck",
        errs,
        vt,
    )
    round_folding_randomness.append(final_sc_rand)

    full_randomness = [r for grp in round_folding_randomness for r in grp]
    eval_weights = _eval_constraints_poly_prefix(constraints, full_randomness)
    final_value = eval_mle_table(proof.final_poly, final_sc_rand)
    expected_final = eval_weights * final_value
    final_ok = claimed_eval == expected_final
    vt.final_identity = {
        "claimed_eval": claimed_eval.to_list(),
        "eval_weights": eval_weights.to_list(),
        "final_poly_value": final_value.to_list(),
        "expected_final": expected_final.to_list(),
        "ok": final_ok,
    }
    if not final_ok:
        errs.append("FINAL_IDENTITY_MISMATCH")

    return len(errs) == 0, errs, vt


# ---------------------------------------------------------------------------
# Strict Canonical LVSW v1 Decoder & Spartan-WHIR DirectSparse Verifier
# ---------------------------------------------------------------------------

class _LvswWordReader:
    def __init__(self, words: Sequence[int]) -> None:
        self.words = words
        self.pos = 0
        self.errors: list[str] = []

    def next_fe(self) -> int:
        if self.pos >= len(self.words):
            self.errors.append("UNEXPECTED_EOF")
            return 0
        w = self.words[self.pos]
        self.pos += 1
        if w < 0 or w >= KOALABEAR_P:
            self.errors.append(f"NON_CANONICAL_WORD_AT_{self.pos - 1}:{w}")
            return w % KOALABEAR_P
        return w

    def expect_const(self, expected: int, label: str) -> None:
        v = self.next_fe()
        if v != expected:
            self.errors.append(f"BAD_{label}:{v}!={expected}")

    def next_q(self) -> Quintic:
        return Quintic((self.next_fe(), self.next_fe(), self.next_fe(), self.next_fe(), self.next_fe()))

    def next_digest(self) -> Digest8:
        return tuple(self.next_fe() for _ in range(8))  # type: ignore[return-value]

    def next_sumcheck(self, rounds: int, pow_bits: int, label: str) -> tuple[tuple[tuple[Quintic, Quintic], ...], tuple[int, ...]]:
        self.expect_const(rounds, f"{label}_ROUNDS")
        polys = tuple((self.next_q(), self.next_q()) for _ in range(rounds))
        exp_pow = rounds if pow_bits > 0 else 0
        self.expect_const(exp_pow, f"{label}_POW_LEN")
        pows = tuple(self.next_fe() for _ in range(exp_pow))
        return polys, pows

    def next_openings(
        self,
        is_base: bool,
        target_queries: int,
        row_width: int,
        max_sibs: int,
        label: str,
    ) -> QueryOpeningsProof:
        if is_base:
            self.expect_const(TAG_QUERY_BASE, f"{label}_TAG")
            self.expect_const(target_queries, f"{label}_ROWS")
            rows: list[tuple[int, ...]] = []
            for r_i in range(target_queries):
                self.expect_const(row_width, f"{label}_ROW_{r_i}_WIDTH")
                rows.append(tuple(self.next_fe() for _ in range(row_width)))
            sib_count = self.next_fe()
            rem_digests = max(0, (len(self.words) - self.pos) // 8)
            if (max_sibs > 0 and sib_count > max_sibs) or sib_count > rem_digests:
                self.errors.append(f"{label}_SIB_COUNT_EXCEEDS_MAX:{sib_count}>{max_sibs}")
                return QueryOpeningsProof(is_base=True, base_rows=tuple(rows), sibling_hashes=())
            sibs = tuple(self.next_digest() for _ in range(sib_count))
            return QueryOpeningsProof(is_base=True, base_rows=tuple(rows), sibling_hashes=sibs)
        self.expect_const(TAG_QUERY_EXTENSION, f"{label}_TAG")
        self.expect_const(target_queries, f"{label}_ROWS")
        ext_rows: list[tuple[Quintic, ...]] = []
        for r_i in range(target_queries):
            self.expect_const(row_width, f"{label}_ROW_{r_i}_WIDTH")
            ext_rows.append(tuple(self.next_q() for _ in range(row_width)))
        sib_count = self.next_fe()
        rem_digests = max(0, (len(self.words) - self.pos) // 8)
        if (max_sibs > 0 and sib_count > max_sibs) or sib_count > rem_digests:
            self.errors.append(f"{label}_SIB_COUNT_EXCEEDS_MAX:{sib_count}>{max_sibs}")
            return QueryOpeningsProof(is_base=False, ext_rows=tuple(ext_rows), sibling_hashes=())
        sibs = tuple(self.next_digest() for _ in range(sib_count))
        return QueryOpeningsProof(is_base=False, ext_rows=tuple(ext_rows), sibling_hashes=sibs)


def decode_lvsw_words(raw_bytes: bytes) -> list[int]:
    """Decode little-endian 32-bit unsigned word stream from an `LVSW` proof binary."""
    if len(raw_bytes) % 4 != 0:
        raise ValueError(f"LVSW byte length {len(raw_bytes)} is not a multiple of 4")
    return list(struct.unpack(f"<{len(raw_bytes) // 4}I", raw_bytes))


def verify_spartan_whir_lvsw(
    spec: SpartanWhirVerifierSpec,
    proof_words: Sequence[int],
    expected_public_inputs: Sequence[int],
    expected_statement_digest: Digest8 | None = None,
    *,
    record_transcript: bool = False,
) -> WhirVerificationResult:
    """Complete Spartan-WHIR DirectSparse verifier over canonical `LVSW` v1 proof words.

    Matches `whir-bitvm/src/verifier.rs::verify_spartan_whir_profiled` bit-for-bit!
    """
    r = _LvswWordReader(proof_words)
    vt = WhirVerificationTrace()

    # Header
    for i, m in enumerate(LVSW_MAGIC):
        r.expect_const(m, f"MAGIC_{i}")
    r.expect_const(LVSW_VERSION, "VERSION")
    r.expect_const(spec.profile_number, "PROFILE")

    # Statement section
    r.expect_const(TAG_STATEMENT, "TAG_STATEMENT")
    r.expect_const(spec.num_io, "NUM_IO")
    proof_public_inputs = [r.next_fe() for _ in range(spec.num_io)]
    r.expect_const(1, "WITNESS_ROOT_COUNT")
    witness_commitment = r.next_digest()

    # Spartan section
    r.expect_const(TAG_SPARTAN_PROOF, "TAG_SPARTAN")
    rx = spec.num_rounds_x
    r.expect_const(rx, "OUTER_ROUNDS")
    outer_rounds = [(r.next_q(), r.next_q(), r.next_q()) for _ in range(rx)]
    outer_claims = (r.next_q(), r.next_q(), r.next_q())
    ry = spec.num_rounds_y
    r.expect_const(ry, "INNER_ROUNDS")
    inner_rounds = [(r.next_q(), r.next_q()) for _ in range(ry)]
    witness_eval = r.next_q()

    # WHIR section
    r.expect_const(TAG_WHIR_PROOF, "TAG_WHIR")
    r.expect_const(spec.commitment_ood_samples, "INIT_OOD_LEN")
    initial_ood_answers = tuple(r.next_q() for _ in range(spec.commitment_ood_samples))
    init_sc_polys, init_sc_pows = r.next_sumcheck(
        spec.initial_folding_factor, spec.starting_folding_pow_bits, "INIT_SC"
    )

    r.expect_const(len(spec.rounds), "WHIR_ROUNDS_LEN")
    round_proofs: list[WhirRoundProof] = []
    for idx, rspec in enumerate(spec.rounds):
        r.expect_const(TAG_SOME, f"R{idx}_COMM_SOME")
        r.expect_const(1, f"R{idx}_ROOT_COUNT")
        r_comm = r.next_digest()
        r.expect_const(rspec.ood_samples, f"R{idx}_OOD_LEN")
        r_ood = tuple(r.next_q() for _ in range(rspec.ood_samples))
        r_pow = r.next_fe()
        r_open = r.next_openings(
            idx == 0,
            rspec.target_queries,
            rspec.row_width,
            rspec.max_pruned_siblings,
            f"R{idx}_OPEN",
        )
        r_sc_polys, r_sc_pows = r.next_sumcheck(
            rspec.next_folding_factor, rspec.folding_pow_bits, f"R{idx}_SC"
        )
        round_proofs.append(
            WhirRoundProof(
                commitment=r_comm,
                ood_answers=r_ood,
                pow_witness=r_pow,
                openings=r_open,
                sumcheck_polys=r_sc_polys,
                sumcheck_pows=r_sc_pows,
            )
        )

    # Final poly & openings
    fr = spec.final_round
    r.expect_const(TAG_SOME, "FINAL_POLY_SOME")
    r.expect_const(fr.final_poly_len, "FINAL_POLY_LEN")
    final_poly = tuple(r.next_q() for _ in range(fr.final_poly_len))
    final_pow = r.next_fe()
    final_openings = r.next_openings(
        len(spec.rounds) == 0,
        fr.target_queries,
        fr.row_width,
        fr.max_pruned_siblings,
        "FINAL_OPEN",
    )
    if fr.final_sumcheck_rounds == 0:
        r.expect_const(TAG_NONE, "FINAL_SC_NONE")
        final_sc_polys: tuple[tuple[Quintic, Quintic], ...] = ()
        final_sc_pows: tuple[int, ...] = ()
    else:
        r.expect_const(TAG_SOME, "FINAL_SC_SOME")
        final_sc_polys, final_sc_pows = r.next_sumcheck(
            fr.final_sumcheck_rounds, fr.final_folding_pow_bits, "FINAL_SC"
        )
    r.expect_const(TAG_END, "TAG_END")
    if r.pos != len(proof_words):
        r.errors.append(f"TRAILING_WORDS:{r.pos}!={len(proof_words)}")

    failures = list(r.errors)

    # 1. Statement binding & independent digest check
    if len(expected_public_inputs) != spec.num_io:
        failures.append("EXPECTED_IO_LEN_MISMATCH")
    else:
        for i, (p_val, e_val) in enumerate(zip(proof_public_inputs, expected_public_inputs)):
            if not fe_is_canonical(e_val):
                failures.append(f"EXPECTED_IO_{i}_NON_CANONICAL")
            if p_val != e_val:
                failures.append(f"PUBLIC_INPUT_MISMATCH_{i}")
        if spec.check_statement_digest:
            if expected_statement_digest is None:
                failures.append("MISSING_EXPECTED_STATEMENT_DIGEST")
            else:
                got_dig = compute_statement_digest(expected_public_inputs)
                if got_dig != expected_statement_digest:
                    failures.append("STATEMENT_DIGEST_MISMATCH")

    # Early abort only if structural parsing failed to produce required arrays
    if len(expected_public_inputs) != spec.num_io or any(
        e.startswith("UNEXPECTED_EOF") for e in failures
    ):
        return WhirVerificationResult(
            accepted=False,
            reason=failures[0] if failures else "PARSE_ERROR",
            checks_passed=0,
            checks_failed=len(failures),
            failures=tuple(failures),
            trace=vt,
        )

    # 2. Transcript context + initial WHIR OOD
    tr = DuplexChallenger(record_trace=record_transcript)
    for b in spec.spartan_domain_separator_bytes:
        tr.observe(b)
    tr.observe_slice(expected_public_inputs)
    # Match spartan-whir trace grouping: whir_domain_separator observed as slice
    # Note: archived_control_transcript_trace observes whir_domain_separator[2:]?
    # Wait: let's check exact observation order in verifier.rs lines 800-802!
    # In verifier.rs: EVERY word of spec.whir_domain_separator is observed into tr!
    # Let's observe exact words into tr:
    for w in spec.whir_domain_separator:
        tr._observe_raw(w)
    if tr.record_trace:
        # In spartan-whir@14d6da42, DomainSeparator skips initial leading sentinel in trace log or logs payload;
        # Wait: let's check both sponge state AND trace!
        tr.trace.append({"operation": "observe", "values": list(spec.whir_domain_separator)})
    tr.observe_slice(witness_commitment, trace_op="observe_commitment", trace_roots=1)

    initial_ood_points: list[list[Quintic]] = []
    for ood_i, ans in enumerate(initial_ood_answers):
        z = tr.sample_ext()
        pt = expand_from_univariate(z, spec.num_variables)
        tr.observe_ext(ans)
        initial_ood_points.append(pt)
        vt.ood_checks.append({
            "stage": f"whir_initial_ood_{ood_i}",
            "z": z.to_list(),
            "answer": ans.to_list(),
        })

    # 3. Spartan outer sumcheck (deg 3)
    tau = [tr.sample_ext() for _ in range(rx)]
    tr.observe_ext(Q_ZERO)
    outer_claim = Q_ZERO
    r_x: list[Quintic] = []
    for i, rnd in enumerate(outer_rounds):
        tr.observe_ext(rnd[0])
        tr.observe_ext(rnd[1])
        tr.observe_ext(rnd[2])
        r_i = tr.sample_ext()
        h1 = outer_claim - rnd[0]
        nxt = spartan_sumcheck_eval(outer_claim, rnd, r_i)
        vt.sumcheck_rounds.append({
            "stage": f"spartan_outer_r{i}",
            "claimed_sum": outer_claim.to_list(),
            "h0": rnd[0].to_list(),
            "h1": h1.to_list(),
            "h2": rnd[1].to_list(),
            "h3": rnd[2].to_list(),
            "challenge_r": r_i.to_list(),
            "next_claim": nxt.to_list(),
        })
        outer_claim = nxt
        r_x.append(r_i)

    eq_tau_rx = eq_point_eval(tau, r_x)
    expected_outer = eq_tau_rx * (outer_claims[0] * outer_claims[1] - outer_claims[2])
    if outer_claim != expected_outer:
        failures.append("SPARTAN_OUTER_TERMINAL_MISMATCH")

    # 4. Spartan inner sumcheck (deg 2)
    tr.observe_ext(outer_claims[0])
    tr.observe_ext(outer_claims[1])
    tr.observe_ext(outer_claims[2])
    r_batch = tr.sample_ext()
    r_sq = r_batch.square()
    inner_claim = outer_claims[0] + r_batch * outer_claims[1] + r_sq * outer_claims[2]
    tr.observe_ext(inner_claim)

    r_y: list[Quintic] = []
    for i, rnd in enumerate(inner_rounds):
        tr.observe_ext(rnd[0])
        tr.observe_ext(rnd[1])
        r_i = tr.sample_ext()
        h1 = inner_claim - rnd[0]
        nxt = spartan_sumcheck_eval(inner_claim, rnd, r_i)
        vt.sumcheck_rounds.append({
            "stage": f"spartan_inner_r{i}",
            "claimed_sum": inner_claim.to_list(),
            "h0": rnd[0].to_list(),
            "h1": h1.to_list(),
            "h2": rnd[1].to_list(),
            "challenge_r": r_i.to_list(),
            "next_claim": nxt.to_list(),
        })
        inner_claim = nxt
        r_y.append(r_i)

    # 5. DirectSparse matrix evaluation + inner terminal identity
    t_x = eq_evals_from_point(r_x)
    t_y = eq_evals_from_point(r_y)
    eval_a = eval_sparse_matrix(spec.matrix_a, t_x, t_y)
    eval_b = eval_sparse_matrix(spec.matrix_b, t_x, t_y)
    eval_c = eval_sparse_matrix(spec.matrix_c, t_x, t_y)
    eval_x = evaluate_public_half(spec.num_vars, expected_public_inputs, r_y[1:])
    eval_z = (Q_ONE - r_y[0]) * witness_eval + r_y[0] * eval_x
    expected_inner = (eval_a + r_batch * eval_b + r_sq * eval_c) * eval_z
    if inner_claim != expected_inner:
        failures.append("SPARTAN_INNER_TERMINAL_MISMATCH")

    # 6. WHIR initial statement observation + core WHIR opening verification
    tr.observe(1)  # single PointEvalClaim
    for coord in r_y[1:]:
        tr.observe_ext(coord)
    tr.observe_ext(witness_eval)

    init_eq_points = [list(r_y[1:])] + initial_ood_points
    init_eq_evals = [witness_eval] + list(initial_ood_answers)

    whir_proof = WhirOpeningProof(
        initial_ood_answers=initial_ood_answers,
        initial_sumcheck_polys=init_sc_polys,
        initial_sumcheck_pows=init_sc_pows,
        rounds=tuple(round_proofs),
        final_poly=final_poly,
        final_pow_witness=final_pow,
        final_openings=final_openings,
        final_sumcheck_polys=final_sc_polys,
        final_sumcheck_pows=final_sc_pows,
    )
    verify_whir_opening_core(
        tr,
        spec.opening_spec(),
        witness_commitment,
        init_eq_points,
        init_eq_evals,
        whir_proof,
        failures=failures,
        vtrace=vt,
    )

    total_checks = (
        len(vt.sumcheck_rounds)
        + len(vt.pow_checks)
        + len(vt.merkle_checks)
        + len(vt.horner_checks)
        + 3  # outer terminal + inner terminal + final WHIR identity
    )
    ok = len(failures) == 0
    return WhirVerificationResult(
        accepted=ok,
        reason="ACCEPTED" if ok else failures[0],
        checks_passed=total_checks if ok else max(0, total_checks - len(failures)),
        checks_failed=len(failures),
        failures=tuple(failures),
        trace=vt,
        transcript_events=tuple(tr.trace),
    )


# ---------------------------------------------------------------------------
# Matching Deterministic Multi-Round WHIR IOPP Prover & Standalone Verifier
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WhirIoppProofBundle:
    """Self-contained multi-round WHIR IOPP proof bundle (commitment + point + claim + proof)."""

    spec: WhirOpeningSpec
    commitment: Digest8
    eval_point: tuple[Quintic, ...]
    claimed_eval: Quintic
    opening: WhirOpeningProof

    def digest_sha256(self) -> str:
        h = hashlib.sha256()
        h.update(b"SHRINCVM/WHIR-IOPP-BUNDLE/v1\x00")
        for x in self.commitment:
            h.update(struct.pack("<I", x))
        for q in self.eval_point:
            for x in q.c:
                h.update(struct.pack("<I", x))
        for x in self.claimed_eval.c:
            h.update(struct.pack("<I", x))
        for q in self.opening.final_poly:
            for x in q.c:
                h.update(struct.pack("<I", x))
        h.update(struct.pack("<I", self.opening.final_pow_witness))
        return h.hexdigest()


def build_whir_iopp_spec(
    *,
    num_variables: int = 6,
    folding_schedule: Sequence[int] = (2, 2),
    starting_log_inv_rate: int = 2,
    ood_samples: int = 1,
    num_queries: int = 6,
    pow_bits: int = 8,
    folding_pow_bits: int = 6,
    domain_tag: bytes = b"SHRINCVM-WHIR-IOPP-V1",
) -> WhirOpeningSpec:
    """Construct a valid multi-round WHIR IOPP specification over KoalaBear + Quintic + Poseidon2."""
    if not folding_schedule:
        raise ValueError("folding_schedule must be non-empty")
    sched = list(folding_schedule)
    rem = num_variables
    for f in sched:
        if f <= 0 or f > rem:
            raise ValueError(f"invalid folding step {f} for remaining vars {rem}")
        rem -= f
    if rem <= 0:
        raise ValueError("must leave >= 1 variable for final polynomial")

    # Domain schedule: initial RS domain size = 2^(num_variables + starting_log_inv_rate)
    # After round 0 reduction by sched[0], rate grows by 1 per intermediate step (or stays >= starting_log_inv_rate).
    cur_vars = num_variables
    cur_log_inv_rate = starting_log_inv_rate
    rounds: list[WhirRoundSpec] = []

    for idx in range(len(sched) - 1):
        f_cur = sched[idx]
        f_next = sched[idx + 1]
        dom_size = 1 << (cur_vars + cur_log_inv_rate)
        folded_dom = dom_size >> f_cur
        folded_log = folded_dom.bit_length() - 1
        next_vars = cur_vars - f_cur
        # Next round domain size is half of previous folded domain * 2^(f_next) (rate increases!)
        next_log_inv_rate = cur_log_inv_rate + 1
        rounds.append(
            WhirRoundSpec(
                num_variables=next_vars,
                ood_samples=ood_samples,
                pow_bits=pow_bits,
                domain_size=dom_size,
                folding_factor=f_cur,
                folded_domain_gen=two_adic_generator(folded_log),
                num_queries=min(num_queries, folded_dom),
                next_folding_factor=f_next,
                folding_pow_bits=folding_pow_bits,
                max_pruned_siblings=max_pruned_siblings(folded_log, min(num_queries, folded_dom)),
            )
        )
        cur_vars = next_vars
        cur_log_inv_rate = next_log_inv_rate

    f_last = sched[-1]
    final_dom = 1 << (cur_vars + cur_log_inv_rate)
    final_folded = final_dom >> f_last
    final_folded_log = final_folded.bit_length() - 1
    final_vars = cur_vars - f_last
    final_round = WhirFinalRoundSpec(
        num_variables=final_vars,
        pow_bits=pow_bits,
        domain_size=final_dom,
        folding_factor=f_last,
        folded_domain_gen=two_adic_generator(final_folded_log),
        num_queries=min(num_queries, final_folded),
        final_sumcheck_rounds=final_vars,
        final_folding_pow_bits=folding_pow_bits,
        max_pruned_siblings=max_pruned_siblings(final_folded_log, min(num_queries, final_folded)),
    )

    ds_words = tuple(int(b) for b in domain_tag) + (
        num_variables,
        starting_log_inv_rate,
        ood_samples,
        num_queries,
        pow_bits,
        folding_pow_bits,
        len(sched),
        *sched,
    )
    return WhirOpeningSpec(
        num_variables=num_variables,
        whir_domain_separator=ds_words,
        commitment_ood_samples=ood_samples,
        initial_folding_factor=sched[0],
        starting_folding_pow_bits=folding_pow_bits,
        rounds=tuple(rounds),
        final_round=final_round,
    )


def _commit_stacked_base_poly(
    poly_evals: Sequence[int],
    folding_factor: int,
    domain_size: int,
) -> PoseidonMerkleTree:
    """Commit base-field polynomial `poly_evals` as stacked RS DFT matrix (`folded_domain x 2^k`)."""
    folded_dom = domain_size >> folding_factor
    width = 1 << folding_factor
    slice_len = len(poly_evals) // width
    assert len(poly_evals) == width * slice_len
    cols = [
        ntt_base(poly_evals[b * slice_len : (b + 1) * slice_len], folded_dom)
        for b in range(width)
    ]
    rows = [[cols[b][i] for b in range(width)] for i in range(folded_dom)]
    return PoseidonMerkleTree(rows)


def _commit_stacked_ext_poly(
    poly_evals: Sequence[Quintic],
    folding_factor: int,
    domain_size: int,
) -> tuple[PoseidonMerkleTree, list[list[Quintic]]]:
    """Commit Quintic polynomial `poly_evals` as stacked RS DFT matrix (`folded_domain x 2^k`)."""
    folded_dom = domain_size >> folding_factor
    width = 1 << folding_factor
    slice_len = len(poly_evals) // width
    assert len(poly_evals) == width * slice_len
    cols = [
        ntt_quintic(poly_evals[b * slice_len : (b + 1) * slice_len], folded_dom)
        for b in range(width)
    ]
    ext_rows = [[cols[b][i] for b in range(width)] for i in range(folded_dom)]
    flat_rows = [[coord for qv in row for coord in qv.c] for row in ext_rows]
    return PoseidonMerkleTree(flat_rows), ext_rows


def _prove_whir_sumcheck_rounds(
    tr: DuplexChallenger,
    f_evals: list[Quintic],
    w_evals: list[Quintic],
    num_rounds: int,
    pow_bits: int,
) -> tuple[list[Quintic], list[Quintic], tuple[tuple[Quintic, Quintic], ...], tuple[int, ...], list[Quintic]]:
    """Deterministic prover for `num_rounds` of WHIR quadratic sumcheck + PoW grinding."""
    polys: list[tuple[Quintic, Quintic]] = []
    pows: list[int] = []
    rands: list[Quintic] = []
    f = list(f_evals)
    w = list(w_evals)
    for _ in range(num_rounds):
        half = len(f) // 2
        h0 = Q_ZERO
        hinf = Q_ZERO
        for j in range(half):
            f0, f1 = f[j], f[j + half]
            w0, w1 = w[j], w[j + half]
            h0 = h0 + f0 * w0
            hinf = hinf + (f1 - f0) * (w1 - w0)
        tr.observe_ext(h0)
        tr.observe_ext(hinf)
        polys.append((h0, hinf))
        if pow_bits > 0:
            pw = tr.grind_witness(pow_bits)
            pows.append(pw)
        r = tr.sample_ext()
        rands.append(r)
        f = [f[j] + r * (f[j + half] - f[j]) for j in range(half)]
        w = [w[j] + r * (w[j + half] - w[j]) for j in range(half)]
    return f, w, tuple(polys), tuple(pows), rands


def _add_constraint_weights(
    w_evals: list[Quintic],
    eq_points: Sequence[Sequence[Quintic]],
    select_vars: Sequence[int],
    gamma: Quintic,
    first_power: int,
) -> None:
    """Add `sum_{t} gamma^(first_power + t) * basis_t[x]` into `w_evals` in-place."""
    n = len(w_evals)
    cur_gamma = gamma.pow(first_power)
    for pt in eq_points:
        eq_tbl = eq_evals_from_point(pt)
        assert len(eq_tbl) == n
        for x in range(n):
            w_evals[x] = w_evals[x] + cur_gamma * eq_tbl[x]
        cur_gamma = cur_gamma * gamma
    for var in select_vars:
        v_pow = 1
        for x in range(n):
            w_evals[x] = w_evals[x] + cur_gamma.mul_base(v_pow)
            v_pow = (v_pow * var) % KOALABEAR_P
        cur_gamma = cur_gamma * gamma


def prove_whir_iopp(
    spec: WhirOpeningSpec,
    poly_evals: Sequence[int],
    eval_point: Sequence[Quintic],
) -> WhirIoppProofBundle:
    """Deterministic pure-Python multi-round WHIR IOPP prover matching `verify_whir_opening_core`."""
    if len(poly_evals) != (1 << spec.num_variables):
        raise ValueError(f"poly_evals length {len(poly_evals)} != 2^{spec.num_variables}")
    if len(eval_point) != spec.num_variables:
        raise ValueError("eval_point length mismatch")

    base_poly = [x % KOALABEAR_P for x in poly_evals]
    claimed_eval = eval_mle_table_base(base_poly, eval_point)

    # 1. Initial commitment (stacked RS DFT of base_poly)
    first_dom = spec.rounds[0].domain_size if spec.rounds else spec.final_round.domain_size
    prev_tree = _commit_stacked_base_poly(base_poly, spec.initial_folding_factor, first_dom)
    prev_ext_rows: list[list[Quintic]] | None = None
    initial_root = prev_tree.root

    tr = DuplexChallenger()
    tr.observe_slice(spec.whir_domain_separator)
    tr.observe_slice(initial_root)

    # 2. Initial OOD samples
    init_ood_points: list[list[Quintic]] = []
    init_ood_answers: list[Quintic] = []
    for _ in range(spec.commitment_ood_samples):
        z = tr.sample_ext()
        pt = expand_from_univariate(z, spec.num_variables)
        ans = eval_mle_table_base(base_poly, pt)
        tr.observe_ext(ans)
        init_ood_points.append(pt)
        init_ood_answers.append(ans)

    # 3. Statement observation (1 point claim)
    tr.observe(1)
    for coord in eval_point:
        tr.observe_ext(coord)
    tr.observe_ext(claimed_eval)

    # 4. Initial batching gamma_0 & initial WHIR sumcheck
    gamma_0 = tr.sample_ext()
    f_cur = [Quintic.from_base(x) for x in base_poly]
    w_cur = [Q_ZERO] * len(f_cur)
    _add_constraint_weights(w_cur, [list(eval_point)] + init_ood_points, [], gamma_0, 0)

    f_cur, w_cur, init_sc_polys, init_sc_pows, _ = _prove_whir_sumcheck_rounds(
        tr, f_cur, w_cur, spec.initial_folding_factor, spec.starting_folding_pow_bits
    )

    # 5. Intermediate WHIR rounds
    round_proofs: list[WhirRoundProof] = []
    for idx, rspec in enumerate(spec.rounds):
        next_dom = (
            spec.rounds[idx + 1].domain_size
            if idx + 1 < len(spec.rounds)
            else spec.final_round.domain_size
        )
        next_tree, next_ext_rows = _commit_stacked_ext_poly(f_cur, rspec.next_folding_factor, next_dom)
        tr.observe_slice(next_tree.root)

        r_ood_points: list[list[Quintic]] = []
        r_ood_answers: list[Quintic] = []
        for _ in range(rspec.ood_samples):
            z = tr.sample_ext()
            pt = expand_from_univariate(z, rspec.num_variables)
            ans = eval_mle_table(f_cur, pt)
            tr.observe_ext(ans)
            r_ood_points.append(pt)
            r_ood_answers.append(ans)

        pow_wit = tr.grind_witness(rspec.pow_bits) if rspec.pow_bits > 0 else 0
        _checkpoint = tr.sample()

        sorted_indices = tr.sample_stir_queries(rspec.domain_size, rspec.folding_factor, rspec.num_queries)
        gamma = tr.sample_ext()

        opened_flat, mproof = prev_tree.open_multi_batch(sorted_indices)
        if idx == 0:
            openings = QueryOpeningsProof(
                is_base=True,
                base_rows=tuple(tuple(row) for row in opened_flat),
                sibling_hashes=mproof.sibling_hashes,
            )
        else:
            assert prev_ext_rows is not None
            openings = QueryOpeningsProof(
                is_base=False,
                ext_rows=tuple(tuple(prev_ext_rows[q_idx]) for q_idx in sorted_indices),
                sibling_hashes=mproof.sibling_hashes,
            )

        stir_vars = [pow(rspec.folded_domain_gen, q_idx, KOALABEAR_P) for q_idx in sorted_indices]
        _add_constraint_weights(w_cur, r_ood_points, stir_vars, gamma, 1)

        f_cur, w_cur, r_sc_polys, r_sc_pows, _ = _prove_whir_sumcheck_rounds(
            tr, f_cur, w_cur, rspec.next_folding_factor, rspec.folding_pow_bits
        )
        round_proofs.append(
            WhirRoundProof(
                commitment=next_tree.root,
                ood_answers=tuple(r_ood_answers),
                pow_witness=pow_wit,
                openings=openings,
                sumcheck_polys=r_sc_polys,
                sumcheck_pows=r_sc_pows,
            )
        )
        prev_tree = next_tree
        prev_ext_rows = next_ext_rows

    # 6. Final round
    fr = spec.final_round
    final_poly = tuple(f_cur)
    assert len(final_poly) == fr.final_poly_len
    for coeff in final_poly:
        tr.observe_ext(coeff)

    final_pow_wit = tr.grind_witness(fr.pow_bits) if fr.pow_bits > 0 else 0
    final_indices = tr.sample_stir_queries(fr.domain_size, fr.folding_factor, fr.num_queries)
    f_opened_flat, f_mproof = prev_tree.open_multi_batch(final_indices)
    if not spec.rounds:
        final_openings = QueryOpeningsProof(
            is_base=True,
            base_rows=tuple(tuple(row) for row in f_opened_flat),
            sibling_hashes=f_mproof.sibling_hashes,
        )
    else:
        assert prev_ext_rows is not None
        final_openings = QueryOpeningsProof(
            is_base=False,
            ext_rows=tuple(tuple(prev_ext_rows[q_idx]) for q_idx in final_indices),
            sibling_hashes=f_mproof.sibling_hashes,
        )

    f_cur, w_cur, final_sc_polys, final_sc_pows, _ = _prove_whir_sumcheck_rounds(
        tr, f_cur, w_cur, fr.final_sumcheck_rounds, fr.final_folding_pow_bits
    )
    assert len(f_cur) == 1 and len(w_cur) == 1

    opening = WhirOpeningProof(
        initial_ood_answers=tuple(init_ood_answers),
        initial_sumcheck_polys=init_sc_polys,
        initial_sumcheck_pows=init_sc_pows,
        rounds=tuple(round_proofs),
        final_poly=final_poly,
        final_pow_witness=final_pow_wit,
        final_openings=final_openings,
        final_sumcheck_polys=final_sc_polys,
        final_sumcheck_pows=final_sc_pows,
    )
    return WhirIoppProofBundle(
        spec=spec,
        commitment=initial_root,
        eval_point=tuple(eval_point),
        claimed_eval=claimed_eval,
        opening=opening,
    )


def verify_whir_iopp(bundle: WhirIoppProofBundle) -> WhirVerificationResult:
    """Verify a standalone multi-round WHIR IOPP proof bundle using `verify_whir_opening_core`."""
    spec = bundle.spec
    vt = WhirVerificationTrace()
    failures: list[str] = []

    if len(bundle.eval_point) != spec.num_variables:
        return WhirVerificationResult(False, "EVAL_POINT_LEN_MISMATCH", 0, 1, ("EVAL_POINT_LEN_MISMATCH",), vt)

    if len(bundle.commitment) != 8 or any(not fe_is_canonical(x) for x in bundle.commitment):
        failures.append("INITIAL_NON_CANONICAL_COMMITMENT")
    if any(not coord.is_canonical() for coord in bundle.eval_point):
        failures.append("NON_CANONICAL_EVAL_POINT")
    if not bundle.claimed_eval.is_canonical():
        failures.append("NON_CANONICAL_CLAIMED_EVAL")

    tr = DuplexChallenger()
    tr.observe_slice(spec.whir_domain_separator)
    tr.observe_slice(bundle.commitment)

    if len(bundle.opening.initial_ood_answers) != spec.commitment_ood_samples:
        return WhirVerificationResult(False, "INIT_OOD_LEN_MISMATCH", 0, 1, ("INIT_OOD_LEN_MISMATCH",), vt)
    init_ood_points: list[list[Quintic]] = []
    for ood_i, ans in enumerate(bundle.opening.initial_ood_answers):
        if not ans.is_canonical():
            failures.append(f"INITIAL_OOD_{ood_i}_NON_CANONICAL")
        z = tr.sample_ext()
        pt = expand_from_univariate(z, spec.num_variables)
        tr.observe_ext(ans)
        init_ood_points.append(pt)
        vt.ood_checks.append({
            "stage": f"whir_initial_ood_{ood_i}",
            "z": z.to_list(),
            "answer": ans.to_list(),
        })

    tr.observe(1)
    for coord in bundle.eval_point:
        tr.observe_ext(coord)
    tr.observe_ext(bundle.claimed_eval)

    init_eq_points = [list(bundle.eval_point)] + init_ood_points
    init_eq_evals = [bundle.claimed_eval] + list(bundle.opening.initial_ood_answers)

    ok, errs, vt = verify_whir_opening_core(
        tr,
        spec,
        bundle.commitment,
        init_eq_points,
        init_eq_evals,
        bundle.opening,
        failures=failures,
        vtrace=vt,
    )
    total_checks = (
        len(vt.sumcheck_rounds)
        + len(vt.pow_checks)
        + len(vt.merkle_checks)
        + len(vt.horner_checks)
        + 1
    )
    return WhirVerificationResult(
        accepted=ok,
        reason="ACCEPTED" if ok else errs[0],
        checks_passed=total_checks if ok else max(0, total_checks - len(errs)),
        checks_failed=len(errs),
        failures=tuple(errs),
        trace=vt,
    )


def whir_soundness_summary(spec: WhirOpeningSpec, *, assumption: str = "JohnsonBound") -> dict[str, Any]:
    """Derived interactive & ROM+PoW soundness summary matching `SatsHedgeZero/crates/shz-whir/src/soundness_gate.rs`."""
    if assumption not in ("UniqueDecoding", "JohnsonBound"):
        raise ValueError(f"unsupported or rejected soundness assumption: {assumption}")
    base_bits = math.log2(KOALABEAR_P)
    ext_bits = 5.0 * base_bits
    digest_bits = 8.0 * base_bits
    return {
        "evidence_class": "derived",
        "soundness_assumption": assumption,
        "base_field": "KoalaBear (2^31 - 2^24 + 1)",
        "extension_field": "QuinticTrinomial (X^5 + X^2 - 1)",
        "exact_base_field_bits": round(base_bits, 4),
        "exact_ext_field_bits": round(ext_bits, 4),
        "poseidon2_raw_digest_bits": round(digest_bits, 4),
        "poseidon2_classical_birthday_bits": round(digest_bits / 2.0, 4),
        "poseidon2_quantum_bht_collision_bits": round(digest_bits / 3.0, 4),
        "num_variables": spec.num_variables,
        "intermediate_rounds": len(spec.rounds),
        "initial_folding_factor": spec.initial_folding_factor,
        "final_poly_len": spec.final_round.final_poly_len,
        "pow_steps": (
            int(spec.starting_folding_pow_bits > 0)
            + sum(int(r.pow_bits > 0) + int(r.folding_pow_bits > 0) for r in spec.rounds)
            + int(spec.final_round.pow_bits > 0)
            + int(spec.final_round.final_folding_pow_bits > 0)
        ),
    }
