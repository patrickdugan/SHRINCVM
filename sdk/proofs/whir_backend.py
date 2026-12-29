"""WHIR IOPP & Spartan-WHIR proof backend implementing SHRINCVM-09's `ProofBackend` protocol.

Wraps the ported pure-Python KoalaBear / QuinticTrinomial / Poseidon2 WHIR prover and
verifier (`protocols/whir_verifier/*`) across three admission modes:
1. `WHIR_CONTROL_SPARTAN`: verifies the pinned `ethereum/spartan-whir@14d6da42` +
   `Plonky3@458ef546` DirectSparse `LVSW` v1 control proof (`1,896 B`, `24/24` checks,
   `215` Fiat-Shamir transcript events).
2. `WHIR_MULTIROUND_POW`: proves and verifies a fresh multi-round PoW-grinding WHIR IOPP
   proof (`num_vars=6`, `folding=(2,2)`, `pow_bits=8`) cryptographically bound to
   `request.statement_digest_hex`, serialized losslessly into canonical binary proof bytes.
3. `WHIR_BATCH_LADDER`: proves and verifies `K in {1, 2, 4}` `SHZW01` batch envelopes
   under `r1_f6_4_p16` (`JohnsonBound`, `L1=100.36 b >= 100 b`, zero-cold-swap cap),
   enforcing canonical zero-effect sentinel padding (`AB5`), VK SHA-256 pinning (`AB7A`),
   fail-closed DA availability (`AB7B`), and 1-bit proof mutation rejection (`AB4`).

Provides independent stateless offline `cold_replay_verify`.
Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
import json
import struct
from typing import Any, Sequence

from protocols.whir_verifier.field import (
    KOALABEAR_P,
    Quintic,
    eval_mle_table_base,
    fe_is_canonical,
)
from protocols.whir_verifier.poseidon2 import Digest8, compute_statement_digest
from protocols.whir_verifier.vectors import (
    CONTROL_PROOF_SHA256,
    CONTROL_PUBLIC_INPUTS,
    CONTROL_STATEMENT_DIGEST,
    CONTROL_TRANSCRIPT_EVENTS_COUNT,
    CONTROL_TRANSCRIPT_SHA256,
    CONTROL_VK_ID_SHA256,
    load_pinned_control_vector,
)
from protocols.whir_verifier.whir import (
    QueryOpeningsProof,
    WhirIoppProofBundle,
    WhirOpeningProof,
    WhirOpeningSpec,
    WhirRoundProof,
    decode_lvsw_words,
    prove_whir_iopp,
    verify_spartan_whir_lvsw,
    verify_whir_iopp,
)

from .contract import (
    CANONICAL_SENTINEL_SLOT_DIGEST,
    CURATED_PROOF_PROFILES,
    BackendVerifyOutcome,
    ProofAdmissionGate,
    ProofAdmissionPolicy,
    ProofArtifact,
    ProofBackendId,
    ProofProfileSpec,
    ProofRequest,
    ProofVerdict,
    VerificationReceipt,
    build_whir_profile_opening_spec,
    compute_batch_statement_digest,
    compute_proof_sha256,
    compute_whir_vk_sha256,
    is_hex_digest64,
    validate_sentinel_padding,
)

SHZW01_MAGIC: bytes = b"SHZW01\x00\x01"
WHIR_POW_MAGIC: bytes = b"WHIRPW\x00\x01"
WHIR_BUNDLE_WIRE_MAGIC: bytes = b"WBIN\x00\x01\x00\x01"
CONTROL_STATEMENT_DIGEST_HEX: str = struct.pack("<8I", *CONTROL_STATEMENT_DIGEST).hex()


# ---------------------------------------------------------------------------
# Lossless Canonical Binary Codec for `WhirIoppProofBundle`
# ---------------------------------------------------------------------------

def _pack_u32(buf: bytearray, val: int) -> None:
    buf.extend(struct.pack("<I", val))


def _pack_fe(buf: bytearray, val: int) -> None:
    if not fe_is_canonical(val):
        raise ValueError(f"non-canonical KoalaBear field element: {val}")
    buf.extend(struct.pack("<I", val))


def _pack_quintic(buf: bytearray, q: Quintic) -> None:
    for coord in q.c:
        _pack_fe(buf, coord)


def _pack_digest8(buf: bytearray, d: Digest8) -> None:
    if len(d) != 8:
        raise ValueError(f"expected 8-word digest, got {len(d)}")
    for w in d:
        _pack_fe(buf, w)


def _pack_openings(buf: bytearray, op: QueryOpeningsProof) -> None:
    _pack_u32(buf, 0 if op.is_base else 1)
    if op.is_base:
        _pack_u32(buf, len(op.base_rows))
        for row in op.base_rows:
            _pack_u32(buf, len(row))
            for x in row:
                _pack_fe(buf, x)
    else:
        _pack_u32(buf, len(op.ext_rows))
        for row in op.ext_rows:
            _pack_u32(buf, len(row))
            for q in row:
                _pack_quintic(buf, q)
    _pack_u32(buf, len(op.sibling_hashes))
    for sib in op.sibling_hashes:
        _pack_digest8(buf, sib)


def encode_whir_iopp_bundle(bundle: WhirIoppProofBundle) -> bytes:
    """Losslessly serialize a `WhirIoppProofBundle` to canonical little-endian wire bytes."""
    buf = bytearray(WHIR_BUNDLE_WIRE_MAGIC)
    _pack_digest8(buf, bundle.commitment)
    _pack_u32(buf, len(bundle.eval_point))
    for q in bundle.eval_point:
        _pack_quintic(buf, q)
    _pack_quintic(buf, bundle.claimed_eval)

    op = bundle.opening
    _pack_u32(buf, len(op.initial_ood_answers))
    for q in op.initial_ood_answers:
        _pack_quintic(buf, q)

    _pack_u32(buf, len(op.initial_sumcheck_polys))
    for h0, hinf in op.initial_sumcheck_polys:
        _pack_quintic(buf, h0)
        _pack_quintic(buf, hinf)
    _pack_u32(buf, len(op.initial_sumcheck_pows))
    for pw in op.initial_sumcheck_pows:
        _pack_fe(buf, pw)

    _pack_u32(buf, len(op.rounds))
    for rnd in op.rounds:
        _pack_digest8(buf, rnd.commitment)
        _pack_u32(buf, len(rnd.ood_answers))
        for q in rnd.ood_answers:
            _pack_quintic(buf, q)
        _pack_fe(buf, rnd.pow_witness)
        _pack_openings(buf, rnd.openings)
        _pack_u32(buf, len(rnd.sumcheck_polys))
        for h0, hinf in rnd.sumcheck_polys:
            _pack_quintic(buf, h0)
            _pack_quintic(buf, hinf)
        _pack_u32(buf, len(rnd.sumcheck_pows))
        for pw in rnd.sumcheck_pows:
            _pack_fe(buf, pw)

    _pack_u32(buf, len(op.final_poly))
    for coeff in op.final_poly:
        _pack_quintic(buf, coeff)
    _pack_fe(buf, op.final_pow_witness)
    _pack_openings(buf, op.final_openings)
    _pack_u32(buf, len(op.final_sumcheck_polys))
    for h0, hinf in op.final_sumcheck_polys:
        _pack_quintic(buf, h0)
        _pack_quintic(buf, hinf)
    _pack_u32(buf, len(op.final_sumcheck_pows))
    for pw in op.final_sumcheck_pows:
        _pack_fe(buf, pw)

    return bytes(buf)


class _WireReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take_exact(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("UNEXPECTED_EOF")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return struct.unpack("<I", self.take_exact(4))[0]

    def fe(self) -> int:
        v = self.u32()
        if not fe_is_canonical(v):
            raise ValueError(f"NON_CANONICAL_KOALABEAR_FE:{v}")
        return v

    def quintic(self) -> Quintic:
        return Quintic((self.fe(), self.fe(), self.fe(), self.fe(), self.fe()))

    def digest8(self) -> Digest8:
        return (
            self.fe(),
            self.fe(),
            self.fe(),
            self.fe(),
            self.fe(),
            self.fe(),
            self.fe(),
            self.fe(),
        )

    def openings(self, *, expect_base: bool, max_rows: int, max_width: int, max_sibs: int) -> QueryOpeningsProof:
        tag = self.u32()
        if expect_base and tag != 0:
            raise ValueError("OPENING_TAG_EXPECTED_BASE")
        if not expect_base and tag != 1:
            raise ValueError("OPENING_TAG_EXPECTED_EXT")
        n_rows = self.u32()
        if n_rows > max_rows:
            raise ValueError(f"OPENING_ROWS_EXCEEDS_MAX:{n_rows}>{max_rows}")
        if tag == 0:
            base_rows: list[tuple[int, ...]] = []
            for _ in range(n_rows):
                w = self.u32()
                if w > max_width:
                    raise ValueError(f"OPENING_ROW_WIDTH_EXCEEDS_MAX:{w}>{max_width}")
                base_rows.append(tuple(self.fe() for _ in range(w)))
            ext_rows: list[tuple[Quintic, ...]] = []
        else:
            base_rows = []
            ext_rows = []
            for _ in range(n_rows):
                w = self.u32()
                if w > max_width:
                    raise ValueError(f"OPENING_ROW_WIDTH_EXCEEDS_MAX:{w}>{max_width}")
                ext_rows.append(tuple(self.quintic() for _ in range(w)))
        n_sibs = self.u32()
        if max_sibs > 0 and n_sibs > max_sibs:
            raise ValueError(f"OPENING_SIBS_EXCEEDS_MAX:{n_sibs}>{max_sibs}")
        sibs = tuple(self.digest8() for _ in range(n_sibs))
        return QueryOpeningsProof(
            is_base=(tag == 0),
            base_rows=tuple(base_rows),
            ext_rows=tuple(ext_rows),
            sibling_hashes=sibs,
        )


def decode_whir_iopp_bundle(raw: bytes, spec: WhirOpeningSpec) -> WhirIoppProofBundle:
    """Strictly decode a canonical binary `WhirIoppProofBundle` (fail-closed on any framing error)."""
    r = _WireReader(raw)
    if r.take_exact(len(WHIR_BUNDLE_WIRE_MAGIC)) != WHIR_BUNDLE_WIRE_MAGIC:
        raise ValueError("BAD_WHIR_BUNDLE_MAGIC")

    commitment = r.digest8()
    pt_len = r.u32()
    if pt_len != spec.num_variables:
        raise ValueError(f"EVAL_POINT_LEN_MISMATCH:{pt_len}!={spec.num_variables}")
    eval_point = tuple(r.quintic() for _ in range(pt_len))
    claimed_eval = r.quintic()

    init_ood_len = r.u32()
    if init_ood_len != spec.commitment_ood_samples:
        raise ValueError("INIT_OOD_LEN_MISMATCH")
    init_ood = tuple(r.quintic() for _ in range(init_ood_len))

    init_sc_len = r.u32()
    if init_sc_len != spec.initial_folding_factor:
        raise ValueError("INIT_SC_LEN_MISMATCH")
    init_sc_polys = tuple((r.quintic(), r.quintic()) for _ in range(init_sc_len))
    init_pow_len = r.u32()
    exp_init_pow = spec.initial_folding_factor if spec.starting_folding_pow_bits > 0 else 0
    if init_pow_len != exp_init_pow:
        raise ValueError("INIT_POW_LEN_MISMATCH")
    init_sc_pows = tuple(r.fe() for _ in range(init_pow_len))

    n_rounds = r.u32()
    if n_rounds != len(spec.rounds):
        raise ValueError("ROUNDS_LEN_MISMATCH")
    round_proofs: list[WhirRoundProof] = []
    for idx, rspec in enumerate(spec.rounds):
        r_comm = r.digest8()
        r_ood_len = r.u32()
        if r_ood_len != rspec.ood_samples:
            raise ValueError(f"ROUND_{idx}_OOD_LEN_MISMATCH")
        r_ood = tuple(r.quintic() for _ in range(r_ood_len))
        r_pow = r.fe()
        r_open = r.openings(
            expect_base=(idx == 0),
            max_rows=rspec.target_queries,
            max_width=rspec.row_width,
            max_sibs=max(1, rspec.max_pruned_siblings),
        )
        r_sc_len = r.u32()
        if r_sc_len != rspec.next_folding_factor:
            raise ValueError(f"ROUND_{idx}_SC_LEN_MISMATCH")
        r_sc_polys = tuple((r.quintic(), r.quintic()) for _ in range(r_sc_len))
        r_sc_pow_len = r.u32()
        exp_r_pow = rspec.next_folding_factor if rspec.folding_pow_bits > 0 else 0
        if r_sc_pow_len != exp_r_pow:
            raise ValueError(f"ROUND_{idx}_SC_POW_LEN_MISMATCH")
        r_sc_pows = tuple(r.fe() for _ in range(r_sc_pow_len))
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

    fr = spec.final_round
    fp_len = r.u32()
    if fp_len != fr.final_poly_len:
        raise ValueError("FINAL_POLY_LEN_MISMATCH")
    final_poly = tuple(r.quintic() for _ in range(fp_len))
    final_pow = r.fe()
    final_openings = r.openings(
        expect_base=(len(spec.rounds) == 0),
        max_rows=fr.target_queries,
        max_width=fr.row_width,
        max_sibs=max(1, fr.max_pruned_siblings),
    )
    f_sc_len = r.u32()
    if f_sc_len != fr.final_sumcheck_rounds:
        raise ValueError("FINAL_SC_LEN_MISMATCH")
    f_sc_polys = tuple((r.quintic(), r.quintic()) for _ in range(f_sc_len))
    f_sc_pow_len = r.u32()
    exp_f_pow = fr.final_sumcheck_rounds if fr.final_folding_pow_bits > 0 else 0
    if f_sc_pow_len != exp_f_pow:
        raise ValueError("FINAL_SC_POW_LEN_MISMATCH")
    f_sc_pows = tuple(r.fe() for _ in range(f_sc_pow_len))

    if r.pos != len(raw):
        raise ValueError(f"TRAILING_BYTES:{len(raw) - r.pos}")

    return WhirIoppProofBundle(
        spec=spec,
        commitment=commitment,
        eval_point=eval_point,
        claimed_eval=claimed_eval,
        opening=WhirOpeningProof(
            initial_ood_answers=init_ood,
            initial_sumcheck_polys=init_sc_polys,
            initial_sumcheck_pows=init_sc_pows,
            rounds=tuple(round_proofs),
            final_poly=final_poly,
            final_pow_witness=final_pow,
            final_openings=final_openings,
            final_sumcheck_polys=f_sc_polys,
            final_sumcheck_pows=f_sc_pows,
        ),
    )


# ---------------------------------------------------------------------------
# Statement-Bound Polynomial & Evaluation Point Derivation
# ---------------------------------------------------------------------------

def _hash_to_fe(domain: bytes, index: int, seed_bytes: bytes) -> int:
    digest = hashlib.sha256(domain + struct.pack(">I", index) + seed_bytes).digest()
    val = struct.unpack("<I", digest[:4])[0] & 0x7FFFFFFF
    return val % KOALABEAR_P


def derive_whir_statement_polynomial(
    statement_digest_hex: str,
    num_variables: int,
    *,
    slot_digests: Sequence[str] = (),
    sentinel_pad_flags: Sequence[bool] = (),
    batch_k: int = 1,
    active_slots: int = 1,
    app_id: str = "",
    profile_id: str = "",
) -> list[int]:
    """Deterministically bind a KoalaBear multilinear polynomial (`2^num_variables`) to a statement."""
    n = 1 << num_variables
    stmt_bytes = bytes.fromhex(statement_digest_hex)

    if slot_digests and n == 32 * len(slot_digests):
        poly: list[int] = []
        for idx, (s_hex, is_pad) in enumerate(zip(slot_digests, sentinel_pad_flags)):
            s_bytes = bytes.fromhex(s_hex)
            # 16 injective uint16 limbs (< 65536 < KOALABEAR_P) directly embedding all 32 bytes of slot digest
            limbs = list(struct.unpack(">16H", s_bytes))
            slot_seed = (
                stmt_bytes
                + s_bytes
                + struct.pack(">IIBB", batch_k, active_slots, idx, 1 if is_pad else 0)
                + app_id.encode("utf-8")
                + b"|"
                + profile_id.encode("utf-8")
            )
            # For canonical sentinel pad slots, bind deterministic zero-effect pad domain words
            if is_pad:
                pad_words = [0] * 16
                poly.extend(limbs)
                poly.extend(pad_words)
            else:
                bind_words = [
                    _hash_to_fe(b"SHRINCVM09/SLOT-POLY/v1\x00", j, slot_seed)
                    for j in range(16)
                ]
                poly.extend(limbs)
                poly.extend(bind_words)
        assert len(poly) == n
        return poly

    # Single-statement multi-round PoW polynomial: first 16 entries are injective uint16 limbs of statement digest
    limbs16 = list(struct.unpack(">16H", stmt_bytes))
    seed = stmt_bytes + app_id.encode("utf-8") + b"|" + profile_id.encode("utf-8")
    poly = list(limbs16)
    for j in range(16, n):
        poly.append(_hash_to_fe(b"SHRINCVM09/STMT-POLY/v1\x00", j, seed))
    return poly[:n]


def derive_whir_eval_point(
    statement_digest_hex: str,
    vk_sha256: str,
    num_variables: int,
    *,
    slot_digests: Sequence[str] = (),
    sentinel_pad_flags: Sequence[bool] = (),
) -> list[Quintic]:
    """Derive deterministic `Quintic` evaluation point bound to statement, VK pin, and batch slots."""
    header_seed = json.dumps(
        {
            "statement_digest_hex": statement_digest_hex,
            "vk_sha256": vk_sha256,
            "slot_digests": list(slot_digests),
            "sentinel_pad_flags": list(sentinel_pad_flags),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    pts: list[Quintic] = []
    for var_i in range(num_variables):
        coords = tuple(
            _hash_to_fe(b"SHRINCVM09/EVAL-PT/v1\x00", var_i * 5 + c_i, header_seed)
            for c_i in range(5)
        )
        pts.append(Quintic(coords))  # type: ignore[arg-type]
    return pts


def _pack_framed_envelope(magic: bytes, header: dict[str, Any], body: bytes) -> bytes:
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return magic + struct.pack("<I", len(header_bytes)) + header_bytes + body


def _unpack_framed_envelope(raw: bytes, expected_magic: bytes) -> tuple[dict[str, Any], bytes]:
    if len(raw) < len(expected_magic) + 4:
        raise ValueError("ENVELOPE_TOO_SHORT")
    if raw[: len(expected_magic)] != expected_magic:
        raise ValueError("BAD_ENVELOPE_MAGIC")
    off = len(expected_magic)
    hdr_len = struct.unpack("<I", raw[off : off + 4])[0]
    off += 4
    if hdr_len == 0 or off + hdr_len > len(raw):
        raise ValueError("BAD_ENVELOPE_HEADER_LEN")
    header = json.loads(raw[off : off + hdr_len].decode("utf-8"))
    if not isinstance(header, dict):
        raise ValueError("ENVELOPE_HEADER_NOT_OBJECT")
    body = raw[off + hdr_len :]
    return header, body


# ---------------------------------------------------------------------------
# WHIR Proof Backend Implementation
# ---------------------------------------------------------------------------

class WhirProofBackend:
    """Unified WHIR proof backend implementing `ProofBackend` for all 3 WHIR modes."""

    supported_backends: tuple[ProofBackendId, ...] = (
        ProofBackendId.WHIR_CONTROL_SPARTAN,
        ProofBackendId.WHIR_MULTIROUND_POW,
        ProofBackendId.WHIR_BATCH_LADDER,
    )

    def _resolve_batch_slots(
        self,
        request: ProofRequest,
    ) -> tuple[tuple[str, ...], tuple[bool, ...]]:
        """Return canonical `(slot_digests, sentinel_pad_flags)` for a batch request."""
        if request.slot_digests:
            slots = tuple(request.slot_digests)
            flags = (
                tuple(request.sentinel_pad_flags)
                if request.sentinel_pad_flags
                else (False,) * request.active_slots + (True,) * (request.batch_k - request.active_slots)
            )
            return slots, flags

        if request.batch_k == 1:
            return (request.statement_digest_hex,), (False,)

        # Derive deterministic active slot digests from statement_digest_hex + pad remaining slots canonically
        active = tuple(
            hashlib.sha256(
                b"SHRINCVM09/DERIVED-SLOT/v1\x00"
                + bytes.fromhex(request.statement_digest_hex)
                + struct.pack(">I", i)
            ).hexdigest()
            for i in range(request.active_slots)
        )
        pad_count = request.batch_k - request.active_slots
        slots = active + (CANONICAL_SENTINEL_SLOT_DIGEST,) * pad_count
        flags = (False,) * request.active_slots + (True,) * pad_count
        return slots, flags

    def prove(self, request: ProofRequest, profile: ProofProfileSpec) -> ProofArtifact:
        bid = profile.backend_id

        # Mode 1: Pinned Spartan-WHIR DirectSparse control proof
        if bid == ProofBackendId.WHIR_CONTROL_SPARTAN:
            _, _, raw = load_pinned_control_vector()
            vk = compute_whir_vk_sha256(profile.profile_id, 1)
            return ProofArtifact(
                backend_id=bid,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=raw,
                proof_sha256=compute_proof_sha256(raw),
                public_metadata={
                    "mode": "spartan_whir_direct_sparse_control",
                    "pinned_control_proof_sha256": CONTROL_PROOF_SHA256,
                    "pinned_control_vk_sha256": CONTROL_VK_ID_SHA256,
                    "public_inputs": list(CONTROL_PUBLIC_INPUTS),
                    "expected_transcript_events": CONTROL_TRANSCRIPT_EVENTS_COUNT,
                },
            )

        # Mode 2: Multi-round PoW-grinding WHIR IOPP proof bound to statement_digest_hex
        if bid == ProofBackendId.WHIR_MULTIROUND_POW:
            spec = build_whir_profile_opening_spec(profile.profile_id, 1)
            vk = compute_whir_vk_sha256(profile.profile_id, 1)
            poly = derive_whir_statement_polynomial(
                request.statement_digest_hex,
                spec.num_variables,
                app_id=request.app_id,
                profile_id=profile.profile_id,
            )
            eval_pt = derive_whir_eval_point(
                request.statement_digest_hex,
                vk,
                spec.num_variables,
            )
            bundle = prove_whir_iopp(spec, poly, eval_pt)
            wire_bundle = encode_whir_iopp_bundle(bundle)
            header = {
                "schema": "shrincvm09-whir-pow-v1",
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "batch_k": 1,
                "active_slots": 1,
                "statement_digest_hex": request.statement_digest_hex,
                "num_variables": spec.num_variables,
            }
            proof_bytes = _pack_framed_envelope(WHIR_POW_MAGIC, header, wire_bundle)
            return ProofArtifact(
                backend_id=bid,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "mode": "whir_multiround_pow",
                    "num_variables": spec.num_variables,
                    "intermediate_rounds": len(spec.rounds),
                    "bundle_digest_sha256": bundle.digest_sha256(),
                    "wire_bundle_bytes": len(wire_bundle),
                },
            )

        # Mode 3: K in {1, 2, 4} WHIR Batch Ladder with canonical zero-effect sentinel padding
        if bid == ProofBackendId.WHIR_BATCH_LADDER:
            spec = build_whir_profile_opening_spec(profile.profile_id, request.batch_k)
            vk = compute_whir_vk_sha256(profile.profile_id, request.batch_k)
            slots, pad_flags = self._resolve_batch_slots(request)
            poly = derive_whir_statement_polynomial(
                request.statement_digest_hex,
                spec.num_variables,
                slot_digests=slots,
                sentinel_pad_flags=pad_flags,
                batch_k=request.batch_k,
                active_slots=request.active_slots,
                app_id=request.app_id,
                profile_id=profile.profile_id,
            )
            eval_pt = derive_whir_eval_point(
                request.statement_digest_hex,
                vk,
                spec.num_variables,
                slot_digests=slots,
                sentinel_pad_flags=pad_flags,
            )
            bundle = prove_whir_iopp(spec, poly, eval_pt)
            wire_bundle = encode_whir_iopp_bundle(bundle)
            header = {
                "schema": "shrincvm09-shzw01-batch-v1",
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "batch_k": request.batch_k,
                "active_slots": request.active_slots,
                "pad_slots": request.batch_k - request.active_slots,
                "statement_digest_hex": request.statement_digest_hex,
                "slot_digests": list(slots),
                "sentinel_pad_flags": list(pad_flags),
                "bind_batch_statement_digest": bool(request.slot_digests),
            }
            proof_bytes = _pack_framed_envelope(SHZW01_MAGIC, header, wire_bundle)
            return ProofArtifact(
                backend_id=bid,
                profile_id=profile.profile_id,
                batch_k=request.batch_k,
                active_slots=request.active_slots,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "mode": "whir_batch_ladder",
                    "batch_k": request.batch_k,
                    "active_slots": request.active_slots,
                    "pad_slots": request.batch_k - request.active_slots,
                    "num_variables": spec.num_variables,
                    "bundle_digest_sha256": bundle.digest_sha256(),
                    "wire_bundle_bytes": len(wire_bundle),
                },
            )

        raise ValueError(f"UNSUPPORTED_WHIR_BACKEND:{bid.value}")

    def verify(
        self,
        artifact: ProofArtifact,
        profile: ProofProfileSpec,
        *,
        request: ProofRequest | None = None,
    ) -> BackendVerifyOutcome:
        bid = profile.backend_id

        # Mode 1: Pinned Spartan-WHIR DirectSparse control proof
        if bid == ProofBackendId.WHIR_CONTROL_SPARTAN:
            spec, _, _ = load_pinned_control_vector()
            expected_vk = compute_whir_vk_sha256(profile.profile_id, 1)
            if artifact.vk_sha256 != expected_vk:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="CONTROL_VK_MISMATCH",
                    verdict_override=ProofVerdict.REJECTED_VK_MISMATCH,
                )
            if artifact.statement_digest_hex != CONTROL_STATEMENT_DIGEST_HEX:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="CONTROL_STATEMENT_DIGEST_MISMATCH",
                )
            try:
                words = decode_lvsw_words(artifact.proof_bytes)
            except ValueError as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"LVSW_DECODE_ERROR:{exc}",
                )

            pub_inputs = (
                tuple(request.payload["public_inputs"])
                if request is not None and "public_inputs" in request.payload
                else CONTROL_PUBLIC_INPUTS
            )
            stmt_words = (
                tuple(request.payload["statement_digest_words"])
                if request is not None and "statement_digest_words" in request.payload
                else CONTROL_STATEMENT_DIGEST
            )
            res = verify_spartan_whir_lvsw(
                spec,
                words,
                pub_inputs,
                stmt_words,
                record_transcript=True,
            )
            total = res.checks_passed + res.checks_failed
            if not res.accepted:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=res.checks_passed,
                    checks_total=max(1, total),
                    failure_reason=res.reason,
                    details={"failures": list(res.failures)},
                )
            tr_sha = hashlib.sha256(
                json.dumps(list(res.transcript_events), sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if (
                len(res.transcript_events) != CONTROL_TRANSCRIPT_EVENTS_COUNT
                or tr_sha != CONTROL_TRANSCRIPT_SHA256
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=max(1, total),
                    failure_reason="CONTROL_TRANSCRIPT_PIN_MISMATCH",
                )
            return BackendVerifyOutcome(
                ok=True,
                checks_passed=res.checks_passed,
                checks_total=res.checks_passed,
                details={
                    "proof_bytes": len(artifact.proof_bytes),
                    "transcript_events": len(res.transcript_events),
                    "transcript_sha256": tr_sha,
                    "sumcheck_rounds": len(res.trace.sumcheck_rounds),
                    "horner_checks": len(res.trace.horner_checks),
                },
            )

        # Mode 2: Multi-round PoW WHIR IOPP
        if bid == ProofBackendId.WHIR_MULTIROUND_POW:
            try:
                header, body = _unpack_framed_envelope(artifact.proof_bytes, WHIR_POW_MAGIC)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"WHIR_POW_ENVELOPE_ERROR:{exc}",
                )

            expected_vk = compute_whir_vk_sha256(profile.profile_id, 1)
            if header.get("vk_sha256") != expected_vk or artifact.vk_sha256 != expected_vk:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="INNER_VK_PIN_MISMATCH",
                    verdict_override=ProofVerdict.REJECTED_VK_MISMATCH,
                )
            if (
                header.get("profile_id") != profile.profile_id
                or header.get("statement_digest_hex") != artifact.statement_digest_hex
                or header.get("batch_k") != 1
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="WHIR_POW_HEADER_MISMATCH",
                )
            spec = build_whir_profile_opening_spec(profile.profile_id, 1)
            try:
                bundle = decode_whir_iopp_bundle(body, spec)
            except ValueError as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"WHIR_POW_DECODE_ERROR:{exc}",
                )

            expected_pt = tuple(
                derive_whir_eval_point(
                    artifact.statement_digest_hex,
                    expected_vk,
                    spec.num_variables,
                )
            )
            if bundle.eval_point != expected_pt:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="STATEMENT_EVAL_POINT_BINDING_MISMATCH",
                )
            expected_poly = derive_whir_statement_polynomial(
                artifact.statement_digest_hex,
                spec.num_variables,
                app_id=str(header.get("app_id", "")),
                profile_id=profile.profile_id,
            )
            expected_eval = eval_mle_table_base(expected_poly, expected_pt)
            if bundle.claimed_eval != expected_eval:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="STATEMENT_POLYNOMIAL_CLAIM_MISMATCH",
                )

            res = verify_whir_iopp(bundle)
            # +2 explicit statement binding checks (eval_point + public polynomial evaluation)
            total = res.checks_passed + res.checks_failed + 2
            if not res.accepted:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=res.checks_passed + 2,
                    checks_total=total,
                    failure_reason=res.reason,
                    details={"failures": list(res.failures)},
                )
            return BackendVerifyOutcome(
                ok=True,
                checks_passed=total,
                checks_total=total,
                details={
                    "sumcheck_rounds": len(res.trace.sumcheck_rounds),
                    "pow_checks": len(res.trace.pow_checks),
                    "merkle_checks": len(res.trace.merkle_checks),
                    "horner_checks": len(res.trace.horner_checks),
                    "bundle_digest_sha256": bundle.digest_sha256(),
                },
            )

        # Mode 3: WHIR Batch Ladder (K in {1, 2, 4})
        if bid == ProofBackendId.WHIR_BATCH_LADDER:
            try:
                header, body = _unpack_framed_envelope(artifact.proof_bytes, SHZW01_MAGIC)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"SHZW01_ENVELOPE_ERROR:{exc}",
                )

            hdr_k = header.get("batch_k")
            hdr_active = header.get("active_slots")
            hdr_slots = header.get("slot_digests")
            hdr_flags = header.get("sentinel_pad_flags")

            if (
                type(hdr_k) is not int
                or hdr_k != artifact.batch_k
                or hdr_k not in profile.allowed_batch_rungs
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"ENVELOPE_RUNG_MISMATCH_OR_DISALLOWED:{hdr_k}",
                    verdict_override=ProofVerdict.REJECTED_RUNG_NOT_ALLOWED,
                )

            expected_vk = compute_whir_vk_sha256(profile.profile_id, hdr_k)
            if header.get("vk_sha256") != expected_vk or artifact.vk_sha256 != expected_vk:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="SHZW01_INNER_VK_PIN_MISMATCH",
                    verdict_override=ProofVerdict.REJECTED_VK_MISMATCH,
                )

            if (
                not isinstance(hdr_slots, list)
                or not isinstance(hdr_flags, list)
                or type(hdr_active) is not int
                or hdr_active != artifact.active_slots
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="SHZW01_MALFORMED_SLOT_HEADER",
                    verdict_override=ProofVerdict.REJECTED_BAD_SENTINEL_PAD,
                )

            pad_ok, pad_err = validate_sentinel_padding(hdr_k, hdr_active, hdr_slots, hdr_flags)
            if not pad_ok:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=pad_err or "BAD_ENVELOPE_SENTINEL_PADDING",
                    verdict_override=ProofVerdict.REJECTED_BAD_SENTINEL_PAD,
                )

            if (
                header.get("profile_id") != profile.profile_id
                or header.get("statement_digest_hex") != artifact.statement_digest_hex
                or not is_hex_digest64(header.get("statement_digest_hex"))
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="SHZW01_STATEMENT_HEADER_MISMATCH",
                )

            if request is not None:
                if request.slot_digests and tuple(hdr_slots) != tuple(request.slot_digests):
                    return BackendVerifyOutcome(
                        ok=False,
                        checks_passed=0,
                        checks_total=1,
                        failure_reason="SHZW01_REQUEST_SLOTS_MISMATCH",
                    )
                if request.sentinel_pad_flags and tuple(hdr_flags) != tuple(request.sentinel_pad_flags):
                    return BackendVerifyOutcome(
                        ok=False,
                        checks_passed=0,
                        checks_total=1,
                        failure_reason="SHZW01_REQUEST_PAD_FLAGS_MISMATCH",
                        verdict_override=ProofVerdict.REJECTED_BAD_SENTINEL_PAD,
                    )

            bind_flag = header.get("bind_batch_statement_digest")
            if type(bind_flag) is not bool:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="SHZW01_MALFORMED_BIND_BATCH_FLAG",
                )
            if bind_flag:
                recomputed_stmt = compute_batch_statement_digest(
                    hdr_slots,
                    active_slots=hdr_active,
                    batch_k=hdr_k,
                )
                if recomputed_stmt != artifact.statement_digest_hex:
                    return BackendVerifyOutcome(
                        ok=False,
                        checks_passed=0,
                        checks_total=1,
                        failure_reason="SHZW01_BATCH_STATEMENT_ROOT_MISMATCH",
                    )
            else:
                # When bind_batch_statement_digest is False, slot_digests MUST match
                # the exact deterministic derivation from artifact.statement_digest_hex
                # (preventing header flag downgrade to smuggle arbitrary slot digests).
                if request is not None and request.slot_digests:
                    return BackendVerifyOutcome(
                        ok=False,
                        checks_passed=0,
                        checks_total=1,
                        failure_reason="SHZW01_UNBOUND_EXPLICIT_SLOTS_FORBIDDEN",
                    )
                if hdr_k == 1:
                    expected_derived_slots: tuple[str, ...] = (artifact.statement_digest_hex,)
                else:
                    derived_active = tuple(
                        hashlib.sha256(
                            b"SHRINCVM09/DERIVED-SLOT/v1\x00"
                            + bytes.fromhex(artifact.statement_digest_hex)
                            + struct.pack(">I", i)
                        ).hexdigest()
                        for i in range(hdr_active)
                    )
                    expected_derived_slots = derived_active + (CANONICAL_SENTINEL_SLOT_DIGEST,) * (hdr_k - hdr_active)
                if tuple(hdr_slots) != expected_derived_slots:
                    return BackendVerifyOutcome(
                        ok=False,
                        checks_passed=0,
                        checks_total=1,
                        failure_reason="SHZW01_DERIVED_SLOTS_MISMATCH",
                    )

            spec = build_whir_profile_opening_spec(profile.profile_id, int(hdr_k))
            try:
                bundle = decode_whir_iopp_bundle(body, spec)
            except ValueError as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason=f"SHZW01_BUNDLE_DECODE_ERROR:{exc}",
                )

            expected_pt = tuple(
                derive_whir_eval_point(
                    artifact.statement_digest_hex,
                    expected_vk,
                    spec.num_variables,
                    slot_digests=hdr_slots,
                    sentinel_pad_flags=hdr_flags,
                )
            )
            if bundle.eval_point != expected_pt:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="SHZW01_EVAL_POINT_MISMATCH",
                )

            expected_poly = derive_whir_statement_polynomial(
                artifact.statement_digest_hex,
                spec.num_variables,
                slot_digests=hdr_slots,
                sentinel_pad_flags=hdr_flags,
                batch_k=int(hdr_k),
                active_slots=int(hdr_active),
                app_id=str(header.get("app_id", "")),
                profile_id=profile.profile_id,
            )
            expected_eval = eval_mle_table_base(expected_poly, expected_pt)
            if bundle.claimed_eval != expected_eval:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=1,
                    failure_reason="SHZW01_SLOT_POLYNOMIAL_CLAIM_MISMATCH",
                )

            res = verify_whir_iopp(bundle)
            # +3 explicit batch-envelope checks (sentinel padding + eval_point + slot polynomial claim)
            total = res.checks_passed + res.checks_failed + 3
            if not res.accepted:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=res.checks_passed + 3,
                    checks_total=total,
                    failure_reason=res.reason,
                    details={"failures": list(res.failures)},
                )
            return BackendVerifyOutcome(
                ok=True,
                checks_passed=total,
                checks_total=total,
                details={
                    "batch_k": int(hdr_k),
                    "active_slots": int(hdr_active),
                    "pad_slots": int(hdr_k) - int(hdr_active),
                    "sumcheck_rounds": len(res.trace.sumcheck_rounds),
                    "pow_checks": len(res.trace.pow_checks),
                    "merkle_checks": len(res.trace.merkle_checks),
                    "horner_checks": len(res.trace.horner_checks),
                    "bundle_digest_sha256": bundle.digest_sha256(),
                },
            )

        return BackendVerifyOutcome(
            ok=False,
            checks_passed=0,
            checks_total=1,
            failure_reason=f"UNSUPPORTED_WHIR_BACKEND:{bid.value}",
        )

    @staticmethod
    def cold_replay_verify(
        artifact: ProofArtifact,
        expected_receipt: VerificationReceipt,
        *,
        profile: ProofProfileSpec | None = None,
        policy: ProofAdmissionPolicy | None = None,
    ) -> tuple[bool, VerificationReceipt]:
        """Independent stateless offline replay verifier holding ZERO prover state."""
        gate = ProofAdmissionGate(policy=policy)
        fresh_backend = WhirProofBackend()
        gate.register_multi_backend(fresh_backend)
        resolved = profile if profile is not None else CURATED_PROOF_PROFILES.get(artifact.profile_id)
        return gate.cold_replay_verify(artifact, expected_receipt, profile=resolved)


def register_whir_backend(
    gate: ProofAdmissionGate,
    backend: WhirProofBackend | None = None,
) -> WhirProofBackend:
    """Register `WhirProofBackend` onto `gate` for all three WHIR backend modes."""
    inst = backend if backend is not None else WhirProofBackend()
    gate.register_multi_backend(inst)
    return inst


__all__ = [
    "CONTROL_STATEMENT_DIGEST_HEX",
    "SHZW01_MAGIC",
    "WHIR_BUNDLE_WIRE_MAGIC",
    "WHIR_POW_MAGIC",
    "WhirProofBackend",
    "build_whir_profile_opening_spec",
    "compute_whir_vk_sha256",
    "decode_whir_iopp_bundle",
    "derive_whir_eval_point",
    "derive_whir_statement_polynomial",
    "encode_whir_iopp_bundle",
    "register_whir_backend",
]
