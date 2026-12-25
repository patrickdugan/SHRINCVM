"""BitVM2 Tapscript Dispute DAG & BitVM3 Free-XOR Half-Gates Garbled Proof Backend.

Implements `ProofBackend` over SHRINCVM's existing BitVM2 & BitVM3 cryptographic stack
(`state/bitvm_bridge.py`, `protocols/whir_verifier/bitvm_bridge.py`, `src/shrincvm/bitvm/*`):

1. **BitVM2 Track (`BITVM2_DISPUTE_DAG`)**:
   - `dag_mode="compacted_240"` (default): builds the compacted `240`-slot SHRINCS DAG
     (`507 -> 268` chunks, exact `240` active WOTS+C slots + `WOTS_SCHEDULE_240`), audits
     `32 B` untweaked WOTS safety via `audit_configuration_safety`, plans chained
     `< 100 kvB` Assert splits, builds a skewed depth-1 TapTree (`TAKE_TIMELOCK` at depth 1,
     `65 B` control block) with universal `certify_taptree_resources` certification
     (`max_push <= 520`, `peak_stack <= 1000`, `worst_case_vsize < 100 kvB`), and compiles /
     evaluates `DISPROVE_SHRINCS_EQUIVOCATION` in `eval_tapscript` (positive + negative)!
   - `dag_mode="whir_shrincs_25"`: builds the `25`-chunk WHIR+SHRINCS BitVM2 Assert bundle
     (`CONTRACT_BITVM_600` `564 B` primary sig, secret-free `WhirBitVMWatcher` audit, skewed
     depth-1 TapTree + universal resource certificate), and compiles / evaluates BOTH
     `DISPROVE_WHIR_SUMCHECK_ADD` (honest=False, forged+1=True, non-canonical `>= P`=True)
     and `DISPROVE_WHIR_MERKLE_SHA256` (honest=False, forged parent16=True) in `eval_tapscript`!

2. **BitVM3 Track (`BITVM3_GARBLED_CIRCUIT`)**:
   - `circuit_id="whir_koalabear_sumcheck_add"` (`226` AND / `7,232 B` Half-Gates)
   - `circuit_id="state_leaf_increment"` (`45,918` AND / `1,469,376 B` Half-Gates)
   - `circuit_id="shrincs_240_oblivious"` (`BooleanShrincs240Verifier`: `7,082,362` AND /
     `216.14 MiB` Half-Gates + garbled modular `wots_c_oblivious_240_step` cursor circuit)
   All three circuits verify honest acceptance, forged rejection, and input-label equivocation
   secret `Delta` recovery (`EQUIVOCATION_SLASH`) directly from `ProofArtifact.proof_bytes`!

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from protocols.whir_verifier.bitvm_bridge import (  # noqa: E402
    WHIR_SHRINCS_CTX,
    WhirBitVMOperator,
    WhirBitVMWatcher,
    build_whir_skewed_taptree,
    build_whir_sumcheck_add_netlist,
    compile_disprove_whir_merkle_sha256,
    compile_disprove_whir_sumcheck_add,
)
from protocols.whir_verifier.field import KOALABEAR_P  # noqa: E402
from protocols.whir_verifier.vectors import (  # noqa: E402
    CONTROL_PUBLIC_INPUTS,
    CONTROL_STATEMENT_DIGEST,
    load_pinned_control_vector,
)
from protocols.whir_verifier.whir import verify_spartan_whir_lvsw  # noqa: E402
from shrincvm.bitvm.bool_verifier import (  # noqa: E402
    Netlist,
    bits_msb_to_bytes,
    bytes_to_bits_msb,
    int_to_bits_msb,
    pk_seed_midstate,
)
from shrincvm.bitvm.chunked_protocol import (  # noqa: E402
    WotsKeypair,
    WotsPublicKey,
    WotsSignature,
)
from shrincvm.bitvm.garble import Evaluator, GarbledPackage, Garbler  # noqa: E402
from shrincvm.bitvm.taproot import BIP341_NUMS_X, TapLeaf, xonly_pubkey  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_take_timelock_script,
    encode_script_num,
    eval_tapscript,
    wots_witness_items,
)
from state.bitvm_bridge import (  # noqa: E402
    BooleanShrincs240Verifier,
    build_asymmetric_taptree,
    build_compacted_240_dag,
    build_oblivious_240_cursor_step_netlist,
    build_state_leaf_increment_netlist,
    certify_taptree_resources,
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
    inspect_script_max_push,
    plan_chained_assert_split,
    verify_active_240_schedule,
    worst_case_wots_witness_bytes,
)
from state.merkle_offload import hash_state_leaf  # noqa: E402
from state.profiles import (  # noqa: E402
    BXMSS_2_PROFILE,
    CONTRACT_BITVM_600,
    audit_configuration_safety,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
)

from .contract import (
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
    compute_bitvm_vk_sha256,
    compute_proof_sha256,
)
from .whir_backend import WhirProofBackend

BITVM2_ENVELOPE_MAGIC: bytes = b"SHBVM2\x00\x01"
BITVM3_ENVELOPE_MAGIC: bytes = b"SHBVM3\x00\x01"
BITVM2_CLAIM_CTX: bytes = b"SHRINCVM:claim:v2"

BITVM3_CIRCUIT_WHIR_SUMCHECK: str = "whir_koalabear_sumcheck_add"
BITVM3_CIRCUIT_STATE_INCREMENT: str = "state_leaf_increment"
BITVM3_CIRCUIT_SHRINCS_240: str = "shrincs_240_oblivious"

DEFAULT_EXEC_PROGRAM: tuple[tuple[str, int], ...] = (
    ("ADD", 3),
    ("MUL", 2),
    ("ADD", -1),
    ("MUL", 5),
)
DEFAULT_EXEC_INPUT: int = 2
DEFAULT_EXEC_TRACE: tuple[int, ...] = (2, 5, 10, 9, 45)
DEFAULT_EXEC_OUTPUT: int = 45


# ---------------------------------------------------------------------------
# Deterministic Seed, Envelope & Serialization Helpers
# ---------------------------------------------------------------------------

def _derive_seed48(domain: bytes, statement_digest_hex: str, app_id: str) -> bytes:
    src = domain + bytes.fromhex(statement_digest_hex) + b"|" + app_id.encode("utf-8")
    p1 = hashlib.sha256(src + b"\x01").digest()
    p2 = hashlib.sha256(src + b"\x02").digest()
    return (p1 + p2)[:48]


def _derive_claim_msg_264(statement_digest_hex: str, app_id: str) -> bytes:
    """Build exact 264-byte deterministic claim message bound to `statement_digest_hex`."""
    prefix = f"SHRINCVM09:BITVM2:{app_id}:{statement_digest_hex}:".encode("utf-8")
    out = bytearray(prefix[:264])
    ctr = 0
    while len(out) < 264:
        chunk = hashlib.sha256(
            b"SHRINCVM09/CLAIM264/v1\x00" + bytes.fromhex(statement_digest_hex) + struct.pack(">I", ctr)
        ).digest()
        out.extend(chunk)
        ctr += 1
    return bytes(out[:264])


def _pack_envelope(magic: bytes, header: dict[str, Any], raw_blob: bytes = b"") -> bytes:
    hdr_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return magic + struct.pack("<I", len(hdr_bytes)) + hdr_bytes + raw_blob


def _unpack_envelope(raw: bytes, expected_magic: bytes) -> tuple[dict[str, Any], bytes]:
    if len(raw) < len(expected_magic) + 4:
        raise ValueError("BITVM_ENVELOPE_TOO_SHORT")
    if raw[: len(expected_magic)] != expected_magic:
        raise ValueError("BAD_BITVM_ENVELOPE_MAGIC")
    off = len(expected_magic)
    hdr_len = struct.unpack("<I", raw[off : off + 4])[0]
    off += 4
    if hdr_len == 0 or off + hdr_len > len(raw):
        raise ValueError("BAD_BITVM_ENVELOPE_HEADER_LEN")
    header = json.loads(raw[off : off + hdr_len].decode("utf-8"))
    if not isinstance(header, dict):
        raise ValueError("BITVM_ENVELOPE_HEADER_NOT_OBJECT")
    return header, raw[off + hdr_len :]


def _wots_pk_to_dict(pk: WotsPublicKey) -> dict[str, Any]:
    return {
        "label": pk.label,
        "msg_bytes": pk.msg_bytes,
        "pub_hashes": [h.hex() for h in pk.pub_hashes],
    }


def _wots_pk_from_dict(d: dict[str, Any]) -> WotsPublicKey:
    return WotsPublicKey(
        label=str(d["label"]),
        msg_bytes=int(d["msg_bytes"]),
        pub_hashes=tuple(bytes.fromhex(h) for h in d["pub_hashes"]),
    )


def _wots_sig_to_dict(sig: WotsSignature) -> dict[str, Any]:
    return {
        "label": sig.label,
        "value_hex": sig.value.hex(),
        "digits": list(sig.digits),
        "preimages": [p.hex() for p in sig.preimages],
    }


def _wots_sig_from_dict(d: dict[str, Any]) -> WotsSignature:
    return WotsSignature(
        label=str(d["label"]),
        value=bytes.fromhex(d["value_hex"]),
        digits=tuple(int(x) for x in d["digits"]),
        preimages=tuple(bytes.fromhex(p) for p in d["preimages"]),
    )


def _encode_garbled_metadata(
    pkg: GarbledPackage,
    *,
    honest_bits: Sequence[int],
    honest_labels: Sequence[bytes],
    forged_bits: Sequence[int],
    forged_labels: Sequence[bytes],
    eq_wire: int,
    eq_l0: bytes,
    eq_l1: bytes,
    delta_sha256: str,
    extra_cases: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "circuit_name": pkg.circuit_name,
        "circuit_digest": pkg.circuit_digest,
        "num_inputs": pkg.num_inputs,
        "num_outputs": pkg.num_outputs,
        "and_gates": pkg.and_gates,
        "tables_sha256": pkg.tables_sha256,
        "tables_bytes": len(pkg.garbled_tables),
        "input_commitments": [[c0, c1] for c0, c1 in pkg.input_commitments],
        "output_commitments": [[c0, c1] for c0, c1 in pkg.output_commitments],
        "honest_bits": list(honest_bits),
        "honest_labels_hex": [lb.hex() for lb in honest_labels],
        "forged_bits": list(forged_bits),
        "forged_labels_hex": [lb.hex() for lb in forged_labels],
        "equivocation_wire": int(eq_wire),
        "equivocation_l0_hex": eq_l0.hex(),
        "equivocation_l1_hex": eq_l1.hex(),
        "expected_delta_sha256": delta_sha256,
        "extra_cases": dict(extra_cases) if extra_cases else {},
    }


def _reconstruct_garbled_package(meta: dict[str, Any], raw_tables: bytes) -> GarbledPackage:
    return GarbledPackage(
        circuit_name=str(meta["circuit_name"]),
        circuit_digest=str(meta["circuit_digest"]),
        num_inputs=int(meta["num_inputs"]),
        num_outputs=int(meta["num_outputs"]),
        and_gates=int(meta["and_gates"]),
        garbled_tables=raw_tables,
        tables_sha256=str(meta["tables_sha256"]),
        input_commitments=tuple((str(c[0]), str(c[1])) for c in meta["input_commitments"]),
        output_commitments=tuple((str(c[0]), str(c[1])) for c in meta["output_commitments"]),
    )


# ---------------------------------------------------------------------------
# Public Tapscript Disprove Helper
# ---------------------------------------------------------------------------

def verify_tapscript_disprove_leaves(
    *,
    statement_digest_hex: str,
    app_id: str = "shrincvm09-tapscript-audit",
) -> dict[str, Any]:
    """Compile and execute all 3 BitVM2 Tapscript disprove leaves in `eval_tapscript`.

    Verifies BOTH positive (fraud slashed -> True) and negative (honest protected -> False)
    paths for:
    - `DISPROVE_SHRINCS_EQUIVOCATION`
    - `DISPROVE_WHIR_SUMCHECK_ADD` (including non-canonical `>= P` and bit31=1 checks)
    - `DISPROVE_WHIR_MERKLE_SHA256`
    """
    # 1. DISPROVE_SHRINCS_EQUIVOCATION
    seed48 = _derive_seed48(b"SHRINCVM09/EQ-LEAF/v1\x00", statement_digest_hex, app_id)
    kp = fxmss_profile_keygen(seed48, CONTRACT_BITVM_600, enable_stateless=False)
    eq_ctx = b"SHRINCVM09:eq:disprove"
    msg_a = b"claim-A:" + bytes.fromhex(statement_digest_hex)
    msg_b = b"claim-B:" + bytes.fromhex(statement_digest_hex)
    sig_a = fxmss_profile_sign_stateful(kp, 0, msg_a, eq_ctx)
    sig_b = fxmss_profile_sign_stateful(kp, 0, msg_b, eq_ctx)
    eq_wit = extract_equivocation_preimage_from_sigs(kp.public_key, eq_ctx, msg_a, sig_a, msg_b, sig_b)
    wots_eq = WotsKeypair(seed48, "EQ:node_a", 16)
    wots_sig_eq = wots_eq.sign(bytes.fromhex(eq_wit["node_a_hex"]))
    mid = pk_seed_midstate(kp.public_key[:16])
    eq_leaf = compile_disprove_shrincs_equivocation(
        mid,
        eq_wit["leaf_height"],
        eq_wit["leaf_index"],
        eq_wit["chain_index"],
        eq_wit["step_prev"],
        wots_eq.public_key,
    )
    eq_pos_ok, eq_pos_meta = eval_tapscript(
        eq_leaf.script,
        list(eq_wit["preimage_witness_items"]) + wots_witness_items(wots_sig_eq),
    )
    forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
    eq_neg_ok, _ = eval_tapscript(
        eq_leaf.script,
        forged_pre + wots_witness_items(wots_sig_eq),
    )

    # 2 & 3. DISPROVE_WHIR_SUMCHECK_ADD + DISPROVE_WHIR_MERKLE_SHA256
    spec, words, _ = load_pinned_control_vector()
    vres = verify_spartan_whir_lvsw(spec, words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST)
    assert vres.accepted
    op = WhirBitVMOperator(seed48, b"SHRINCVM09-WHIR-WOTS-" + bytes.fromhex(statement_digest_hex)[:8])
    claim = b"SHRINCVM09:WHIR-BITVM:" + bytes.fromhex(statement_digest_hex)
    b_hon = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1)
    b_forged_sc = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1, corrupt_sumcheck_delta=1)
    b_nc = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1, corrupt_noncanonical_h0=KOALABEAR_P)
    b_forged_sha = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1, corrupt_sha_parent=True)

    comm_x = xonly_pubkey(hashlib.sha256(b"SHRINCVM09-COMM-" + bytes.fromhex(statement_digest_hex)).digest())
    tree, compiled, cert = build_whir_skewed_taptree(b_hon.wots_pubkeys, comm_x)

    def _sc_wit(b) -> list[bytes]:
        return (
            wots_witness_items(b.wots_openings["WHIR_SC:h1"])
            + wots_witness_items(b.wots_openings["WHIR_SC:h0"])
            + wots_witness_items(b.wots_openings["WHIR_SC:claimed"])
        )

    def _sha_wit(b) -> list[bytes]:
        return (
            wots_witness_items(b.wots_openings["WHIR_SHA:left16"])
            + wots_witness_items(b.wots_openings["WHIR_SHA:right16"])
            + wots_witness_items(b.wots_openings["WHIR_SHA:parent16"])
        )

    sc_hon_ok, _ = eval_tapscript(compiled["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_hon))
    sc_forged_ok, sc_forged_meta = eval_tapscript(compiled["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_forged_sc))
    sc_nc_ok, _ = eval_tapscript(compiled["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_nc))
    sha_hon_ok, _ = eval_tapscript(compiled["DISPROVE_WHIR_MERKLE_SHA256"].script, _sha_wit(b_hon))
    sha_forged_ok, sha_forged_meta = eval_tapscript(compiled["DISPROVE_WHIR_MERKLE_SHA256"].script, _sha_wit(b_forged_sha))

    return {
        "disprove_shrincs_equivocation": {
            "script_bytes": len(eq_leaf.script),
            "peak_stack": eq_leaf.peak_stack,
            "max_push_bytes": inspect_script_max_push(eq_leaf.script),
            "positive_equivocation_slashed": eq_pos_ok,
            "negative_honest_protected": not eq_neg_ok,
            "eval_peak_stack": eq_pos_meta["peak_stack"],
        },
        "disprove_whir_sumcheck_add": {
            "script_bytes": len(compiled["DISPROVE_WHIR_SUMCHECK_ADD"].script),
            "peak_stack": compiled["DISPROVE_WHIR_SUMCHECK_ADD"].peak_stack,
            "positive_forged_slashed": sc_forged_ok,
            "positive_noncanonical_slashed": sc_nc_ok,
            "negative_honest_protected": not sc_hon_ok,
            "eval_peak_stack": sc_forged_meta["peak_stack"],
        },
        "disprove_whir_merkle_sha256": {
            "script_bytes": len(compiled["DISPROVE_WHIR_MERKLE_SHA256"].script),
            "peak_stack": compiled["DISPROVE_WHIR_MERKLE_SHA256"].peak_stack,
            "positive_forged_slashed": sha_forged_ok,
            "negative_honest_protected": not sha_hon_ok,
            "eval_peak_stack": sha_forged_meta["peak_stack"],
        },
        "whir_skewed_taptree_certificate_status": cert["status"],
        "whir_take_depth": len(tree.merkle_paths["TAKE_TIMELOCK"]),
        "whir_take_control_block_bytes": len(tree.control_block("TAKE_TIMELOCK")),
        "whir_worst_case_vsize": cert["global_max_worst_case_vsize"],
    }


# ---------------------------------------------------------------------------
# BitVM2 / BitVM3 Proof Backend Implementation
# ---------------------------------------------------------------------------

class BitVmProofBackend:
    """Unified BitVM2 Tapscript Dispute DAG & BitVM3 Free-XOR Half-Gates Proof Backend."""

    supported_backends: tuple[ProofBackendId, ...] = (
        ProofBackendId.BITVM2_DISPUTE_DAG,
        ProofBackendId.BITVM3_GARBLED_CIRCUIT,
    )

    # ------------------------------------------------------------------
    # PROVE
    # ------------------------------------------------------------------

    def prove(self, request: ProofRequest, profile: ProofProfileSpec) -> ProofArtifact:
        if profile.backend_id == ProofBackendId.BITVM2_DISPUTE_DAG:
            return self._prove_bitvm2(request, profile)
        if profile.backend_id == ProofBackendId.BITVM3_GARBLED_CIRCUIT:
            return self._prove_bitvm3(request, profile)
        raise ValueError(f"UNSUPPORTED_BITVM_BACKEND:{profile.backend_id.value}")

    def _prove_bitvm2(self, request: ProofRequest, profile: ProofProfileSpec) -> ProofArtifact:
        dag_mode = str(request.payload.get("dag_mode", "compacted_240"))
        vk = compute_bitvm_vk_sha256(profile.profile_id, request.batch_k)
        seed48 = _derive_seed48(b"SHRINCVM09/BITVM2-SEED/v1\x00", request.statement_digest_hex, request.app_id)
        comm_x = xonly_pubkey(
            hashlib.sha256(b"SHRINCVM09/BITVM2-COMM/v1\x00" + bytes.fromhex(request.statement_digest_hex)).digest()
        )

        if dag_mode == "compacted_240":
            kp = fxmss_profile_keygen(seed48, BXMSS_2_PROFILE, enable_stateless=False)
            claim_msg = _derive_claim_msg_264(request.statement_digest_hex, request.app_id)
            sig0 = fxmss_profile_sign_stateful(kp, 0, claim_msg, BITVM2_CLAIM_CTX)
            dag = build_compacted_240_dag(
                kp.public_key,
                claim_msg,
                BITVM2_CLAIM_CTX,
                sig0,
                DEFAULT_EXEC_PROGRAM,
                DEFAULT_EXEC_INPUT,
                DEFAULT_EXEC_TRACE,
                DEFAULT_EXEC_OUTPUT,
            )
            sched_chunk = next(c for c in dag["chunks"] if c.chunk_id == "WOTS_SCHEDULE_240")
            assert_plan = plan_chained_assert_split(
                num_wots_f_slots=240,
                w=16,
                chain_bytes=profile.wots_chain_bytes,
                salted_root_commitment=False,
            )

            # Build real DISPROVE_SHRINCS_EQUIVOCATION Tapscript leaf + witnesses
            eq_kp = fxmss_profile_keygen(
                _derive_seed48(b"SHRINCVM09/BITVM2-EQ/v1\x00", request.statement_digest_hex, request.app_id),
                CONTRACT_BITVM_600,
                enable_stateless=False,
            )
            eq_ctx = b"SHRINCVM09:eq:slot0"
            eq_msg_a = b"A:" + bytes.fromhex(request.statement_digest_hex)
            eq_msg_b = b"B:" + bytes.fromhex(request.statement_digest_hex)
            eq_sig_a = fxmss_profile_sign_stateful(eq_kp, 0, eq_msg_a, eq_ctx)
            eq_sig_b = fxmss_profile_sign_stateful(eq_kp, 0, eq_msg_b, eq_ctx)
            eq_wit = extract_equivocation_preimage_from_sigs(
                eq_kp.public_key, eq_ctx, eq_msg_a, eq_sig_a, eq_msg_b, eq_sig_b
            )
            wots_eq_kp = WotsKeypair(seed48, "EQ:node_a", 16)
            wots_eq_sig = wots_eq_kp.sign(bytes.fromhex(eq_wit["node_a_hex"]))
            eq_mid = pk_seed_midstate(eq_kp.public_key[:16])
            eq_leaf = compile_disprove_shrincs_equivocation(
                eq_mid,
                eq_wit["leaf_height"],
                eq_wit["leaf_index"],
                eq_wit["chain_index"],
                eq_wit["step_prev"],
                wots_eq_kp.public_key,
            )

            # Skewed depth-1 TapTree covering TAKE_TIMELOCK + DISPROVE_SHRINCS_EQUIVOCATION + 266 chunk leaves
            take_c = compile_take_timelock_script(comm_x, 10)
            weighted: list[tuple[TapLeaf, int]] = [
                (TapLeaf("TAKE_TIMELOCK", take_c.script), 10_000_000),
                (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", eq_leaf.script), 100_000),
            ]
            for i in range(266):
                weighted.append(
                    (TapLeaf(f"DAG_CHUNK_{i:03d}", bytes([0x02, i & 0xFF, (i >> 8) & 0xFF, 0x75, 0x00])), 100)
                )
            tree = build_asymmetric_taptree(BIP341_NUMS_X, weighted)
            eq_wots_items, eq_wots_bytes = worst_case_wots_witness_bytes([wots_eq_kp.public_key])
            leaf_meta: dict[str, dict[str, Any]] = {
                "TAKE_TIMELOCK": {
                    "peak_stack": take_c.peak_stack,
                    "worst_case_witness_items": 1,
                    "worst_case_witness_body_bytes": 65,
                },
                "DISPROVE_SHRINCS_EQUIVOCATION": {
                    "peak_stack": eq_leaf.peak_stack,
                    "worst_case_witness_items": 32 + eq_wots_items,
                    "worst_case_witness_body_bytes": 32 * 2 + eq_wots_bytes,
                },
            }
            for i in range(266):
                leaf_meta[f"DAG_CHUNK_{i:03d}"] = {
                    "peak_stack": 4,
                    "worst_case_witness_items": 0,
                    "worst_case_witness_body_bytes": 0,
                }
            cert = certify_taptree_resources(tree, leaf_meta)

            header = {
                "schema": "shrincvm09-bitvm2-compacted240-v1",
                "dag_mode": "compacted_240",
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "statement_digest_hex": request.statement_digest_hex,
                "pubkey_hex": kp.public_key.hex(),
                "claim_msg_hex": claim_msg.hex(),
                "claim_ctx_hex": BITVM2_CLAIM_CTX.hex(),
                "signature_hex": sig0.hex(),
                "unpruned_chunks": dag["unpruned_total_chunks"],
                "compacted_chunks": dag["compacted_total_chunks"],
                "active_slots": dag["compacted_wots_f_slots"],
                "digits": sched_chunk.inputs["digits"],
                "schedule": [[c, j] for c, j in sched_chunk.inputs["schedule"]],
                "committee_xonly_hex": comm_x.hex(),
                "taptree_merkle_root_hex": tree.merkle_root.hex(),
                "take_depth": len(tree.merkle_paths["TAKE_TIMELOCK"]),
                "take_control_block_bytes": len(tree.control_block("TAKE_TIMELOCK")),
                "taptree_certificate_status": cert["status"],
                "global_max_push_bytes": cert["global_max_push_bytes"],
                "global_max_peak_stack": cert["global_max_peak_stack"],
                "global_max_worst_case_vsize": cert["global_max_worst_case_vsize"],
                "total_leaves_certified": cert["total_leaves_certified"],
                "chained_assert_tx_count": assert_plan["chained_assert_tx_count"],
                "peak_single_assert_vsize": assert_plan["peak_single_assert_vsize"],
                "wots_safety_audit": assert_plan["security_audit"],
                "equivocation_disprove": {
                    "eq_pubkey_hex": eq_kp.public_key.hex(),
                    "eq_ctx_hex": eq_ctx.hex(),
                    "eq_msg_a_hex": eq_msg_a.hex(),
                    "eq_msg_b_hex": eq_msg_b.hex(),
                    "eq_sig_a_hex": eq_sig_a.hex(),
                    "eq_sig_b_hex": eq_sig_b.hex(),
                    "leaf_height": eq_wit["leaf_height"],
                    "leaf_index": eq_wit["leaf_index"],
                    "chain_index": eq_wit["chain_index"],
                    "step_prev": eq_wit["step_prev"],
                    "wots_pk": _wots_pk_to_dict(wots_eq_kp.public_key),
                    "wots_sig": _wots_sig_to_dict(wots_eq_sig),
                    "preimage_witness_hex": [item.hex() for item in eq_wit["preimage_witness_items"]],
                    "script_sha256": hashlib.sha256(eq_leaf.script).hexdigest(),
                    "script_bytes": len(eq_leaf.script),
                    "peak_stack": eq_leaf.peak_stack,
                },
            }
            proof_bytes = _pack_envelope(BITVM2_ENVELOPE_MAGIC, header, eq_leaf.script)
            return ProofArtifact(
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "dag_mode": "compacted_240",
                    "unpruned_chunks": dag["unpruned_total_chunks"],
                    "compacted_chunks": dag["compacted_total_chunks"],
                    "active_wots_slots": dag["compacted_wots_f_slots"],
                    "take_depth": len(tree.merkle_paths["TAKE_TIMELOCK"]),
                    "take_control_block_bytes": len(tree.control_block("TAKE_TIMELOCK")),
                    "global_max_worst_case_vsize": cert["global_max_worst_case_vsize"],
                    "taptree_certificate_status": cert["status"],
                },
            )

        if dag_mode == "whir_shrincs_25":
            spec, words, _ = load_pinned_control_vector()
            vres = verify_spartan_whir_lvsw(spec, words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST)
            assert vres.accepted
            wots_seed = b"SHRINCVM09-WHIR25-" + bytes.fromhex(request.statement_digest_hex)[:12]
            op = WhirBitVMOperator(seed48, wots_seed)
            claim = b"SHRINCVM09:WHIR25:" + bytes.fromhex(request.statement_digest_hex)
            b_hon = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1)
            b_forged_sc = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1, corrupt_sumcheck_delta=1)
            b_nc = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1, corrupt_noncanonical_h0=KOALABEAR_P)
            b_forged_sha = op.build_assert(vres, claim, shrincs_slot=0, target_coord=1, corrupt_sha_parent=True)

            tree, compiled, cert = build_whir_skewed_taptree(b_hon.wots_pubkeys, comm_x)
            sc_script = compiled["DISPROVE_WHIR_SUMCHECK_ADD"].script
            sha_script = compiled["DISPROVE_WHIR_MERKLE_SHA256"].script
            raw_scripts = struct.pack("<II", len(sc_script), len(sha_script)) + sc_script + sha_script

            header = {
                "schema": "shrincvm09-bitvm2-whir25-v1",
                "dag_mode": "whir_shrincs_25",
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "statement_digest_hex": request.statement_digest_hex,
                "claim_message_hex": claim.hex(),
                "shrincs_profile": b_hon.shrincs_profile,
                "shrincs_pubkey_hex": b_hon.shrincs_pubkey_hex,
                "shrincs_slot": b_hon.shrincs_slot,
                "shrincs_signature_hex": b_hon.shrincs_signature_hex,
                "shrincs_sig_bytes": b_hon.shrincs_sig_bytes,
                "sha256_merkle_root_hex": b_hon.sha256_merkle_root_hex,
                "chunk_count": len(b_hon.chunks),
                "wots_safety_audit": b_hon.wots_safety_audit,
                "committee_xonly_hex": comm_x.hex(),
                "taptree_merkle_root_hex": tree.merkle_root.hex(),
                "take_depth": len(tree.merkle_paths["TAKE_TIMELOCK"]),
                "take_control_block_bytes": len(tree.control_block("TAKE_TIMELOCK")),
                "taptree_certificate_status": cert["status"],
                "global_max_push_bytes": cert["global_max_push_bytes"],
                "global_max_peak_stack": cert["global_max_peak_stack"],
                "global_max_worst_case_vsize": cert["global_max_worst_case_vsize"],
                "total_leaves_certified": cert["total_leaves_certified"],
                "wots_pubkeys": {k: _wots_pk_to_dict(v) for k, v in b_hon.wots_pubkeys.items()},
                "honest_wots_openings": {k: _wots_sig_to_dict(v) for k, v in b_hon.wots_openings.items()},
                "forged_sc_openings": {
                    k: _wots_sig_to_dict(b_forged_sc.wots_openings[k])
                    for k in ("WHIR_SC:claimed", "WHIR_SC:h0", "WHIR_SC:h1")
                },
                "noncanon_sc_openings": {
                    k: _wots_sig_to_dict(b_nc.wots_openings[k])
                    for k in ("WHIR_SC:claimed", "WHIR_SC:h0", "WHIR_SC:h1")
                },
                "forged_sha_openings": {
                    k: _wots_sig_to_dict(b_forged_sha.wots_openings[k])
                    for k in ("WHIR_SHA:left16", "WHIR_SHA:right16", "WHIR_SHA:parent16")
                },
                "sc_script_sha256": hashlib.sha256(sc_script).hexdigest(),
                "sha_script_sha256": hashlib.sha256(sha_script).hexdigest(),
            }
            proof_bytes = _pack_envelope(BITVM2_ENVELOPE_MAGIC, header, raw_scripts)
            return ProofArtifact(
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "dag_mode": "whir_shrincs_25",
                    "chunk_count": len(b_hon.chunks),
                    "shrincs_sig_bytes": b_hon.shrincs_sig_bytes,
                    "take_depth": len(tree.merkle_paths["TAKE_TIMELOCK"]),
                    "take_control_block_bytes": len(tree.control_block("TAKE_TIMELOCK")),
                    "global_max_worst_case_vsize": cert["global_max_worst_case_vsize"],
                    "taptree_certificate_status": cert["status"],
                },
            )

        raise ValueError(f"UNKNOWN_BITVM2_DAG_MODE:{dag_mode}")

    def _prove_bitvm3(self, request: ProofRequest, profile: ProofProfileSpec) -> ProofArtifact:
        circuit_id = str(request.payload.get("circuit_id", BITVM3_CIRCUIT_WHIR_SUMCHECK))
        vk = compute_bitvm_vk_sha256(profile.profile_id, request.batch_k)
        g_seed = hashlib.sha256(
            b"SHRINCVM09/BITVM3-GARBLE/v1\x00"
            + circuit_id.encode("ascii")
            + bytes.fromhex(request.statement_digest_hex)
            + request.app_id.encode("utf-8")
        ).digest()

        if circuit_id == BITVM3_CIRCUIT_WHIR_SUMCHECK:
            stmt_b = bytes.fromhex(request.statement_digest_hex)
            # Ensure wrap-around addition in KoalaBear (h0 + h1 >= P) by default
            h0 = int(request.payload.get("h0", (KOALABEAR_P // 2) + (struct.unpack(">I", stmt_b[:4])[0] % (KOALABEAR_P // 3))))
            h1 = int(request.payload.get("h1", (KOALABEAR_P // 2) + (struct.unpack(">I", stmt_b[4:8])[0] % (KOALABEAR_P // 3))))
            claimed = int(request.payload.get("claimed", (h0 + h1) % KOALABEAR_P))

            nl = build_whir_sumcheck_add_netlist()
            g = Garbler(nl, g_seed)
            pkg = g.garble()

            def _enc(c_v: int, a_v: int, b_v: int) -> list[int]:
                return int_to_bits_msb(c_v, 32) + int_to_bits_msb(a_v, 32) + int_to_bits_msb(b_v, 32)

            hon_bits = _enc(claimed, h0, h1)
            forged_bits = _enc((claimed + 1) % KOALABEAR_P, h0, h1)
            nc_bits = _enc(claimed, KOALABEAR_P, h1)
            eq_l0, eq_l1 = g.leak_equivocation_pair(0)
            delta_sha = hashlib.sha256(g._delta).hexdigest()

            g_meta = _encode_garbled_metadata(
                pkg,
                honest_bits=hon_bits,
                honest_labels=g.open_inputs(hon_bits),
                forged_bits=forged_bits,
                forged_labels=g.open_inputs(forged_bits),
                eq_wire=0,
                eq_l0=eq_l0,
                eq_l1=eq_l1,
                delta_sha256=delta_sha,
                extra_cases={
                    "noncanonical": {
                        "bits": nc_bits,
                        "labels_hex": [lb.hex() for lb in g.open_inputs(nc_bits)],
                        "expected_valid_bit": 0,
                    }
                },
            )
            header = {
                "schema": "shrincvm09-bitvm3-v1",
                "circuit_id": circuit_id,
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "statement_digest_hex": request.statement_digest_hex,
                "claimed": claimed,
                "h0": h0,
                "h1": h1,
                "circuit_stats": nl.stats(),
                "garbled": g_meta,
            }
            proof_bytes = _pack_envelope(BITVM3_ENVELOPE_MAGIC, header, pkg.garbled_tables)
            return ProofArtifact(
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "circuit_id": circuit_id,
                    "and_gates": nl.and_count,
                    "half_gates_table_bytes": len(pkg.garbled_tables),
                    "circuit_digest": nl.digest(),
                },
            )

        if circuit_id == BITVM3_CIRCUIT_STATE_INCREMENT:
            slot_offset = int(request.payload.get("slot_offset", 0))
            stmt_b = bytes.fromhex(request.statement_digest_hex)
            raw_pkt = bytearray(request.payload.get("old_packet", stmt_b))
            if len(raw_pkt) != 32:
                raise ValueError("old_packet must be 32 bytes")
            # Ensure counter at slot_offset is < 255 for honest monotonic increment
            raw_pkt[slot_offset] = raw_pkt[slot_offset] % 250
            old_pkt = bytes(raw_pkt)
            new_pkt_arr = bytearray(old_pkt)
            new_pkt_arr[slot_offset] = (new_pkt_arr[slot_offset] + 1) & 0xFF
            new_pkt = bytes(new_pkt_arr)
            old_h = hash_state_leaf(old_pkt)
            new_h = hash_state_leaf(new_pkt)

            nl = build_state_leaf_increment_netlist(slot_offset)
            g = Garbler(nl, g_seed)
            pkg = g.garble()

            hon_bits = bytes_to_bits_msb(old_pkt + old_h + new_h)
            rollback_bits = bytes_to_bits_msb(old_pkt + old_h + old_h)
            eq_l0, eq_l1 = g.leak_equivocation_pair(0)
            delta_sha = hashlib.sha256(g._delta).hexdigest()

            g_meta = _encode_garbled_metadata(
                pkg,
                honest_bits=hon_bits,
                honest_labels=g.open_inputs(hon_bits),
                forged_bits=rollback_bits,
                forged_labels=g.open_inputs(rollback_bits),
                eq_wire=0,
                eq_l0=eq_l0,
                eq_l1=eq_l1,
                delta_sha256=delta_sha,
            )
            header = {
                "schema": "shrincvm09-bitvm3-v1",
                "circuit_id": circuit_id,
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "statement_digest_hex": request.statement_digest_hex,
                "slot_offset": slot_offset,
                "old_packet_hex": old_pkt.hex(),
                "old_leaf_hash_hex": old_h.hex(),
                "new_leaf_hash_hex": new_h.hex(),
                "circuit_stats": nl.stats(),
                "garbled": g_meta,
            }
            proof_bytes = _pack_envelope(BITVM3_ENVELOPE_MAGIC, header, pkg.garbled_tables)
            return ProofArtifact(
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "circuit_id": circuit_id,
                    "and_gates": nl.and_count,
                    "half_gates_table_bytes": len(pkg.garbled_tables),
                    "circuit_digest": nl.digest(),
                },
            )

        if circuit_id == BITVM3_CIRCUIT_SHRINCS_240:
            seed48 = _derive_seed48(b"SHRINCVM09/BITVM3-240/v1\x00", request.statement_digest_hex, request.app_id)
            kp = fxmss_profile_keygen(seed48, BXMSS_2_PROFILE, enable_stateless=False)
            claim_msg = _derive_claim_msg_264(request.statement_digest_hex, request.app_id)
            sig0 = fxmss_profile_sign_stateful(kp, 0, claim_msg, BITVM2_CLAIM_CTX)
            forged_sig = sig0[:-1] + bytes([sig0[-1] ^ 0x01])

            v240 = BooleanShrincs240Verifier()
            ok_hon, cnt_hon = v240.verify(kp.public_key, claim_msg, BITVM2_CLAIM_CTX, sig0)
            ok_bad, cnt_bad = v240.verify(kp.public_key, claim_msg, BITVM2_CLAIM_CTX, forged_sig)
            assert ok_hon and (not ok_bad) and cnt_hon.and_gates == cnt_bad.and_gates

            # Also garble & evaluate the modular 240-slot oblivious cursor step circuit + Delta recovery
            step_nl = build_oblivious_240_cursor_step_netlist()
            g_step = Garbler(step_nl, g_seed)
            pkg_step = g_step.garble()
            mid_bytes = struct.pack(">8I", *pk_seed_midstate(kp.public_key[:16]))
            hon_step_bits = (
                bytes_to_bits_msb(mid_bytes)
                + int_to_bits_msb(0, 2)
                + int_to_bits_msb(0, 5)
                + int_to_bits_msb(7, 4)
                + bytes_to_bits_msb(sig0[20:36])
                + int_to_bits_msb(1, 5)
                + int_to_bits_msb(8, 4)
                + bytes_to_bits_msb(sig0[36:52])
            )
            tip_step_bits = (
                bytes_to_bits_msb(mid_bytes)
                + int_to_bits_msb(0, 2)
                + int_to_bits_msb(0, 5)
                + int_to_bits_msb(14, 4)
                + bytes_to_bits_msb(sig0[20:36])
                + int_to_bits_msb(1, 5)
                + int_to_bits_msb(8, 4)
                + bytes_to_bits_msb(sig0[36:52])
            )
            eq_l0, eq_l1 = g_step.leak_equivocation_pair(0)
            delta_sha = hashlib.sha256(g_step._delta).hexdigest()

            g_meta = _encode_garbled_metadata(
                pkg_step,
                honest_bits=hon_step_bits,
                honest_labels=g_step.open_inputs(hon_step_bits),
                forged_bits=tip_step_bits,
                forged_labels=g_step.open_inputs(tip_step_bits),
                eq_wire=0,
                eq_l0=eq_l0,
                eq_l1=eq_l1,
                delta_sha256=delta_sha,
            )
            half_gates_bytes = cnt_hon.and_gates * 32
            half_gates_mib = round(half_gates_bytes / (1024 * 1024), 2)
            header = {
                "schema": "shrincvm09-bitvm3-v1",
                "circuit_id": circuit_id,
                "app_id": request.app_id,
                "profile_id": profile.profile_id,
                "vk_sha256": vk,
                "statement_digest_hex": request.statement_digest_hex,
                "pubkey_hex": kp.public_key.hex(),
                "claim_msg_hex": claim_msg.hex(),
                "claim_ctx_hex": BITVM2_CLAIM_CTX.hex(),
                "honest_sig_hex": sig0.hex(),
                "forged_sig_hex": forged_sig.hex(),
                "full_verifier_and_gates": cnt_hon.and_gates,
                "full_verifier_xor_gates": cnt_hon.xor_gates,
                "full_verifier_inv_gates": cnt_hon.inv_gates,
                "full_verifier_half_gates_bytes": half_gates_bytes,
                "full_verifier_half_gates_mib": half_gates_mib,
                "cursor_step_stats": step_nl.stats(),
                "garbled": g_meta,
            }
            proof_bytes = _pack_envelope(BITVM3_ENVELOPE_MAGIC, header, pkg_step.garbled_tables)
            return ProofArtifact(
                backend_id=profile.backend_id,
                profile_id=profile.profile_id,
                batch_k=1,
                active_slots=1,
                statement_digest_hex=request.statement_digest_hex,
                vk_sha256=vk,
                proof_bytes=proof_bytes,
                proof_sha256=compute_proof_sha256(proof_bytes),
                public_metadata={
                    "circuit_id": circuit_id,
                    "and_gates": cnt_hon.and_gates,
                    "half_gates_bytes": half_gates_bytes,
                    "half_gates_mib": half_gates_mib,
                    "cursor_step_and_gates": step_nl.and_count,
                    "cursor_step_table_bytes": len(pkg_step.garbled_tables),
                },
            )

        raise ValueError(f"UNKNOWN_BITVM3_CIRCUIT:{circuit_id}")

    # ------------------------------------------------------------------
    # VERIFY (100% stateless from `artifact.proof_bytes`)
    # ------------------------------------------------------------------

    def verify(
        self,
        artifact: ProofArtifact,
        profile: ProofProfileSpec,
        *,
        request: ProofRequest | None = None,
    ) -> BackendVerifyOutcome:
        if profile.backend_id == ProofBackendId.BITVM2_DISPUTE_DAG:
            return self._verify_bitvm2(artifact, profile)
        if profile.backend_id == ProofBackendId.BITVM3_GARBLED_CIRCUIT:
            return self._verify_bitvm3(artifact, profile)
        return BackendVerifyOutcome(
            ok=False,
            checks_passed=0,
            checks_total=1,
            failure_reason=f"UNSUPPORTED_BITVM_BACKEND:{profile.backend_id.value}",
        )

    def _verify_bitvm2(self, artifact: ProofArtifact, profile: ProofProfileSpec) -> BackendVerifyOutcome:
        try:
            header, raw_blob = _unpack_envelope(artifact.proof_bytes, BITVM2_ENVELOPE_MAGIC)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=0,
                checks_total=1,
                failure_reason=f"BITVM2_ENVELOPE_DECODE_ERROR:{exc}",
            )

        expected_vk = compute_bitvm_vk_sha256(profile.profile_id, artifact.batch_k)
        if header.get("vk_sha256") != expected_vk or artifact.vk_sha256 != expected_vk:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=0,
                checks_total=1,
                failure_reason="BITVM2_INNER_VK_MISMATCH",
                verdict_override=ProofVerdict.REJECTED_VK_MISMATCH,
            )
        if (
            header.get("profile_id") != profile.profile_id
            or header.get("statement_digest_hex") != artifact.statement_digest_hex
        ):
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=0,
                checks_total=1,
                failure_reason="BITVM2_HEADER_STATEMENT_MISMATCH",
            )

        dag_mode = header.get("dag_mode")

        if dag_mode == "compacted_240":
            total_checks = 9
            passed = 0
            try:
                pk = bytes.fromhex(header["pubkey_hex"])
                claim_msg = bytes.fromhex(header["claim_msg_hex"])
                claim_ctx = bytes.fromhex(header["claim_ctx_hex"])
                sig0 = bytes.fromhex(header["signature_hex"])
            except (KeyError, ValueError) as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=total_checks,
                    failure_reason=f"BITVM2_FIELD_DECODE_ERROR:{exc}",
                )

            # Check 1: Claim message binds statement_digest_hex & app_id
            expected_msg = _derive_claim_msg_264(artifact.statement_digest_hex, str(header.get("app_id", "")))
            if claim_msg != expected_msg:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="CLAIM_MSG_BINDING_MISMATCH"
                )
            passed += 1

            # Check 2: Stateful SHRINCS signature verification
            if not fxmss_profile_verify_stateful(claim_msg, sig0, claim_ctx, pk):
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="INVALID_SHRINCS_SIGNATURE"
                )
            passed += 1

            # Check 3: Compacted 240-slot DAG reconstruction (268 chunks, 240 active slots, canonical schedule)
            dag = build_compacted_240_dag(
                pk,
                claim_msg,
                claim_ctx,
                sig0,
                DEFAULT_EXEC_PROGRAM,
                DEFAULT_EXEC_INPUT,
                DEFAULT_EXEC_TRACE,
                DEFAULT_EXEC_OUTPUT,
            )
            sched_pairs = [(int(c), int(j)) for c, j in header["schedule"]]
            if (
                dag["compacted_total_chunks"] != 268
                or dag["compacted_wots_f_slots"] != 240
                or header.get("compacted_chunks") != 268
                or header.get("active_slots") != 240
                or not verify_active_240_schedule(header["digits"], sched_pairs)
            ):
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="COMPACTED_240_DAG_MISMATCH"
                )
            passed += 1

            # Check 4: WOTS 32 B untweaked configuration safety audit
            assert_plan = plan_chained_assert_split(
                num_wots_f_slots=240, w=16, chain_bytes=profile.wots_chain_bytes, salted_root_commitment=False
            )
            if not assert_plan["security_audit"]["safe"] or not assert_plan["all_assert_txs_standard_lt_100kvb"]:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="WOTS_SAFETY_OR_ASSERT_VSIZE_FAILED",
                    verdict_override=ProofVerdict.REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE,
                )
            passed += 1

            # Check 5: Recompile DISPROVE_SHRINCS_EQUIVOCATION from public parameters and verify exact script bytes
            eq = header["equivocation_disprove"]
            try:
                eq_pk = bytes.fromhex(eq["eq_pubkey_hex"])
                eq_ctx = bytes.fromhex(eq["eq_ctx_hex"])
                eq_msg_a = bytes.fromhex(eq["eq_msg_a_hex"])
                eq_msg_b = bytes.fromhex(eq["eq_msg_b_hex"])
                eq_sig_a = bytes.fromhex(eq["eq_sig_a_hex"])
                eq_sig_b = bytes.fromhex(eq["eq_sig_b_hex"])
                wots_pk = _wots_pk_from_dict(eq["wots_pk"])
                wots_sig = _wots_sig_from_dict(eq["wots_sig"])
                pre_items = [bytes.fromhex(x) for x in eq["preimage_witness_hex"]]
            except (KeyError, ValueError) as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason=f"EQUIVOCATION_WITNESS_DECODE_ERROR:{exc}",
                )

            re_wit = extract_equivocation_preimage_from_sigs(eq_pk, eq_ctx, eq_msg_a, eq_sig_a, eq_msg_b, eq_sig_b)
            eq_mid = pk_seed_midstate(eq_pk[:16])
            recompiled = compile_disprove_shrincs_equivocation(
                eq_mid,
                re_wit["leaf_height"],
                re_wit["leaf_index"],
                re_wit["chain_index"],
                re_wit["step_prev"],
                wots_pk,
            )
            if raw_blob != recompiled.script or hashlib.sha256(raw_blob).hexdigest() != eq["script_sha256"]:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="TAPSCRIPT_EQUIVOCATION_BYTECODE_TAMPER",
                )
            passed += 1

            # Check 6: Reconstruct skewed depth-1 TapTree & certify Core 31.1 bounds (< 100 kvB, <= 1000 stack, <= 520 push)
            comm_x = bytes.fromhex(header["committee_xonly_hex"])
            take_c = compile_take_timelock_script(comm_x, 10)
            weighted: list[tuple[TapLeaf, int]] = [
                (TapLeaf("TAKE_TIMELOCK", take_c.script), 10_000_000),
                (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", recompiled.script), 100_000),
            ]
            for i in range(266):
                weighted.append(
                    (TapLeaf(f"DAG_CHUNK_{i:03d}", bytes([0x02, i & 0xFF, (i >> 8) & 0xFF, 0x75, 0x00])), 100)
                )
            tree = build_asymmetric_taptree(BIP341_NUMS_X, weighted)
            eq_wots_items, eq_wots_bytes = worst_case_wots_witness_bytes([wots_pk])
            leaf_meta: dict[str, dict[str, Any]] = {
                "TAKE_TIMELOCK": {
                    "peak_stack": take_c.peak_stack,
                    "worst_case_witness_items": 1,
                    "worst_case_witness_body_bytes": 65,
                },
                "DISPROVE_SHRINCS_EQUIVOCATION": {
                    "peak_stack": recompiled.peak_stack,
                    "worst_case_witness_items": 32 + eq_wots_items,
                    "worst_case_witness_body_bytes": 32 * 2 + eq_wots_bytes,
                },
            }
            for i in range(266):
                leaf_meta[f"DAG_CHUNK_{i:03d}"] = {
                    "peak_stack": 4,
                    "worst_case_witness_items": 0,
                    "worst_case_witness_body_bytes": 0,
                }
            cert = certify_taptree_resources(tree, leaf_meta)
            if (
                tree.merkle_root.hex() != header["taptree_merkle_root_hex"]
                or len(tree.merkle_paths["TAKE_TIMELOCK"]) != 1
                or len(tree.control_block("TAKE_TIMELOCK")) != 65
                or cert["status"] != "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
                or cert["global_max_push_bytes"] > 520
                or cert["global_max_peak_stack"] > 1000
                or cert["global_max_worst_case_vsize"] >= 100_000
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="TAPTREE_RESOURCE_CERTIFICATE_FAILED",
                )
            passed += 1

            # Check 7: Positive eval_tapscript on DISPROVE_SHRINCS_EQUIVOCATION (real preimage slashes -> True)
            ok_pos, meta_pos = eval_tapscript(recompiled.script, pre_items + wots_witness_items(wots_sig))
            if not ok_pos or meta_pos["peak_stack"] > 1000:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="TAPSCRIPT_EQUIVOCATION_POSITIVE_FAILED",
                )
            passed += 1

            # Check 8: Negative eval_tapscript on DISPROVE_SHRINCS_EQUIVOCATION (forged preimage -> False)
            forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
            ok_neg, _ = eval_tapscript(recompiled.script, forged_pre + wots_witness_items(wots_sig))
            if ok_neg:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="TAPSCRIPT_EQUIVOCATION_FALSE_SLASH",
                )
            passed += 1

            # Check 9: Core 31.1 push bound check on compiled leaf
            if inspect_script_max_push(recompiled.script) > 520:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="TAPSCRIPT_MAX_PUSH_EXCEEDED",
                )
            passed += 1

            return BackendVerifyOutcome(
                ok=True,
                checks_passed=passed,
                checks_total=total_checks,
                details={
                    "dag_mode": "compacted_240",
                    "compacted_chunks": 268,
                    "active_wots_slots": 240,
                    "take_depth": 1,
                    "take_control_block_bytes": 65,
                    "worst_case_vsize": cert["global_max_worst_case_vsize"],
                    "equivocation_positive_slashed": True,
                    "equivocation_negative_protected": True,
                },
            )

        if dag_mode == "whir_shrincs_25":
            total_checks = 10
            passed = 0
            try:
                claim = bytes.fromhex(header["claim_message_hex"])
                shrincs_pk = bytes.fromhex(header["shrincs_pubkey_hex"])
                shrincs_sig = bytes.fromhex(header["shrincs_signature_hex"])
                comm_x = bytes.fromhex(header["committee_xonly_hex"])
                wots_pks = {k: _wots_pk_from_dict(v) for k, v in header["wots_pubkeys"].items()}
                hon_sigs = {k: _wots_sig_from_dict(v) for k, v in header["honest_wots_openings"].items()}
                forged_sc_sigs = {k: _wots_sig_from_dict(v) for k, v in header["forged_sc_openings"].items()}
                nc_sc_sigs = {k: _wots_sig_from_dict(v) for k, v in header["noncanon_sc_openings"].items()}
                forged_sha_sigs = {k: _wots_sig_from_dict(v) for k, v in header["forged_sha_openings"].items()}
                if len(raw_blob) < 8:
                    raise ValueError("RAW_SCRIPTS_TRUNCATED")
                sc_len, sha_len = struct.unpack("<II", raw_blob[:8])
                if 8 + sc_len + sha_len != len(raw_blob):
                    raise ValueError("RAW_SCRIPTS_LEN_MISMATCH")
                sc_script = raw_blob[8 : 8 + sc_len]
                sha_script = raw_blob[8 + sc_len :]
            except (KeyError, ValueError) as exc:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=0,
                    checks_total=total_checks,
                    failure_reason=f"WHIR25_DECODE_ERROR:{exc}",
                )

            # Check 1: Claim message binds statement_digest_hex
            if claim != b"SHRINCVM09:WHIR25:" + bytes.fromhex(artifact.statement_digest_hex):
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="WHIR25_CLAIM_MISMATCH"
                )
            passed += 1

            # Check 2: SHRINCS CONTRACT_BITVM_600 stateful signature valid (564 B)
            if len(shrincs_sig) != 564 or not fxmss_profile_verify_stateful(claim, shrincs_sig, WHIR_SHRINCS_CTX, shrincs_pk):
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="WHIR25_SHRINCS_SIG_INVALID"
                )
            passed += 1

            # Check 3: WOTS 32 B untweaked safety audit
            total_links = sum(len(pk.pub_hashes) * 15 for pk in wots_pks.values())
            safety = audit_configuration_safety(
                wots_chain_bytes=profile.wots_chain_bytes,
                wots_is_tweaked=False,
                total_chain_links=total_links,
            )
            if not safety["safe"] or header.get("chunk_count") != 25:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="WHIR25_SAFETY_OR_CHUNK_COUNT_FAILED",
                    verdict_override=ProofVerdict.REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE,
                )
            passed += 1

            # Check 4: Recompile skewed TapTree + both Tapscript leaves and verify exact byte parity + cert
            tree, compiled, cert = build_whir_skewed_taptree(wots_pks, comm_x)
            re_sc = compiled["DISPROVE_WHIR_SUMCHECK_ADD"].script
            re_sha = compiled["DISPROVE_WHIR_MERKLE_SHA256"].script
            if (
                sc_script != re_sc
                or sha_script != re_sha
                or hashlib.sha256(sc_script).hexdigest() != header["sc_script_sha256"]
                or hashlib.sha256(sha_script).hexdigest() != header["sha_script_sha256"]
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="WHIR25_TAPSCRIPT_BYTECODE_TAMPER",
                )
            passed += 1

            # Check 5: TapTree Merkle root, depth-1 TAKE, and Core 31.1 resource certificate
            if (
                tree.merkle_root.hex() != header["taptree_merkle_root_hex"]
                or len(tree.merkle_paths["TAKE_TIMELOCK"]) != 1
                or len(tree.control_block("TAKE_TIMELOCK")) != 65
                or cert["status"] != "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
                or cert["global_max_worst_case_vsize"] >= 100_000
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason="WHIR25_TAPTREE_CERT_FAILED",
                )
            passed += 1

            def _sc_wit(sig_map: dict[str, WotsSignature]) -> list[bytes]:
                return (
                    wots_witness_items(sig_map["WHIR_SC:h1"])
                    + wots_witness_items(sig_map["WHIR_SC:h0"])
                    + wots_witness_items(sig_map["WHIR_SC:claimed"])
                )

            def _sha_wit(sig_map: dict[str, WotsSignature]) -> list[bytes]:
                return (
                    wots_witness_items(sig_map["WHIR_SHA:left16"])
                    + wots_witness_items(sig_map["WHIR_SHA:right16"])
                    + wots_witness_items(sig_map["WHIR_SHA:parent16"])
                )

            # Check 6: Honest sumcheck protected (False)
            if eval_tapscript(re_sc, _sc_wit(hon_sigs))[0]:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="SC_HONEST_FALSE_SLASH"
                )
            passed += 1

            # Check 7: Forged sumcheck (+1) slashed (True)
            if not eval_tapscript(re_sc, _sc_wit(forged_sc_sigs))[0]:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="SC_FORGED_ESCAPED"
                )
            passed += 1

            # Check 8: Non-canonical KoalaBear element (>= P) slashed (True)
            if not eval_tapscript(re_sc, _sc_wit(nc_sc_sigs))[0]:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="SC_NONCANON_ESCAPED"
                )
            passed += 1

            # Check 9: Honest SHA-256 Merkle node protected (False)
            if eval_tapscript(re_sha, _sha_wit(hon_sigs))[0]:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="SHA_HONEST_FALSE_SLASH"
                )
            passed += 1

            # Check 10: Forged SHA-256 Merkle node slashed (True)
            if not eval_tapscript(re_sha, _sha_wit(forged_sha_sigs))[0]:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=passed, checks_total=total_checks, failure_reason="SHA_FORGED_ESCAPED"
                )
            passed += 1

            return BackendVerifyOutcome(
                ok=True,
                checks_passed=passed,
                checks_total=total_checks,
                details={
                    "dag_mode": "whir_shrincs_25",
                    "chunk_count": 25,
                    "shrincs_sig_bytes": 564,
                    "take_depth": 1,
                    "take_control_block_bytes": 65,
                    "worst_case_vsize": cert["global_max_worst_case_vsize"],
                },
            )

        return BackendVerifyOutcome(
            ok=False,
            checks_passed=0,
            checks_total=1,
            failure_reason=f"UNKNOWN_BITVM2_DAG_MODE:{dag_mode}",
        )

    def _verify_bitvm3(self, artifact: ProofArtifact, profile: ProofProfileSpec) -> BackendVerifyOutcome:
        try:
            header, raw_tables = _unpack_envelope(artifact.proof_bytes, BITVM3_ENVELOPE_MAGIC)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=0,
                checks_total=1,
                failure_reason=f"BITVM3_ENVELOPE_DECODE_ERROR:{exc}",
            )

        expected_vk = compute_bitvm_vk_sha256(profile.profile_id, artifact.batch_k)
        if header.get("vk_sha256") != expected_vk or artifact.vk_sha256 != expected_vk:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=0,
                checks_total=1,
                failure_reason="BITVM3_INNER_VK_MISMATCH",
                verdict_override=ProofVerdict.REJECTED_VK_MISMATCH,
            )
        if (
            header.get("profile_id") != profile.profile_id
            or header.get("statement_digest_hex") != artifact.statement_digest_hex
        ):
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=0,
                checks_total=1,
                failure_reason="BITVM3_HEADER_STATEMENT_MISMATCH",
            )

        circuit_id = header.get("circuit_id")
        g_meta = header.get("garbled")
        if not isinstance(g_meta, dict):
            return BackendVerifyOutcome(
                ok=False, checks_passed=0, checks_total=1, failure_reason="MISSING_GARBLED_METADATA"
            )

        if hashlib.sha256(raw_tables).hexdigest() != g_meta.get("tables_sha256"):
            return BackendVerifyOutcome(
                ok=False, checks_passed=0, checks_total=1, failure_reason="GARBLED_TABLES_SHA256_MISMATCH"
            )

        if circuit_id == BITVM3_CIRCUIT_WHIR_SUMCHECK:
            nl = build_whir_sumcheck_add_netlist()
            return self._verify_garbled_netlist_envelope(
                nl,
                g_meta,
                raw_tables,
                expected_and_gates=226,
                expected_table_bytes=7232,
                expect_honest_bit0=1,
                expect_forged_bit0=0,
            )

        if circuit_id == BITVM3_CIRCUIT_STATE_INCREMENT:
            slot_offset = int(header.get("slot_offset", 0))
            nl = build_state_leaf_increment_netlist(slot_offset)
            outcome = self._verify_garbled_netlist_envelope(
                nl,
                g_meta,
                raw_tables,
                expected_and_gates=45_918,
                expected_table_bytes=1_469_376,
                expect_honest_bit0=1,
                expect_forged_bit0=0,
            )
            if not outcome.ok:
                return outcome
            # Also confirm decoded new_leaf_hash matches header's new_leaf_hash_hex
            if outcome.details.get("honest_decoded_tail_hex") != header.get("new_leaf_hash_hex"):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=outcome.checks_passed,
                    checks_total=outcome.checks_total + 1,
                    failure_reason="STATE_INCREMENT_NEW_LEAF_HASH_MISMATCH",
                )
            return BackendVerifyOutcome(
                ok=True,
                checks_passed=outcome.checks_passed + 1,
                checks_total=outcome.checks_total + 1,
                details=outcome.details,
            )

        if circuit_id == BITVM3_CIRCUIT_SHRINCS_240:
            total_extra = 3
            try:
                pk = bytes.fromhex(header["pubkey_hex"])
                claim_msg = bytes.fromhex(header["claim_msg_hex"])
                claim_ctx = bytes.fromhex(header["claim_ctx_hex"])
                sig_hon = bytes.fromhex(header["honest_sig_hex"])
                sig_bad = bytes.fromhex(header["forged_sig_hex"])
            except (KeyError, ValueError) as exc:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=0, checks_total=total_extra, failure_reason=f"SHRINCS240_DECODE_ERROR:{exc}"
                )

            expected_msg = _derive_claim_msg_264(artifact.statement_digest_hex, str(header.get("app_id", "")))
            if claim_msg != expected_msg:
                return BackendVerifyOutcome(
                    ok=False, checks_passed=0, checks_total=total_extra, failure_reason="SHRINCS240_CLAIM_BINDING_MISMATCH"
                )

            v240 = BooleanShrincs240Verifier()
            ok_hon, cnt_hon = v240.verify(pk, claim_msg, claim_ctx, sig_hon)
            ok_bad, cnt_bad = v240.verify(pk, claim_msg, claim_ctx, sig_bad)
            if (
                not ok_hon
                or ok_bad
                or cnt_hon.and_gates != 7_082_362
                or cnt_bad.and_gates != cnt_hon.and_gates
                or header.get("full_verifier_and_gates") != 7_082_362
            ):
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=1,
                    checks_total=total_extra,
                    failure_reason="SHRINCS240_OBLIVIOUS_VERIFIER_MISMATCH",
                )

            # Verify modular garbled cursor step circuit + Delta equivocation recovery
            step_nl = build_oblivious_240_cursor_step_netlist()
            step_outcome = self._verify_garbled_netlist_envelope(
                step_nl,
                g_meta,
                raw_tables,
                expected_and_gates=step_nl.and_count,
                expected_table_bytes=step_nl.and_count * 32,
                expect_honest_bit0=0,  # j_cur=7 -> at_tip == 0
                expect_forged_bit0=1,  # j_cur=14 -> at_tip == 1
            )
            if not step_outcome.ok:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=total_extra + step_outcome.checks_passed,
                    checks_total=total_extra + step_outcome.checks_total,
                    failure_reason=step_outcome.failure_reason,
                )
            return BackendVerifyOutcome(
                ok=True,
                checks_passed=total_extra + step_outcome.checks_passed,
                checks_total=total_extra + step_outcome.checks_total,
                details={
                    "circuit_id": circuit_id,
                    "full_verifier_and_gates": cnt_hon.and_gates,
                    "full_verifier_half_gates_bytes": cnt_hon.and_gates * 32,
                    "full_verifier_half_gates_mib": round(cnt_hon.and_gates * 32 / (1024 * 1024), 2),
                    "cursor_step_and_gates": step_nl.and_count,
                    "equivocation_delta_recovered": True,
                },
            )

        return BackendVerifyOutcome(
            ok=False,
            checks_passed=0,
            checks_total=1,
            failure_reason=f"UNKNOWN_BITVM3_CIRCUIT:{circuit_id}",
        )

    def _verify_garbled_netlist_envelope(
        self,
        nl: Netlist,
        g_meta: dict[str, Any],
        raw_tables: bytes,
        *,
        expected_and_gates: int,
        expected_table_bytes: int,
        expect_honest_bit0: int,
        expect_forged_bit0: int,
    ) -> BackendVerifyOutcome:
        extra_cases = g_meta.get("extra_cases", {})
        total_checks = 4 + len(extra_cases)
        passed = 0

        if (
            nl.and_count != expected_and_gates
            or len(raw_tables) != expected_table_bytes
            or g_meta.get("circuit_digest") != nl.digest()
        ):
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=passed,
                checks_total=total_checks,
                failure_reason="GARBLED_CIRCUIT_DIGEST_OR_SIZE_MISMATCH",
            )
        passed += 1

        try:
            pkg = _reconstruct_garbled_package(g_meta, raw_tables)
            hon_bits = [int(b) for b in g_meta["honest_bits"]]
            hon_labels = [bytes.fromhex(h) for h in g_meta["honest_labels_hex"]]
            forged_bits = [int(b) for b in g_meta["forged_bits"]]
            forged_labels = [bytes.fromhex(h) for h in g_meta["forged_labels_hex"]]
            eq_wire = int(g_meta["equivocation_wire"])
            eq_l0 = bytes.fromhex(g_meta["equivocation_l0_hex"])
            eq_l1 = bytes.fromhex(g_meta["equivocation_l1_hex"])
            expected_delta_sha = str(g_meta["expected_delta_sha256"])
        except (KeyError, ValueError) as exc:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=passed,
                checks_total=total_checks,
                failure_reason=f"GARBLED_WITNESS_DECODE_ERROR:{exc}",
            )

        ev = Evaluator(nl, pkg)

        # Check 2: Honest garbled evaluation
        res_hon = ev.evaluate(hon_bits, hon_labels)
        hon_bit0 = res_hon.decoded_outputs[0] if res_hon.decoded_outputs else None
        if res_hon.status != "HONEST_MATCH" or hon_bit0 != expect_honest_bit0:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=passed,
                checks_total=total_checks,
                failure_reason=f"GARBLED_HONEST_EVAL_FAILED:{res_hon.status}:bit0={hon_bit0}",
            )
        passed += 1

        # Check 3: Forged / control garbled evaluation
        res_forged = ev.evaluate(forged_bits, forged_labels)
        forged_bit0 = res_forged.decoded_outputs[0] if res_forged.decoded_outputs else None
        if res_forged.status != "HONEST_MATCH" or forged_bit0 != expect_forged_bit0:
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=passed,
                checks_total=total_checks,
                failure_reason=f"GARBLED_FORGED_CONTROL_FAILED:{res_forged.status}:bit0={forged_bit0}",
            )
        passed += 1

        # Check 4: Input-label equivocation secret Delta recovery
        res_eq = ev.check_equivocation(eq_wire, eq_l0, eq_l1)
        if (
            res_eq is None
            or res_eq.status != "EQUIVOCATION_SLASH"
            or res_eq.recovered_delta_hex is None
            or hashlib.sha256(bytes.fromhex(res_eq.recovered_delta_hex)).hexdigest() != expected_delta_sha
        ):
            return BackendVerifyOutcome(
                ok=False,
                checks_passed=passed,
                checks_total=total_checks,
                failure_reason="GARBLED_EQUIVOCATION_DELTA_RECOVERY_FAILED",
            )
        passed += 1

        # Extra negative controls (e.g., non-canonical KoalaBear input)
        for case_name, case_data in sorted(extra_cases.items()):
            c_bits = [int(b) for b in case_data["bits"]]
            c_labels = [bytes.fromhex(h) for h in case_data["labels_hex"]]
            exp_bit = int(case_data["expected_valid_bit"])
            c_res = ev.evaluate(c_bits, c_labels)
            c_bit0 = c_res.decoded_outputs[0] if c_res.decoded_outputs else None
            if c_res.status != "HONEST_MATCH" or c_bit0 != exp_bit:
                return BackendVerifyOutcome(
                    ok=False,
                    checks_passed=passed,
                    checks_total=total_checks,
                    failure_reason=f"GARBLED_EXTRA_CASE_FAILED:{case_name}:{c_res.status}:bit0={c_bit0}",
                )
            passed += 1

        tail_bits = [int(b) for b in res_hon.decoded_outputs[1:] if b is not None]
        tail_hex = bits_msb_to_bytes(tail_bits).hex() if tail_bits and len(tail_bits) % 8 == 0 else ""
        return BackendVerifyOutcome(
            ok=True,
            checks_passed=passed,
            checks_total=total_checks,
            details={
                "circuit_name": nl.name,
                "and_gates": nl.and_count,
                "half_gates_table_bytes": len(raw_tables),
                "honest_valid_bit": res_hon.decoded_outputs[0],
                "forged_valid_bit": res_forged.decoded_outputs[0],
                "equivocation_status": res_eq.status,
                "recovered_delta_sha256": expected_delta_sha,
                "honest_decoded_tail_hex": tail_hex,
            },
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
        fresh_backend = BitVmProofBackend()
        gate.register_multi_backend(fresh_backend)
        resolved = profile if profile is not None else CURATED_PROOF_PROFILES.get(artifact.profile_id)
        return gate.cold_replay_verify(artifact, expected_receipt, profile=resolved)


def register_bitvm_backend(
    gate: ProofAdmissionGate,
    backend: BitVmProofBackend | None = None,
) -> BitVmProofBackend:
    """Register `BitVmProofBackend` onto `gate` for both BitVM2 and BitVM3 modes."""
    inst = backend if backend is not None else BitVmProofBackend()
    gate.register_multi_backend(inst)
    return inst


def create_default_admission_gate(
    policy: ProofAdmissionPolicy | None = None,
) -> ProofAdmissionGate:
    """Create a `ProofAdmissionGate` pre-registered with both WHIR and BitVM2/BitVM3 backends."""
    gate = ProofAdmissionGate(policy=policy)
    gate.register_multi_backend(WhirProofBackend())
    gate.register_multi_backend(BitVmProofBackend())
    return gate


__all__ = [
    "BITVM2_CLAIM_CTX",
    "BITVM2_ENVELOPE_MAGIC",
    "BITVM3_CIRCUIT_SHRINCS_240",
    "BITVM3_CIRCUIT_STATE_INCREMENT",
    "BITVM3_CIRCUIT_WHIR_SUMCHECK",
    "BITVM3_ENVELOPE_MAGIC",
    "BitVmProofBackend",
    "DEFAULT_EXEC_INPUT",
    "DEFAULT_EXEC_OUTPUT",
    "DEFAULT_EXEC_PROGRAM",
    "DEFAULT_EXEC_TRACE",
    "compute_bitvm_vk_sha256",
    "create_default_admission_gate",
    "register_bitvm_backend",
    "verify_tapscript_disprove_leaves",
]
