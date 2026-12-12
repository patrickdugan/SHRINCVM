"""Deterministic SHRINCVM-05 offline campaign runner (C08 Stage 2 + C09 + Tapscript compilation).

Generates deterministic JSON receipts under `research/shrincvm05/results/` (or verifies
existing receipts with `--check`). Requires the pinned upstream `shrincs-bip` checkout
at commit `9a04e765197b8699ba694a9e4be7e29d257aae34`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import (
    bits_msb_to_bytes,
    build_adder32_netlist,
    build_exec_step_netlist,
    build_fxmss_merkle_step_netlist,
    build_header_and_root_netlist,
    build_sha256_compress_netlist,
    build_wots_c_chain_slot_netlist,
    build_wots_c_sum240_netlist,
    bytes_to_bits_msb,
    int_to_bits_msb,
    pk_seed_midstate,
    stateless_fixed_envelope,
    verify_stateful_boolean,
)
from shrincvm.bitvm.chunked_protocol import (
    BitVMOperator,
    BitVMWatcher,
    WotsKeypair,
    verify_wots_equivocation,
    witness_inventory,
)
from shrincvm.bitvm.garble import Evaluator, Garbler
from shrincvm.bitvm.tapscript_compiler import (
    compile_disprove_equivocation,
    compile_disprove_exec_step,
    compile_disprove_shrincs_f,
    compile_disprove_shrincs_grind_sum,
    compile_disprove_shrincs_h,
    compile_disprove_shrincs_root,
    eval_tapscript,
    wots_witness_items,
)
from shrincvm.reference import load_reference

BASELINE_COMMIT = "11383d44a9116eea665332e8e474b27823c83363"


def _canon(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _flip(b: bytes, idx: int, mask: int = 1) -> bytes:
    return b[:idx] + bytes([b[idx] ^ mask]) + b[idx + 1 :]


def generate_c08_receipt(ref: Any, provenance: dict[str, Any]) -> dict[str, Any]:
    sk, pk = ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
    ctx = b"SHRINCVM:claim:v2"
    msg = (b"SHRINCVM-BITVM-HONEST-CLAIM-01" * 10)[:264]
    rec_ctx = b"SHRINCVM:recovery:v2"
    rec_msg = (b"SHRINCVM-BITVM-RECOVERY-MSG-01" * 6)[:172]

    # 1. Modular static Bristol-Fashion netlists
    netlists = [
        build_adder32_netlist(),
        build_sha256_compress_netlist(),
        build_wots_c_sum240_netlist(),
        build_wots_c_chain_slot_netlist(0, 8),
        build_fxmss_merkle_step_netlist(0),
        build_fxmss_merkle_step_netlist(1),
        build_header_and_root_netlist(),
        build_exec_step_netlist("MUL", 2),
    ]
    netlist_catalog = [nl.stats() for nl in netlists]

    # 2. Full zero-host-shortcut Boolean verification across all 4 leaves (claim + recovery)
    positives: list[dict[str, Any]] = []
    sigs: list[bytes] = []
    for ctr in range(4):
        m_i = rec_msg if ctr == 2 else msg
        c_i = rec_ctx if ctr == 2 else ctx
        sig = ref.shrincs_sign(m_i, c_i, sk, ctr, None)
        assert ref.shrincs_verify(m_i, sig, c_i, pk)
        sigs.append(sig)
        res = verify_stateful_boolean(
            m_i, sig, c_i, pk, expected_msg_len=len(m_i), expected_ctx=c_i,
            adder="ripple", cached_seed_midstate=True,
        )
        assert res.accepted
        positives.append({
            "counter": ctr,
            "role": "recovery" if ctr == 2 else "claim",
            "message_bytes": len(m_i),
            "signature_bytes": len(sig),
            "signature_sha256": hashlib.sha256(sig).hexdigest(),
            **res.to_dict(),
        })

    # 3. C08 unoptimized comparator (prefix adder, uncached = 984 blocks)
    baseline_cmp = verify_stateful_boolean(
        msg, sigs[0], ctx, pk, expected_msg_len=264, expected_ctx=ctx,
        adder="prefix", cached_seed_midstate=False,
    )
    assert baseline_cmp.accepted and baseline_cmp.gate_counts.sha_blocks == 984

    # 4. Zero-shortcut adversarial negative matrix (all execute full 501 blocks!)
    sig0 = sigs[0]
    neg_specs = [
        ("wrong_indicator_254", msg, bytes([254]) + sig0[1:], ctx, pk),
        ("wrong_indicator_255", msg, bytes([255]) + sig0[1:], ctx, pk),
        ("leaf_index_4", msg, sig0[:17] + bytes([4]) + sig0[18:], ctx, pk),
        ("leaf_index_255", msg, sig0[:17] + bytes([255]) + sig0[18:], ctx, pk),
        ("wrong_leaf_index_1", msg, sig0[:17] + bytes([1]) + sig0[18:], ctx, pk),
        ("mutated_randomizer", msg, _flip(sig0, 1), ctx, pk),
        ("mutated_grind_counter", msg, _flip(sig0, 19), ctx, pk),
        ("mutated_wots_node_0", msg, _flip(sig0, 20), ctx, pk),
        ("mutated_wots_node_31", msg, _flip(sig0, 531), ctx, pk),
        ("mutated_auth_node_0", msg, _flip(sig0, 532), ctx, pk),
        ("mutated_auth_node_1", msg, _flip(sig0, 563), ctx, pk),
        ("mutated_message", _flip(msg, 100), sig0, ctx, pk),
        ("mutated_context", msg, sig0, _flip(ctx, 0), pk),
        ("mutated_pk_seed", msg, sig0, ctx, _flip(pk, 0)),
        ("mutated_sl_root", msg, sig0, ctx, _flip(pk, 16)),
        ("mutated_sf_root", msg, sig0, ctx, _flip(pk, 32)),
    ]
    negatives: list[dict[str, Any]] = []
    for name, m_i, s_i, c_i, k_i in neg_specs:
        ref_ok = ref.shrincs_verify(m_i, s_i, c_i, k_i)
        assert not ref_ok
        b_res = verify_stateful_boolean(m_i, s_i, c_i, k_i, adder="ripple", cached_seed_midstate=True)
        assert not b_res.accepted and b_res.gate_counts.sha_blocks == 501
        negatives.append({
            "id": name,
            "reference_accepted": ref_ok,
            "boolean_accepted": b_res.accepted,
            "indicator_ok": b_res.indicator_ok,
            "leaf_index_ok": b_res.leaf_index_ok,
            "wots_c_sum_ok": b_res.wots_c_sum_ok,
            "wots_c_sum_value": b_res.wots_c_sum_value,
            "root_ok": b_res.root_ok,
            "sha_blocks": b_res.gate_counts.sha_blocks,
            "total_and_gates": b_res.gate_counts.and_gates,
        })

    opt_counts = positives[0]["gate_counts"]
    base_counts = baseline_cmp.gate_counts.to_dict()
    return {
        "campaign": "SHRINCVM-05",
        "module": "C08_STAGE2_FULL_BOOLEAN_STATEFUL_VERIFIER",
        "baseline_commit": BASELINE_COMMIT,
        "source": provenance,
        "status": "PASS_FULL_BOOLEAN_STATEFUL_VERIFIER",
        "evidence_class": "executed",
        "pubkey_hex": pk.hex(),
        "netlist_catalog": netlist_catalog,
        "positives": positives,
        "c08_baseline_comparator": baseline_cmp.to_dict(),
        "negatives": negatives,
        "optimization_summary": {
            "c08_uncached_prefix_and_gates": base_counts["total_and_gates"],
            "c08_stage2_cached_ripple_and_gates": opt_counts["total_and_gates"],
            "and_gate_reduction_factor": round(base_counts["total_and_gates"] / opt_counts["total_and_gates"], 3),
            "full_stateful_half_gates_table_bytes": opt_counts["half_gates_table_bytes"],
            "stateless_fallback_derived_envelope": stateless_fixed_envelope(264, len(ctx), adder="ripple"),
        },
        "qualification": {
            "zero_host_shortcuts_stateful": True,
            "all_positive_and_negative_oblivious_fixed_topology": True,
            "stateless_fallback_evaluated_as_full_circuit": False,
            "stateless_fallback_envelope_derived": True,
        },
    }


def generate_c09_receipt(ref: Any, provenance: dict[str, Any]) -> dict[str, Any]:
    sk, pk = ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
    ctx = b"SHRINCVM:claim:v2"
    program = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))
    honest_msg = (b"SHRINCVM-BITVM-HONEST-CLAIM-01" * 10)[:264]
    false_msg = (b"SHRINCVM-BITVM-FALSE-EXEC-02__" * 10)[:264]
    sig0 = ref.shrincs_sign(honest_msg, ctx, sk, 0, None)
    sig1 = ref.shrincs_sign(false_msg, ctx, sk, 1, None)

    pk_seed = pk[:16]
    mid = pk_seed_midstate(pk_seed)
    mid_bits = [b for w in mid for b in int_to_bits_msb(w, 32)]
    node = bytes(range(10, 26))
    sib = bytes(range(30, 46))

    # --- Track 1: BitVM3 Free-XOR + Half-Gates Garbled Circuits ---
    gc_cases: list[dict[str, Any]] = []

    # 1a. WOTS+C sum=240 honest, malformed table, bad input commit, equivocation
    sum_nl = build_wots_c_sum240_netlist()
    g_sum = Garbler(sum_nl, b"SHRINCVM-05-GC-SUM-HONEST")
    pkg_sum = g_sum.garble()
    ev_sum = Evaluator(sum_nl, pkg_sum)
    inp_240 = bytes_to_bits_msb(bytes([0x78] * 16))
    r_sum_ok = ev_sum.evaluate(inp_240, g_sum.open_inputs(inp_240))
    assert r_sum_ok.status == "HONEST_MATCH" and r_sum_ok.decoded_outputs[0] == 1
    gc_cases.append({
        "id": "gc_wots_c_sum240_honest",
        "circuit": sum_nl.name,
        "circuit_digest": pkg_sum.circuit_digest,
        "tables_sha256": pkg_sum.tables_sha256,
        "table_bytes": len(pkg_sum.garbled_tables),
        "status": r_sum_ok.status,
        "output_bit": r_sum_ok.decoded_outputs[0],
    })

    g_bad = Garbler(sum_nl, b"SHRINCVM-05-GC-SUM-MALFORMED")
    pkg_bad = g_bad.garble(corrupt_and_gate_index=sum_nl.and_count - 1)
    r_sum_mal = Evaluator(sum_nl, pkg_bad).evaluate(inp_240, g_bad.open_inputs(inp_240))
    assert r_sum_mal.status == "MALFORMED_TABLE_OR_COMMIT"
    gc_cases.append({
        "id": "gc_wots_c_sum240_malformed_garbler",
        "circuit": sum_nl.name,
        "tables_sha256": pkg_bad.tables_sha256,
        "status": r_sum_mal.status,
        "bad_output_indices": list(r_sum_mal.bad_output_indices),
    })

    l0, l1 = g_sum.leak_equivocation_pair(0)
    r_eq = ev_sum.check_equivocation(0, l0, l1)
    assert r_eq is not None and r_eq.status == "EQUIVOCATION_SLASH"
    gc_cases.append({
        "id": "gc_input_equivocation_recovers_delta",
        "circuit": sum_nl.name,
        "status": r_eq.status,
        "delta_recovered": r_eq.recovered_delta_hex == g_sum._delta.hex(),
    })

    # 1b. Full 22,824-AND SHRINCS WOTS+C F-slot garbled circuit!
    slot_nl = build_wots_c_chain_slot_netlist(0, 8)
    g_slot = Garbler(slot_nl, b"SHRINCVM-05-GC-WOTS-SLOT")
    pkg_slot = g_slot.garble()
    inp_slot = mid_bits + int_to_bits_msb(0, 2) + int_to_bits_msb(5, 4) + bytes_to_bits_msb(node)
    r_slot = Evaluator(slot_nl, pkg_slot).evaluate(inp_slot, g_slot.open_inputs(inp_slot))
    assert r_slot.status == "HONEST_MATCH"
    got_f = bits_msb_to_bytes([b for b in r_slot.decoded_outputs if b is not None])
    assert got_f == ref.F(pk_seed, ref.WotsCHash(253, 0, 0, 8), node)
    gc_cases.append({
        "id": "gc_shrincs_wots_c_f_slot_real",
        "circuit": slot_nl.name,
        "and_gates": slot_nl.and_count,
        "table_bytes": len(pkg_slot.garbled_tables),
        "tables_sha256": pkg_slot.tables_sha256,
        "status": r_slot.status,
        "output_hex": got_f.hex(),
    })

    # 1c. Full 22,952-AND SHRINCS FXMSS Merkle H-step garbled circuit!
    h_nl = build_fxmss_merkle_step_netlist(0)
    g_h = Garbler(h_nl, b"SHRINCVM-05-GC-FXMSS-H0")
    pkg_h = g_h.garble()
    inp_h = mid_bits + int_to_bits_msb(0, 2) + bytes_to_bits_msb(node) + bytes_to_bits_msb(sib)
    r_h = Evaluator(h_nl, pkg_h).evaluate(inp_h, g_h.open_inputs(inp_h))
    assert r_h.status == "HONEST_MATCH"
    got_h = bits_msb_to_bytes([b for b in r_h.decoded_outputs if b is not None])
    assert got_h == ref.H(pk_seed, ref.FxmssTree(254, 0), node + sib)
    gc_cases.append({
        "id": "gc_shrincs_fxmss_h0_real",
        "circuit": h_nl.name,
        "and_gates": h_nl.and_count,
        "table_bytes": len(pkg_h.garbled_tables),
        "tables_sha256": pkg_h.tables_sha256,
        "status": r_h.status,
        "output_hex": got_h.hex(),
    })

    # 1d. Exec step MUL 2 garbled circuit detecting false transition 5*2 != 11
    ex_nl = build_exec_step_netlist("MUL", 2)
    g_ex = Garbler(ex_nl, b"SHRINCVM-05-GC-EXEC-MUL2")
    pkg_ex = g_ex.garble()
    inp_ex = int_to_bits_msb(5, 32) + int_to_bits_msb(11, 32)
    r_ex = Evaluator(ex_nl, pkg_ex).evaluate(inp_ex, g_ex.open_inputs(inp_ex))
    assert r_ex.status == "HONEST_MATCH" and r_ex.decoded_outputs[0] == 0
    gc_cases.append({
        "id": "gc_exec_step_mul2_detects_fraud",
        "circuit": ex_nl.name,
        "and_gates": ex_nl.and_count,
        "table_bytes": len(pkg_ex.garbled_tables),
        "status": r_ex.status,
        "step_valid_bit": r_ex.decoded_outputs[0],
    })

    # --- Track 2: BitVM2 507-Chunk Winternitz Protocol + Tapscript Local VM Verification ---
    op = BitVMOperator(b"svm05-c09-bitvm2-operator")
    watcher = BitVMWatcher()
    honest_bundle = op.build_assert(pk, honest_msg, ctx, sig0, program, 2, (2, 5, 10, 9, 45), 45)
    assert len(honest_bundle.chunks) == 507 and watcher.audit(honest_bundle) is None
    first_active = next(c for c in honest_bundle.chunks if c.kind == "WOTS_F" and c.inputs["active"])
    f_cid = first_active.chunk_id

    # Audit fraud classes
    b_forged_f = op.build_assert(
        pk, honest_msg, ctx, sig0, program, 2, (2, 5, 10, 9, 45), 45,
        corrupt_chunk_id=f_cid,
        corrupt_output_override={"node_out_hex": _flip(bytes.fromhex(first_active.claimed_output["node_out_hex"]), 0).hex()},
    )
    w_f = watcher.audit(b_forged_f)
    assert w_f is not None and w_f.chunk_id == f_cid

    h0 = next(c for c in honest_bundle.chunks if c.chunk_id == "FXMSS_H_0")
    b_forged_h = op.build_assert(
        pk, honest_msg, ctx, sig0, program, 2, (2, 5, 10, 9, 45), 45,
        corrupt_chunk_id="FXMSS_H_0",
        corrupt_output_override={"parent_hex": _flip(bytes.fromhex(h0.claimed_output["parent_hex"]), 0, 0x80).hex()},
    )
    w_h = watcher.audit(b_forged_h)
    assert w_h is not None and w_h.chunk_id == "FXMSS_H_0"

    b_false_exec = op.build_assert(pk, false_msg, ctx, sig1, program, 2, (2, 5, 11, 10, 50), 50)
    w_exec = watcher.audit(b_false_exec)
    assert w_exec is not None and w_exec.chunk_id == "EXEC_STEP_1"

    # Compile & locally verify pure Tapscript leaves
    c_f = compile_disprove_shrincs_f(
        mid, first_active.inputs["leaf_index"], first_active.inputs["chain"], first_active.inputs["step"],
        honest_bundle.wots_pubkeys[f"{f_cid}:node_in"], honest_bundle.wots_pubkeys[f"{f_cid}:node_out"],
    )
    ok_f_honest, meta_fh = eval_tapscript(
        c_f.script,
        wots_witness_items(honest_bundle.wots_openings[f"{f_cid}:node_in"])
        + wots_witness_items(honest_bundle.wots_openings[f"{f_cid}:node_out"]),
    )
    ok_f_forged, meta_ff = eval_tapscript(
        c_f.script,
        wots_witness_items(b_forged_f.wots_openings[f"{f_cid}:node_in"])
        + wots_witness_items(b_forged_f.wots_openings[f"{f_cid}:node_out"]),
    )
    assert (not ok_f_honest) and ok_f_forged

    c_h = compile_disprove_shrincs_h(
        mid, 0, h0.inputs["leaf_index"],
        honest_bundle.wots_pubkeys["FXMSS_H_0:left"],
        honest_bundle.wots_pubkeys["FXMSS_H_0:right"],
        honest_bundle.wots_pubkeys["FXMSS_H_0:parent"],
    )
    c_g = compile_disprove_shrincs_grind_sum(
        mid, 0,
        honest_bundle.wots_pubkeys["H_GRIND:msg_digest"],
        honest_bundle.wots_pubkeys["H_GRIND:counter"],
        honest_bundle.wots_pubkeys["H_GRIND:out16"],
    )
    c_r = compile_disprove_shrincs_root(pk[32:48], honest_bundle.wots_pubkeys["ROOT_EQ:computed_root"])
    c_ex = compile_disprove_exec_step(1, "MUL", 2, honest_bundle.wots_pubkeys["TRACE:1"], honest_bundle.wots_pubkeys["TRACE:2"])
    c_eq = compile_disprove_equivocation(honest_bundle.wots_pubkeys[f"{f_cid}:node_out"])

    kp_eq = WotsKeypair(b"svm05-c09-eq-demo", "demo_eq", 16)
    s_a, s_b = kp_eq.sign(bytes(range(16))), kp_eq.sign(_flip(bytes(range(16)), 0))
    assert verify_wots_equivocation(kp_eq.public_key, s_a, s_b)

    return {
        "campaign": "SHRINCVM-05",
        "module": "C09_WITNESS_OWNERSHIP_BITVM3_AND_BITVM2",
        "baseline_commit": BASELINE_COMMIT,
        "source": provenance,
        "status": "PASS_C09_DUAL_TRACK_WITNESS_PROTOCOLS",
        "evidence_class": "executed",
        "bitvm3_garbled_circuit_track": {
            "scheme": "Free-XOR + Half-Gates (Zahur-Rosulek-Evans, 128-bit labels, SHA-256 ROM tweak)",
            "cases": gc_cases,
            "full_stateful_verifier_derived_garbled_table_bytes": 11434868 * 32,
        },
        "bitvm2_chunked_protocol_track": {
            "total_chunks": len(honest_bundle.chunks),
            "shrincs_chunks": 501,
            "execution_chunks": 6,
            "taptree_depth_full_stateful": 9,
            "taptree_depth_stateful_plus_stateless": 12,
            "wots_hash_primitive": "OP_SHA256 (32-byte chains, w=16, 128-bit quantum preimage target)",
            "dispute_audits": [
                {"case": "honest_507_chunks", "watcher_disprove": None},
                {"case": "forged_wots_f", "chunk_id": w_f.chunk_id, "reason": w_f.reason},
                {"case": "forged_fxmss_h0", "chunk_id": w_h.chunk_id, "reason": w_h.reason},
                {"case": "valid_sig_false_exec", "chunk_id": w_exec.chunk_id, "reason": w_exec.reason},
                {"case": "wots_equivocation", "verified": True},
            ],
            "tapscript_leaves_local_vm": [
                {"name": c_f.name, "script_bytes": c_f.size_bytes, "peak_stack": c_f.peak_stack, "honest_rejects": not ok_f_honest, "forged_accepts": ok_f_forged, "vm_ops": meta_ff["ops_executed"]},
                {"name": c_h.name, "script_bytes": c_h.size_bytes, "peak_stack": c_h.peak_stack},
                {"name": c_g.name, "script_bytes": c_g.size_bytes, "peak_stack": c_g.peak_stack},
                {"name": c_r.name, "script_bytes": c_r.size_bytes, "peak_stack": c_r.peak_stack},
                {"name": c_ex.name, "script_bytes": c_ex.size_bytes, "peak_stack": c_ex.peak_stack},
                {"name": c_eq.name, "script_bytes": c_eq.size_bytes, "peak_stack": c_eq.peak_stack},
            ],
        },
        "witness_inventory": witness_inventory(),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", type=Path, default=ROOT / ".deps" / "shrincs-bip")
    parser.add_argument("--check", action="store_true", help="Verify generated receipts match committed files byte-for-byte")
    args = parser.parse_args()

    t0 = time.monotonic()
    ref, provenance = load_reference(args.reference)
    c08 = generate_c08_receipt(ref, provenance)
    c09 = generate_c09_receipt(ref, provenance)

    results_dir = HERE / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    targets = {
        results_dir / "c08_boolean_verifier.json": _canon(c08),
        results_dir / "c09_witness_protocols.json": _canon(c09),
    }

    for path, payload in targets.items():
        if args.check:
            if not path.exists():
                raise SystemExit(f"MISSING {path}")
            if path.read_bytes() != payload:
                raise SystemExit(f"MISMATCH {path}")
            print(f"MATCH {path.relative_to(ROOT)}")
        else:
            path.write_bytes(payload)
            print(f"WROTE {path.relative_to(ROOT)} ({len(payload)} bytes, sha256={hashlib.sha256(payload).hexdigest()})")

    print(json.dumps({
        "status": "PASS_SHRINCVM05_OFFLINE",
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "c08_and_gates_optimized": c08["optimization_summary"]["c08_stage2_cached_ripple_and_gates"],
        "c08_and_reduction_factor": c08["optimization_summary"]["and_gate_reduction_factor"],
        "c09_gc_cases": len(c09["bitvm3_garbled_circuit_track"]["cases"]),
        "c09_chunks": c09["bitvm2_chunked_protocol_track"]["total_chunks"],
    }, sort_keys=True))


if __name__ == "__main__":
    main()
