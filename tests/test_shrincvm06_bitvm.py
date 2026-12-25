"""Unit tests for SHRINCVM-06 BitVM2/BitVM3 state-management bridge and circuits."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import bytes_to_bits_msb, pk_seed_midstate
from shrincvm.bitvm.chunked_protocol import WotsKeypair
from shrincvm.bitvm.taproot import BIP341_NUMS_X, TapLeaf, build_taptree, xonly_pubkey
from shrincvm.bitvm.tapscript_compiler import (
    compile_take_timelock_script,
    encode_script_num,
    eval_tapscript,
    wots_witness_items,
)
from shrincvm.reference import load_reference
from state.bitvm_bridge import (
    BooleanShrincs240Verifier,
    StateTransitionEdge,
    audit_state_batch,
    build_asymmetric_taptree,
    build_compacted_240_dag,
    build_oblivious_240_cursor_step_netlist,
    build_state_leaf_increment_netlist,
    certify_taptree_resources,
    commit_state_batch,
    compile_disprove_shrincs_equivocation,
    discrete_parameter_frontier_audit,
    extract_equivocation_preimage_from_sigs,
    inspect_script_max_push,
    run_garbled_state_increment_demo,
    verify_active_240_schedule,
    worst_case_wots_witness_bytes,
)
from state.merkle_offload import COUNTER_EXHAUSTED, hash_state_leaf
from state.profiles import CONTRACT_BITVM_600, fxmss_profile_keygen, fxmss_profile_sign_stateful


class Shrincvm06BitvmBridgeTests(unittest.TestCase):
    def test_ordered_state_continuity_catches_all_tamper_modes(self) -> None:
        wid = "11" * 32
        r0, r1, r2 = "00" * 32, "aa" * 32, "bb" * 32
        e1 = StateTransitionEdge(1, wid, "k0", 253, 0, 0, 1, r0, r1, "01" * 32, "10" * 32)
        e2 = StateTransitionEdge(2, wid, "k0", 253, 1, 1, 2, r1, r2, "02" * 32, "20" * 32)
        batch = commit_state_batch(wid, [e1, e2])
        self.assertTrue(audit_state_batch(batch, [e1, e2])["ok"])
        self.assertFalse(audit_state_batch(batch, [e1])["ok"])
        self.assertFalse(audit_state_batch(batch, [e2, e1])["ok"])
        # Rollback (counter unchanged)
        bad_rb = StateTransitionEdge(2, wid, "k0", 253, 1, 1, 1, r1, r2, "02" * 32, "20" * 32)
        self.assertEqual(audit_state_batch(batch, [e1, bad_rb])["reason"], "NON_MONOTONIC_OR_ROLLBACK_COUNTER")
        # Duplicate leaf reuse
        bad_dup = StateTransitionEdge(2, wid, "k0", 253, 0, 1, 2, r1, r2, "02" * 32, "20" * 32)
        self.assertEqual(audit_state_batch(batch, [e1, bad_dup])["reason"], "DUPLICATE_LEAF_REUSE_IN_BATCH")

    def test_garbled_monotonic_state_leaf_increment_circuit(self) -> None:
        pkt = bytes([5] + [0] * 31)
        demo = run_garbled_state_increment_demo(pkt, 0)
        self.assertEqual(demo["honest_status"], "HONEST_MATCH")
        self.assertEqual(demo["honest_valid_bit"], 1)
        self.assertTrue(demo["honest_new_hash_matches"])
        self.assertEqual(demo["rollback_valid_bit"], 0)
        self.assertEqual(demo["equivocation_status"], "EQUIVOCATION_SLASH")
        self.assertTrue(demo["recovered_delta_matches_secret"])

        # Exhausted counter (255) MUST evaluate valid_increment == 0!
        nl = build_state_leaf_increment_netlist(0)
        ex_pkt = bytes([COUNTER_EXHAUSTED] + [0] * 31)
        wrap_pkt = bytes([0] + [0] * 31)
        out = nl.evaluate(bytes_to_bits_msb(ex_pkt + hash_state_leaf(ex_pkt) + hash_state_leaf(wrap_pkt)))
        self.assertEqual(out[0], 0)

    def test_exact_240_compaction_and_bitvm3_oblivious_verifier(self) -> None:
        ref_dir = ROOT / ".deps/shrincs-bip"
        if not ref_dir.is_dir():
            self.skipTest("pinned shrincs-bip reference not fetched")
        ref, _ = load_reference(ref_dir)
        sk, pk = ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
        ctx = b"SHRINCVM:claim:v2"
        msg = (b"TEST-240-OBLIVIOUS-VERIFIER_____" * 9)[:264]
        sig0 = ref.shrincs_sign(msg, ctx, sk, 0, None)
        program = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))

        dag = build_compacted_240_dag(pk, msg, ctx, sig0, program, 2, (2, 5, 10, 9, 45), 45)
        self.assertEqual(dag["unpruned_total_chunks"], 507)
        self.assertEqual(dag["compacted_total_chunks"], 268)
        self.assertEqual(dag["compacted_wots_f_slots"], 240)
        sched_chunk = next(c for c in dag["chunks"] if c.chunk_id == "WOTS_SCHEDULE_240")
        self.assertTrue(sched_chunk.claimed_output["schedule_valid"])
        # Mutated schedule rejected
        bad_sched = list(sched_chunk.inputs["schedule"])
        bad_sched[0], bad_sched[1] = bad_sched[1], bad_sched[0]
        self.assertFalse(verify_active_240_schedule(sched_chunk.inputs["digits"], bad_sched))

        # Modular cursor step netlist compiles cleanly
        step_nl = build_oblivious_240_cursor_step_netlist()
        self.assertGreater(step_nl.and_count, 22_696)

        # Pigeonhole-windowed 240-step oblivious verifier beats SHRINCVM-05 by >35%
        v240 = BooleanShrincs240Verifier()
        ok, cnt = v240.verify(pk, msg, ctx, sig0)
        self.assertTrue(ok)
        self.assertLess(cnt.and_gates, 7_500_000)
        bad_sig = sig0[:-1] + bytes([sig0[-1] ^ 1])
        ok_bad, cnt_bad = v240.verify(pk, msg, ctx, bad_sig)
        self.assertFalse(ok_bad)
        self.assertEqual(cnt.and_gates, cnt_bad.and_gates)

    def test_skewed_taptree_depth1_take_and_resource_certificate(self) -> None:
        comm_x = xonly_pubkey(hashlib.sha256(b"test-comm").digest())
        take = compile_take_timelock_script(comm_x, 10)
        leaves = [TapLeaf("TAKE_TIMELOCK", take.script)] + [
            TapLeaf(f"DISP_{i:03d}", bytes([0x02, i & 0xFF, (i >> 8) & 0xFF, 0x75, 0x51])) for i in range(266)
        ]
        bal = build_taptree(BIP341_NUMS_X, leaves)
        skew = build_asymmetric_taptree(BIP341_NUMS_X, [(leaves[0], 10_000_000)] + [(lf, 100) for lf in leaves[1:]])
        self.assertEqual(len(skew.merkle_paths["TAKE_TIMELOCK"]), 1)
        self.assertEqual(len(skew.control_block("TAKE_TIMELOCK")), 65)
        self.assertEqual(len(bal.control_block("TAKE_TIMELOCK")) - len(skew.control_block("TAKE_TIMELOCK")), 256)

        meta = {
            lf.name: {"peak_stack": 10, "worst_case_witness_items": 2, "worst_case_witness_body_bytes": 65}
            for lf in leaves
        }
        cert = certify_taptree_resources(skew, meta)
        self.assertEqual(cert["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")
        self.assertEqual(cert["total_leaves_certified"], 267)
        self.assertLessEqual(cert["global_max_push_bytes"], 520)

    def test_disprove_shrincs_equivocation_tapscript_vm_positive_and_negative(self) -> None:
        kp = fxmss_profile_keygen(bytes(range(48)), CONTRACT_BITVM_600, enable_stateless=False)
        ctx = b"SHRINCVM06:eq:test"
        msg_a, msg_b = b"claim-A", b"claim-B"
        sig_a = fxmss_profile_sign_stateful(kp, 0, msg_a, ctx)
        sig_b = fxmss_profile_sign_stateful(kp, 0, msg_b, ctx)
        eq_wit = extract_equivocation_preimage_from_sigs(kp.public_key, ctx, msg_a, sig_a, msg_b, sig_b)

        wots_kp = WotsKeypair(b"test-eq-wots-seed", "EQ:node_a", 16)
        wots_sig = wots_kp.sign(bytes.fromhex(eq_wit["node_a_hex"]))
        mid = pk_seed_midstate(kp.public_key[:16])
        compiled = compile_disprove_shrincs_equivocation(
            mid,
            eq_wit["leaf_height"],
            eq_wit["leaf_index"],
            eq_wit["chain_index"],
            eq_wit["step_prev"],
            wots_kp.public_key,
        )
        self.assertLessEqual(compiled.peak_stack, 1000)
        self.assertLessEqual(inspect_script_max_push(compiled.script), 520)

        # Positive: real 1-step WOTS+C preimage from equivocation -> Tapscript evaluates TRUE!
        stack_pos = list(eq_wit["preimage_witness_items"]) + wots_witness_items(wots_sig)
        ok_pos, meta_pos = eval_tapscript(compiled.script, stack_pos)
        self.assertTrue(ok_pos, f"Real SHRINCS equivocation escaped slash: {meta_pos}")
        self.assertLessEqual(meta_pos["peak_stack"], 1000)

        # Negative: forged preimage against honest operator -> Tapscript evaluates FALSE!
        forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
        stack_neg = forged_pre + wots_witness_items(wots_sig)
        ok_neg, meta_neg = eval_tapscript(compiled.script, stack_neg)
        self.assertFalse(ok_neg, f"Honest operator falsely slashed: {meta_neg}")

    def test_discrete_parameter_frontier_rejects_16b_untweaked_and_traps(self) -> None:
        audit = discrete_parameter_frontier_audit()
        by_id = {p["config_id"]: p for p in audit["frontier_points"]}
        self.assertTrue(by_id["compacted_240_w16_32B_checksum"]["all_assert_txs_standard_lt_100kvb"])
        self.assertTrue(by_id["compacted_240_w16_32B_checksum"]["security_audit"]["safe"])
        self.assertLess(
            by_id["compacted_240_w16_32B_checksum"]["total_chained_assert_vsize"],
            by_id["unpruned_480_w16_32B_checksum"]["total_chained_assert_vsize"],
        )
        self.assertFalse(by_id["NEGATIVE_CTRL_compacted_240_w16_16B_untweaked"]["security_audit"]["safe"])
        for trap_name, res in audit["closed_trap_negative_controls"].items():
            self.assertFalse(res["safe"], f"trap {trap_name} should be rejected")


if __name__ == "__main__":
    unittest.main()
