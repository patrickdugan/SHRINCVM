"""C09 tests: BitVM3 Half-Gates garbling + BitVM2 513-chunk Winternitz witness protocol."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import (
    bits_msb_to_bytes,
    build_exec_step_netlist,
    build_fxmss_merkle_step_netlist,
    build_header_and_root_netlist,
    build_wots_c_chain_slot_netlist,
    build_wots_c_sum240_netlist,
    bytes_to_bits_msb,
    int_to_bits_msb,
    pk_seed_midstate,
)
from shrincvm.bitvm.chunked_protocol import (
    BitVMOperator,
    BitVMWatcher,
    WotsKeypair,
    WotsSignature,
    verify_wots_equivocation,
    verify_wots_signature,
    witness_inventory,
)
from shrincvm.bitvm.garble import Evaluator, Garbler
from shrincvm.reference import load_reference


class BitVM3GarbledCircuitTests(unittest.TestCase):
    def test_wots_c_sum240_garble_honest_malformed_and_equivocation(self) -> None:
        nl = build_wots_c_sum240_netlist()
        seed = b"SHRINCVM-C09-GARBLER-SEED-0001"
        g = Garbler(nl, seed)
        pkg = g.garble()
        self.assertEqual(len(pkg.garbled_tables), nl.and_count * 32)

        ev = Evaluator(nl, pkg)
        # Honest sum == 240
        inp_ok = bytes_to_bits_msb(bytes([0x78] * 16))
        res_ok = ev.evaluate(inp_ok, g.open_inputs(inp_ok))
        self.assertEqual(res_ok.status, "HONEST_MATCH")
        self.assertEqual(res_ok.decoded_outputs[0], 1)

        # Honest evaluation of non-240 input (sum == 239) -> output bit 0
        inp_low = bytes_to_bits_msb(bytes([0x77]) + bytes([0x78] * 15))
        g2 = Garbler(nl, b"SHRINCVM-C09-GARBLER-SEED-0002")
        pkg2 = g2.garble()
        res_low = Evaluator(nl, pkg2).evaluate(inp_low, g2.open_inputs(inp_low))
        self.assertEqual(res_low.status, "HONEST_MATCH")
        self.assertEqual(res_low.decoded_outputs[0], 0)

        # Adversarial: bad input label rejected before evaluation
        bad_labels = list(g.open_inputs(inp_ok))
        bad_labels[0] = bytes([bad_labels[0][0] ^ 0xFF]) + bad_labels[0][1:]
        res_bad_in = ev.evaluate(inp_ok, bad_labels)
        self.assertEqual(res_bad_in.status, "BAD_INPUT_COMMIT")
        self.assertEqual(res_bad_in.bad_output_indices, (0,))

        # Adversarial: malformed garbled table detected by Evaluator
        g_bad = Garbler(nl, b"SHRINCVM-C09-GARBLER-SEED-0003")
        # Corrupt the very last AND gate (feeds directly into sum_is_240 output wire)
        pkg_bad = g_bad.garble(corrupt_and_gate_index=nl.and_count - 1)
        res_mal = Evaluator(nl, pkg_bad).evaluate(inp_ok, g_bad.open_inputs(inp_ok))
        self.assertEqual(res_mal.status, "MALFORMED_TABLE_OR_COMMIT")
        self.assertIn(0, res_mal.bad_output_indices)

        # Adversarial: input-label equivocation recovers exact global delta
        l0, l1 = g.leak_equivocation_pair(7)
        eq_res = ev.check_equivocation(7, l0, l1)
        self.assertIsNotNone(eq_res)
        assert eq_res is not None
        self.assertEqual(eq_res.status, "EQUIVOCATION_SLASH")
        self.assertEqual(eq_res.recovered_delta_hex, g._delta.hex())

    def test_real_shrincs_wots_slot_and_fxmss_and_exec_garbled_circuits(self) -> None:
        dep = ROOT / ".deps" / "shrincs-bip"
        if not dep.exists():
            raise unittest.SkipTest("pinned upstream shrincs-bip checkout absent")
        ref, _ = load_reference(dep)
        _, pk = ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
        pk_seed = pk[:16]
        mid = pk_seed_midstate(pk_seed)
        mid_bits = [b for w in mid for b in int_to_bits_msb(w, 32)]
        node = bytes(range(10, 26))
        sib = bytes(range(30, 46))

        # 1. Garble & evaluate FULL 22,824-AND SHRINCS WOTS+C F-slot circuit!
        slot_nl = build_wots_c_chain_slot_netlist(chain_index=3, step_j=8)
        g_slot = Garbler(slot_nl, b"SHRINCVM-C09-WOTS-SLOT-SEED")
        pkg_slot = g_slot.garble()
        inp_slot = mid_bits + int_to_bits_msb(2, 2) + int_to_bits_msb(5, 4) + bytes_to_bits_msb(node)
        res_slot = Evaluator(slot_nl, pkg_slot).evaluate(inp_slot, g_slot.open_inputs(inp_slot))
        self.assertEqual(res_slot.status, "HONEST_MATCH")
        got_node = bits_msb_to_bytes([b for b in res_slot.decoded_outputs if b is not None])
        self.assertEqual(got_node, ref.F(pk_seed, ref.WotsCHash(253, 2, 3, 8), node))

        # 2. Garble & evaluate FULL FXMSS Merkle H-step circuit!
        merkle_nl = build_fxmss_merkle_step_netlist(level=0)
        g_m = Garbler(merkle_nl, b"SHRINCVM-C09-FXMSS-H0-SEED")
        pkg_m = g_m.garble()
        inp_m = mid_bits + int_to_bits_msb(1, 2) + bytes_to_bits_msb(node) + bytes_to_bits_msb(sib)
        res_m = Evaluator(merkle_nl, pkg_m).evaluate(inp_m, g_m.open_inputs(inp_m))
        self.assertEqual(res_m.status, "HONEST_MATCH")
        got_parent = bits_msb_to_bytes([b for b in res_m.decoded_outputs if b is not None])
        # leaf=1 -> bit0=1 -> sib || node
        self.assertEqual(got_parent, ref.H(pk_seed, ref.FxmssTree(254, 0), sib + node))

        # 3. Garble & evaluate SHRINCVM computation step (MUL 2)
        exec_nl = build_exec_step_netlist("MUL", 2)
        g_e = Garbler(exec_nl, b"SHRINCVM-C09-EXEC-SEED-1")
        pkg_e = g_e.garble()
        inp_bad_exec = int_to_bits_msb(5, 32) + int_to_bits_msb(11, 32)
        res_e = Evaluator(exec_nl, pkg_e).evaluate(inp_bad_exec, g_e.open_inputs(inp_bad_exec))
        self.assertEqual(res_e.status, "HONEST_MATCH")
        self.assertEqual(res_e.decoded_outputs[0], 0)  # Circuit faithfully outputs 0 (fraud!)

        # 4. Garble header_and_root_check
        hdr_nl = build_header_and_root_netlist()
        g_h = Garbler(hdr_nl, b"SHRINCVM-C09-HDR-SEED")
        pkg_h = g_h.garble()
        r_bits = bytes_to_bits_msb(pk[32:48])
        inp_h = int_to_bits_msb(253, 8) + int_to_bits_msb(0, 8) + [1] + r_bits + r_bits
        res_h = Evaluator(hdr_nl, pkg_h).evaluate(inp_h, g_h.open_inputs(inp_h))
        self.assertEqual(res_h.status, "HONEST_MATCH")
        self.assertEqual(res_h.decoded_outputs, (1,))


class BitVM2ChunkedProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        dep = ROOT / ".deps" / "shrincs-bip"
        if not dep.exists():
            raise unittest.SkipTest("pinned upstream shrincs-bip checkout absent")
        cls.ref, _ = load_reference(dep)
        cls.sk, cls.pk = cls.ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
        cls.ctx = b"SHRINCVM:claim:v2"
        cls.msg = (b"SHRINCVM-BITVM-CLAIM-" * 13)[:264]
        cls.sig0 = cls.ref.shrincs_sign(cls.msg, cls.ctx, cls.sk, 0, None)
        cls.program = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))

    def test_wots_sha256_sign_verify_tamper_and_equivocation(self) -> None:
        kp = WotsKeypair(b"wots-seed-123456", "node_0", 16)
        v1 = bytes(range(16))
        v2 = bytes([v1[0] ^ 1]) + v1[1:]
        s1 = kp.sign(v1)
        s2 = kp.sign(v2)
        self.assertTrue(verify_wots_signature(kp.public_key, s1))
        self.assertTrue(verify_wots_signature(kp.public_key, s2))
        self.assertTrue(verify_wots_equivocation(kp.public_key, s1, s2))
        self.assertFalse(verify_wots_equivocation(kp.public_key, s1, s1))
        # Tamper with one preimage byte -> must reject
        bad_pre = (bytes([s1.preimages[0][0] ^ 1]) + s1.preimages[0][1:],) + s1.preimages[1:]
        bad_sig = WotsSignature(s1.label, s1.value, s1.digits, bad_pre)
        self.assertFalse(verify_wots_signature(kp.public_key, bad_sig))

    def test_513_chunk_honest_and_adversarial_disputes(self) -> None:
        op = BitVMOperator(b"operator-wots-seed-001")
        watcher = BitVMWatcher()

        # 1. Honest SHRINCS + honest execution -> 501 SHRINCS + 6 exec = 507 chunks, ZERO fraud!
        honest_trace = (2, 5, 10, 9, 45)
        honest_bundle = op.build_assert(self.pk, self.msg, self.ctx, self.sig0, self.program, 2, honest_trace, 45)
        self.assertEqual(len(honest_bundle.chunks), 501 + 6)
        self.assertIsNone(watcher.audit(honest_bundle))

        # 2. Forged SHRINCS WOTS+C F link -> Watcher pins exact chunk with valid WOTS openings!
        first_active = next(c for c in honest_bundle.chunks if c.kind == "WOTS_F" and c.inputs["active"])
        bad_out = bytes.fromhex(first_active.claimed_output["node_out_hex"])
        bad_out = bytes([bad_out[0] ^ 1]) + bad_out[1:]
        forged_f = op.build_assert(
            self.pk, self.msg, self.ctx, self.sig0, self.program, 2, honest_trace, 45,
            corrupt_chunk_id=first_active.chunk_id,
            corrupt_output_override={"node_out_hex": bad_out.hex()},
        )
        w_f = watcher.audit(forged_f)
        self.assertIsNotNone(w_f)
        assert w_f is not None
        self.assertEqual(w_f.chunk_id, first_active.chunk_id)
        self.assertEqual(w_f.reason, "WOTS_F_STEP_MISMATCH")
        self.assertEqual(len(w_f.wots_openings), 2)

        # 3. Forged FXMSS Merkle H node
        h0 = next(c for c in honest_bundle.chunks if c.chunk_id == "FXMSS_H_0")
        bad_p = bytes.fromhex(h0.claimed_output["parent_hex"])
        bad_p = bytes([bad_p[0] ^ 0x80]) + bad_p[1:]
        forged_h = op.build_assert(
            self.pk, self.msg, self.ctx, self.sig0, self.program, 2, honest_trace, 45,
            corrupt_chunk_id="FXMSS_H_0",
            corrupt_output_override={"parent_hex": bad_p.hex()},
        )
        w_h = watcher.audit(forged_h)
        assert w_h is not None
        self.assertEqual(w_h.chunk_id, "FXMSS_H_0")
        self.assertEqual(w_h.reason, "FXMSS_H_PARENT_MISMATCH")
        self.assertEqual(len(w_h.wots_openings), 3)

        # 4. Forged H_grind / sum != 240
        bad_grind = bytes([0x77]) + bytes([0x78] * 15)  # sum = 239 != 240
        forged_g = op.build_assert(
            self.pk, self.msg, self.ctx, self.sig0, self.program, 2, honest_trace, 45,
            corrupt_chunk_id="H_GRIND_AND_SUM",
            corrupt_output_override={"grind_16_hex": bad_grind.hex(), "digits": [], "digit_sum": 239, "sum_is_240": False},
        )
        w_g = watcher.audit(forged_g)
        assert w_g is not None
        self.assertEqual(w_g.chunk_id, "H_GRIND_AND_SUM")
        self.assertEqual(w_g.reason, "H_GRIND_OR_SUM240_FRAUD")

        # 5. Real VALID SHRINCS signature on FALSE computation trace (2 -> 5 -> 11 -> 10 -> 50)
        false_msg = (b"SHRINCVM-BITVM-FALSE-" * 13)[:264]
        sig1 = self.ref.shrincs_sign(false_msg, self.ctx, self.sk, 1, None)
        self.assertTrue(self.ref.shrincs_verify(false_msg, sig1, self.ctx, self.pk))
        false_trace = (2, 5, 11, 10, 50)
        false_exec_bundle = op.build_assert(self.pk, false_msg, self.ctx, sig1, self.program, 2, false_trace, 50)
        w_exec = watcher.audit(false_exec_bundle)
        assert w_exec is not None
        self.assertEqual(w_exec.chunk_id, "EXEC_STEP_1")
        self.assertEqual(w_exec.reason, "EXEC_STEP_FRAUD")
        self.assertEqual(w_exec.claimed_output["value_out"], 11)
        self.assertEqual(w_exec.expected_output["value_out"], 10)
        self.assertEqual(set(w_exec.wots_openings.keys()), {"TRACE:1", "TRACE:2"})

        # 6. Inventory completeness
        inv = witness_inventory()
        self.assertEqual(len(inv), 6)


if __name__ == "__main__":
    unittest.main()
