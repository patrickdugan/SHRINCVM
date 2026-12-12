"""Step 4 tests: BIP 340/341/342 Taproot + pure-stock Tapscript SHA-256 & WOTS Disprove leaves."""

from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import pk_seed_midstate
from shrincvm.bitvm.chunked_protocol import BitVMOperator, WotsKeypair, WotsSignature
from shrincvm.bitvm.taproot import (
    BIP341_NUMS_X,
    TapLeaf,
    build_taptree,
    schnorr_sign,
    schnorr_verify,
    xonly_pubkey,
)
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


class TaprootAndTapscriptTests(unittest.TestCase):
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
        cls.op = BitVMOperator(b"tapscript-test-wots-seed")
        cls.honest_bundle = cls.op.build_assert(
            cls.pk, cls.msg, cls.ctx, cls.sig0, cls.program, 2, (2, 5, 10, 9, 45), 45
        )
        cls.pk_seed_mid = pk_seed_midstate(cls.pk[:16])

    def test_bip340_schnorr_and_taptree(self) -> None:
        sec = hashlib.sha256(b"SHRINCVM-SYNTH-ECC-KEY-1").digest()
        pub = xonly_pubkey(sec)
        msg = hashlib.sha256(b"test-message").digest()
        sig = schnorr_sign(msg, sec)
        self.assertTrue(schnorr_verify(msg, pub, sig))
        self.assertFalse(schnorr_verify(bytes([msg[0] ^ 1]) + msg[1:], pub, sig))

        leaves = [TapLeaf(f"leaf_{i}", bytes([0x51 + i])) for i in range(6)]
        tree = build_taptree(BIP341_NUMS_X, leaves)
        self.assertEqual(len(tree.script_pubkey), 34)
        self.assertTrue(tree.address_bech32m("bcrt").startswith("bcrt1p"))
        for lf in leaves:
            cb = tree.control_block(lf.name)
            self.assertEqual((len(cb) - 33) % 32, 0)

    def test_disprove_shrincs_f_honest_rejects_forged_accepts(self) -> None:
        first_active = next(c for c in self.honest_bundle.chunks if c.kind == "WOTS_F" and c.inputs["active"])
        cid = first_active.chunk_id
        pk_in = self.honest_bundle.wots_pubkeys[f"{cid}:node_in"]
        pk_out = self.honest_bundle.wots_pubkeys[f"{cid}:node_out"]
        sig_in = self.honest_bundle.wots_openings[f"{cid}:node_in"]
        sig_out_honest = self.honest_bundle.wots_openings[f"{cid}:node_out"]

        compiled = compile_disprove_shrincs_f(
            self.pk_seed_mid,
            first_active.inputs["leaf_index"],
            first_active.inputs["chain"],
            first_active.inputs["step"],
            pk_in,
            pk_out,
        )
        print(f"\n[Tapscript] {compiled.name}: {compiled.size_bytes} bytes, peak_stack={compiled.peak_stack}")
        self.assertLess(compiled.size_bytes, 380_000)  # Must fit standard 400k WU tx!
        self.assertLessEqual(compiled.peak_stack, 1000)

        # 1. Honest Operator witness -> Disprove MUST return FALSE (cannot slash honest operator!)
        wit_honest = wots_witness_items(sig_in) + wots_witness_items(sig_out_honest)
        ok_honest, meta_h = eval_tapscript(compiled.script, wit_honest)
        self.assertFalse(ok_honest, f"Honest SHRINCS F was falsely disproved! {meta_h}")
        self.assertEqual(meta_h["final_alt"], 0)
        self.assertLessEqual(meta_h["peak_stack"], 1000)

        # 2. Forged Operator output (1-bit flip) -> Disprove MUST return TRUE (slashed!)
        bad_val = bytes([sig_out_honest.value[0] ^ 0x01]) + sig_out_honest.value[1:]
        sig_out_forged = self.op.commit_value(f"{cid}:node_out", bad_val)
        wit_forged = wots_witness_items(sig_in) + wots_witness_items(sig_out_forged)
        ok_forged, meta_f = eval_tapscript(compiled.script, wit_forged)
        self.assertTrue(ok_forged, f"Forged SHRINCS F escaped disprove! {meta_f}")
        self.assertEqual(meta_f["final_alt"], 0)

    def test_disprove_shrincs_h_honest_rejects_forged_accepts(self) -> None:
        h0 = next(c for c in self.honest_bundle.chunks if c.chunk_id == "FXMSS_H_0")
        pk_l = self.honest_bundle.wots_pubkeys["FXMSS_H_0:left"]
        pk_r = self.honest_bundle.wots_pubkeys["FXMSS_H_0:right"]
        pk_p = self.honest_bundle.wots_pubkeys["FXMSS_H_0:parent"]
        sig_l = self.honest_bundle.wots_openings["FXMSS_H_0:left"]
        sig_r = self.honest_bundle.wots_openings["FXMSS_H_0:right"]
        sig_p = self.honest_bundle.wots_openings["FXMSS_H_0:parent"]

        compiled = compile_disprove_shrincs_h(self.pk_seed_mid, 0, h0.inputs["leaf_index"], pk_l, pk_r, pk_p)
        print(f"\n[Tapscript] {compiled.name}: {compiled.size_bytes} bytes, peak_stack={compiled.peak_stack}")
        self.assertLess(compiled.size_bytes, 380_000)
        self.assertLessEqual(compiled.peak_stack, 1000)

        wit_honest = wots_witness_items(sig_l) + wots_witness_items(sig_r) + wots_witness_items(sig_p)
        ok_h, _ = eval_tapscript(compiled.script, wit_honest)
        self.assertFalse(ok_h)

        bad_p = bytes([sig_p.value[15] ^ 0x80]) + sig_p.value[1:]
        sig_p_bad = self.op.commit_value("FXMSS_H_0:parent", bad_p)
        wit_forged = wots_witness_items(sig_l) + wots_witness_items(sig_r) + wots_witness_items(sig_p_bad)
        ok_f, _ = eval_tapscript(compiled.script, wit_forged)
        self.assertTrue(ok_f)

    def test_disprove_shrincs_grind_sum_honest_and_bad_counter_and_forged_hash(self) -> None:
        hg = next(c for c in self.honest_bundle.chunks if c.chunk_id == "H_GRIND_AND_SUM")
        pk_m = self.honest_bundle.wots_pubkeys["H_GRIND:msg_digest"]
        pk_c = self.honest_bundle.wots_pubkeys["H_GRIND:counter"]
        pk_o = self.honest_bundle.wots_pubkeys["H_GRIND:out16"]
        sig_m = self.honest_bundle.wots_openings["H_GRIND:msg_digest"]
        sig_c = self.honest_bundle.wots_openings["H_GRIND:counter"]
        sig_o = self.honest_bundle.wots_openings["H_GRIND:out16"]

        compiled = compile_disprove_shrincs_grind_sum(self.pk_seed_mid, hg.inputs["leaf_index"], pk_m, pk_c, pk_o)
        print(f"\n[Tapscript] {compiled.name}: {compiled.size_bytes} bytes, peak_stack={compiled.peak_stack}")
        self.assertLess(compiled.size_bytes, 380_000)
        self.assertLessEqual(compiled.peak_stack, 1000)

        # Honest H_grind (valid hash AND sum == 240) -> FALSE
        wit_h = wots_witness_items(sig_m) + wots_witness_items(sig_c) + wots_witness_items(sig_o)
        ok_h, _ = eval_tapscript(compiled.script, wit_h)
        self.assertFalse(ok_h)

        # Forged hash output -> TRUE
        bad_o = bytes([sig_o.value[0] ^ 1]) + sig_o.value[1:]
        sig_o_bad = self.op.commit_value("H_GRIND:out16", bad_o)
        ok_f1, _ = eval_tapscript(compiled.script, wots_witness_items(sig_m) + wots_witness_items(sig_c) + wots_witness_items(sig_o_bad))
        self.assertTrue(ok_f1)

        # Valid hash of a bad grinding counter whose sum != 240 -> STILL TRUE (caught by sum != 240 check!)
        bad_ctr_int = (int.from_bytes(sig_c.value, "big") + 1) & 0xFFFF
        bad_ctr = bad_ctr_int.to_bytes(2, "big")
        real_bad_grind = self.ref.H_grind(self.pk[:16], self.ref.WotsCGrind(253, hg.inputs["leaf_index"]), sig_m.value, bad_ctr_int)
        # Ensure this counter indeed doesn't sum to 240
        while sum(((b >> s) & 0xF) for b in real_bad_grind for s in (4, 0)) == 240:
            bad_ctr_int = (bad_ctr_int + 1) & 0xFFFF
            bad_ctr = bad_ctr_int.to_bytes(2, "big")
            real_bad_grind = self.ref.H_grind(self.pk[:16], self.ref.WotsCGrind(253, hg.inputs["leaf_index"]), sig_m.value, bad_ctr_int)
        sig_c_bad = self.op.commit_value("H_GRIND:counter", bad_ctr)
        sig_o_real_bad = self.op.commit_value("H_GRIND:out16", real_bad_grind)
        ok_f2, _ = eval_tapscript(compiled.script, wots_witness_items(sig_m) + wots_witness_items(sig_c_bad) + wots_witness_items(sig_o_real_bad))
        self.assertTrue(ok_f2)

    def test_disprove_root_exec_step_and_equivocation(self) -> None:
        # 1. Root disprove
        pk_root = self.honest_bundle.wots_pubkeys["ROOT_EQ:computed_root"]
        sig_root = self.honest_bundle.wots_openings["ROOT_EQ:computed_root"]
        c_root = compile_disprove_shrincs_root(self.pk[32:48], pk_root)
        self.assertFalse(eval_tapscript(c_root.script, wots_witness_items(sig_root))[0])
        bad_r = self.op.commit_value("ROOT_EQ:computed_root", bytes([sig_root.value[0] ^ 1]) + sig_root.value[1:])
        self.assertTrue(eval_tapscript(c_root.script, wots_witness_items(bad_r))[0])

        # 2. Exec step disprove (MUL 2: 5*2=10 honest vs 5*2!=11 fraud; ADD -1: 10+(-1)=9 honest vs 8 fraud)
        pk_t1 = self.honest_bundle.wots_pubkeys["TRACE:1"]
        pk_t2 = self.honest_bundle.wots_pubkeys["TRACE:2"]
        c_mul = compile_disprove_exec_step(1, "MUL", 2, pk_t1, pk_t2)
        s_t1 = self.honest_bundle.wots_openings["TRACE:1"]  # 5
        s_t2_ok = self.honest_bundle.wots_openings["TRACE:2"]  # 10
        s_t2_bad = self.op.commit_value("TRACE:2", struct.pack(">q", 11))
        self.assertFalse(eval_tapscript(c_mul.script, wots_witness_items(s_t2_ok) + wots_witness_items(s_t1))[0])
        self.assertTrue(eval_tapscript(c_mul.script, wots_witness_items(s_t2_bad) + wots_witness_items(s_t1))[0])

        # Negative operand ADD -1
        pk_t3 = self.honest_bundle.wots_pubkeys["TRACE:3"]
        c_add = compile_disprove_exec_step(2, "ADD", -1, pk_t2, pk_t3)
        s_t3_ok = self.honest_bundle.wots_openings["TRACE:3"]  # 9
        s_t3_bad = self.op.commit_value("TRACE:3", struct.pack(">q", 8))
        self.assertFalse(eval_tapscript(c_add.script, wots_witness_items(s_t3_ok) + wots_witness_items(s_t2_ok))[0])
        self.assertTrue(eval_tapscript(c_add.script, wots_witness_items(s_t3_bad) + wots_witness_items(s_t2_ok))[0])

        # 3. Equivocation disprove
        kp = WotsKeypair(b"eq-test-seed", "eq_key", 16)
        v1 = bytes(range(16))
        v2 = bytes([v1[0] ^ 1]) + v1[1:]
        sa, sb_ = kp.sign(v1), kp.sign(v2)
        c_eq = compile_disprove_equivocation(kp.public_key)
        self.assertFalse(eval_tapscript(c_eq.script, wots_witness_items(sa) + wots_witness_items(sa))[0])
        self.assertTrue(eval_tapscript(c_eq.script, wots_witness_items(sb_) + wots_witness_items(sa))[0])


if __name__ == "__main__":
    unittest.main()
