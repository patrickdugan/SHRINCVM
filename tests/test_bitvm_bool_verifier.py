"""C08 Stage 2 tests: static Boolean netlists & zero-host-shortcut SHRINCS verifier."""

from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import (
    SHA256_IV,
    BooleanGateMachine,
    NetlistBuilder,
    bits_msb_to_bytes,
    bits_msb_to_int,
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
    sha256_pad_bytes,
    stateless_fixed_envelope,
    verify_stateful_boolean,
)
from shrincvm.reference import load_reference


class BooleanPrimitivesTests(unittest.TestCase):
    def test_exhaustive_4bit_adder_and_ule(self) -> None:
        # Exhaustive 4-bit adder (256 pairs)
        b = NetlistBuilder("add4")
        x = b.add_input("x", 4)
        y = b.add_input("y", 4)
        out = b.add_ripple(x, y, keep_carry=True)
        nl = b.finalize([("sum5", out)])
        for a in range(16):
            for c in range(16):
                got = bits_msb_to_int(nl.evaluate(int_to_bits_msb(a, 4) + int_to_bits_msb(c, 4)))
                self.assertEqual(got, a + c)

        # Exhaustive 4-bit ule_const for all bounds 0..15 and inputs 0..15 (256 pairs)
        for bound in range(16):
            ub = NetlistBuilder(f"ule_{bound}")
            v = ub.add_input("v", 4)
            ok = ub.ule_const(v, bound)
            unl = ub.finalize([("ok", [ok])])
            m = BooleanGateMachine()
            for val in range(16):
                bits = int_to_bits_msb(val, 4)
                expected = 1 if val <= bound else 0
                self.assertEqual(unl.evaluate(bits), [expected])
                self.assertEqual(m.b_ule_const(bits, bound), expected)

    def test_adder32_netlist_matches_gate_machine(self) -> None:
        nl = build_adder32_netlist()
        self.assertEqual(nl.and_count, 31)
        self.assertEqual(nl.xor_count, 124)
        m = BooleanGateMachine(adder="ripple")
        cases = [(0, 0), (0xFFFFFFFF, 1), (0xFFFFFFFF, 0xFFFFFFFF), (0xDEADBEEF, 0x12345678)]
        for a, b in cases:
            got_bits = nl.evaluate(int_to_bits_msb(a, 32) + int_to_bits_msb(b, 32))
            got = bits_msb_to_int(got_bits)
            self.assertEqual(got, (a + b) & 0xFFFFFFFF)
            self.assertEqual(m.w_add(a, b), got)
        self.assertEqual(m.ctrl_and, 31 * len(cases))
        self.assertEqual(m.ctrl_xor, 124 * len(cases))

    def test_sha256_netlist_exact_gate_and_digest_match(self) -> None:
        nl = build_sha256_compress_netlist()
        # Verify exact ripple-carry SHA-256 block gate counts match BooleanGateMachine
        # Netlist also allocates const0 (1 XOR) + const1 (1 INV) once.
        m = BooleanGateMachine(adder="ripple")
        padded = sha256_pad_bytes(b"abc")
        iv_bits = [bit for w in SHA256_IV for bit in int_to_bits_msb(w, 32)]
        blk_bits = bytes_to_bits_msb(padded)
        out_bits = nl.evaluate(iv_bits + blk_bits)
        got_digest = bits_msb_to_bytes(out_bits)
        expected = hashlib.sha256(b"abc").digest()
        self.assertEqual(got_digest, expected)

        m_words = m.sha256_compress_bytes(SHA256_IV, padded)
        self.assertEqual(struct.pack(">8I", *m_words), expected)
        # Exact 1:1 AND gate match (const0 uses 1 XOR, const1 uses 1 INV; zero extra ANDs!)
        self.assertEqual(nl.and_count, m.sha_and)
        self.assertEqual(nl.and_count, 22696)
        self.assertEqual(nl.xor_count - 1, m.sha_xor)
        self.assertEqual(m.sha_xor, 98976)

        # Verify Bristol-Fashion export header parses cleanly
        bf = nl.to_bristol_fashion()
        first_line = bf.splitlines()[0]
        self.assertEqual(first_line, f"{len(nl.gates)} {nl.num_wires}")

    def test_wots_c_sum240_netlist_boundaries(self) -> None:
        nl = build_wots_c_sum240_netlist()
        # Exact sum = 240: 16 bytes of 0x78 -> nibbles (7, 8) x 16 -> sum = 15 * 16 = 240
        exact = bytes([0x78] * 16)
        out = nl.evaluate(bytes_to_bits_msb(exact))
        self.assertEqual(out[0], 1)
        self.assertEqual(bits_msb_to_int(out[1:]), 240)
        # Sum = 239 (decrement one nibble)
        low = bytes([0x77]) + bytes([0x78] * 15)
        out_low = nl.evaluate(bytes_to_bits_msb(low))
        self.assertEqual(out_low[0], 0)
        self.assertEqual(bits_msb_to_int(out_low[1:]), 239)
        # Sum = 241 (increment one nibble)
        high = bytes([0x88]) + bytes([0x78] * 15)
        out_high = nl.evaluate(bytes_to_bits_msb(high))
        self.assertEqual(out_high[0], 0)
        self.assertEqual(bits_msb_to_int(out_high[1:]), 241)

    def test_header_and_exec_step_netlists(self) -> None:
        hnl = build_header_and_root_netlist()
        root = bytes(range(16))
        root_bits = bytes_to_bits_msb(root)
        # Valid
        for leaf in range(4):
            inp = int_to_bits_msb(253, 8) + int_to_bits_msb(leaf, 8) + [1] + root_bits + root_bits
            self.assertEqual(hnl.evaluate(inp), [1])
        # Out-of-range leaf = 4
        inp_bad_leaf = int_to_bits_msb(253, 8) + int_to_bits_msb(4, 8) + [1] + root_bits + root_bits
        self.assertEqual(hnl.evaluate(inp_bad_leaf), [0])
        # Wrong indicator = 255
        inp_bad_ind = int_to_bits_msb(255, 8) + int_to_bits_msb(0, 8) + [1] + root_bits + root_bits
        self.assertEqual(hnl.evaluate(inp_bad_ind), [0])
        # Bad sum_ok = 0
        inp_bad_sum = int_to_bits_msb(253, 8) + int_to_bits_msb(0, 8) + [0] + root_bits + root_bits
        self.assertEqual(hnl.evaluate(inp_bad_sum), [0])
        # Flipped 1 bit in root
        bad_root = bytes([root[0] ^ 1]) + root[1:]
        inp_bad_root = int_to_bits_msb(253, 8) + int_to_bits_msb(0, 8) + [1] + bytes_to_bits_msb(bad_root) + root_bits
        self.assertEqual(hnl.evaluate(inp_bad_root), [0])

        # Exec step netlist (MUL 2: 5*2=10 valid, 5*2!=11 invalid)
        enl = build_exec_step_netlist("MUL", 2)
        self.assertEqual(enl.evaluate(int_to_bits_msb(5, 32) + int_to_bits_msb(10, 32))[0], 1)
        self.assertEqual(enl.evaluate(int_to_bits_msb(5, 32) + int_to_bits_msb(11, 32))[0], 0)


class FullStatefulBooleanShrincsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        dep = ROOT / ".deps" / "shrincs-bip"
        if not dep.exists():
            raise unittest.SkipTest("pinned upstream shrincs-bip checkout absent")
        cls.ref, cls.provenance = load_reference(dep)
        seed = bytes(range(48))
        res = cls.ref.shrincs_keygen(seed, bytes([1, 2]))  # balanced depth-2
        cls.sk, cls.pk = res

    def test_wots_slot_and_fxmss_netlists_match_reference(self) -> None:
        pk_seed = self.pk[:16]
        mid = pk_seed_midstate(pk_seed)
        mid_bits = [b for w in mid for b in int_to_bits_msb(w, 32)]
        node = bytes(range(10, 26))
        sib = bytes(range(30, 46))

        slot_nl = build_wots_c_chain_slot_netlist(chain_index=7, step_j=5)
        for leaf in range(4):
            # Active: digit = 5 <= 5 -> hashes node via F
            out_act = bits_msb_to_bytes(
                slot_nl.evaluate(mid_bits + int_to_bits_msb(leaf, 2) + int_to_bits_msb(5, 4) + bytes_to_bits_msb(node))
            )
            exp_act = self.ref.F(pk_seed, self.ref.WotsCHash(253, leaf, 7, 5), node)
            self.assertEqual(out_act, exp_act)
            # Passive: digit = 6 > 5 -> passes node through unchanged
            out_pas = bits_msb_to_bytes(
                slot_nl.evaluate(mid_bits + int_to_bits_msb(leaf, 2) + int_to_bits_msb(6, 4) + bytes_to_bits_msb(node))
            )
            self.assertEqual(out_pas, node)

        for level in (0, 1):
            mnl = build_fxmss_merkle_step_netlist(level)
            for leaf in range(4):
                out_p = bits_msb_to_bytes(
                    mnl.evaluate(mid_bits + int_to_bits_msb(leaf, 2) + bytes_to_bits_msb(node) + bytes_to_bits_msb(sib))
                )
                anc = leaf >> level
                adrs = self.ref.FxmssTree(253 + level + 1, anc >> 1)
                pair = (node + sib) if (anc % 2 == 0) else (sib + node)
                exp_p = self.ref.H(pk_seed, adrs, pair)
                self.assertEqual(out_p, exp_p)

    def test_all_four_leaves_and_adversarial_negatives_zero_shortcuts(self) -> None:
        ctx = b"SHRINCVM:claim:v2"
        # Fixed 264-byte synthetic claim message
        msg = (b"SHRINCVM-BITVM-CLAIM-" * 13)[:264]
        assert len(msg) == 264

        expected_cached_blocks = 501  # 1 seed + 6 H_msg_in + 2 H_msg_out + 1 H_grind + 480 F + 9 T_sf + 2 H
        sigs = []
        for ctr in range(4):
            sig = self.ref.shrincs_sign(msg, ctx, self.sk, ctr, None)
            self.assertEqual(len(sig), 564)
            self.assertTrue(self.ref.shrincs_verify(msg, sig, ctx, self.pk))
            sigs.append(sig)
            res = verify_stateful_boolean(msg, sig, ctx, self.pk, expected_msg_len=264, expected_ctx=ctx, adder="ripple", cached_seed_midstate=True)
            self.assertTrue(res.accepted)
            self.assertTrue(res.indicator_ok and res.leaf_index_ok and res.wots_c_sum_ok and res.root_ok)
            self.assertEqual(res.wots_c_sum_value, 240)
            self.assertEqual(res.gate_counts.sha_blocks, expected_cached_blocks)
            self.assertEqual(res.computed_sf_root_hex, self.pk[32:48].hex())

        # Check C08 baseline comparator (prefix adder, uncached = 984 blocks!)
        res_uncached = verify_stateful_boolean(msg, sigs[0], ctx, self.pk, expected_msg_len=264, expected_ctx=ctx, adder="prefix", cached_seed_midstate=False)
        self.assertTrue(res_uncached.accepted)
        self.assertEqual(res_uncached.gate_counts.sha_blocks, 984)
        self.assertEqual(res_uncached.gate_counts.sha_and_gates, 984 * 217344)
        self.assertEqual(res_uncached.gate_counts.sha_xor_gates, 984 * 156928)

        # Negative matrix: every single negative MUST execute all 501 blocks obliviously and reject!
        sig0 = sigs[0]
        def flip(b: bytes, idx: int, mask: int = 1) -> bytes:
            return b[:idx] + bytes([b[idx] ^ mask]) + b[idx + 1 :]

        negatives = [
            ("wrong_indicator_254", msg, bytes([254]) + sig0[1:], ctx, self.pk),
            ("wrong_indicator_255", msg, bytes([255]) + sig0[1:], ctx, self.pk),
            ("leaf_index_4", msg, sig0[:17] + bytes([4]) + sig0[18:], ctx, self.pk),
            ("leaf_index_255", msg, sig0[:17] + bytes([255]) + sig0[18:], ctx, self.pk),
            ("wrong_leaf_index_1", msg, sig0[:17] + bytes([1]) + sig0[18:], ctx, self.pk),
            ("mutated_randomizer", msg, flip(sig0, 1), ctx, self.pk),
            ("mutated_grind_counter", msg, flip(sig0, 19), ctx, self.pk),
            ("mutated_wots_node_0", msg, flip(sig0, 20), ctx, self.pk),
            ("mutated_wots_node_31", msg, flip(sig0, 531), ctx, self.pk),
            ("mutated_auth_node_0", msg, flip(sig0, 532), ctx, self.pk),
            ("mutated_auth_node_1", msg, flip(sig0, 563), ctx, self.pk),
            ("mutated_message", flip(msg, 100), sig0, ctx, self.pk),
            ("mutated_pk_seed", msg, sig0, ctx, flip(self.pk, 0)),
            ("mutated_sl_root", msg, sig0, ctx, flip(self.pk, 16)),
            ("mutated_sf_root", msg, sig0, ctx, flip(self.pk, 32)),
        ]
        for label, m_i, s_i, c_i, k_i in negatives:
            ref_ok = self.ref.shrincs_verify(m_i, s_i, c_i, k_i)
            self.assertFalse(ref_ok, f"reference unexpectedly accepted {label}")
            b_res = verify_stateful_boolean(m_i, s_i, c_i, k_i, adder="ripple", cached_seed_midstate=True)
            self.assertFalse(b_res.accepted, f"boolean verifier accepted {label}")
            # Verify ZERO host shortcuts: every single negative executes the full 501 blocks!
            self.assertEqual(b_res.gate_counts.sha_blocks, expected_cached_blocks, label)

        # Verify stateless envelope arithmetic
        sl_env = stateless_fixed_envelope(264, len(ctx), adder="ripple")
        self.assertEqual(sl_env["uncached_blocks"], 5687)
        self.assertEqual(sl_env["cached_blocks"], 2872)


if __name__ == "__main__":
    unittest.main()
