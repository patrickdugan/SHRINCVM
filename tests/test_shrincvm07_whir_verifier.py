"""SHRINCVM-07 comprehensive test suite for the ported WHIR IOPP verifier & BitVM-SHRINCS integration."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.taproot import xonly_pubkey  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import eval_tapscript, wots_witness_items  # noqa: E402
from shrincvm.reference import load_reference  # noqa: E402

from protocols.whir_verifier import (  # noqa: E402
    CONTROL_PROOF_SHA256,
    CONTROL_PUBLIC_INPUTS,
    CONTROL_STATEMENT_DIGEST,
    CONTROL_TRANSCRIPT_EVENTS_COUNT,
    CONTROL_TRANSCRIPT_SHA256,
    DEFAULT_REGTEST_RPC_PORT,
    KOALABEAR_P,
    PoseidonMerkleTree,
    Q_ONE,
    Quintic,
    WHIR_SHRINCS_CTX,
    WhirBitVMOperator,
    WhirBitVMWatcher,
    build_whir_iopp_spec,
    build_whir_skewed_taptree,
    compute_statement_digest,
    fe_add,
    fe_inv,
    fe_mul,
    load_pinned_control_vector,
    max_pruned_siblings,
    ntt_base,
    prove_whir_iopp,
    run_garbled_whir_sumcheck_demo,
    run_whir_regtest_campaign,
    two_adic_generator,
    verify_pruned_merkle_multiproof,
    verify_spartan_whir_lvsw,
    verify_whir_iopp,
)
from protocols.whir_verifier.regtest import default_bitcoind_path, default_receipt_path, default_shrincs_ref_path


class TestWhirPrimitives(unittest.TestCase):
    def test_koalabear_and_quintic_arithmetic(self) -> None:
        self.assertEqual(KOALABEAR_P, (1 << 31) - (1 << 24) + 1)
        g7 = two_adic_generator(7)
        self.assertEqual(g7, 699882112)
        self.assertEqual(pow(g7, 128, KOALABEAR_P), 1)
        self.assertEqual(pow(g7, 64, KOALABEAR_P), KOALABEAR_P - 1)
        self.assertEqual(fe_mul(1234567, fe_inv(1234567)), 1)

        a = Quintic((11, 22, 33, 44, 55))
        b = Quintic((101, 202, 303, 404, 505))
        self.assertEqual(a * a.inv(), Q_ONE)
        self.assertEqual((a * b) * b.inv(), a)
        self.assertEqual((a + b) - b, a)

        # Verify NTT agrees with direct Horner evaluation
        coeffs = [7, 13, 29, 41]
        ntt_vals = ntt_base(coeffs, 16)
        w16 = two_adic_generator(4)
        for i in range(16):
            z = pow(w16, i, KOALABEAR_P)
            direct = sum(c * pow(z, j, KOALABEAR_P) for j, c in enumerate(coeffs)) % KOALABEAR_P
            self.assertEqual(ntt_vals[i], direct)

    def test_poseidon2_statement_digest_matches_spartan_whir(self) -> None:
        dig = compute_statement_digest(CONTROL_PUBLIC_INPUTS)
        self.assertEqual(dig, CONTROL_STATEMENT_DIGEST)

    def test_poseidon2_pruned_merkle_multiproof(self) -> None:
        depth = 4
        rows = [[((i * 37 + j * 13 + 5) % KOALABEAR_P) for j in range(4)] for i in range(1 << depth)]
        tree = PoseidonMerkleTree(rows)
        for indices in ([3], [4, 5], [0, 5, 11, 15], [1, 2, 3, 6, 9, 10, 14, 15]):
            opened, mp = tree.open_multi_batch(indices)
            self.assertLessEqual(len(mp.sibling_hashes), max_pruned_siblings(depth, len(indices)))
            leaf_digs = [tree.layers[0][i] for i in indices]
            ok, reason = verify_pruned_merkle_multiproof(depth, leaf_digs, indices, mp.sibling_hashes, tree.root)
            self.assertTrue(ok, reason)

            # Mutated leaf must fail
            bad_digs = list(leaf_digs)
            d0 = list(bad_digs[0])
            d0[0] = fe_add(d0[0], 1)
            bad_digs[0] = tuple(d0)  # type: ignore[assignment]
            ok_bad, _ = verify_pruned_merkle_multiproof(depth, bad_digs, indices, mp.sibling_hashes, tree.root)
            self.assertFalse(ok_bad)

            # Non-zero padded sibling in framed mode must fail
            pad_sibs = list(mp.sibling_hashes) + [(1, 0, 0, 0, 0, 0, 0, 0)]
            ok_pad, reason_pad = verify_pruned_merkle_multiproof(
                depth,
                leaf_digs,
                indices,
                pad_sibs,
                tree.root,
                claimed_sibling_count=len(mp.sibling_hashes),
            )
            self.assertFalse(ok_pad)
            self.assertEqual(reason_pad, "NONZERO_PADDED_SIBLING")


class TestPinnedControlAndMultiroundWhir(unittest.TestCase):
    def test_differential_pinned_spartan_whir_control_proof_and_mutations(self) -> None:
        spec, words, raw = load_pinned_control_vector()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), CONTROL_PROOF_SHA256)
        res = verify_spartan_whir_lvsw(
            spec,
            words,
            CONTROL_PUBLIC_INPUTS,
            CONTROL_STATEMENT_DIGEST,
            record_transcript=True,
        )
        self.assertTrue(res.accepted, res.failures)
        self.assertEqual(len(res.transcript_events), CONTROL_TRANSCRIPT_EVENTS_COUNT)
        tr_sha = hashlib.sha256(
            json.dumps(list(res.transcript_events), sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(tr_sha, CONTROL_TRANSCRIPT_SHA256)
        self.assertEqual(len(res.trace.sumcheck_rounds), 6)
        self.assertEqual(len(res.trace.merkle_checks), 1)
        self.assertEqual(len(res.trace.horner_checks), 14)

        # Adversarial negative controls on pinned control proof
        for off in (4, 8, 10, 20, 88, 94, 108, 122, 164):
            mut = list(words)
            mut[off] = (mut[off] + 1) % KOALABEAR_P
            r_bad = verify_spartan_whir_lvsw(spec, mut, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST)
            self.assertFalse(r_bad.accepted, f"accepted mutation at word {off}")

        # Non-canonical & trailing-word rejections
        mut_p = list(words)
        mut_p[8] = KOALABEAR_P
        self.assertFalse(verify_spartan_whir_lvsw(spec, mut_p, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST).accepted)
        self.assertFalse(
            verify_spartan_whir_lvsw(spec, words + [0], CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST).accepted
        )

    def test_multiround_pow_whir_iopp_prover_verifier_and_negatives(self) -> None:
        spec = build_whir_iopp_spec(
            num_variables=6,
            folding_schedule=(2, 2),
            starting_log_inv_rate=2,
            ood_samples=1,
            num_queries=6,
            pow_bits=8,
            folding_pow_bits=6,
        )
        poly = [(i * 9876543 + 32109) % KOALABEAR_P for i in range(1 << 6)]
        pt = [Quintic((k + 10, k + 20, k + 30, k + 40, k + 50)) for k in range(6)]
        bundle = prove_whir_iopp(spec, poly, pt)
        res = verify_whir_iopp(bundle)
        self.assertTrue(res.accepted, res.failures)
        self.assertEqual(len(res.trace.sumcheck_rounds), 6)
        self.assertEqual(len(res.trace.pow_checks), 8)
        self.assertEqual(len(res.trace.merkle_checks), 2)
        self.assertEqual(len(res.trace.horner_checks), 6)

        # Negative 1: Bad sumcheck claim
        self.assertFalse(
            verify_whir_iopp(dataclasses.replace(bundle, claimed_eval=bundle.claimed_eval + Q_ONE)).accepted
        )
        # Negative 2: Forged Merkle auth path in intermediate round
        r0 = bundle.opening.rounds[0]
        sibs = list(r0.openings.sibling_hashes)
        s0 = list(sibs[0])
        s0[0] = fe_add(s0[0], 1)
        sibs[0] = tuple(s0)  # type: ignore[assignment]
        r0_bad = dataclasses.replace(r0, openings=dataclasses.replace(r0.openings, sibling_hashes=tuple(sibs)))
        self.assertFalse(
            verify_whir_iopp(
                dataclasses.replace(bundle, opening=dataclasses.replace(bundle.opening, rounds=(r0_bad,)))
            ).accepted
        )
        # Negative 3: Invalid PoW nonce
        r0_pow = dataclasses.replace(r0, pow_witness=(r0.pow_witness + 1) % KOALABEAR_P)
        self.assertFalse(
            verify_whir_iopp(
                dataclasses.replace(bundle, opening=dataclasses.replace(bundle.opening, rounds=(r0_pow,)))
            ).accepted
        )
        # Negative 4: Invalid OOD response
        ood_bad = (bundle.opening.initial_ood_answers[0] + Q_ONE,)
        self.assertFalse(
            verify_whir_iopp(
                dataclasses.replace(bundle, opening=dataclasses.replace(bundle.opening, initial_ood_answers=ood_bad))
            ).accepted
        )
        # Negative 5: Bad final polynomial evaluation
        fp_bad = (bundle.opening.final_poly[0] + Q_ONE, *bundle.opening.final_poly[1:])
        self.assertFalse(
            verify_whir_iopp(
                dataclasses.replace(bundle, opening=dataclasses.replace(bundle.opening, final_poly=fp_bad))
            ).accepted
        )


class TestBitvmShrincsTapscriptAndRegtest(unittest.TestCase):
    def test_bitvm_chunks_tapscript_and_garbled_circuit(self) -> None:
        ref, _ = load_reference(default_shrincs_ref_path())
        spec, words, _ = load_pinned_control_vector()
        vres = verify_spartan_whir_lvsw(spec, words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST)
        self.assertTrue(vres.accepted)

        op = WhirBitVMOperator(bytes(range(48)), b"unit-test-whir-bitvm", reference_module=ref)
        watcher = WhirBitVMWatcher()
        msg = b"SHRINCVM07:UNIT-TEST-WHIR-CLAIM"

        b_hon = op.build_assert(vres, msg, shrincs_slot=0, target_coord=1)
        self.assertEqual(b_hon.shrincs_sig_bytes, 564)
        self.assertTrue(b_hon.wots_safety_audit["safe"])
        self.assertTrue(
            ref.shrincs_verify(msg, bytes.fromhex(b_hon.shrincs_signature_hex), WHIR_SHRINCS_CTX, op.shrincs_pubkey)
        )
        self.assertIsNone(watcher.audit(b_hon, reference_module=ref))

        # Forged SHRINCS signature rejected by watcher
        b_bad_sig = op.build_assert(vres, msg, shrincs_slot=0, corrupt_shrincs_sig=True)
        rep_sig = watcher.audit(b_bad_sig, reference_module=ref)
        self.assertIsNotNone(rep_sig)
        assert rep_sig is not None
        self.assertEqual(rep_sig.reason, "INVALID_SHRINCS_SIGNATURE")

        # Skewed TapTree + eval_tapscript verification of BOTH WHIR disprove leaves
        comm_x = xonly_pubkey(hashlib.sha256(b"unit-comm").digest())
        tree, comp, cert = build_whir_skewed_taptree(b_hon.wots_pubkeys, comm_x)
        self.assertEqual(cert["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")
        self.assertEqual(len(tree.merkle_paths["TAKE_TIMELOCK"]), 1)
        self.assertEqual(len(tree.control_block("TAKE_TIMELOCK")), 65)

        def _sc_wit(b):
            return (
                wots_witness_items(b.wots_openings["WHIR_SC:h1"])
                + wots_witness_items(b.wots_openings["WHIR_SC:h0"])
                + wots_witness_items(b.wots_openings["WHIR_SC:claimed"])
            )

        def _sha_wit(b):
            return (
                wots_witness_items(b.wots_openings["WHIR_SHA:left16"])
                + wots_witness_items(b.wots_openings["WHIR_SHA:right16"])
                + wots_witness_items(b.wots_openings["WHIR_SHA:parent16"])
            )

        # Honest -> both disproves reject (False)
        self.assertFalse(eval_tapscript(comp["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_hon))[0])
        self.assertFalse(eval_tapscript(comp["DISPROVE_WHIR_MERKLE_SHA256"].script, _sha_wit(b_hon))[0])

        # Forged sumcheck (+1) -> sumcheck disprove accepts (True)
        b_forged_sc = op.build_assert(vres, msg, shrincs_slot=0, target_coord=1, corrupt_sumcheck_delta=1)
        self.assertTrue(eval_tapscript(comp["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_forged_sc))[0])

        # Non-canonical h0 == P and bit31=1 -> sumcheck disprove accepts (True)
        b_nc1 = op.build_assert(vres, msg, shrincs_slot=0, target_coord=1, corrupt_noncanonical_h0=KOALABEAR_P)
        b_nc2 = op.build_assert(vres, msg, shrincs_slot=0, target_coord=1, corrupt_noncanonical_h0=0x80000001)
        self.assertTrue(eval_tapscript(comp["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_nc1))[0])
        self.assertTrue(eval_tapscript(comp["DISPROVE_WHIR_SUMCHECK_ADD"].script, _sc_wit(b_nc2))[0])

        # Forged SHA-256 Merkle parent -> Merkle disprove accepts (True)
        b_forged_sha = op.build_assert(vres, msg, shrincs_slot=0, target_coord=1, corrupt_sha_parent=True)
        self.assertTrue(eval_tapscript(comp["DISPROVE_WHIR_MERKLE_SHA256"].script, _sha_wit(b_forged_sha))[0])

        # BitVM3 garbled circuit on wrap-around coordinate
        sc_r = vres.trace.sumcheck_rounds[4]
        g = run_garbled_whir_sumcheck_demo(sc_r["claimed_sum"][1], sc_r["h0"][1], sc_r["h1"][1])
        self.assertEqual(g["honest_valid_bit"], 1)
        self.assertEqual(g["forged_valid_bit"], 0)
        self.assertEqual(g["noncanonical_valid_bit"], 0)
        self.assertTrue(g["recovered_delta_matches"])

    def test_live_bitcoin_core_31_1_regtest_and_receipt(self) -> None:
        bitcoind = default_bitcoind_path()
        self.assertTrue(bitcoind.is_file(), "pinned Bitcoin Core 31.1.0 bitcoind binary missing")
        receipt_path = default_receipt_path()
        report = run_whir_regtest_campaign(
            bitcoind_path=bitcoind,
            reference_path=default_shrincs_ref_path(),
            output_json=receipt_path,
            rpc_port=DEFAULT_REGTEST_RPC_PORT,
        )
        s = report["summary"]
        self.assertTrue(s["control_proof_accepted"])
        self.assertEqual(s["control_mutations_rejected"], 14)
        self.assertTrue(s["multiround_whir_accepted"])
        self.assertEqual(s["multiround_mutations_rejected"], 9)
        self.assertEqual(s["asserts_mined"], 5)
        self.assertTrue(s["honest_skewed_depth1_take_mined"])
        self.assertTrue(s["whir_sumcheck_slash_mined"])
        self.assertTrue(s["noncanon_koalabear_slash_mined"])
        self.assertTrue(s["whir_merkle_sha256_slash_mined"])
        self.assertEqual(s["negative_controls_rejected"], 4)
        self.assertTrue(s["bip341_ecc_keypath_residual_demonstrated"])
        self.assertTrue(s["all_disproves_standard_mempool_accepted"])
        self.assertEqual(report["core_pin"]["rpc_port"], 19152)

        # Scrub audit on emitted receipt: zero local drive/user paths, zero handles
        import re

        raw_receipt = receipt_path.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[A-Za-z]:[\\/]Users[\\/]", raw_receipt))
        self.assertNotIn("/home/", raw_receipt)
        self.assertNotIn("token", raw_receipt.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
