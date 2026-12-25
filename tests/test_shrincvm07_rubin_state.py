"""Unit and native Bitcoin Core 31.1.0 regtest tests for `protocols/rubin_state` (SHRINCVM-07)."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from protocols.rubin_state import (  # noqa: E402
    DEFAULT_RPC_PORT,
    RUBIN_PRIMARY_SOURCES,
    LamportStateKeypair,
    RubinShrincsStateController,
    WotsStateTransitionSigner,
    build_rubin_shrincs_state_taptree,
    compile_rubin_lamport_equivocation_slash,
    compile_rubin_lamport_state_script,
    compile_wots_state_transition_script,
    extract_lamport_equivocation,
    forge_reused_lamport_combination,
    lamport_script_metrics,
    make_genesis_state,
    run_rubin_state_regtest,
    verify_lamport_state_signature,
    verify_wots_transition_signatures,
)
from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.taproot import BIP341_NUMS_X, xonly_pubkey  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_disprove_equivocation,
    encode_script_num,
    eval_tapscript,
    wots_witness_items,
)
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
    inspect_script_max_push,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
)
from state.storage import ContractScope, StorageError  # noqa: E402


class RubinTaprootStateScriptTests(unittest.TestCase):
    def test_primary_sources_metadata_and_hygiene(self) -> None:
        urls = {src["url"] for src in RUBIN_PRIMARY_SOURCES}
        self.assertIn("https://rubin.io/blog/2021/07/02/signing-5-bytes/", urls)
        self.assertIn("https://rubin.io/blog/2021/07/06/quantum-bitcoin/", urls)
        self.assertIn("https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/", urls)
        self.assertIn("https://rubin.io/bitcoin/2025/03/05/csfs-fun/", urls)
        blob = json.dumps(RUBIN_PRIMARY_SOURCES)
        self.assertNotIn("@", blob)
        self.assertNotRegex(blob, r"[A-Za-z]:\\")

    def test_rubin_2021_bitwise_lamport_state_tapscript_exact_and_negative_controls(self) -> None:
        kp = LamportStateKeypair(b"test-rubin-lamport-seed-2021", "rubin_53593", n_bits=16)

        # 1. Exact value 53593 (0b1101000101011001) from Rubin (2021-07-02)
        sig_53593 = kp.sign(53593)
        self.assertTrue(verify_lamport_state_signature(kp.public_key, sig_53593))
        compiled_exact = compile_rubin_lamport_state_script(kp.public_key, min_state=53593, max_state=53593)
        self.assertLessEqual(compiled_exact.peak_stack, 1000)
        self.assertLessEqual(inspect_script_max_push(compiled_exact.script), 520)
        ok_exact, meta_exact = eval_tapscript(compiled_exact.script, sig_53593.witness_items())
        self.assertTrue(ok_exact, f"Exact Rubin 53593 failed: {meta_exact}")
        metrics = lamport_script_metrics(kp.public_key, compiled_exact)
        self.assertEqual(metrics["witness_preimages_bytes"], 528)  # Rubin (2021-07-02): exact 528 B witness!

        # 2. Monotonic state gate: current state = 5 -> require new_state in [6, 100]
        compiled_mono = compile_rubin_lamport_state_script(kp.public_key, min_state=6, max_state=100)
        ok_pos, _ = eval_tapscript(compiled_mono.script, kp.sign(12).witness_items())
        self.assertTrue(ok_pos)

        # Negative control: stale state (new_state == 5) -> REJECT
        ok_stale, _ = eval_tapscript(compiled_mono.script, kp.sign(5).witness_items())
        self.assertFalse(ok_stale)

        # Negative control: rollback state (new_state == 2 < 5) -> REJECT
        ok_rollback, _ = eval_tapscript(compiled_mono.script, kp.sign(2).witness_items())
        self.assertFalse(ok_rollback)

        # Negative control: out-of-range state (new_state == 101 > 100) -> REJECT
        ok_oob, _ = eval_tapscript(compiled_mono.script, kp.sign(101).witness_items())
        self.assertFalse(ok_oob)

        # Negative control: forged preimage -> REJECT
        bad_wit = list(kp.sign(12).witness_items())
        bad_wit[3] = bytes([bad_wit[3][0] ^ 0x80]) + bad_wit[3][1:]
        ok_forged, _ = eval_tapscript(compiled_mono.script, bad_wit)
        self.assertFalse(ok_forged)

        # 3. Rubin reuse hazard (signing 4 and 2 lets third party forge 6) + Equivocation Bond Slash!
        sig_4 = kp.sign(4)
        sig_2 = kp.sign(2)
        forged_6 = forge_reused_lamport_combination(kp.public_key, sig_4, sig_2, 6)
        ok_forged6, _ = eval_tapscript(compiled_mono.script, forged_6.witness_items())
        self.assertTrue(ok_forged6)  # Proves WHY reuse must be slashable!

        eq = extract_lamport_equivocation(kp.public_key, sig_4, sig_2)
        self.assertIsNotNone(eq)
        assert eq is not None
        slash_leaf = compile_rubin_lamport_equivocation_slash(kp.public_key, eq.bit_index)
        ok_slash, _ = eval_tapscript(slash_leaf.script, eq.witness_items())
        self.assertTrue(ok_slash)

        # Negative control: false equivocation slash against honest single signature -> REJECT!
        false_eq = [sig_4.preimages[eq.bit_index], sig_4.preimages[eq.bit_index]]
        ok_false_slash, _ = eval_tapscript(slash_leaf.script, false_eq)
        self.assertFalse(ok_false_slash)

    def test_wots_laddered_state_transition_tapscript_positive_and_negative_controls(self) -> None:
        genesis = make_genesis_state("rubin-wots-test", 1_000_000, 700_000, 300_000, state_num=1)
        nxt = genesis.derive_next_state(2, 600_000, 400_000)

        signer = WotsStateTransitionSigner(b"test-wots-transition-seed", "tr_1_to_2")
        compiled = compile_wots_state_transition_script(
            signer.public_keys,
            expected_prev_state=1,
            max_state=512,
            capacity_sat=1_000_000,
            auth_xonly=None,
        )
        self.assertLessEqual(compiled.peak_stack, 1000)
        self.assertLessEqual(inspect_script_max_push(compiled.script), 520)

        # Positive: honest state 1 -> 2, 600k + 400k = 1M, distinct update/settle tags
        sigs_ok = signer.sign_transition(
            prev_state_num=1,
            next_state_num=2,
            bal_a_sat=600_000,
            bal_b_sat=400_000,
            update_tag=nxt.update_tag,
            settle_tag=nxt.settle_tag,
        )
        self.assertTrue(verify_wots_transition_signatures(signer.public_keys, sigs_ok))
        ok_pos, meta_pos = eval_tapscript(compiled.script, sigs_ok.witness_items())
        self.assertTrue(ok_pos, f"Honest WOTS transition rejected: {meta_pos}")
        self.assertLessEqual(meta_pos["peak_stack"], 1000)

        # Negative 1: invalid prior state linkage (prev_state=0 != expected 1)
        sigs_bad_prev = signer.sign_transition(
            prev_state_num=0, next_state_num=2, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt.update_tag, settle_tag=nxt.settle_tag,
        )
        self.assertFalse(eval_tapscript(compiled.script, sigs_bad_prev.witness_items())[0])

        # Negative 2: stale / rollback state (next_state=1 <= 1)
        sigs_rollback = signer.sign_transition(
            prev_state_num=1, next_state_num=1, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt.update_tag, settle_tag=nxt.settle_tag,
        )
        self.assertFalse(eval_tapscript(compiled.script, sigs_rollback.witness_items())[0])

        # Negative 3: out-of-range state (next_state=513 > 512)
        sigs_oob = signer.sign_transition(
            prev_state_num=1, next_state_num=513, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt.update_tag, settle_tag=nxt.settle_tag,
        )
        self.assertFalse(eval_tapscript(compiled.script, sigs_oob.witness_items())[0])

        # Negative 4: balance inflation (650_000 + 400_000 != 1_000_000)
        sigs_inflate = signer.sign_transition(
            prev_state_num=1, next_state_num=2, bal_a_sat=650_000, bal_b_sat=400_000,
            update_tag=nxt.update_tag, settle_tag=nxt.settle_tag,
        )
        self.assertFalse(eval_tapscript(compiled.script, sigs_inflate.witness_items())[0])

        # Negative 5: Rubin 2024-12-02 anti-replay collision (update_tag == settle_tag)
        sigs_replay_tag = signer.sign_transition(
            prev_state_num=1, next_state_num=2, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt.update_tag, settle_tag=nxt.update_tag,
        )
        self.assertFalse(eval_tapscript(compiled.script, sigs_replay_tag.witness_items())[0])

        # Negative 6: forged WOTS witness (mutated preimage)
        forged_wit = list(sigs_ok.witness_items())
        forged_wit[-2] = bytes([forged_wit[-2][0] ^ 0x01]) + forged_wit[-2][1:]
        self.assertFalse(eval_tapscript(compiled.script, forged_wit)[0])

        # Positive equivocation slash: operator signs next_state=2 AND next_state=3 under same WOTS key!
        eq_leaf = compile_disprove_equivocation(signer.public_keys.pk_next_state)
        sig_n2 = signer.kp_next.sign(struct.pack(">H", 2))
        sig_n3 = signer.kp_next.sign(struct.pack(">H", 3))
        self.assertTrue(eval_tapscript(eq_leaf.script, wots_witness_items(sig_n3) + wots_witness_items(sig_n2))[0])
        # Negative equivocation control: replaying identical state=2 twice MUST NOT slash!
        self.assertFalse(eval_tapscript(eq_leaf.script, wots_witness_items(sig_n2) + wots_witness_items(sig_n2))[0])

    def test_shrincs_controller_wal_crash_escalation_and_skewed_taptree_certificate(self) -> None:
        ref_dir = ROOT / ".deps/shrincs-bip"
        ref, _ = load_reference(ref_dir) if ref_dir.is_dir() else (None, None)
        genesis = make_genesis_state("rubin-wal-ctrl", 1_000_000, 800_000, 200_000, state_num=1)

        with tempfile.TemporaryDirectory(prefix="svm07-unit-wal-") as wtmp:
            scope = ContractScope("regtest", "aa" * 32, 0, "rubin-wal-ctrl", component_policy="stateful_only")
            ctrl = RubinShrincsStateController(
                bytes(range(48)),
                Path(wtmp) / "contract",
                scope,
                genesis,
                profile=CONTRACT_BITVM_600,
                reference_module=ref,
            )
            # Strand primary slots 0 & 1 via crash -> escalates to reserve slot 2 (596 B < 600 B)!
            self.assertEqual(ctrl.simulate_crash_before_release(genesis.derive_next_state(2, 750_000, 250_000)), 0)
            self.assertEqual(ctrl.simulate_crash_before_release(genesis.derive_next_state(2, 750_000, 250_000)), 1)
            tr1 = ctrl.advance_state(2, 700_000, 300_000)
            self.assertEqual(tr1.shrincs_slot, 2)
            self.assertEqual(tr1.shrincs_tier, "reserve")
            self.assertEqual(tr1.shrincs_signature_bytes, 596)

            # Rollback / stale state strictly refused at controller level
            with self.assertRaises(ValueError):
                ctrl.advance_state(2, 700_000, 300_000)
            with self.assertRaises(ValueError):
                ctrl.advance_state(1, 800_000, 200_000)

            # Cross-contract scope violation strictly refused by DurableStateWAL
            other_scope = ContractScope("regtest", "bb" * 32, 0, "other-contract", component_policy="stateful_only")
            with self.assertRaises(StorageError):
                ctrl.wal.reserve_for_sign(b"cross-scope-msg", ctrl.ctx, other_scope)

            # WALLET_SINGLE_UTXO_600 hot leaf check (548 B!)
            w_scope = ContractScope("regtest", "cc" * 32, 1, "rubin-wallet-hot", component_policy="stateful_only")
            w_ctrl = RubinShrincsStateController(
                bytes((i + 5) & 0xFF for i in range(48)),
                Path(wtmp) / "wallet",
                w_scope,
                genesis,
                profile=WALLET_SINGLE_UTXO_600,
                reference_module=ref,
            )
            tr_hot = w_ctrl.advance_state(3, 650_000, 350_000)
            self.assertEqual(tr_hot.shrincs_slot, 0)
            self.assertEqual(tr_hot.shrincs_tier, "primary")
            self.assertEqual(tr_hot.shrincs_signature_bytes, 548)

        # Build complete Skewed BIP-341 TapTree with SHRINCS equivocation leaf + certify ALL leaves!
        kp_eq = fxmss_profile_keygen(bytes((i * 7 + 1) & 0xFF for i in range(48)), CONTRACT_BITVM_600, enable_stateless=False)
        ctx = b"SHRINCVM07:rubin-state:v1"
        sig_a = fxmss_profile_sign_stateful(kp_eq, 0, b"state-2-branch-A", ctx)
        sig_b = fxmss_profile_sign_stateful(kp_eq, 0, b"state-2-branch-B", ctx)
        eq_wit = extract_equivocation_preimage_from_sigs(kp_eq.public_key, ctx, b"state-2-branch-A", sig_a, b"state-2-branch-B", sig_b)
        wots_node_a = WotsKeypair(b"unit-shrincs-eq-seed", "EQ:node_a", 16)
        wots_node_a_sig = wots_node_a.sign(bytes.fromhex(eq_wit["node_a_hex"]))

        lam_kp = LamportStateKeypair(b"unit-lamport-tree", "tree_lam", n_bits=16)
        wots_tr = WotsStateTransitionSigner(b"unit-wots-tree", "tree_wots")
        settle_x = xonly_pubkey(hashlib.sha256(b"unit-settle-key").digest())
        op_x = xonly_pubkey(hashlib.sha256(b"unit-op-key").digest())

        bundle = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=1024,
            lamport_pk=lam_kp.public_key,
            wots_keys=wots_tr.public_keys,
            settle_xonly=settle_x,
            update_auth_xonly=op_x,
            internal_key32=BIP341_NUMS_X,
            shrincs_equiv_spec={
                "pk_seed_mid": pk_seed_midstate(kp_eq.public_key[:16]),
                "leaf_height": eq_wit["leaf_height"],
                "leaf_index": eq_wit["leaf_index"],
                "chain_index": eq_wit["chain_index"],
                "step_prev": eq_wit["step_prev"],
                "wots_pk_node_a": wots_node_a.public_key,
            },
        )
        self.assertTrue(bundle.depth_comparison["internal_key_is_nums"])
        self.assertEqual(bundle.depth_comparison["skewed_settle_depth"], 1)
        self.assertEqual(bundle.depth_comparison["skewed_settle_cb_bytes"], 65)
        self.assertEqual(bundle.resource_certificate["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")
        self.assertEqual(bundle.resource_certificate["total_leaves_certified"], 21)
        self.assertLessEqual(bundle.resource_certificate["global_max_push_bytes"], 520)
        self.assertLessEqual(bundle.resource_certificate["global_max_peak_stack"], 1000)
        self.assertLess(bundle.resource_certificate["global_max_worst_case_vsize"], 100_000)

        # Also evaluate SHRINCS 1-step WOTS+C equivocation leaf locally via eval_tapscript
        shr_eq_leaf = bundle.compiled_leaves["SLASH_SHRINCS_EQUIVOCATION"]
        ok_pos, _ = eval_tapscript(shr_eq_leaf.script, list(eq_wit["preimage_witness_items"]) + wots_witness_items(wots_node_a_sig))
        self.assertTrue(ok_pos)
        forged_pre = [encode_script_num((i * 3 + 2) & 0xF) for i in range(32)]
        ok_neg, _ = eval_tapscript(shr_eq_leaf.script, forged_pre + wots_witness_items(wots_node_a_sig))
        self.assertFalse(ok_neg)

    def test_native_core31_regtest_all_scenarios_and_receipt(self) -> None:
        bd = ROOT / ".deps/core31/bitcoin-31.1/bin/bitcoind.exe"
        ref_dir = ROOT / ".deps/shrincs-bip"
        if not bd.is_file() or not ref_dir.is_dir():
            self.skipTest("pinned Core 31.1.0 or shrincs-bip reference not installed")

        receipt_path = ROOT / "research/shrincvm07/results/rubin_state.json"
        report = run_rubin_state_regtest(bd, ref_dir, receipt_path, rpc_port=DEFAULT_RPC_PORT)

        self.assertEqual(report["status"], "PASS_RUBIN_STATE_SCRIPTS_CORE31_WITH_EXPLICIT_BIP341_BOUNDARY")
        self.assertEqual(report["core_pin"]["version_int"], 310100)
        self.assertEqual(report["core_pin"]["rpc_port"], 19112)
        self.assertFalse(report["core_pin"]["networkactive_before"])
        self.assertFalse(report["core_pin"]["networkactive_after"])
        self.assertEqual(report["core_pin"]["connections_before"], 0)
        self.assertEqual(report["core_pin"]["connections_after"], 0)

        summary = report["summary"]
        self.assertEqual(summary["positive_mined_txs"], 7)  # S1 Lamport, S2 Lamport slash, S3 WOTS, S4 Settle, S5 WOTS slash, S6 Assert + SHRINCS slash
        self.assertEqual(summary["negative_controls_rejected"], 9)
        self.assertTrue(summary["bip341_ecc_keypath_residual_demonstrated"])
        self.assertLess(summary["shrincs_equivocation_slash_vsize"], 100_000)

        # Verify receipt written cleanly with ZERO local paths, tokens, or @handles
        self.assertTrue(receipt_path.is_file())
        raw_text = receipt_path.read_text(encoding="utf-8")
        self.assertNotRegex(raw_text, r"[A-Za-z]:\\")
        self.assertNotIn("@", raw_text)
        parsed = json.loads(raw_text)
        self.assertEqual(parsed["summary"], summary)


if __name__ == "__main__":
    unittest.main()
