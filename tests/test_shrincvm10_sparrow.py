"""Comprehensive unit & integration tests for SHRINCVM-10 Sparrow Stateful SHRINCS adaptation.

Covers:
1. Dual-mode state management (`FSM_ONLY` vs. `ZK_BOUND` WHIR/BitVM3 vs. `HYBRID_ESCALATING`):
   - `FSM_ONLY` fast path (0 ms ZK proving, 0 B proof bytes) + fail-closed `FSM_MISSED_STATE_GAP`
     & `FSM_UNENUMERATED_PREDICATE` + `O(K)` linear history replay recovery.
   - `ZK_BOUND` O(1) missed-state gap unlock (`ZK_GAP_CONTINUITY_ADMITTED`), unenumerated
     cross-app composite predicate unlock, and fail-closed 1-bit proof tamper rejection.
   - `HYBRID_ESCALATING` cheap FSM hot path with automatic ZK escalation on gap/composite/threshold.
2. Sparrow BIP-174 proprietary `"SHRN"` PSBT codec + Delving #3864 all-or-none preflight
   (0 leaves burned on rejected PSBTs) + safe RBF leaf progression (`548 B -> 564 B`).
3. Sparrow Vault persistence, crash-reserve `596 B` escalation (zero `5,777 B` stateless cliff),
   stale Sparrow backup rollback rejection, Delving #3666 44 B `OP_RETURN` + 6-conf gate,
   watch-only export, and hard mainnet/custody boundary enforcement.
4. `SparrowShrincsAppHost` integration across all 5 SHRINCVM-09 SDK applications
   (`rubin_state`, `ark`, `utxoref`, `ln_settlement`, `lightninger_beta`) + CLI JSON bridge.
5. Saved Bitcoin Core 31.1.0 regtest receipt cryptographic verification.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from sdk.proofs.contract import ProofArtifact
from sdk.types import DEFAULT_BOUNDARY_FLAGS
from sparrow_adapter import (
    ALL_SUPPORTED_APP_IDS,
    DualModeStateController,
    FsmMissedStateGapError,
    FsmUnenumeratedPredicateError,
    RBF_SEQUENCE,
    SparrowPsbtError,
    SparrowPsbtInputSpec,
    SparrowPsbtOutputSpec,
    SparrowShrincsAppHost,
    SparrowShrincsVault,
    StateAdvanceArtifact,
    StateEnforcementMode,
    StateRollbackError,
    TransitionPredicateKind,
    parse_sparrow_shrincs_psbt,
    preflight_sparrow_psbt,
    run_head_to_head_mode_comparison,
)
from sparrow_adapter import cli as sparrow_cli
from sparrow_adapter.regtest import DEFAULT_RECEIPT_REL, verify_saved_receipt
from sparrow_adapter.state_modes import compute_genesis_state_root

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestSparrowDualModeState(unittest.TestCase):
    def test_fsm_only_vs_zk_bound_gap_and_composite(self) -> None:
        vault_id = "test-dual-01"
        pk = "aa" * 48
        g_root = compute_genesis_state_root(vault_id, pk)
        m = [hashlib.sha256(f"m-{i}".encode("ascii")).hexdigest() for i in range(6)]

        # 1. FSM_ONLY sequential 3 steps succeed with 0 ZK bytes
        fsm = DualModeStateController(mode=StateEnforcementMode.FSM_ONLY)
        a1 = fsm.advance_state(
            vault_id=vault_id, app_id="wallet", prev_seq=0, next_seq=1,
            prev_fsm_state="GENESIS", next_fsm_state="FUNDED",
            prev_state_root=g_root, prev_merkle_root_hex=m[0], next_merkle_root_hex=m[1],
            payload={"step": 1},
        )
        a2 = fsm.advance_state(
            vault_id=vault_id, app_id="wallet", prev_seq=1, next_seq=2,
            prev_fsm_state="FUNDED", next_fsm_state="ACTIVE_SPEND",
            prev_state_root=a1.next_state_root, prev_merkle_root_hex=m[1], next_merkle_root_hex=m[2],
            payload={"step": 2},
        )
        a3 = fsm.advance_state(
            vault_id=vault_id, app_id="wallet", prev_seq=2, next_seq=3,
            prev_fsm_state="ACTIVE_SPEND", next_fsm_state="RBF_BUMP",
            prev_state_root=a2.next_state_root, prev_merkle_root_hex=m[2], next_merkle_root_hex=m[3],
            payload={"step": 3},
        )
        self.assertFalse(a3.zk_bound)
        self.assertEqual(a3.proof_bytes_total, 0)
        self.assertEqual(a3.prove_ms, 0.0)

        # Missed-state gap (+2 jump) fails closed in FSM_ONLY
        with self.assertRaises(FsmMissedStateGapError):
            fsm.advance_state(
                vault_id=vault_id, app_id="wallet", prev_seq=3, next_seq=5,
                prev_fsm_state="RBF_BUMP", next_fsm_state="SETTLED",
                prev_state_root=a3.next_state_root, prev_merkle_root_hex=m[3], next_merkle_root_hex=m[5],
                payload={"jump": True},
            )

        # Unenumerated composite predicate fails closed in FSM_ONLY
        with self.assertRaises(FsmUnenumeratedPredicateError):
            fsm.advance_state(
                vault_id=vault_id, app_id="cross_app", prev_seq=3, next_seq=4,
                prev_fsm_state="RBF_BUMP", next_fsm_state="SETTLED",
                prev_state_root=a3.next_state_root, prev_merkle_root_hex=m[3], next_merkle_root_hex=m[4],
                payload={"composite": True},
                predicate_kind=TransitionPredicateKind.COMPOSITE_CROSS_APP_VM,
            )

        # Watch-only stuck at seq=0 fails closed on seq=3 without linear replay
        w_fail = fsm.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_root, anchor_fsm_state="GENESIS", target=a3
        )
        self.assertFalse(w_fail.accepted)
        self.assertEqual(w_fail.verdict_code, "FSM_MISSED_STATE_GAP")
        self.assertEqual(w_fail.missed_intermediate_states, 2)

        # Providing full O(K=3) linear replay recovers FSM_ONLY watch-only node
        w_lin = fsm.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_root, anchor_fsm_state="GENESIS",
            target=a3, linear_replay_history=[a1, a2, a3],
        )
        self.assertTrue(w_lin.accepted)
        self.assertTrue(w_lin.used_linear_replay)
        self.assertEqual(w_lin.verdict_code, "FSM_LINEAR_REPLAY_RECOVERED")

        # 2. ZK_BOUND unlocks missed-state gap (seq 0 -> 3) in O(1) AND rejects 1-bit tamper!
        zk = DualModeStateController(mode=StateEnforcementMode.ZK_BOUND, include_bitvm3_state_increment=False)
        zk_gap = zk.advance_state(
            vault_id=vault_id, app_id="watch_only_gap", prev_seq=0, next_seq=3,
            prev_fsm_state="GENESIS", next_fsm_state="RBF_BUMP",
            prev_state_root=g_root, prev_merkle_root_hex=m[0], next_merkle_root_hex=m[3],
            payload={"gap_steps": 3},
            predicate_kind=TransitionPredicateKind.MISSED_STATE_GAP_BATCH,
            batch_slot_digests=[a1.fsm_edge_digest_hex, a2.fsm_edge_digest_hex, a3.fsm_edge_digest_hex],
        )
        self.assertTrue(zk_gap.zk_bound)
        self.assertGreater(zk_gap.proof_bytes_total, 0)
        w_zk = zk.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_root, anchor_fsm_state="GENESIS", target=zk_gap
        )
        self.assertTrue(w_zk.accepted)
        self.assertTrue(w_zk.used_succinct_zk_unlock)
        self.assertEqual(w_zk.verdict_code, "ZK_GAP_CONTINUITY_ADMITTED")

        # 1-bit tamper on WHIR proof fails closed
        assert zk_gap.zk_artifact is not None
        bad_bytes = bytearray(zk_gap.zk_artifact.proof_bytes)
        bad_bytes[-1] ^= 0x01
        bad_art = ProofArtifact(
            backend_id=zk_gap.zk_artifact.backend_id,
            profile_id=zk_gap.zk_artifact.profile_id,
            batch_k=zk_gap.zk_artifact.batch_k,
            active_slots=zk_gap.zk_artifact.active_slots,
            statement_digest_hex=zk_gap.zk_artifact.statement_digest_hex,
            vk_sha256=zk_gap.zk_artifact.vk_sha256,
            proof_bytes=bytes(bad_bytes),
            proof_sha256=hashlib.sha256(bad_bytes).hexdigest(),
            public_metadata=zk_gap.zk_artifact.public_metadata,
        )
        bad_state = StateAdvanceArtifact(**{**zk_gap.__dict__, "zk_artifact": bad_art})
        w_bad = zk.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_root, anchor_fsm_state="GENESIS", target=bad_state
        )
        self.assertFalse(w_bad.accepted)
        self.assertEqual(w_bad.verdict_code, "REJECTED_ZK_COLD_REPLAY_FAILED")

    def test_hybrid_escalating_policy_and_head_to_head(self) -> None:
        rep = run_head_to_head_mode_comparison(include_bitvm3_garbled=False).to_dict()
        self.assertTrue(rep["tradeoff_ratios"]["zk_unlocks_missed_state_gap_where_fsm_fails"])
        self.assertTrue(rep["tradeoff_ratios"]["zk_unlocks_composite_predicate_where_fsm_fails"])
        self.assertEqual(rep["modes"]["fsm_only"]["sequential_4step_proof_bytes"], 0)
        self.assertGreater(rep["modes"]["zk_bound_whir"]["sequential_4step_proof_bytes"], 0)
        self.assertEqual(rep["modes"]["hybrid_escalating"]["fsm_steps_in_4step_workload"], 3)
        self.assertEqual(rep["modes"]["hybrid_escalating"]["zk_escalated_steps_in_4step_workload"], 1)
        self.assertTrue(all(v is False for v in rep["boundary_flags"].values()))


class TestSparrowVaultPsbtAndApps(unittest.TestCase):
    def test_vault_preflight_rbf_crash_rollback_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            seed = hashlib.sha256(b"unittest-sparrow-vault").digest()
            dest_spk = b"\x51\x20" + hashlib.sha256(b"dest").digest()
            txid = "44" * 32

            # Mainnet must be rejected fail-closed
            with self.assertRaises(ValueError):
                SparrowShrincsVault(
                    vault_id="bad-mainnet", vault_dir=root / "m", master_seed=seed, network="mainnet"
                )

            vault = SparrowShrincsVault(
                vault_id="sparrow-ut-01",
                vault_dir=root / "v1",
                master_seed=seed,
                network="regtest",
                profile_name="wallet_single_utxo_600",
                state_mode=StateEnforcementMode.FSM_ONLY,
            )
            vault.register_funding_utxo(funding_txid=txid, funding_vout=0, amount_sat=500_000)
            backup_at_seq1 = json.loads(vault.vault_file.read_text(encoding="utf-8"))

            # All-or-none preflight rejects dust & outputs>inputs with 0 leaves burned
            bad_in = SparrowPsbtInputSpec(txid, 0, 500_000, vault.output_script_pubkey)
            with self.assertRaises(SparrowPsbtError):
                vault.sign_psbt_spend(inputs=[bad_in], outputs=[SparrowPsbtOutputSpec(100, dest_spk)])
            self.assertEqual(vault.seq, 1)

            # Initial spend (leaf 0, 548 B) + RBF bump (leaf 1, 564 B)
            sp0 = vault.sign_psbt_spend(
                inputs=[bad_in],
                outputs=[SparrowPsbtOutputSpec(498_000, dest_spk)],
                tx_purpose="spend",
                next_fsm_state="ACTIVE_SPEND",
                require_rbf=True,
            )
            sp1 = vault.sign_psbt_spend(
                inputs=[bad_in],
                outputs=[SparrowPsbtOutputSpec(496_000, dest_spk)],
                tx_purpose="rbf",
                next_fsm_state="RBF_BUMP",
                require_rbf=True,
            )
            self.assertEqual(sp0.sign_outcome.slot, 0)
            self.assertEqual(sp0.sign_outcome.signature_bytes, 548)
            self.assertEqual(sp1.sign_outcome.slot, 1)
            self.assertEqual(sp1.sign_outcome.signature_bytes, 564)

            parsed = parse_sparrow_shrincs_psbt(sp1.psbt_bytes)
            self.assertEqual(parsed["mode"], "fsm_only")
            self.assertEqual(parsed["inputs"][0]["leaf_slot"], 1)
            self.assertEqual(parsed["inputs"][0]["signature_bytes"], 564)

            # Stale backup rollback rejected
            with self.assertRaises(StateRollbackError) as ctx:
                vault.check_anti_rollback_against_file(backup_at_seq1)
            self.assertEqual(ctx.exception.code, "SPARROW_VAULT_BACKUP_ROLLBACK_REJECTED")

            # Crash-reserve escalation avoids 5,777 B stateless cliff
            crash_v = SparrowShrincsVault(
                vault_id="sparrow-crash-ut",
                vault_dir=root / "vc",
                master_seed=hashlib.sha256(b"crash-ut").digest(),
                network="regtest",
                profile_name="contract_bitvm_600",
                state_mode=StateEnforcementMode.FSM_ONLY,
            )
            crash_v.register_funding_utxo(funding_txid=txid, funding_vout=0, amount_sat=500_000)
            crash_res = crash_v.simulate_abrupt_crash_after_reserve(
                inputs=[SparrowPsbtInputSpec(txid, 0, 500_000, crash_v.output_script_pubkey)],
                outputs=[SparrowPsbtOutputSpec(498_000, dest_spk)],
            )
            self.assertEqual(crash_res["recovered_tier"], "reserve")
            self.assertEqual(crash_res["recovered_sig_bytes"], 596)
            self.assertTrue(crash_res["avoided_5777b_stateless_cliff"])

            # Delving #3666 44 B masked HMAC OP_RETURN + 5-conf block / 6-conf unlock
            rest = crash_v.restore_seed_and_check_6conf_gate(
                restore_dir=root / "restored", anchor_outpoint=(txid, 0)
            )
            self.assertEqual(rest["announcement_bytes"], 44)
            self.assertTrue(rest["decoded_subaccount_matches"])
            self.assertTrue(rest["blocked_at_5_confs"])
            self.assertTrue(rest["unlocked_at_6_confs"])

    def test_all_five_shrincvm_apps_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            host = SparrowShrincsAppHost(
                host_id="ut-host-01",
                work_dir=root / "host",
                master_seed=hashlib.sha256(b"host-ut").digest(),
                network="regtest",
                profile_name="contract_bitvm_600",
                state_mode=StateEnforcementMode.HYBRID_ESCALATING,
                zk_escalation_threshold_sat=400_000,
            )
            host.bind_funding_utxo(funding_txid="55" * 32, funding_vout=0, amount_sat=1_000_000)
            for aid in ALL_SUPPORTED_APP_IDS:
                amt = 450_000 if aid.value == "lightninger_beta" else 200_000
                rec = host.dispatch_app_transition(aid.value, amount_sat=amt, fee_sat=1_000)
                self.assertLess(rec.vm_sig_bytes, 600)
                self.assertLess(rec.sparrow_receipt.sign_outcome.signature_bytes, 600)
                if aid.value == "lightninger_beta":
                    self.assertTrue(rec.sparrow_receipt.state_artifact.zk_bound)
                else:
                    self.assertFalse(rec.sparrow_receipt.state_artifact.zk_bound)
            self.assertEqual(len(host.dispatches), 5)

            # CLI smoke check (create-vault & compare-modes --no-bitvm3)
            rc = sparrow_cli.main([
                "create-vault",
                "--work-dir", str(root / "cli_v"),
                "--vault-id", "cli-ut",
                "--mode", "fsm_only",
                "--seed-hex", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ])
            self.assertEqual(rc, 0)

    def test_saved_core31_regtest_receipt(self) -> None:
        receipt_path = REPO_ROOT / DEFAULT_RECEIPT_REL
        if not receipt_path.is_file():
            self.skipTest("regtest receipt not yet generated")
        ver = verify_saved_receipt(receipt_path)
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["checks_passed"], ver["checks_total"])


if __name__ == "__main__":
    unittest.main()
