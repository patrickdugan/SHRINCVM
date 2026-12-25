"""Unit and live Bitcoin Core 31.1.0 regtest suite for SHRINCVM-07 Ark protocol engine."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from protocols.ark import (  # noqa: E402
    ARK_REGTEST_RPC_PORT,
    ArkError,
    ArkProtocolEngine,
    ArkRoundConfig,
    ClaimRole,
    ExitChainHop,
    ExitChainOutput,
    ExitChainProof,
    ExitState,
    VtxoHealthPriority,
    VtxoStatus,
    default_bitcoind_path,
    default_receipt_path,
    default_reference_path,
    run_ark_regtest,
    verify_exit_chain,
)
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import StateTransitionEdge, audit_state_batch  # noqa: E402
from state.storage import ContractScope, StorageError  # noqa: E402


class Shrincvm07ArkProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ref_dir = default_reference_path()
        cls.ref_mod = load_reference(ref_dir)[0] if ref_dir.is_dir() else None

    def _new_engine(self, tmp_dir: str) -> ArkProtocolEngine:
        return ArkProtocolEngine(
            Path(tmp_dir),
            config=ArkRoundConfig(
                network="regtest",
                exit_delta_blocks=6,
                round_expiry_offset=20,
                fee_per_hop_sat=500,
                connector_sat=10_000,
                vtxo_health_threshold_blocks=4,
            ),
            reference_module=self.ref_mod,
        )

    def test_boarding_wal_scoping_crash_escalation_and_upstream_shrincs_verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ark07-wal-") as tmp:
            eng = self._new_engine(tmp)
            intent = eng.create_boarding_intent(
                "alice",
                amount_sat=100_000,
                funding_txid="11" * 32,
                funding_vout=0,
                target_round_id="round-01",
            )
            self.assertEqual(intent.shrincs_sig_bytes, 548)
            self.assertEqual(intent.shrincs_tier, "primary")
            self.assertTrue(eng.verify_boarding_intent(intent))

            # Cross-contract scope violation on an existing WAL must fail closed
            scope_a = ContractScope("regtest", "22" * 32, 0, "ark:vtxo:scope-A", component_policy="stateful_only")
            scope_b = ContractScope("regtest", "33" * 32, 0, "ark:vtxo:scope-B", component_policy="stateful_only")
            wal_a = eng.signers["alice"].get_wal(scope_a)
            with self.assertRaises(StorageError):
                wal_a.reserve_for_sign(b"wrong-scope-msg", b"ctx", scope_b)

            # Store-then-Sign crash after reserve strands primary leaves -> escalates to reserve tier (<600B)
            crash_scope = ContractScope("regtest", "44" * 32, 0, "ark:asp:crash-test", component_policy="stateful_only")
            for idx in range(2):
                with self.assertRaises(ArkError):
                    eng.signers["asp"].sign_scoped(f"crashed-{idx}".encode(), crash_scope, stop_at="after_reserve")
                eng.signers["asp"].simulate_restart(crash_scope)
            ok_sig = eng.signers["asp"].sign_scoped(b"post-crash-commit", crash_scope)
            self.assertEqual(ok_sig["slot"], 2)
            self.assertEqual(ok_sig["tier"], "reserve")
            self.assertEqual(ok_sig["sig_bytes"], 596)
            self.assertTrue(ok_sig["upstream_verified"])

            # Idempotent exact-message retry reuses cached signature without burning another leaf
            retry = eng.signers["asp"].sign_scoped(b"post-crash-commit", crash_scope)
            self.assertTrue(retry["reused_cache"])
            self.assertEqual(retry["slot"], 2)
            self.assertEqual(retry["signature"], ok_sig["signature"])

    def test_binary_vtxo_tree_skewed_taptrees_claim_manifest_and_exit_proof(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ark07-tree-") as tmp:
            eng = self._new_engine(tmp)
            prep = eng.prepare_round_funding_outputs(
                "round-01",
                [("alice", 100_000), ("bob", 100_000), ("carol", 100_000), ("dave", 100_000)],
                expiry_height=200,
                connector_count=2,
            )
            rnd = eng.finalize_round_from_anchor(prep, round_txid="aa" * 32, tree_vout=0, conn_vout=1)

            # Binary tree of 4 leaves has 3 internal nodes (root split + 2 branches) and 2 connectors
            self.assertEqual(len(rnd.tree_nodes), 3)
            self.assertEqual(len(rnd.leaf_vtxo_ids), 4)
            self.assertEqual(len(rnd.connectors), 2)

            # Skewed TapTrees: Round Root has ASP_EXPIRY_SWEEP at depth 1; Leaf VTXO has COOP_FORFEIT at depth 1
            self.assertEqual(rnd.root_resource_cert["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")
            self.assertEqual(rnd.root_resource_cert["skew_comparison"]["skewed_depth"], 1)
            self.assertEqual(rnd.root_resource_cert["skew_comparison"]["skewed_control_block_bytes"], 65)

            alice_vid = next(vid for vid in rnd.leaf_vtxo_ids if eng.vtxos[vid].owner_name == "alice")
            alice_v = eng.vtxos[alice_vid]
            self.assertEqual(alice_v.taptree_resource_cert["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")
            self.assertEqual(alice_v.taptree_resource_cert["skew_comparison"]["skewed_depth"], 1)
            self.assertEqual(alice_v.taptree_resource_cert["skew_comparison"]["skewed_control_block_bytes"], 65)
            self.assertEqual(alice_v.taptree_resource_cert["skew_comparison"]["control_block_bytes_saved"], 32)

            # vtxo-claim-export v1 manifest for OWNER_CSV_EXIT
            manifest = eng.export_claim_manifest(alice_vid)
            self.assertEqual(manifest.selected_leaf_role, ClaimRole.OWNER_CSV_EXIT)
            self.assertTrue(manifest.merkle_root_reconstructed_ok)
            self.assertEqual(manifest.amount_sat, 100_000)
            self.assertEqual(manifest.exit_delta, 6)

            # ExitChainProof verifies cleanly across all 6 rules + BIP-341/340 Schnorr
            chain = eng.export_exit_chain(alice_vid)
            res = verify_exit_chain(chain)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["hops_verified"], 2)
            self.assertEqual(res["total_fees_sat"], 1_000)

            # Adversarial ExitChain negative controls
            self.assertEqual(
                verify_exit_chain(
                    ExitChainProof(alice_vid, "round-01", chain.anchor, (), chain.vtxo, 6, 200)
                )["reason"],
                "EMPTY_CHAIN",
            )
            bad_anchor = ExitChainOutput("bb" * 32, 0, chain.anchor.amount_sat, chain.anchor.script_pubkey_hex)
            self.assertEqual(
                verify_exit_chain(
                    ExitChainProof(alice_vid, "round-01", bad_anchor, chain.transactions, chain.vtxo, 6, 200)
                )["reason"],
                "BROKEN_LINK",
            )
            # Inflation check (anchor smaller than child outputs)
            low_anchor = ExitChainOutput(chain.anchor.txid, 0, 10_000, chain.anchor.script_pubkey_hex)
            self.assertEqual(
                verify_exit_chain(
                    ExitChainProof(alice_vid, "round-01", low_anchor, chain.transactions, chain.vtxo, 6, 200)
                )["reason"],
                "INFLATION",
            )
            # Signature tampering rejected by BIP-340 check
            raw_b = bytearray.fromhex(chain.transactions[0].raw_hex)
            raw_b[-10] ^= 0xFF
            tampered_hop = ExitChainHop(raw_b.hex(), chain.transactions[0].output_index, chain.transactions[0].txid, chain.transactions[0].vsize)
            tampered_res = verify_exit_chain(
                ExitChainProof(alice_vid, "round-01", chain.anchor, (tampered_hop, chain.transactions[1]), chain.vtxo, 6, 200)
            )
            self.assertFalse(tampered_res["ok"])

    def test_atomic_forfeit_oor_lineage_health_and_exit_state_machine(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ark07-oor-") as tmp:
            eng = self._new_engine(tmp)
            p1 = eng.prepare_round_funding_outputs(
                "round-01", [("alice", 100_000), ("bob", 100_000)], expiry_height=150, connector_count=1
            )
            r1 = eng.finalize_round_from_anchor(p1, round_txid="10" * 32)
            alice_v1 = next(vid for vid in r1.leaf_vtxo_ids if eng.vtxos[vid].owner_name == "alice")
            bob_v1 = next(vid for vid in r1.leaf_vtxo_ids if eng.vtxos[vid].owner_name == "bob")

            # Multi-hop OOR (Arkoor): Bob -> Carol -> Erin
            oor1 = eng.spend_oor(bob_v1, "carol", 70_000)
            self.assertEqual(eng.vtxos[bob_v1].status, VtxoStatus.OOR_SPENT)
            self.assertEqual(eng.vtxos[oor1.child_vtxo_id].expiry_height, 150)
            self.assertIsNotNone(oor1.change_vtxo_id)

            oor2 = eng.spend_oor(oor1.child_vtxo_id, "erin", 50_000)
            erin_chain = eng.export_exit_chain(oor2.child_vtxo_id)
            erin_res = verify_exit_chain(erin_chain)
            self.assertTrue(erin_res["ok"], erin_res)
            self.assertEqual(erin_res["hops_verified"], 3)  # root_split -> oor1 -> oor2

            # Atomic Forfeit refresh of Alice's Round 1 VTXO into Round 2
            p2 = eng.prepare_round_funding_outputs(
                "round-02", [("alice", 100_000), ("dave", 100_000)], expiry_height=180, connector_count=1
            )
            eng.finalize_round_from_anchor(p2, round_txid="20" * 32)
            reclaim_spk = b"\x51\x20" + eng.asp.ecc_xonly
            forf = eng.create_atomic_forfeit(alice_v1, "round-02", connector_index=0, asp_reclaim_spk=reclaim_spk)
            self.assertTrue(eng.verify_forfeit_atomicity(forf)["ok"])
            self.assertEqual(eng.vtxos[alice_v1].status, VtxoStatus.FORFEITED)
            self.assertEqual(eng.advance_exit_state(alice_v1, tip_height=120), ExitState.VTXO_ALREADY_SPENT)

            # Ordered ShrincsStateBatchV1 lineage audit + tamper negative controls
            batch, audit = eng.commit_lineage_batch()
            self.assertTrue(audit["ok"])
            self.assertEqual(batch.edge_count, 3)  # oor1, oor2, forfeit
            # Omission caught
            self.assertEqual(audit_state_batch(batch, eng.state_edges[:-1])["reason"], "OMISSION_OR_EXTRA_EDGE")
            # Reorder caught
            self.assertEqual(
                audit_state_batch(batch, [eng.state_edges[1], eng.state_edges[0], eng.state_edges[2]])["reason"],
                "EPOCH_REORDER_OR_GAP",
            )
            # Rollback counter caught
            e0 = eng.state_edges[0]
            bad_rb = StateTransitionEdge(
                e0.epoch, e0.wallet_id_hex, e0.key_id, e0.leaf_height, e0.leaf_index,
                e0.old_counter, e0.old_counter, e0.old_state_root_hex, e0.new_state_root_hex,
                e0.msg_sha256, e0.sig_sha256,
            )
            self.assertEqual(
                audit_state_batch(batch, [bad_rb] + eng.state_edges[1:])["reason"],
                "NON_MONOTONIC_OR_ROLLBACK_COUNTER",
            )

            # VTXO health assessment (healthy -> expiring_soon -> expired)
            h_ok = eng.assess_vtxo_health("erin", current_height=130)
            self.assertEqual(h_ok.priority, VtxoHealthPriority.NORMAL)
            h_soon = eng.assess_vtxo_health("erin", current_height=148)
            self.assertEqual(h_soon.priority, VtxoHealthPriority.HIGH)
            h_exp = eng.assess_vtxo_health("erin", current_height=150)
            self.assertEqual(h_exp.priority, VtxoHealthPriority.CRITICAL)

            # Unilateral exit state progression on Erin's spendable OOR VTXO
            self.assertEqual(eng.advance_exit_state(oor2.child_vtxo_id, tip_height=130), ExitState.PROCESSING)
            self.assertEqual(
                eng.advance_exit_state(oor2.child_vtxo_id, tip_height=132, vtxo_confirmed_height=130),
                ExitState.AWAITING_DELTA,
            )
            self.assertEqual(
                eng.advance_exit_state(oor2.child_vtxo_id, tip_height=136, vtxo_confirmed_height=130),
                ExitState.CLAIMABLE,
            )
            self.assertEqual(
                eng.advance_exit_state(oor2.child_vtxo_id, tip_height=137, vtxo_confirmed_height=130, claimed=True),
                ExitState.CLAIMED,
            )

    def test_vhtlc_lightning_boundary_inversion_and_double_forfeit_equivocation_vm(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ark07-eq-") as tmp:
            eng = self._new_engine(tmp)
            pay_hash = hashlib.sha256(b"preimage-seed").digest()

            # Send vs Receive terms and direction-neutral phase inversion
            s_terms, _, s_cert = eng.build_vhtlc_terms(
                direction="send",
                swap_id="sw-send-1",
                wallet_user_name="alice",
                counterparty_name="dave",
                payment_hash32=pay_hash,
                invoice_sats=50_000,
                htlc_sats=50_500,
                refund_locktime=1_800_001_000,
                arm_by=1_800_000_500,
            )
            self.assertEqual(s_terms.fee_sats, 500)
            self.assertEqual(s_terms.htlc_sender, "wallet")
            self.assertEqual(s_cert["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")

            v_send_done = eng.project_vhtlc_boundary(
                direction="send",
                swap_id="sw-send-1",
                payment_hash_hex=pay_hash.hex(),
                rfq_state="settled",
                refund_locktime=1_800_001_000,
                now_unix=1_800_000_200,
                lockup_spend_txids=("aa" * 32,),
            )
            self.assertEqual(v_send_done.phase, "completed")
            self.assertEqual(v_send_done.wallet_effect, "debited")

            v_recv_done = eng.project_vhtlc_boundary(
                direction="receive",
                swap_id="sw-recv-1",
                payment_hash_hex=pay_hash.hex(),
                rfq_state="settled",
                refund_locktime=1_800_001_000,
                now_unix=1_800_000_200,
                lockup_spend_txids=("bb" * 32,),
            )
            self.assertEqual(v_recv_done.phase, "completed")
            self.assertEqual(v_recv_done.wallet_effect, "credited")

            v_recv_claim = eng.project_vhtlc_boundary(
                direction="receive",
                swap_id="sw-recv-1",
                payment_hash_hex=pay_hash.hex(),
                rfq_state="claimable",
                refund_locktime=1_800_001_000,
                now_unix=1_800_000_200,
            )
            self.assertEqual(v_recv_claim.move, "claim")
            self.assertEqual(v_recv_claim.deadline_then, "claim_closes")

            with self.assertRaises(ArkError):
                eng.project_vhtlc_boundary(
                    direction="send",
                    swap_id="sw-bad",
                    payment_hash_hex=pay_hash.hex(),
                    rfq_state="claimable",
                    refund_locktime=1_800_001_000,
                    now_unix=1_800_000_200,
                )

            # BitVM-SHRINCS double-forfeit equivocation slashing Tapscript local VM preflight
            art = eng.build_double_forfeit_slash_bundle(
                "asp",
                b"ARK-FORFEIT-ROUND2-A",
                b"ARK-FORFEIT-ROUND2-B",
                reused_slot=0,
            )
            self.assertEqual(art["resource_certificate"]["status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")
            self.assertEqual(art["skew_stats"]["skewed_primary_depth"], 1)
            self.assertEqual(art["skew_stats"]["skewed_primary_cb_bytes"], 65)
            self.assertTrue(art["local_vm_preflight"]["positive_slash_accepted"])
            self.assertTrue(art["local_vm_preflight"]["forged_preimage_rejected"])
            self.assertLessEqual(art["local_vm_preflight"]["positive_peak_stack"], 1000)

    def test_live_bitcoin_core31_regtest_full_ark_lifecycle_and_scrubbed_receipt(self) -> None:
        bitcoind = default_bitcoind_path()
        if not bitcoind.is_file():
            self.skipTest("pinned Bitcoin Core 31.1 binary not available")
        if self.ref_mod is None:
            self.skipTest("pinned shrincs-bip reference not available")

        receipt_path = default_receipt_path()
        report = run_ark_regtest(
            bitcoind_path=bitcoind,
            reference_path=default_reference_path(),
            output_json=receipt_path,
            rpc_port=ARK_REGTEST_RPC_PORT,
        )
        self.assertEqual(report["status"], "PASS_ARK_SHRINCVM_CORE31_REGTEST")
        self.assertEqual(report["core_pin"]["rpc_port"], 19122)
        self.assertFalse(report["core_pin"]["networkactive_before"])
        self.assertEqual(report["core_pin"]["connections_before"], 0)
        self.assertFalse(report["core_pin"]["networkactive_after"])
        self.assertEqual(report["core_pin"]["connections_after"], 0)

        s = report["summary"]
        self.assertTrue(s["unilateral_csv_exit_mined"])
        self.assertTrue(s["oor_unilateral_csv_exit_mined"])
        self.assertTrue(s["atomic_forfeit_without_connector_rejected"])
        self.assertTrue(s["atomic_forfeit_stripped_rejected"])
        self.assertTrue(s["atomic_forfeit_with_connector_mined"])
        self.assertTrue(s["expiry_sweep_depth1_mined"])
        self.assertTrue(s["shrincs_equivocation_slash_mined"])
        self.assertLess(s["shrincs_equivocation_slash_vsize"], 100_000)
        self.assertTrue(s["vhtlc_claim_mined"])
        self.assertEqual(s["negative_controls_rejected"], 9)
        self.assertGreaterEqual(s["positive_txs_mined"], 14)

        # Verify scrubbed JSON receipt on disk (zero local filesystem paths / handles)
        raw_text = receipt_path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
        self.assertEqual(parsed["summary"], s)
        self.assertNotRegex(raw_text, r"[A-Za-z]:[/\\]Users[/\\]")
        self.assertNotRegex(raw_text, r"@[A-Za-z0-9_-]+")
        self.assertNotIn("".join(("edil", "medeiros")), raw_text.lower())


if __name__ == "__main__":
    unittest.main()
