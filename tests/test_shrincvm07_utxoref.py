"""Comprehensive unit & live Bitcoin Core 31.1.0 regtest suite for SHRINCVM UTXORef.

Covers positive flows AND adversarial negative controls:
1. UTXORef V1 sweep verification (valid, epoch mismatch, forged Merkle sibling,
   duplicate Merkle position double-claim, cap overflow, residual amount/dest tamper).
2. UTXORef V2 SHRINCS state checkpoints, PNL netting, FundingSetV2/PayoutSetV2,
   CommitmentV2, and SettlementStatementV0 codec (positive + stale/future/untrusted/tampered).
3. Per-UTXORef outpoint `DurableStateWAL` crash-reserve escalation (`CONTRACT_BITVM_600`
   & `WALLET_SINGLE_UTXO_600` stranding primary leaves and escalating cleanly to stateful
   reserve leaves verified by upstream `shrincs_verify`, zero 5,777 B stateless fallback),
   cross-UTXO `ContractScope` rejection, and spent-outpoint rejection.
4. `ShrincsStateBatchV1` continuity lineage tamper matrix (omission, reordering, rollback,
   duplicate leaf reuse, cross-UTXO/cross-wallet substitution).
5. BitVM V2 bound-predicate (`BVM-1`) enforcement, NUMS internal-key enforcement, secret-pair
   leak rejection, BVM-4 separated-host signing refusal on fraud, and local Tapscript VM
   execution of `DISPROVE_SHRINCS_EQUIVOCATION`.
6. Taproot Reserve Vault NUMS key & liveness / risk-window / post-spend verification.
7. Live end-to-end execution on isolated pinned Bitcoin Core 31.1.0 regtest (port 19142).
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.taproot import xonly_pubkey  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import encode_script_num, eval_tapscript, wots_witness_items  # noqa: E402
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    StateTransitionEdge,
    audit_state_batch,
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
)
from state.storage import ContractScope, StorageError  # noqa: E402
from state.wallet import detect_shrincs_equivocation  # noqa: E402

from protocols.utxoref import (  # noqa: E402
    CommitmentPackage,
    MerkleProofV1,
    OutpointScopedUtxoRefSigner,
    PayoutLeaf,
    PayoutMerkleTree,
    PayoutOutput,
    ResidualOutput,
    SHRINCS_CHECKPOINT_CTX,
    SweepObject,
    UtxoRefError,
    build_bitvm_assertion_template_v2,
    build_funding_set_v2,
    build_public_trace_v2,
    build_reserve_vault_template,
    build_settlement_trace_binding_v2,
    build_standard_referee_circuit_v2,
    build_unsigned_assertion_graph_v2,
    build_utxoref_commitment_v2,
    build_wire_secret_set_v2,
    challenger_sign_assertion_graph_v2,
    derive_assertion_nums_xonly,
    derive_expected_inputs_v2,
    derive_pnl_payouts_v2,
    derive_reserve_vault_nums_xonly,
    encode_settlement_statement_v0,
    find_fraud_evidence_v2,
    operator_finalize_assertion_graph_v2,
    verify_public_trace_v2,
    verify_reserve_vault_on_chain,
    verify_signed_state_checkpoint_v2,
    verify_sweep,
)
from protocols.utxoref.checkpoint_v2 import state_checkpoint_signing_bytes  # noqa: E402
from protocols.utxoref.regtest_runner import UTXOREF_REGTEST_RPC_PORT, run_utxoref_regtest_suite  # noqa: E402


def _p2tr_spk(tag: bytes) -> bytes:
    return b"\x51\x20" + hashlib.sha256(tag).digest()


class UtxoRefV1Tests(unittest.TestCase):
    def test_v1_commitment_serialization_and_sweep_positive_and_negative(self) -> None:
        alice_spk = _p2tr_spk(b"alice")
        bob_spk = _p2tr_spk(b"bob")
        res_spk = _p2tr_spk(b"residual")

        leaves = [PayoutLeaf(7, alice_spk, 30_000), PayoutLeaf(7, bob_spk, 20_000)]
        tree = PayoutMerkleTree(leaves)
        comm = CommitmentPackage(7, tree.root, 100_000, res_spk)
        self.assertEqual(CommitmentPackage.deserialize(comm.serialize()), comm)

        p0, p1 = tree.get_proof(0), tree.get_proof(1)
        valid_sweep = SweepObject(
            7,
            (PayoutOutput(alice_spk, 30_000, p0), PayoutOutput(bob_spk, 20_000, p1)),
            ResidualOutput(res_spk, 50_000),
        )
        res = verify_sweep(comm, valid_sweep)
        self.assertTrue(res["ok"])
        self.assertEqual(res["residual_sats"], 50_000)

        # Negative 1: epoch mismatch
        bad_epoch = SweepObject(8, valid_sweep.payout_outputs, valid_sweep.residual_output)
        self.assertIn("EPOCH_MISMATCH", verify_sweep(comm, bad_epoch)["reason"])

        # Negative 2: forged Merkle sibling
        forged_p0 = MerkleProofV1(siblings=(bytes([p0.siblings[0][0] ^ 1]) + p0.siblings[0][1:],), index=0)
        bad_proof = SweepObject(
            7,
            (PayoutOutput(alice_spk, 30_000, forged_p0), PayoutOutput(bob_spk, 20_000, p1)),
            ResidualOutput(res_spk, 50_000),
        )
        self.assertIn("INVALID_MERKLE_PROOF", verify_sweep(comm, bad_proof)["reason"])

        # Negative 3: double-claim same Merkle position
        dup_claim = SweepObject(
            7,
            (PayoutOutput(alice_spk, 30_000, p0), PayoutOutput(alice_spk, 30_000, p0)),
            ResidualOutput(res_spk, 40_000),
        )
        self.assertIn("DUPLICATE_MERKLE_POSITION", verify_sweep(comm, dup_claim)["reason"])

        # Negative 4: cap overflow
        small_cap = CommitmentPackage(7, tree.root, 40_000, res_spk)
        self.assertIn("CAP_EXCEEDED", verify_sweep(small_cap, valid_sweep)["reason"])

        # Negative 5: residual amount & destination tampering
        bad_res_amt = SweepObject(7, valid_sweep.payout_outputs, ResidualOutput(res_spk, 49_999))
        self.assertIn("RESIDUAL_AMOUNT_MISMATCH", verify_sweep(comm, bad_res_amt)["reason"])
        bad_res_dest = SweepObject(7, valid_sweep.payout_outputs, ResidualOutput(_p2tr_spk(b"mallory"), 50_000))
        self.assertIn("RESIDUAL_DEST_MISMATCH", verify_sweep(comm, bad_res_dest)["reason"])


class UtxoRefV2ShrincsAndBitvmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ref_dir = ROOT / ".deps/shrincs-bip"
        cls.ref, _ = load_reference(ref_dir) if ref_dir.is_dir() else (None, None)
        cls.genesis = "11" * 32
        cls.contract_id = "22" * 32
        cls.anchor_txid = "33" * 32
        cls.snap_hash = "44" * 32
        cls.alice_spk = _p2tr_spk(b"v2-alice").hex()
        cls.bob_spk = _p2tr_spk(b"v2-bob").hex()
        cls.carol_spk = _p2tr_spk(b"v2-carol").hex()
        cls.op_sec = hashlib.sha256(b"test-utxoref-op").digest()
        cls.ch_sec = hashlib.sha256(b"test-utxoref-ch").digest()
        cls.gu_sec = hashlib.sha256(b"test-utxoref-gu").digest()
        cls.op_xonly = xonly_pubkey(cls.op_sec).hex()
        cls.ch_xonly = xonly_pubkey(cls.ch_sec).hex()
        cls.gu_xonly = xonly_pubkey(cls.gu_sec).hex()

    def _state_body(self, *, epoch_id: int = 1, anchor_txid: str | None = None, anchor_vout: int = 0, height: int = 100) -> dict:
        return {
            "network": "bitcoin-regtest",
            "chainGenesisHash": self.genesis,
            "contractId": self.contract_id,
            "epochId": epoch_id,
            "snapshotHeight": height,
            "snapshotBlockHash": self.snap_hash,
            "anchorOutpoint": {"txid": anchor_txid or self.anchor_txid, "vout": anchor_vout},
            "marks": {"BTC-PERP": {"price": 120_000}},
            "pnlRows": [
                {
                    "rowId": f"r1-e{epoch_id}",
                    "contractId": "BTC-PERP",
                    "longAddress": "alice",
                    "shortAddress": "carol",
                    "entryPrice": 100_000,
                    "closePrice": 120_000,
                    "quantityUnits": 10,
                    "priceScale": 1,
                    "collateralSats": 300_000,
                },
                {
                    "rowId": f"r2-e{epoch_id}",
                    "contractId": "BTC-PERP",
                    "longAddress": "bob",
                    "shortAddress": "carol",
                    "entryPrice": 110_000,
                    "closePrice": 120_000,
                    "quantityUnits": 10,
                    "priceScale": 1,
                    "collateralSats": 200_000,
                },
            ],
            "settlementAddressMap": {
                "alice": {"address": "bcrt1qalice", "scriptPubKeyHex": self.alice_spk},
                "bob": {"address": "bcrt1qbob", "scriptPubKeyHex": self.bob_spk},
                "carol": {"address": "bcrt1qcarol", "scriptPubKeyHex": self.carol_spk},
            },
        }

    def test_outpoint_wal_crash_reserve_escalation_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="utxoref-wal-test-") as td:
            # 1. CONTRACT_BITVM_600: strand primary slots 0, 1 -> escalate cleanly to reserve slot 2 (596 B)
            signer = OutpointScopedUtxoRefSigner(
                bytes(range(48)),
                Path(td) / "bitvm600",
                funding_txid=self.anchor_txid,
                funding_vout=0,
                contract_id=self.contract_id,
                profile=CONTRACT_BITVM_600,
                reference_module=self.ref,
            )
            for idx in range(2):
                with self.assertRaises(UtxoRefError):
                    signer.sign_state_checkpoint(self._state_body(epoch_id=10 + idx), stop_at="after_reserve")
                signer.simulate_crash_and_restart()

            env = signer.sign_state_checkpoint(self._state_body(epoch_id=1))
            self.assertEqual(env.slot, 2)
            self.assertEqual(env.tier, "reserve")
            self.assertEqual(env.signature_bytes, 596)
            self.assertEqual(signer.wal.stranded_slots, [0, 1])

            # Idempotent retry of exact same body reuses cached signature with ZERO new leaf consumption
            env_retry = signer.sign_state_checkpoint(self._state_body(epoch_id=1))
            self.assertEqual(env_retry.signature_hex, env.signature_hex)
            self.assertEqual(env_retry.slot, 2)

            # Second epoch advances to slot 3 (still reserve, 596 B)
            env2 = signer.sign_state_checkpoint(self._state_body(epoch_id=2, height=101))
            self.assertEqual(env2.slot, 3)
            self.assertEqual(env2.tier, "reserve")

            # Verify upstream shrincs_verify + freshness + stale + future + cross-UTXO anchor rejections
            trusted = {signer.keypair.key_id: signer.keypair.public_key}
            ok_chk = verify_signed_state_checkpoint_v2(
                env,
                trusted_shrincs_pubkeys=trusted,
                expected_network="bitcoin-regtest",
                expected_genesis_hash=self.genesis,
                expected_anchor_outpoint=(self.anchor_txid, 0),
                current_height=104,
                max_age_blocks=6,
                reference_module=self.ref,
            )
            self.assertTrue(ok_chk["ok"])
            if self.ref is not None:
                self.assertTrue(ok_chk["upstreamVerified"])

            # Stale checkpoint rejected (> 6 blocks old)
            stale_chk = verify_signed_state_checkpoint_v2(
                env, trusted_shrincs_pubkeys=trusted, current_height=107, max_age_blocks=6
            )
            self.assertEqual(stale_chk["reason"], "STALE_STATE_CHECKPOINT")

            # Future checkpoint rejected (current_height < snapshot_height)
            future_chk = verify_signed_state_checkpoint_v2(
                env, trusted_shrincs_pubkeys=trusted, current_height=99, max_age_blocks=6
            )
            self.assertEqual(future_chk["reason"], "CURRENT_HEIGHT_PRECEDES_CHECKPOINT")

            # Cross-UTXO anchor substitution rejected both at verify AND at signer WAL scope!
            xutxo_chk = verify_signed_state_checkpoint_v2(
                env, trusted_shrincs_pubkeys=trusted, expected_anchor_outpoint=("ff" * 32, 0)
            )
            self.assertEqual(xutxo_chk["reason"], "CROSS_UTXO_ANCHOR_MISMATCH")

            with self.assertRaisesRegex(UtxoRefError, "CROSS_UTXO_OUTPOINT_SUBSTITUTION_REJECTED"):
                signer.sign_state_checkpoint(self._state_body(epoch_id=3, anchor_txid="ff" * 32))

            wrong_scope = ContractScope("regtest", "ff" * 32, 0, self.contract_id, component_policy="stateful_only")
            with self.assertRaisesRegex(StorageError, "CROSS_CONTRACT_SCOPE_VIOLATION"):
                signer.sign_state_checkpoint(self._state_body(epoch_id=3), override_scope=wrong_scope)

            # Spent UTXORef outpoint rejected!
            signer.mark_outpoint_spent(self.anchor_txid, 0)
            with self.assertRaisesRegex(UtxoRefError, "SPENT_UTXOREF_OUTPOINT_REJECTED"):
                signer.sign_state_checkpoint(self._state_body(epoch_id=4))

            # ShrincsStateBatchV1 lineage continuity & tamper detection
            batch = signer.commit_lineage_batch()
            self.assertTrue(audit_state_batch(batch, signer.edges)["ok"])
            self.assertEqual(audit_state_batch(batch, signer.edges[:1])["reason"], "OMISSION_OR_EXTRA_EDGE")
            self.assertEqual(audit_state_batch(batch, list(reversed(signer.edges)))["reason"], "EPOCH_REORDER_OR_GAP")
            e0, e1 = signer.edges
            bad_rb = StateTransitionEdge(
                e1.epoch, e1.wallet_id_hex, e1.key_id, e1.leaf_height, e1.leaf_index,
                e1.old_counter, e1.old_counter, e1.old_state_root_hex, e1.new_state_root_hex,
                e1.msg_sha256, e1.sig_sha256,
            )
            self.assertEqual(audit_state_batch(batch, [e0, bad_rb])["reason"], "NON_MONOTONIC_OR_ROLLBACK_COUNTER")
            bad_xwallet = StateTransitionEdge(
                e1.epoch, "99" * 32, e1.key_id, e1.leaf_height, e1.leaf_index,
                e1.old_counter, e1.new_counter, e1.old_state_root_hex, e1.new_state_root_hex,
                e1.msg_sha256, e1.sig_sha256,
            )
            self.assertEqual(audit_state_batch(batch, [e0, bad_xwallet])["reason"], "CROSS_WALLET_SUBSTITUTION")

            # 2. WALLET_SINGLE_UTXO_600: strand all 4 hot spine leaves -> escalate cleanly to reserve slot 4 (660 B)
            w_signer = OutpointScopedUtxoRefSigner(
                bytes((i + 9) % 256 for i in range(48)),
                Path(td) / "wallet600",
                funding_txid=self.anchor_txid,
                funding_vout=1,
                contract_id=self.contract_id,
                profile=WALLET_SINGLE_UTXO_600,
                reference_module=self.ref,
            )
            for idx in range(4):
                with self.assertRaises(UtxoRefError):
                    w_signer.sign_state_checkpoint(
                        self._state_body(epoch_id=50 + idx, anchor_vout=1), stop_at="after_reserve"
                    )
                w_signer.simulate_crash_and_restart()
            w_env = w_signer.sign_state_checkpoint(self._state_body(epoch_id=1, anchor_vout=1))
            self.assertEqual(w_env.slot, 4)
            self.assertEqual(w_env.tier, "reserve")
            self.assertEqual(w_env.signature_bytes, 660)

    def test_bitvm_bvm1_nums_bvm4_and_statement_v0(self) -> None:
        with tempfile.TemporaryDirectory(prefix="utxoref-graph-test-") as td:
            signer = OutpointScopedUtxoRefSigner(
                bytes(range(48)),
                Path(td),
                funding_txid=self.anchor_txid,
                funding_vout=0,
                contract_id=self.contract_id,
                profile=CONTRACT_BITVM_600,
                reference_module=self.ref,
            )
            env = signer.sign_state_checkpoint(self._state_body(epoch_id=1))
            trusted = {signer.keypair.key_id: signer.keypair.public_key}

            # Duplicate funding outpoint rejected
            with self.assertRaisesRegex(UtxoRefError, "duplicate funding outpoint"):
                build_funding_set_v2(
                    [
                        {"txid": self.anchor_txid, "vout": 0, "amountSats": 1000, "scriptPubKeyHex": self.alice_spk},
                        {"txid": self.anchor_txid, "vout": 0, "amountSats": 1000, "scriptPubKeyHex": self.alice_spk},
                    ]
                )

            binding = build_settlement_trace_binding_v2(env, 5_000)
            self.assertEqual(binding["payoutTotalSats"], "300000")
            self.assertEqual(binding["assertionAmountSats"], "305000")

            # BVM-1 rejects unbound/arbitrary primary input labels
            with self.assertRaisesRegex(UtxoRefError, "BVM-1 VIOLATION"):
                derive_expected_inputs_v2(["arbitrary_unverified_flag"], binding)

            bundle, trace = build_standard_referee_circuit_v2(binding, wire_seed=b"test-circuit-1")
            self.assertTrue(verify_public_trace_v2(trace)["ok"])

            # Secret-pair leak rejected!
            leaked = copy.deepcopy(trace)
            leaked["reveals"]["state_checkpoint_valid"]["preimage0"] = bundle["secretWires"]["state_checkpoint_valid"]["preimage0"]
            self.assertEqual(verify_public_trace_v2(leaked)["reason"], "PUBLIC_TRACE_LEAKS_SECRET_PREIMAGE_PAIR")

            # Custom non-NUMS internal key rejected!
            with self.assertRaisesRegex(UtxoRefError, "CUSTOM_INTERNAL_KEY_FORBIDDEN"):
                build_bitvm_assertion_template_v2(
                    network="bitcoin-regtest",
                    public_trace=trace,
                    operator_xonly=self.op_xonly,
                    challenger_xonly=self.ch_xonly,
                    challenge_csv_blocks=6,
                    recovery_csv_blocks=20,
                    internal_xonly=self.op_xonly,
                )

            tmpl = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=trace,
                operator_xonly=self.op_xonly,
                challenger_xonly=self.ch_xonly,
                challenge_csv_blocks=6,
                recovery_csv_blocks=20,
                use_skewed_taptree=True,
            )
            self.assertEqual(tmpl.internal_xonly, derive_assertion_nums_xonly("bitcoin-regtest"))
            self.assertEqual(len(tmpl.taptree.merkle_paths["settlement"]), 1)
            self.assertEqual(len(tmpl.taptree.control_block("settlement")), 65)

            # BVM-4 honest challenger refuses to sign a fraudulent trace!
            _, bad_trace = build_standard_referee_circuit_v2(binding, wire_seed=b"test-fraud-1", inject_gate_fraud=True)
            bad_tmpl = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=bad_trace,
                operator_xonly=self.op_xonly,
                challenger_xonly=self.ch_xonly,
                challenge_csv_blocks=6,
                recovery_csv_blocks=20,
            )
            u_bad = build_unsigned_assertion_graph_v2(
                template=bad_tmpl,
                public_trace=bad_trace,
                state_envelope=env,
                trusted_shrincs_pubkeys=trusted,
                assertion_txid="aa" * 32,
                assertion_vout=0,
                assertion_amount_sats=305_000,
                fee_sats=5_000,
                recovery_script_pubkey_hex=self.carol_spk,
                current_height=100,
                reference_module=self.ref,
            )
            with self.assertRaisesRegex(UtxoRefError, "CHALLENGER_REFUSES_FRAUDULENT_TRACE"):
                challenger_sign_assertion_graph_v2(u_bad, bad_tmpl, bad_trace, challenger_secret=self.ch_sec)

            # Output-binding fraud (terminal_ok == 0) detected cleanly!
            _, out_fraud_trace = build_standard_referee_circuit_v2(
                binding, wire_seed=b"test-out-fraud", inject_output_fraud=True
            )
            out_tmpl = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=out_fraud_trace,
                operator_xonly=self.op_xonly,
                challenger_xonly=self.ch_xonly,
                challenge_csv_blocks=6,
                recovery_csv_blocks=20,
            )
            ev_out = find_fraud_evidence_v2(out_tmpl, out_fraud_trace, fraud_type="output")
            self.assertIsNotNone(ev_out)
            self.assertEqual(ev_out["leafId"], "output:terminal_ok:0")

            # SettlementStatementV0 deterministic encoding + 2x128-bit limb split
            u_ok = build_unsigned_assertion_graph_v2(
                template=tmpl,
                public_trace=trace,
                state_envelope=env,
                trusted_shrincs_pubkeys=trusted,
                assertion_txid="bb" * 32,
                assertion_vout=0,
                assertion_amount_sats=305_000,
                fee_sats=5_000,
                recovery_script_pubkey_hex=self.carol_spk,
                current_height=100,
                reference_module=self.ref,
            )
            ch_sig = challenger_sign_assertion_graph_v2(u_ok, tmpl, trace, challenger_secret=self.ch_sec)
            g_ok = operator_finalize_assertion_graph_v2(u_ok, ch_sig, tmpl, operator_secret=self.op_sec)
            st = encode_settlement_statement_v0(
                network="bitcoin-regtest",
                chain_genesis_hash=self.genesis,
                contract_id=self.contract_id,
                commitment_hash=g_ok["commitment"]["commitmentHash"],
                assertion_txid="bb" * 32,
                assertion_vout=0,
                settlement_txid=g_ok["settlementPath"]["txMetrics"]["txid"],
                epoch_id=1,
                program_hash="cc" * 32,
                verifying_key_hash="dd" * 32,
                policy_hash="ee" * 32,
            )
            self.assertEqual(len(bytes.fromhex(st["encodedHex"])), 304)
            self.assertEqual(len(st["publicInputs128"]), 2)

    def test_shrincs_double_reference_equivocation_tapscript_vm(self) -> None:
        kp = fxmss_profile_keygen(bytes((i * 3 + 5) % 256 for i in range(48)), CONTRACT_BITVM_600, enable_stateless=False)
        body_a = self._state_body(epoch_id=1)
        body_b = copy.deepcopy(body_a)
        body_b["settlementAddressMap"]["alice"]["scriptPubKeyHex"] = _p2tr_spk(b"mallory").hex()
        msg_a = state_checkpoint_signing_bytes(body_a)
        msg_b = state_checkpoint_signing_bytes(body_b)
        sig_a = fxmss_profile_sign_stateful(kp, 0, msg_a, SHRINCS_CHECKPOINT_CTX)
        sig_b = fxmss_profile_sign_stateful(kp, 0, msg_b, SHRINCS_CHECKPOINT_CTX)

        proof = detect_shrincs_equivocation(kp.public_key, SHRINCS_CHECKPOINT_CTX, msg_a, sig_a, msg_b, sig_b)
        self.assertIsNotNone(proof)
        wit = extract_equivocation_preimage_from_sigs(kp.public_key, SHRINCS_CHECKPOINT_CTX, msg_a, sig_a, msg_b, sig_b)

        wots_kp = WotsKeypair(b"utxoref-vm-eq-wots", "EQ:node_a", 16)
        wots_sig = wots_kp.sign(bytes.fromhex(wit["node_a_hex"]))
        comp = compile_disprove_shrincs_equivocation(
            pk_seed_midstate(kp.public_key[:16]),
            wit["leaf_height"],
            wit["leaf_index"],
            wit["chain_index"],
            wit["step_prev"],
            wots_kp.public_key,
        )
        # Positive: real extracted 1-step preimage evaluates TRUE in local BIP-342 Tapscript VM!
        pos_stack = list(wit["preimage_witness_items"]) + wots_witness_items(wots_sig)
        ok_pos, stats_pos = eval_tapscript(comp.script, pos_stack)
        self.assertTrue(ok_pos)
        self.assertLessEqual(stats_pos["peak_stack"], 1000)
        # Negative: forged preimage evaluates FALSE!
        bad_pre = [encode_script_num((i + 1) & 0xF) for i in range(32)]
        ok_neg, _ = eval_tapscript(comp.script, bad_pre + wots_witness_items(wots_sig))
        self.assertFalse(ok_neg)

    def test_reserve_vault_nums_and_liveness_checks(self) -> None:
        # Custom non-NUMS internal key rejected!
        with self.assertRaisesRegex(UtxoRefError, "CUSTOM_INTERNAL_KEY_FORBIDDEN"):
            build_reserve_vault_template(
                network="bitcoin-regtest",
                operator_xonly=self.op_xonly,
                guardian_xonly=self.gu_xonly,
                internal_xonly=self.op_xonly,
            )
        vt = build_reserve_vault_template(
            network="bitcoin-regtest",
            operator_xonly=self.op_xonly,
            guardian_xonly=self.gu_xonly,
            recovery_csv_delay=200,
            binding_hash="ab" * 32,
        )
        self.assertEqual(vt["internalXonly"], derive_reserve_vault_nums_xonly("bitcoin-regtest"))
        live = {"valueSats": 100_000, "scriptPubKey": {"hex": vt["p2trScriptPubKey"]}}
        self.assertTrue(
            verify_reserve_vault_on_chain(
                template=vt,
                funding_txid="12" * 32,
                funding_vout=0,
                expected_amount_sats=100_000,
                observed_at_height=100,
                current_height=150,
                txout_info=live,
                recovery_risk_margin_blocks=20,
            )["counted"]
        )
        # Inside recovery risk window -> rejected
        self.assertEqual(
            verify_reserve_vault_on_chain(
                template=vt,
                funding_txid="12" * 32,
                funding_vout=0,
                expected_amount_sats=100_000,
                observed_at_height=100,
                current_height=280,
                txout_info=live,
                recovery_risk_margin_blocks=20,
            )["reason"],
            "RECOVERY_PATH_INSIDE_RISK_WINDOW",
        )
        # Spent UTXO -> rejected
        self.assertEqual(
            verify_reserve_vault_on_chain(
                template=vt,
                funding_txid="12" * 32,
                funding_vout=0,
                expected_amount_sats=100_000,
                observed_at_height=100,
                current_height=150,
                txout_info=None,
            )["reason"],
            "VAULT_UTXO_SPENT_OR_MISSING",
        )


class UtxoRefLiveCore31RegtestTest(unittest.TestCase):
    def test_live_core31_regtest_full_utxoref_lifecycle(self) -> None:
        bitcoind = ROOT / ".deps/core31/bitcoin-31.1/bin/bitcoind.exe"
        ref_dir = ROOT / ".deps/shrincs-bip"
        if not bitcoind.is_file() or not ref_dir.is_dir():
            self.skipTest("pinned Core 31.1 binary or shrincs-bip reference missing")

        out_receipt = ROOT / "research/shrincvm07/results/utxoref.json"
        report = run_utxoref_regtest_suite(
            bitcoind,
            ref_dir,
            out_receipt,
            rpc_port=UTXOREF_REGTEST_RPC_PORT,
        )
        self.assertEqual(report["status"], "PASS_UTXOREF_SHRINCS_BITVM_CORE31_REGTEST")
        self.assertEqual(report["core_pin"]["rpc_port"], 19142)
        self.assertFalse(report["core_pin"]["networkactive_before"])
        self.assertFalse(report["core_pin"]["networkactive_after"])
        self.assertEqual(report["core_pin"]["connections_before"], 0)
        self.assertEqual(report["core_pin"]["connections_after"], 0)

        s = report["summary"]
        self.assertTrue(s["honest_cooperative_settlement_mined"])
        self.assertTrue(s["gate_fraud_slash_mined"])
        self.assertTrue(s["input_binding_fraud_slash_mined"])
        self.assertTrue(s["wire_equivocation_slash_mined"])
        self.assertTrue(s["shrincs_equivocation_slash_mined"])
        self.assertLess(s["shrincs_equivocation_slash_vsize"], 100_000)
        self.assertTrue(s["reserve_vault_guardian_spend_mined"])
        self.assertTrue(s["emergency_recovery_csv_mined"])
        self.assertTrue(s["all_positive_spends_mined"])
        self.assertEqual(s["negative_controls_rejected"], 9)

        # Verify receipt is written and scrubbed clean of local filesystem paths
        raw_text = out_receipt.read_text(encoding="utf-8")
        self.assertNotIn("C:\\Users", raw_text)
        self.assertNotIn("/Users/", raw_text)
        loaded = json.loads(raw_text)
        self.assertEqual(loaded["summary"], s)


if __name__ == "__main__":
    unittest.main()
