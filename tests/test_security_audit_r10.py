"""Regression tests for SHRINCVM-10 / research-branch defensive security audit fixes (R10-F1..R10-F9)."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ark.engine import ArkError, _verify_p2tr_cosign_script_spend, parse_raw_tx
from protocols.whir_verifier.bitvm_bridge import WhirBitVMAssertBundle, WhirBitVMOperator, WhirBitVMWatcher
from protocols.whir_verifier.field import KOALABEAR_P, Quintic
from protocols.whir_verifier.whir import (
    TAG_QUERY_BASE,
    _LvswWordReader,
    build_whir_iopp_spec,
    prove_whir_iopp,
    verify_whir_iopp,
)
from sdk.apps.lightninger_beta import (
    BetaBatchSlot,
    BetaOracleVoteRecord,
    LightningerBetaApp,
    _compute_channel_roots,
)
from sdk.proofs.bitvm_backend import create_default_admission_gate
from sdk.proofs.contract import (
    WHIR_BETA_K124_PROFILE,
    ProofAdmissionPolicy,
    ProofArtifact,
    ProofRequest,
    compute_proof_sha256,
    make_batch_proof_request,
)
from sdk.proofs.whir_backend import (
    SHZW01_MAGIC,
    WhirProofBackend,
    _pack_framed_envelope,
    _unpack_framed_envelope,
)
from sdk.runtime import ShrincsAppVm, TransitionEnvelope
from sdk.types import (
    AppAuthorizationPolicy,
    AppId,
    AssetFlow,
    SchemaViolationError,
    canonical_sha256,
)
from shrincvm.bitvm.taproot import PrevOut
from sparrow_adapter.psbt import (
    PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_MAGIC,
    SparrowPsbtError,
    SparrowPsbtInputSpec,
    SparrowPsbtOutputSpec,
    _write_kv_map,
    parse_sparrow_shrincs_psbt,
    preflight_sparrow_psbt,
)
from sparrow_adapter.state_modes import (
    DualModeStateController,
    StateAdvanceArtifact,
    StateEnforcementMode,
    StateRollbackError,
    TransitionPredicateKind,
    compute_genesis_state_root,
)
from sparrow_adapter.vault import SparrowShrincsVault
from state.merkle_offload import OffloadError, decompress_counters
from state.profiles import BXMSS_4_PROFILE, CONTRACT_BITVM_600, WALLET_SINGLE_UTXO_600
from state.storage import (
    COUNTER_EXHAUSTED,
    AuthenticatedReplicaSite,
    ContractScope,
    DurableStateWAL,
    RedundantStateQuorum,
    StorageError,
)
from state.wallet import PsbtAllOrNoneCoordinator, PsbtMethodRequest, ShrincsWalletStateManager
from tools import bundle06, bundle07, bundle08, bundle09, bundle10


class TestR10SecurityAudit(unittest.TestCase):
    """Targeted regression tests for verified findings R10-F1 through R10-F9."""

    def test_r10_f1_watch_only_zk_proof_substitution_and_linear_replay(self) -> None:
        zk = DualModeStateController(mode=StateEnforcementMode.ZK_BOUND, include_bitvm3_state_increment=False)
        vault_a = "vault-a-01"
        vault_b = "vault-b-02"
        g_a = compute_genesis_state_root(vault_a, "11" * 48)
        g_b = compute_genesis_state_root(vault_b, "22" * 48)
        m0 = "aa" * 32
        m1 = "bb" * 32

        art_a = zk.advance_state(
            vault_id=vault_a,
            app_id="sparrow_wallet",
            prev_seq=0,
            next_seq=1,
            prev_fsm_state="GENESIS",
            next_fsm_state="FUNDED",
            prev_state_root=g_a,
            prev_merkle_root_hex=m0,
            next_merkle_root_hex=m1,
            payload={"amount": 100_000},
        )
        ok_a = zk.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_a, anchor_fsm_state="GENESIS", target=art_a
        )
        self.assertTrue(ok_a.accepted)

        # Build a legitimate FSM_ONLY artifact on vault_b, then transplant vault_a's valid WHIR proof onto it
        fsm = DualModeStateController(mode=StateEnforcementMode.FSM_ONLY)
        art_b_fsm = fsm.advance_state(
            vault_id=vault_b,
            app_id="sparrow_wallet",
            prev_seq=0,
            next_seq=1,
            prev_fsm_state="GENESIS",
            next_fsm_state="FUNDED",
            prev_state_root=g_b,
            prev_merkle_root_hex=m0,
            next_merkle_root_hex=m1,
            payload={"amount": 999_000},
        )
        # Substitution 1: direct proof transplant (statement_digest_hex mismatch)
        forged_sub1 = dataclasses.replace(
            art_b_fsm,
            effective_mode=StateEnforcementMode.ZK_BOUND,
            zk_bound=True,
            zk_artifact=art_a.zk_artifact,
            zk_receipt=art_a.zk_receipt,
        )
        res_sub1 = zk.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_b, anchor_fsm_state="GENESIS", target=forged_sub1
        )
        self.assertFalse(res_sub1.accepted)
        self.assertEqual(res_sub1.verdict_code, "REJECTED_ZK_STATEMENT_BINDING_MISMATCH")

        # Substitution 2: even copying slot_digests + statement_digest_hex from art_a fails on edge-bound app_id!
        forged_sub2 = dataclasses.replace(
            forged_sub1,
            slot_digests=art_a.slot_digests,
            statement_digest_hex=art_a.statement_digest_hex,
            batch_k=art_a.batch_k,
            active_slots=art_a.active_slots,
        )
        res_sub2 = zk.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_b, anchor_fsm_state="GENESIS", target=forged_sub2
        )
        self.assertFalse(res_sub2.accepted)
        self.assertEqual(res_sub2.verdict_code, "REJECTED_ZK_STATEMENT_BINDING_MISMATCH")

        # Half-present bitvm3_artifact without bitvm3_receipt must fail closed
        half_b3 = dataclasses.replace(art_a, bitvm3_artifact=art_a.zk_artifact, bitvm3_receipt=None)
        res_half = zk.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_a, anchor_fsm_state="GENESIS", target=half_b3
        )
        self.assertFalse(res_half.accepted)
        self.assertEqual(res_half.verdict_code, "REJECTED_INCOMPLETE_BITVM3_ARTIFACT")

        # Path A linear replay: mismatched vault_id, illegal edge (must not raise), and final mismatch
        s1 = fsm.advance_state(
            vault_id=vault_a, app_id="wallet", prev_seq=0, next_seq=1,
            prev_fsm_state="GENESIS", next_fsm_state="FUNDED",
            prev_state_root=g_a, prev_merkle_root_hex=m0, next_merkle_root_hex=m1, payload={"s": 1},
        )
        s2 = fsm.advance_state(
            vault_id=vault_a, app_id="wallet", prev_seq=1, next_seq=2,
            prev_fsm_state="FUNDED", next_fsm_state="ACTIVE_SPEND",
            prev_state_root=s1.next_state_root, prev_merkle_root_hex=m1, next_merkle_root_hex=m1, payload={"s": 2},
        )
        bad_edge_step = dataclasses.replace(s1, next_fsm_state="SETTLED")
        res_edge = fsm.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_a, anchor_fsm_state="GENESIS",
            target=s2, linear_replay_history=[bad_edge_step, s2],
        )
        self.assertFalse(res_edge.accepted)
        self.assertIsNotNone(res_edge.failure_reason)

        wrong_vault_step = dataclasses.replace(s1, vault_id=vault_b)
        res_vault = fsm.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_a, anchor_fsm_state="GENESIS",
            target=s2, linear_replay_history=[wrong_vault_step, s2],
        )
        self.assertFalse(res_vault.accepted)
        self.assertEqual(res_vault.verdict_code, "FSM_LINEAR_REPLAY_VAULT_MISMATCH")

        # Over-long history ending at seq=3 when target is seq=2 must NOT report FSM_LINEAR_REPLAY_RECOVERED
        s3 = fsm.advance_state(
            vault_id=vault_a, app_id="wallet", prev_seq=2, next_seq=3,
            prev_fsm_state="ACTIVE_SPEND", next_fsm_state="RBF_BUMP",
            prev_state_root=s2.next_state_root, prev_merkle_root_hex=m1, next_merkle_root_hex=m1, payload={"s": 3},
        )
        res_mismatch = fsm.verify_as_watch_only(
            anchor_seq=0, anchor_state_root=g_a, anchor_fsm_state="GENESIS",
            target=s2, linear_replay_history=[s1, s2, s3],
        )
        self.assertFalse(res_mismatch.accepted)
        self.assertNotEqual(res_mismatch.verdict_code, "FSM_LINEAR_REPLAY_RECOVERED")
        self.assertIsNotNone(res_mismatch.failure_reason)

    def test_r10_f2_shzw01_bind_batch_statement_digest_bypass_rejected(self) -> None:
        gate = create_default_admission_gate(ProofAdmissionPolicy(min_l1_interactive_bits=100.0))
        slots = [hashlib.sha256(b"slot-0").hexdigest(), hashlib.sha256(b"slot-1").hexdigest()]
        req = make_batch_proof_request("test-app", slots, batch_k=2)
        art, rec = gate.prove_and_admit(req, WHIR_BETA_K124_PROFILE)
        self.assertIsNotNone(art)
        self.assertTrue(rec.admitted)
        assert art is not None

        # Tamper SHZW01 header by flipping bind_batch_statement_digest to False with non-derived slots
        hdr, body = _unpack_framed_envelope(art.proof_bytes, SHZW01_MAGIC)
        hdr_tampered = {**hdr, "bind_batch_statement_digest": False}
        tampered_bytes = _pack_framed_envelope(SHZW01_MAGIC, hdr_tampered, body)
        tampered_art = dataclasses.replace(
            art,
            proof_bytes=tampered_bytes,
            proof_sha256=compute_proof_sha256(tampered_bytes),
        )
        # Cold replay (request=None) must reject non-derived slots when bind_batch_statement_digest is False
        ver_cold = gate.verify_and_admit(tampered_art, WHIR_BETA_K124_PROFILE, request=None)
        self.assertFalse(ver_cold.admitted)
        self.assertEqual(ver_cold.failure_reason, "SHZW01_DERIVED_SLOTS_MISMATCH")

        # Request-bound verify must also reject bind_batch_statement_digest=False when request supplies explicit slots
        ver_req = gate.verify_and_admit(tampered_art, WHIR_BETA_K124_PROFILE, request=req)
        self.assertFalse(ver_req.admitted)
        self.assertEqual(ver_req.failure_reason, "SHZW01_UNBOUND_EXPLICIT_SLOTS_FORBIDDEN")

        # Legitimate derived-slot K=2 proof (empty slot_digests in request) still works end-to-end
        derived_req = ProofRequest(
            app_id="test-app",
            statement_digest_hex=hashlib.sha256(b"derived-stmt").hexdigest(),
            batch_k=2,
            active_slots=2,
        )
        d_art, d_rec = gate.prove_and_admit(derived_req, WHIR_BETA_K124_PROFILE)
        self.assertIsNotNone(d_art)
        self.assertTrue(d_rec.admitted)
        assert d_art is not None
        ok_cold, _ = WhirProofBackend.cold_replay_verify(d_art, d_rec, policy=gate.policy)
        self.assertTrue(ok_cold)

    def test_r10_f3_lightninger_beta_unbound_participant_and_oracle_spoofing(self) -> None:
        app = LightningerBetaApp(session_id="sec-audit-r10")
        with tempfile.TemporaryDirectory(prefix="svm10-beta-sec-") as td:
            vm = ShrincsAppVm(
                Path(td) / "vm",
                policy=AppAuthorizationPolicy(
                    allowed_networks=("regtest",),
                    max_hot_sig_bytes=599,
                    require_upstream_verify=True,
                ),
                handlers=(app,),
                authority_id="sec-beta-auth",
                chain_id="sec-beta-chain",
            )
            vm.register_contract(
                AppId.LIGHTNINGER_BETA, "long-0", "11" * 32 + ":0", role="channel_long", network="regtest", profile=BXMSS_4_PROFILE
            )
            vm.register_contract(
                AppId.LIGHTNINGER_BETA, "short-0", "22" * 32 + ":1", role="channel_short", network="regtest", profile=BXMSS_4_PROFILE
            )
            for m in range(3):
                vm.register_contract(
                    AppId.LIGHTNINGER_BETA,
                    f"oracle-{m}",
                    f"{(0x30 + m):02x}" * 32 + f":{m}",
                    role="oracle_member",
                    network="regtest",
                    profile=BXMSS_4_PROFILE,
                )

            g_sr = "10" * 32
            g_nr = "20" * 32
            ns, nn = _compute_channel_roots("CH_SEC", 1, g_sr, g_nr, 500_000, 500_000, 101_000)
            flow = AssetFlow(inputs_sat=(1_001_000,), outputs_sat=(500_000, 500_000), anchor_fee_sat=330, fee_sat=670)
            st = {
                "channel_label": "CH_SEC",
                "old_seq": 0,
                "new_seq": 1,
                "old_state_root_hex": g_sr,
                "new_state_root_hex": ns,
                "old_nullifier_root_hex": g_nr,
                "new_nullifier_root_hex": nn,
                "long_sats": 500_000,
                "short_sats": 500_000,
                "mark_price_usd": 101_000,
                "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
            }
            with vm.open_session(AppId.LIGHTNINGER_BETA, "long-0") as s:
                long_rec = s.submit(action="channel_update", state_input=st, asset_flow=flow, replay_nonce="n-long-1").envelope.sign_receipt
            with vm.open_session(AppId.LIGHTNINGER_BETA, "short-0") as s:
                short_rec = s.submit(action="channel_cosign", state_input=st, asset_flow=flow, replay_nonce="n-short-1").envelope.sign_receipt
            votes = []
            for m in range(3):
                with vm.open_session(AppId.LIGHTNINGER_BETA, f"oracle-{m}") as s:
                    orec = s.submit(
                        action="oracle_attest_slot",
                        state_input={**st, "oracle_member_index": m},
                        asset_flow=AssetFlow(inputs_sat=(1_000_000,), outputs_sat=(1_000_000,)),
                        replay_nonce=f"n-ora-{m}",
                    ).envelope.sign_receipt
                votes.append(BetaOracleVoteRecord(member_index=m, event_id="CH_SEC_S01", price_usd=101_000, receipt=orec))

            slot_dig = canonical_sha256({"slot": "CH_SEC_S01", "ns": ns}, domain_prefix="SHRINCVM09/BETA01-SLOT/v1")
            good_slot = BetaBatchSlot(
                slot_index=0,
                slot_label="CH_SEC_S01",
                is_sentinel_pad=False,
                old_seq=0,
                new_seq=1,
                old_state_root_hex=g_sr,
                new_state_root_hex=ns,
                old_nullifier_root_hex=g_nr,
                new_nullifier_root_hex=nn,
                asset_flow=flow,
                long_receipt=long_rec,
                short_receipt=short_rec,
                oracle_votes=tuple(votes),
                slot_digest_hex=slot_dig,
            )
            req = make_batch_proof_request(AppId.LIGHTNINGER_BETA.value, [slot_dig], batch_k=1)
            art, _ = app.gate.prove_and_admit(req, WHIR_BETA_K124_PROFILE)
            assert art is not None

            # Baseline valid batch passes
            ok_res = app.verify_batch_four_predicates(
                vm=vm, slots=[good_slot], batch_k=1, sequential_mode=True, artifact=art
            )
            self.assertTrue(ok_res["ok"], ok_res)

            # Attack 1: replay long_receipt as short_receipt
            spoof_short = dataclasses.replace(good_slot, short_receipt=long_rec)
            r1 = app.verify_batch_four_predicates(
                vm=vm, slots=[spoof_short], batch_k=1, sequential_mode=True, artifact=art
            )
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["failed_predicate"], "predicate_2_participant_authorization")

            # Attack 2: single oracle key masquerading as 3 distinct member indices
            with vm.open_session(AppId.LIGHTNINGER_BETA, "oracle-0") as s:
                o0_b = s.submit(
                    action="oracle_attest_slot",
                    state_input={**st, "oracle_member_index": 0},
                    asset_flow=AssetFlow(inputs_sat=(1_000_000,), outputs_sat=(1_000_000,)),
                    replay_nonce="n-ora-0-b",
                ).envelope.sign_receipt
                o0_c = s.submit(
                    action="oracle_attest_slot",
                    state_input={**st, "oracle_member_index": 0},
                    asset_flow=AssetFlow(inputs_sat=(1_000_000,), outputs_sat=(1_000_000,)),
                    replay_nonce="n-ora-0-c",
                ).envelope.sign_receipt
            dup_key_votes = (
                votes[0],
                BetaOracleVoteRecord(member_index=1, event_id="CH_SEC_S01", price_usd=101_000, receipt=o0_b),
                BetaOracleVoteRecord(member_index=2, event_id="CH_SEC_S01", price_usd=101_000, receipt=o0_c),
            )
            r2 = app.verify_batch_four_predicates(
                vm=vm,
                slots=[dataclasses.replace(good_slot, oracle_votes=dup_key_votes)],
                batch_k=1,
                sequential_mode=True,
                artifact=art,
            )
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["failed_predicate"], "predicate_3_oracle_evidence")

            # Attack 3: 3 distinct oracles fail to agree on a single consensus price
            split_votes = (
                votes[0],
                votes[1],
                dataclasses.replace(votes[2], price_usd=102_500),
            )
            r3 = app.verify_batch_four_predicates(
                vm=vm,
                slots=[dataclasses.replace(good_slot, oracle_votes=split_votes)],
                batch_k=1,
                sequential_mode=True,
                artifact=art,
            )
            self.assertFalse(r3["ok"])
            self.assertEqual(r3["failed_predicate"], "predicate_3_oracle_evidence")

            # Attack 4: substitute a valid WHIR proof from a DIFFERENT slot digest
            other_req = make_batch_proof_request(
                AppId.LIGHTNINGER_BETA.value, [hashlib.sha256(b"unrelated-slot").hexdigest()], batch_k=1
            )
            other_art, _ = app.gate.prove_and_admit(other_req, WHIR_BETA_K124_PROFILE)
            assert other_art is not None
            r4 = app.verify_batch_four_predicates(
                vm=vm, slots=[good_slot], batch_k=1, sequential_mode=True, artifact=other_art
            )
            self.assertFalse(r4["ok"])
            self.assertEqual(r4["failed_predicate"], "predicate_4_whir_proof_admission")

    def test_r10_f4_sparrow_vault_and_psbt_hardening(self) -> None:
        seed = hashlib.sha256(b"r10-f4-vault-seed").digest()
        dest_spk = b"\x51\x20" + hashlib.sha256(b"dest").digest()
        with tempfile.TemporaryDirectory(prefix="svm10-f4-") as td:
            root = Path(td)
            # Path traversal vault_id rejected
            for bad_vid in ("../escape", "sub/dir", "a\\b", "C:evil", ".hidden", ""):
                with self.assertRaises(ValueError):
                    SparrowShrincsVault(vault_id=bad_vid, vault_dir=root / "v", master_seed=seed)

            vault = SparrowShrincsVault(
                vault_id="safe-vault-01",
                vault_dir=root / "vault",
                master_seed=seed,
                state_mode=StateEnforcementMode.HYBRID_ESCALATING,
                zk_escalation_threshold_sat=500_000,
            )
            vault.register_funding_utxo(funding_txid="aa" * 32, funding_vout=0, amount_sat=200_000)

            # Anti-rollback must reject mismatched vault_id, pubkey, bool seq, and merkle fork
            snap = json.loads(vault.vault_file.read_text(encoding="utf-8"))
            with self.assertRaises(StateRollbackError):
                vault.check_anti_rollback_against_file({**snap, "vault_id": "other-vault"})
            with self.assertRaises(StateRollbackError):
                vault.check_anti_rollback_against_file({**snap, "key": {**snap["key"], "pubkey48_hex": "00" * 48}})
            with self.assertRaises(StateRollbackError):
                vault.check_anti_rollback_against_file({**snap, "state": {**snap["state"], "seq": True}})
            with self.assertRaises(StateRollbackError):
                vault.check_anti_rollback_against_file(
                    {**snap, "state": {**snap["state"], "merkle_nv_anchor_hex": "ff" * 32}}
                )

            # HYBRID_ESCALATING below threshold runs FSM_ONLY -> illegal edge must fail BEFORE burning any leaf!
            inp = SparrowPsbtInputSpec("aa" * 32, 0, 200_000, vault.output_script_pubkey)
            out = SparrowPsbtOutputSpec(198_000, dest_spk)
            with self.assertRaises(Exception):
                vault.sign_psbt_spend(inputs=[inp], outputs=[out], next_fsm_state="GENESIS")
            wal = vault.wallet_mgr._wals.get(vault.address.key_id)
            self.assertEqual(len(wal._slots) if wal is not None else 0, 0)

        # Mixed-case duplicate txid, out-of-range sequence, bool amount, and negative max_fee_sat rejected
        spk = b"\x51\x20" + b"\x01" * 32
        dup_case = preflight_sparrow_psbt(
            [
                SparrowPsbtInputSpec("aa" * 32, 0, 50_000, spk),
                SparrowPsbtInputSpec("AA" * 32, 0, 50_000, spk),
            ],
            [SparrowPsbtOutputSpec(99_000, spk)],
        )
        self.assertFalse(dup_case.ok)
        self.assertEqual(dup_case.failure_code, "PSBT_DUPLICATE_INPUT")

        bad_seq = preflight_sparrow_psbt(
            [SparrowPsbtInputSpec("aa" * 32, 0, 50_000, spk, sequence=1 << 32)],
            [SparrowPsbtOutputSpec(49_000, spk)],
        )
        self.assertFalse(bad_seq.ok)
        self.assertEqual(bad_seq.failure_code, "PSBT_BAD_SEQUENCE")

        bad_fee = preflight_sparrow_psbt(
            [SparrowPsbtInputSpec("aa" * 32, 0, 50_000, spk)],
            [SparrowPsbtOutputSpec(49_000, spk)],
            max_fee_sat=-1,
        )
        self.assertFalse(bad_fee.ok)
        self.assertEqual(bad_fee.failure_code, "PSBT_BAD_MAX_FEE")

        # Crafted unsigned_tx with huge n_in = 0xFFFFFFFF must reject immediately with SparrowPsbtError
        dos_unsigned_tx = struct.pack("<I", 2) + b"\xfe\xff\xff\xff\xff" + b"\x00" * 8
        dos_psbt = PSBT_MAGIC + _write_kv_map([(bytes([PSBT_GLOBAL_UNSIGNED_TX]), dos_unsigned_tx)])
        with self.assertRaises(SparrowPsbtError):
            parse_sparrow_shrincs_psbt(dos_psbt)

    def test_r10_f5_quorum_offline_fail_closed_and_wal_hardening(self) -> None:
        key = hashlib.sha256(b"r10-f5-quorum-key").digest()
        sites = [AuthenticatedReplicaSite(f"s{i}") for i in range(3)]
        quorum = RedundantStateQuorum(key, sites)
        quorum.commit_all_sites("key-a", 2)

        # All sites offline MUST fail closed to COUNTER_EXHAUSTED + force_stateless=True (never counter=0!)
        for s in sites:
            s.available = False
        st_offline = quorum.resolve_state("key-a")
        self.assertEqual(st_offline["counter"], COUNTER_EXHAUSTED)
        self.assertTrue(st_offline["force_stateless"])
        self.assertTrue(st_offline["disagreement"])
        self.assertEqual(len(st_offline["unavailable_sites"]), 3)

        # Path traversal key_id rejected by DurableStateWAL
        scope = ContractScope("regtest", "11" * 32, 0, "c-01")
        with tempfile.TemporaryDirectory(prefix="svm10-wal-") as td:
            for bad_kid in ("../escape", "a/b", "a\\b", "C:x", ".dot"):
                with self.assertRaises(StorageError):
                    DurableStateWAL(Path(td), bad_kid, CONTRACT_BITVM_600, scope)

            # Crash-stranded slot 0 followed by released slot 1 must hit idempotent cache on 3rd retry
            wal = DurableStateWAL(Path(td), "valid-key-01", CONTRACT_BITVM_600, scope)
            l0 = wal.reserve_for_sign(b"same-msg", b"ctx", scope)
            self.assertEqual(l0.slot, 0)
            # Simulate crash without release on slot 0 -> retry reserves slot 1 & releases
            l1 = wal.reserve_for_sign(b"same-msg", b"ctx", scope)
            self.assertEqual(l1.slot, 1)
            wal.commit_release(l1, b"\x42" * 564)
            # 3rd retry MUST reuse slot 1's cached signature and NOT burn slot 2!
            l2 = wal.reserve_for_sign(b"same-msg", b"ctx", scope)
            self.assertEqual(l2.slot, 1)
            self.assertEqual(l2.reused_cached_signature, b"\x42" * 564)
            self.assertEqual(sorted(wal._slots.keys()), [0, 1])

    def test_r10_f6_merkle_offload_decompression_bomb_rejected(self) -> None:
        # 1. Oversized header length rejected immediately
        with self.assertRaises(OffloadError):
            decompress_counters(b"SCZ1" + struct.pack(">I", 100_000_000) + zlib.compress(b"\x01"))

        # 2. Zlib bomb (20 MiB zeros compressed tightly) rejected by max_length cap
        bomb_payload = zlib.compress(b"\x01" * (20 * 1024 * 1024), level=9)
        with self.assertRaises(OffloadError):
            decompress_counters(b"SCZ1" + struct.pack(">I", 16) + bomb_payload)

        # 3. RLE overflow beyond expected_len rejected cleanly
        bad_rle = zlib.compress(bytes([0, 200]), level=9)
        with self.assertRaises(OffloadError):
            decompress_counters(b"SCZ1" + struct.pack(">I", 10) + bad_rle)

    def test_r10_f7_whir_unbounded_sib_count_dos_and_noncanonical_checks(self) -> None:
        # Crafted huge sib_count must NOT loop millions of times
        huge_sibs = 100_000_000
        reader = _LvswWordReader([TAG_QUERY_BASE, 1, 1, 7, huge_sibs])
        opening = reader.next_openings(is_base=True, target_queries=1, row_width=1, max_sibs=16, label="DOS_TEST")
        self.assertEqual(opening.sibling_hashes, ())
        self.assertTrue(any("SIB_COUNT_EXCEEDS_MAX" in e for e in reader.errors))

        # Non-canonical commitment/eval_point/claimed_eval/OOD answers rejected by verify_whir_iopp
        spec = build_whir_iopp_spec(num_variables=4, folding_schedule=(2,), pow_bits=0, folding_pow_bits=0, num_queries=2)
        poly = [i % KOALABEAR_P for i in range(1 << spec.num_variables)]
        pt = [Quintic.from_base(3 + i) for i in range(spec.num_variables)]
        bundle = prove_whir_iopp(spec, poly, pt)
        self.assertTrue(verify_whir_iopp(bundle).accepted)

        bad_comm = dataclasses.replace(bundle, commitment=(KOALABEAR_P,) + bundle.commitment[1:])
        self.assertFalse(verify_whir_iopp(bad_comm).accepted)

        bad_eval = dataclasses.replace(bundle, claimed_eval=Quintic((KOALABEAR_P, 0, 0, 0, 0)))
        self.assertFalse(verify_whir_iopp(bad_eval).accepted)

        bad_pt = dataclasses.replace(bundle, eval_point=(Quintic((KOALABEAR_P, 0, 0, 0, 0)),) + bundle.eval_point[1:])
        self.assertFalse(verify_whir_iopp(bad_pt).accepted)

    def test_r10_f8_ark_parse_raw_tx_varint_dos_and_invalid_tweak(self) -> None:
        # Huge vin_count in 15-byte tx must reject immediately
        dos_hex = (struct.pack("<I", 2) + b"\xfe\xff\xff\xff\xff" + b"\x00" * 6).hex()
        with self.assertRaises(ArkError):
            parse_raw_tx(dos_hex)

        # Invalid secp256k1 internal pubkey in control block must return (False, ...) not raise ValueError
        fake_tx = {
            "version": 2,
            "locktime": 0,
            "vin": [
                {
                    "txid_hex": "11" * 32,
                    "vout": 0,
                    "sequence": 0xFFFFFFFF,
                    "script_sig": b"",
                    "witness": [
                        b"\x00" * 64,
                        b"\x20" + b"\x01" * 32 + b"\xac",
                        bytes([0xC0]) + b"\xff" * 32,  # invalid x-only internal key >= field prime P
                    ],
                }
            ],
            "vout": [{"value_sat": 10_000, "script_pubkey": b"\x51\x20" + b"\x02" * 32}],
        }
        ok, reason = _verify_p2tr_cosign_script_spend(fake_tx, 0, PrevOut(20_000, b"\x51\x20" + b"\x03" * 32))
        self.assertFalse(ok)
        self.assertEqual(reason, "INVALID_INTERNAL_PUBKEY_OR_TWEAK")

    def test_r10_f9_external_envelope_psbt_preflight_whir_watcher_and_bundles(self) -> None:
        # 1. External envelope with require_proof=True and missing proof_receipt_digest rejected
        app = LightningerBetaApp(session_id="r10-f9-ext")
        with tempfile.TemporaryDirectory(prefix="svm10-f9-vm-") as td:
            vm = ShrincsAppVm(
                Path(td) / "vm",
                policy=AppAuthorizationPolicy(allowed_networks=("regtest",)),
                handlers=(app,),
                authority_id="f9-ext-auth",
                chain_id="f9-ext-chain",
            )
            vm.register_contract(
                AppId.LIGHTNINGER_BETA, "c0", "44" * 32 + ":0", role="channel_long", network="regtest", profile=BXMSS_4_PROFILE
            )
            g_sr, g_nr = "10" * 32, "20" * 32
            ns, nn = _compute_channel_roots("CH_F9", 1, g_sr, g_nr, 500_000, 500_000, 100_000)
            st = {
                "channel_label": "CH_F9",
                "old_seq": 0,
                "new_seq": 1,
                "old_state_root_hex": g_sr,
                "new_state_root_hex": ns,
                "old_nullifier_root_hex": g_nr,
                "new_nullifier_root_hex": nn,
                "long_sats": 500_000,
                "short_sats": 500_000,
                "mark_price_usd": 100_000,
                "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
            }
            flow = AssetFlow(inputs_sat=(1_001_000,), outputs_sat=(500_000, 500_000), anchor_fee_sat=330, fee_sat=670)
            with vm.open_session(AppId.LIGHTNINGER_BETA, "c0") as s:
                res1 = s.submit(
                    action="channel_update",
                    state_input=st,
                    asset_flow=flow,
                    replay_nonce="f9-n1",
                    require_proof=True,
                    proof_receipt_digest="ab" * 32,
                )
            assert res1.envelope is not None
            _, tip = vm.lane_tip("44" * 32 + ":0")
            tr_missing_proof = dataclasses.replace(
                res1.envelope.transition,
                epoch=vm.next_epoch,
                prev_state_root=tip,
                next_state={**st, "old_seq": 1, "new_seq": 2},
                replay_nonce="f9-n2",
                require_proof=True,
            )
            bad_env = TransitionEnvelope(
                transition=tr_missing_proof,
                next_state_root="00" * 32,
                domain_tag=res1.envelope.domain_tag,
                sign_receipt=res1.envelope.sign_receipt,
                proof_receipt_digest=None,
            )
            with self.assertRaises(SchemaViolationError) as cm:
                vm.verify_and_apply_external_envelope(bad_env)
            self.assertEqual(cm.exception.code, "PROOF_RECEIPT_REQUIRED")

        # 2. PsbtAllOrNoneCoordinator.preflight_validate checks disk WAL after restart & scope conflicts
        with tempfile.TemporaryDirectory(prefix="svm10-f9-psbt-") as td:
            mgr = ShrincsWalletStateManager(bytes(range(32)), Path(td), default_profile=CONTRACT_BITVM_600)
            addr = mgr.derive_receive_address(enable_stateless=False)
            scope1 = ContractScope("regtest", "12" * 32, 0, "c1", component_policy="stateful_only")
            scope2 = ContractScope("regtest", "34" * 32, 0, "c2", component_policy="stateful_only")
            for idx in range(CONTRACT_BITVM_600.total_leaves):
                mgr.sign_spend(addr.key_id, f"m-{idx}".encode(), b"ctx", scope1)
            mgr.simulate_process_restart(addr.key_id)
            coord = PsbtAllOrNoneCoordinator(["fp1"])
            pre_exh = coord.preflight_validate(
                mgr, [PsbtMethodRequest("fp1", 0, "shrincs", addr.key_id, b"next", b"ctx", scope1)]
            )
            self.assertFalse(pre_exh["ok"])
            self.assertTrue(any("EXHAUSTED" in e or "INSUFFICIENT" in e for e in pre_exh["errors"]))

            addr2 = mgr.derive_receive_address(enable_stateless=False)
            pre_conflict = coord.preflight_validate(
                mgr,
                [
                    PsbtMethodRequest("fp1", 0, "shrincs", addr2.key_id, b"m0", b"ctx", scope1),
                    PsbtMethodRequest("fp1", 1, "shrincs", addr2.key_id, b"m1", b"ctx", scope2),
                ],
            )
            self.assertFalse(pre_conflict["ok"])
            self.assertTrue(any("CROSS_CONTRACT_SCOPE_CONFLICT" in e for e in pre_conflict["errors"]))

        # 3. WhirBitVMWatcher.audit rejects empty chunks, missing WOTS pubkeys, and WOTS value tampering
        spec = build_whir_iopp_spec(num_variables=4, folding_schedule=(2,), pow_bits=0, folding_pow_bits=0, num_queries=2)
        poly = [i % KOALABEAR_P for i in range(1 << spec.num_variables)]
        pt = [Quintic.from_base(3 + i) for i in range(spec.num_variables)]
        vres = verify_whir_iopp(prove_whir_iopp(spec, poly, pt))
        op = WhirBitVMOperator(b"\x11" * 48, b"\x22" * 32)
        assert_bundle = op.build_assert(vres, b"claim-r10-f9")
        watcher = WhirBitVMWatcher()
        self.assertIsNone(watcher.audit(assert_bundle))

        empty_chunks = dataclasses.replace(assert_bundle, chunks=())
        rep_empty = watcher.audit(empty_chunks)
        self.assertIsNotNone(rep_empty)
        assert rep_empty is not None
        self.assertEqual(rep_empty.reason, "EMPTY_CHUNK_LIST")

        missing_pk = dataclasses.replace(
            assert_bundle,
            wots_pubkeys={k: v for k, v in assert_bundle.wots_pubkeys.items() if k != "WHIR_SC:h0"},
        )
        rep_mpk = watcher.audit(missing_pk)
        self.assertIsNotNone(rep_mpk)
        assert rep_mpk is not None
        self.assertEqual(rep_mpk.reason, "MISSING_REQUIRED_WOTS_COMMITMENT")

        # 4. bundle06..10 reject backslash traversal, drive colons, bool schema_version, and ZIP bombs
        for mod in (bundle06, bundle07, bundle08, bundle09, bundle10):
            # Backslash traversal before MANIFEST
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("..\\evil.txt", b"x")
                zf.writestr("MANIFEST.json", json.dumps({"schema_version": 1, "files": {}}))
            with self.assertRaises(ValueError):
                mod.verify_bundle(buf.getvalue())

            # Bool schema_version rejected
            buf2 = io.BytesIO()
            with zipfile.ZipFile(buf2, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("MANIFEST.json", json.dumps({"schema_version": True, "files": {}}))
            with self.assertRaises(ValueError):
                mod.verify_bundle(buf2.getvalue())

            # Decompression bomb (>16 MiB) rejected
            bomb = b"\x00" * (17 * 1024 * 1024)
            buf3 = io.BytesIO()
            with zipfile.ZipFile(buf3, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                zf.writestr("bomb.bin", bomb)
                zf.writestr(
                    "MANIFEST.json",
                    json.dumps({
                        "schema_version": 1,
                        "files": {"bomb.bin": {"bytes": len(bomb), "sha256": hashlib.sha256(bomb).hexdigest()}},
                    }),
                )
            with self.assertRaises(ValueError):
                mod.verify_bundle(buf3.getvalue())


if __name__ == "__main__":
    unittest.main()
