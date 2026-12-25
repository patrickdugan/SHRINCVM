"""Unit tests for the `/state` SHRINCS ~600-byte wallet state management toolkit."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.reference import load_reference
from state import (
    AuthenticatedReplicaSite,
    BXMSS_4_PROFILE,
    BdsTraversalState,
    CONTRACT_BITVM_600,
    COUNTER_EXHAUSTED,
    ContractScope,
    DerivationError,
    DeterministicKeyDeriver,
    DurableStateWAL,
    ExclusiveFileLock,
    FxmsTreeCache,
    GENESIS_SUBACCOUNT_ID,
    KeyOrigin,
    LeafSpec,
    OffloadError,
    PackedSparseMerkleState,
    ProfileError,
    PsbtAllOrNoneCoordinator,
    PsbtMethodRequest,
    RedundantStateQuorum,
    ShrincsWalletStateManager,
    StorageError,
    StreamingHardwareStateAnchor,
    WALLET_ACTIVE_600,
    WALLET_BIPOLAR_DEEP,
    WALLET_SINGLE_UTXO_600,
    WalletStateError,
    audit_configuration_safety,
    build_bxmss_profile,
    compress_counters,
    decompress_counters,
    detect_shrincs_equivocation,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
    resolve_profile_from_structure,
    shrimps_tier_advisor,
    validate_fxmss_tree,
)
from state.profiles import build_fxmss_node_map


class StateProfilesTests(unittest.TestCase):
    def test_curated_asymmetric_profiles_verify_with_upstream_shrincs(self) -> None:
        ref_dir = ROOT / ".deps/shrincs-bip"
        ref = load_reference(ref_dir)[0] if ref_dir.is_dir() else None
        seed48 = bytes(range(48))
        ctx = b"SHRINCS:test:v1"
        for prof in (WALLET_SINGLE_UTXO_600, CONTRACT_BITVM_600, WALLET_ACTIVE_600):
            kp = fxmss_profile_keygen(seed48, prof, enable_stateless=False)
            cache = FxmsTreeCache(prof, kp.pk_seed, kp.node_cache)
            self.assertTrue(cache.verify_cache_integrity())
            for slot in (0, 1, len(prof.primary_leaves), prof.total_leaves - 1):
                msg = f"msg-{prof.name}-{slot}".encode("ascii")
                sig = fxmss_profile_sign_stateful(kp, slot, msg, ctx)
                self.assertEqual(len(sig), prof.leaves[slot].signature_bytes)
                self.assertTrue(fxmss_profile_verify_stateful(msg, sig, ctx, kp.public_key))
                if ref is not None:
                    self.assertTrue(ref.shrincs_verify(msg, sig, ctx, kp.public_key))
                    bad = sig[:-1] + bytes([sig[-1] ^ 0x01])
                    self.assertFalse(ref.shrincs_verify(msg, bad, ctx, kp.public_key))

    def test_contract_bitvm_600_all_leaves_under_600_bytes(self) -> None:
        self.assertEqual(CONTRACT_BITVM_600.total_leaves, 10)
        self.assertEqual(CONTRACT_BITVM_600.min_signature_bytes, 564)
        self.assertEqual(CONTRACT_BITVM_600.max_signature_bytes, 596)
        self.assertLess(CONTRACT_BITVM_600.max_signature_bytes, 600)

    def test_kraft_and_prefix_tree_validation_rejects_malformed_trees(self) -> None:
        # Incomplete Kraft sum (only 1/2)
        with self.assertRaises(ProfileError):
            validate_fxmss_tree([LeafSpec(0, 254, 0, "primary")])
        # Duplicate leaf position
        with self.assertRaises(ProfileError):
            validate_fxmss_tree([LeafSpec(0, 254, 0, "primary"), LeafSpec(1, 254, 0, "primary")])
        # Prefix collision: leaf at (254, 0) AND child at (253, 0)
        with self.assertRaises(ProfileError):
            validate_fxmss_tree([LeafSpec(0, 254, 0, "primary"), LeafSpec(1, 253, 0, "primary"), LeafSpec(2, 253, 1, "primary")])
        # DoS BXMSS depth rejected
        with self.assertRaises(ProfileError):
            build_bxmss_profile(20, max_allowed_depth=12)

    def test_yukon_closed_traps_and_wots_truncation_audit(self) -> None:
        self.assertTrue(audit_configuration_safety(wots_chain_bytes=32, wots_is_tweaked=False)["safe"])
        r16 = audit_configuration_safety(wots_chain_bytes=16, wots_is_tweaked=False)
        self.assertFalse(r16["safe"])
        self.assertLess(r16["wots_security_model"]["effective_classical_bits"], 128.0)
        self.assertFalse(audit_configuration_safety(fts_ring_size_M=640)["safe"])
        self.assertFalse(audit_configuration_safety(fts_middle_rounds_L=2)["safe"])
        self.assertFalse(audit_configuration_safety(fts_middle_rounds_L=4)["safe"])
        self.assertFalse(audit_configuration_safety(fts_u_param=8)["safe"])
        self.assertFalse(audit_configuration_safety(use_smgrid_in_wots=True)["safe"])


class DerivationAndSubaccountsTests(unittest.TestCase):
    def test_pk_seed_reverse_lookup_and_dos_policy(self) -> None:
        deriver = DeterministicKeyDeriver(bytes(range(32)), network="regtest", max_bxmss_depth=12)
        origin = KeyOrigin("regtest", GENESIS_SUBACCOUNT_ID, 7, 1, 42, WALLET_SINGLE_UTXO_600.shape_byte, WALLET_SINGLE_UTXO_600.param_byte)
        seed48 = deriver.derive_seed48(origin)
        pk_seed = seed48[32:48]

        found = deriver.reverse_lookup_pk_seed(pk_seed, [GENESIS_SUBACCOUNT_ID])
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found[0], origin)
        self.assertEqual(found[1].name, WALLET_SINGLE_UTXO_600.name)

        # Changing tree structure must produce completely distinct sk_seed & pk_seed
        origin2 = KeyOrigin("regtest", GENESIS_SUBACCOUNT_ID, 7, 1, 42, CONTRACT_BITVM_600.shape_byte, CONTRACT_BITVM_600.param_byte)
        seed48_2 = deriver.derive_seed48(origin2)
        self.assertNotEqual(seed48[:32], seed48_2[:32])
        self.assertNotEqual(seed48[32:48], seed48_2[32:48])

        # Unrelated random pk_seed returns None
        self.assertIsNone(deriver.reverse_lookup_pk_seed(bytes([0xEE] * 16), [GENESIS_SUBACCOUNT_ID]))

        # Adversarial deep BXMSS depth rejected by policy
        with self.assertRaises(DerivationError):
            resolve_profile_from_structure(1, 20, max_bxmss_depth=12)

    def test_masked_authenticated_op_return_announcement(self) -> None:
        deriver = DeterministicKeyDeriver(bytes(range(32)), network="regtest")
        sub_id = bytes([0x99] * 32)
        outpoint1 = ("11" * 32, 0)
        outpoint2 = ("22" * 32, 1)

        ann1 = deriver.encode_subaccount_announcement(sub_id, outpoint1)
        ann2 = deriver.encode_subaccount_announcement(sub_id, outpoint2)
        self.assertEqual(len(ann1), 44)
        self.assertNotEqual(ann1, ann2)  # Unlinkable across outpoints!

        dec = deriver.decode_subaccount_announcement(ann1, outpoint1)
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual(dec["subaccount_id"], sub_id)
        # Wrong outpoint or tampered byte rejected
        self.assertIsNone(deriver.decode_subaccount_announcement(ann1, outpoint2))
        self.assertIsNone(deriver.decode_subaccount_announcement(bytes([ann1[0] ^ 1]) + ann1[1:], outpoint1))

        # Compact 12-byte Delving #3666 mode
        ann12 = deriver.encode_subaccount_announcement(sub_id, outpoint1, compact_12b=True)
        self.assertEqual(len(ann12), 12)
        dec12 = deriver.decode_subaccount_announcement(ann12, outpoint1)
        self.assertIsNotNone(dec12)
        assert dec12 is not None
        self.assertEqual(dec12["mode"], "compact_62bit")


class MerkleOffloadAndCachingTests(unittest.TestCase):
    def test_packed_sparse_merkle_and_streaming_anchor(self) -> None:
        host = PackedSparseMerkleState(height=27, pack_size=32)
        anchor = StreamingHardwareStateAnchor(height=27, pack_size=32)
        self.assertEqual(host.root, anchor.root)

        for key_idx in (0, 31, 32, 1_000_000):
            proof = host.open_key(key_idx)
            receipt = anchor.verify_and_advance_stream(
                key_idx, proof.packet_before, proof.steps, max_stateful_leaves=4
            )
            self.assertFalse(receipt.used_stateless_fallback)
            self.assertEqual(receipt.old_counter, 0)
            self.assertEqual(receipt.new_counter, 1)
            host.set_counter(key_idx, receipt.new_counter)
            self.assertEqual(host.root, anchor.root)

        # Exhaust key 0 through remaining leaves -> transitions to COUNTER_EXHAUSTED (255)
        for expected_old in (1, 2, 3):
            p = host.open_key(0)
            r = anchor.verify_and_advance_stream(0, p.packet_before, p.steps, max_stateful_leaves=4)
            self.assertEqual(r.old_counter, expected_old)
            host.set_counter(0, r.new_counter)
        self.assertEqual(host.get_counter(0), COUNTER_EXHAUSTED)

        # Subsequent spend on exhausted key authorizes stateless fallback only
        p_ex = host.open_key(0)
        r_ex = anchor.verify_and_advance_stream(0, p_ex.packet_before, p_ex.steps, max_stateful_leaves=4)
        self.assertTrue(r_ex.used_stateless_fallback)

        # Replay of stale packet rejected
        stale = host.open_key(31)
        bad_pkt = bytes(32)  # wrong counter=0 instead of 1
        with self.assertRaises(OffloadError):
            anchor.verify_and_advance_stream(31, bad_pkt, stale.steps, max_stateful_leaves=4)

    def test_counter_compression_roundtrip(self) -> None:
        counters = bytes((0 if i % 5 < 3 else (1 if i % 5 == 3 else 2)) for i in range(4096))
        blob = compress_counters(counters)
        self.assertLess(len(blob), len(counters) // 3)
        self.assertEqual(decompress_counters(blob), counters)
        with self.assertRaises(OffloadError):
            decompress_counters(b"BAD!" + blob[4:])

    def test_bds_traversal_matches_full_tree_bxmss4(self) -> None:
        sk_s, pk_s = bytes(range(16)), bytes(range(32, 48))
        full = build_fxmss_node_map(sk_s, pk_s, BXMSS_4_PROFILE)
        bds = BdsTraversalState(sk_s, pk_s, 4)
        self.assertEqual(bds.sf_root, full[(255, 0)])
        for idx in range(16):
            expected = [full[(251 + lvl, (idx >> lvl) ^ 1)] for lvl in range(4)]
            self.assertEqual(bds.current_auth_path(), expected)
            if idx < 15:
                bds.advance()


class WalletStorageQuorumAndEquivocationTests(unittest.TestCase):
    def test_wal_crash_reserve_escalation_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-state-wal-") as td:
            mgr = ShrincsWalletStateManager(bytes(range(32)), Path(td), default_profile=CONTRACT_BITVM_600)
            addr = mgr.derive_receive_address(enable_stateless=False)
            scope = ContractScope("regtest", "aa" * 32, 0, "c-01", component_policy="stateful_only")
            other_scope = ContractScope("regtest", "bb" * 32, 0, "c-02", component_policy="stateful_only")
            ctx = b"SHRINCS:ut:v1"

            o0 = mgr.sign_spend(addr.key_id, b"m0", ctx, scope)
            self.assertEqual((o0.slot, o0.tier, o0.signature_bytes), (0, "primary", 564))
            # Idempotent retry reuses cached signature without burning slot 1
            o0_rep = mgr.sign_spend(addr.key_id, b"m0", ctx, scope)
            self.assertTrue(o0_rep.reused_cache)
            self.assertEqual(o0_rep.slot, 0)

            # Inject crash after durable reserve on slot 1 -> escalates to reserve slot 2 (596 B < 600 B!)
            with self.assertRaises(WalletStateError):
                mgr.sign_spend(addr.key_id, b"m1", ctx, scope, stop_at="after_reserve")
            mgr.simulate_process_restart(addr.key_id)
            o2 = mgr.sign_spend(addr.key_id, b"m1", ctx, scope)
            self.assertEqual((o2.slot, o2.tier, o2.signature_bytes), (2, "reserve", 596))

            # Cross-contract scope blocked
            with self.assertRaises((WalletStateError, StorageError)):
                mgr.sign_spend(addr.key_id, b"m2", ctx, other_scope)

            # Concurrent lock blocked
            lock_p = Path(td) / "lock_test.lock"
            with ExclusiveFileLock(lock_p):
                with self.assertRaises(StorageError):
                    with ExclusiveFileLock(lock_p):
                        pass

    def test_authenticated_n_site_quorum_survives_rollback_and_dos(self) -> None:
        key = hashlib.sha256(b"quorum-key").digest()
        s1, s2, s3 = AuthenticatedReplicaSite("hw", durable_hardware=True), AuthenticatedReplicaSite("ssd"), AuthenticatedReplicaSite("cloud")
        q = RedundantStateQuorum(key, [s1, s2, s3])
        e1 = q.commit_all_sites("k1", 1)
        q.commit_all_sites("k1", 2)
        s2.inject_rollback("k1", e1)
        s3.inject_tampered_counter("k1", 250)  # Forged inflation DoS
        res = q.resolve_state("k1")
        self.assertEqual(res["counter"], 2)
        self.assertFalse(res["force_stateless"])
        self.assertEqual(res["tampered_sites"], ["cloud"])

        # Exhaustion always takes precedence
        q.commit_all_sites("k1", COUNTER_EXHAUSTED)
        s2.inject_rollback("k1", e1)
        res_ex = q.resolve_state("k1")
        self.assertEqual(res_ex["counter"], COUNTER_EXHAUSTED)
        self.assertTrue(res_ex["force_stateless"])

    def test_psbt_all_or_none_shrimps_and_equivocation_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-psbt-") as td:
            mgr = ShrincsWalletStateManager(bytes(range(32)), Path(td), default_profile=WALLET_SINGLE_UTXO_600)
            addr = mgr.derive_receive_address(enable_stateless=False)
            scope = ContractScope("regtest", "12" * 32, 0, "psbt-01", component_policy="stateful_only")
            coord = PsbtAllOrNoneCoordinator(["fp-1"])
            reqs = [
                PsbtMethodRequest("fp-1", 0, "shrincs", addr.key_id, b"m", b"ctx", scope),
                PsbtMethodRequest("fp-1", 0, "p521_schnorr", "p521", b"m", b"ctx", None),
            ]
            pre = coord.preflight_validate(mgr, reqs, supported_methods=frozenset({"shrincs", "bip340_schnorr"}))
            self.assertFalse(pre["ok"])

        adv = shrimps_tier_advisor(1024, 1)
        self.assertEqual(adv["tier2_backup_devices"]["q_s_budget"], 1024)
        self.assertLess(adv["tier2_backup_devices"]["sig_bytes"], 3000)

        # Equivocation detection on intentionally reused leaf 0
        kp = fxmss_profile_keygen(bytes(range(48)), CONTRACT_BITVM_600, enable_stateless=False)
        sig_a = fxmss_profile_sign_stateful(kp, 0, b"msg-A", b"ctx")
        sig_b = fxmss_profile_sign_stateful(kp, 0, b"msg-B", b"ctx")
        proof = detect_shrincs_equivocation(kp.public_key, b"ctx", b"msg-A", sig_a, b"msg-B", sig_b)
        self.assertIsNotNone(proof)
        # Same message replay is NOT equivocation
        self.assertIsNone(detect_shrincs_equivocation(kp.public_key, b"ctx", b"msg-A", sig_a, b"msg-A", sig_a))
        # Distinct leaves are NOT equivocation
        sig_c = fxmss_profile_sign_stateful(kp, 1, b"msg-B", b"ctx")
        self.assertIsNone(detect_shrincs_equivocation(kp.public_key, b"ctx", b"msg-A", sig_a, b"msg-B", sig_c))


if __name__ == "__main__":
    unittest.main()
