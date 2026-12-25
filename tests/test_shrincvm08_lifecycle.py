"""Comprehensive test suite and deterministic receipt generator for SHRINCVM-08 unified lifecycle.

Covers:
1. Canonical `DomainTag` validation, separator-injection rejection, legacy SHRINCVM-01..07
   disjointness, collision-free `scoped_digest`, and cross-domain/cross-contract replay rejection
   across all 5 protocol domains (`RUBIN_STATE`, `ARK`, `LN_DLC`, `UTXOREF`, `WHIR`) verified
   with pinned upstream `shrincs_verify` (`< 600 B`).
2. Multi-threaded concurrent signing contention (zero duplicate leaf allocations across threads),
   monotonic stale `fencing_epoch` rejection, and `ExclusiveFileLock` contention rejection.
3. Crash-after-reserve recovery stranding primary slots `[0, 1]` and escalating cleanly to
   reserve slot `2` (`596 B`, avoiding `5,777 B` stateless fallback) + leaf exhaustion guard.
4. Idempotent exact-message retry returning cached receipt with zero extra leaf burned.
5. Stale-checkpoint rollback attack rejection (both `checkpoint_seq` and on-disk WAL truncation)
   plus tamper-evident `PersistentKeyStateLedger` audit.
6. 3-site authenticated `RedundantStateQuorum` surviving 1 rollback + 1 forged DoS site
   simultaneously, plus negative controls for total-quorum compromise and local WAL rollback.
7. Forced leaf-reuse equivocation caught (`EquivocationDetectedError`) with real 1-step WOTS+C
   preimage extracted and executed in pure BIP-342 `eval_tapscript` (positive slash + forged
   preimage negative control).
8. Protocol-independent state-transition invariants (`INV-1` through `INV-7`): positive
   5-protocol transition chain anchored under one `ShrincsStateBatchV1` root + 7 isolated
   adversarial negative controls breaking INV-1..INV-7 one by one.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.chunked_protocol import WotsKeypair, bytes_to_nibbles  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import encode_script_num, eval_tapscript, wots_witness_items  # noqa: E402
from state.profiles import (  # noqa: E402
    BXMSS_2_PROFILE,
    CONTRACT_BITVM_600,
    SHRINCS_SL_SIG_SIZE,
    WALLET_ACTIVE_600,
)
from state.storage import ExclusiveFileLock  # noqa: E402
from unified.domain import (  # noqa: E402
    LEGACY_SHRINCVM_CONTEXTS,
    MAX_WIRE_CONTEXT_BYTES,
    DomainTag,
    ProtocolId,
    is_legacy_context,
)
from unified.errors import (  # noqa: E402
    ConcurrencyFenceError,
    DomainSeparationError,
    EquivocationDetectedError,
    InvariantViolationError,
    LeafExhaustionError,
    PolicyViolationError,
    QuorumFailureError,
    RollbackDetectedError,
    UnifiedStateError,
)
from unified.lifecycle import (  # noqa: E402
    INVARIANT_IDS,
    INV_1_MONOTONIC_EPOCH,
    INV_2_CONSERVATION_OF_VALUE,
    INV_3_UNIQUE_STATEFUL_LEAF,
    INV_4_CANONICAL_DOMAIN_SEPARATION,
    INV_5_PARENT_STATE_CONTINUITY,
    INV_6_NO_SILENT_STATELESS_CLIFF,
    INV_7_CRYPTOGRAPHIC_AUTHORIZATION,
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedSignReceipt,
    UnifiedSignRequest,
    UnifiedStateTransition,
    compute_next_state_root,
)

RECEIPT_PATH = ROOT / "research" / "shrincvm08" / "results" / "unified_lifecycle.json"

FIVE_PROTOCOLS: tuple[tuple[ProtocolId, str, str, str], ...] = (
    (ProtocolId.RUBIN_STATE, "state_operator", "rubin-vault-01", "11" * 32),
    (ProtocolId.ARK, "asp", "ark-round-01", "22" * 32),
    (ProtocolId.LN_DLC, "channel_long", "lndlc-hedge-01", "33" * 32),
    (ProtocolId.UTXOREF, "checkpoint_signer", "utxoref-epoch-01", "44" * 32),
    (ProtocolId.WHIR, "prover_operator", "whir-iopp-01", "55" * 32),
)


def _run_unified_lifecycle_suite() -> dict[str, Any]:
    """Execute the full deterministic SHRINCVM-08 unified lifecycle verification suite."""
    with tempfile.TemporaryDirectory(prefix="shrincvm08-lifecycle-") as tmp:
        base = Path(tmp)

        # ------------------------------------------------------------------
        # 1. Five-protocol domain-separated signing & cross-domain replay rejection
        # ------------------------------------------------------------------
        auth_proto = UnifiedAuthority(base / "protocols", authority_id="shrincvm08-proto-suite")
        assert auth_proto.upstream_available, "pinned upstream .deps/shrincs-bip required"

        protocol_results: dict[str, Any] = {}
        proto_handles = {}
        proto_receipts = {}
        wire_contexts: list[bytes] = []
        scoped_digests: list[bytes] = []
        shared_payload = b"SHRINCVM-08-SHARED-CANONICAL-PAYLOAD-V8"

        for idx, (proto, role, contract_id, txid) in enumerate(FIVE_PROTOCOLS):
            dom = DomainTag(protocol=proto, role=role, network="regtest", contract_id=contract_id)
            wire = dom.to_bytes()
            assert len(wire) <= MAX_WIRE_CONTEXT_BYTES
            assert DomainTag.parse(wire) == dom
            assert not is_legacy_context(wire)
            wire_contexts.append(wire)
            scoped_digests.append(dom.scoped_digest(shared_payload))

            handle = auth_proto.register_contract(
                domain=dom,
                funding_txid=txid,
                funding_vout=idx,
                profile=CONTRACT_BITVM_600,
                component_policy="stateful_only",
                quorum_sites=3,
            )
            receipt = auth_proto.sign(
                UnifiedSignRequest(
                    contract_key=handle.contract_key,
                    domain=dom,
                    payload=shared_payload,
                    fencing_epoch=handle.fencing_epoch,
                )
            )
            assert receipt.component == "stateful"
            assert receipt.signature_bytes < 600
            assert receipt.upstream_verified is True
            assert auth_proto.verify(receipt, require_upstream=True, expected_domain=dom, expected_payload=shared_payload)

            proto_handles[proto] = (handle, dom)
            proto_receipts[proto] = receipt
            protocol_results[proto.value] = {
                "domain_wire": dom.to_str(),
                "domain_wire_bytes": len(wire),
                "profile_name": receipt.profile_name,
                "key_id": receipt.key_id,
                "sf_root_hex": receipt.sf_root_hex,
                "slot": receipt.slot,
                "tier": receipt.tier,
                "signature_bytes": receipt.signature_bytes,
                "under_600_bytes": receipt.signature_bytes < 600,
                "upstream_verified": receipt.upstream_verified,
                "signature_sha256": receipt.signature_sha256,
            }

        assert len(set(wire_contexts)) == 5
        assert len(set(scoped_digests)) == 5

        # Cross-domain & cross-contract replay rejection matrix (all 5x4 = 20 pairs)
        cross_domain_rejections = 0
        for p_src, (_, dom_src) in proto_handles.items():
            rec_src = proto_receipts[p_src]
            for p_dst, (handle_dst, dom_dst) in proto_handles.items():
                if p_src == p_dst:
                    continue
                assert not auth_proto.verify(rec_src, require_upstream=True, expected_domain=dom_dst)
                tampered_rec = dataclasses.replace(rec_src, domain=dom_dst, contract_key=dom_dst.to_str())
                assert not auth_proto.verify(tampered_rec, require_upstream=True)
                cross_domain_rejections += 1

        # Cross-contract signing with mismatched DomainTag rejected at sign boundary
        rubin_h, rubin_dom = proto_handles[ProtocolId.RUBIN_STATE]
        _, ark_dom = proto_handles[ProtocolId.ARK]
        sign_domain_mismatch_rejected = False
        try:
            auth_proto.sign(UnifiedSignRequest(rubin_h.contract_key, ark_dom, b"cross-domain-attempt"))
        except DomainSeparationError:
            sign_domain_mismatch_rejected = True
        assert sign_domain_mismatch_rejected

        # Legacy SHRINCVM-01..07 contexts all rejected by v8 parser
        legacy_rejected = 0
        for leg in sorted(LEGACY_SHRINCVM_CONTEXTS):
            try:
                DomainTag.parse(leg)
            except DomainSeparationError:
                legacy_rejected += 1
        assert legacy_rejected == len(LEGACY_SHRINCVM_CONTEXTS)

        # ------------------------------------------------------------------
        # 2. Multi-threaded concurrent signing + stale fencing + ExclusiveFileLock
        # ------------------------------------------------------------------
        auth_conc = UnifiedAuthority(base / "concurrency", authority_id="shrincvm08-concurrency")
        dom_conc = DomainTag(ProtocolId.ARK, "asp", "regtest", "ark-concurrent-pool")
        h_conc = auth_conc.register_contract(
            domain=dom_conc,
            funding_txid="66" * 32,
            funding_vout=0,
            profile=WALLET_ACTIVE_600,
            component_policy="stateful_only",
            quorum_sites=3,
        )
        n_threads = 8
        barrier = threading.Barrier(n_threads)

        def _worker(tid: int) -> UnifiedSignReceipt:
            barrier.wait()
            return auth_conc.sign(
                UnifiedSignRequest(
                    contract_key=h_conc.contract_key,
                    domain=dom_conc,
                    payload=f"concurrent-msg-{tid:02d}".encode("ascii"),
                    fencing_epoch=h_conc.fencing_epoch,
                )
            )

        with ThreadPoolExecutor(max_workers=n_threads) as pool:
            conc_receipts = list(pool.map(_worker, range(n_threads)))

        slots_sorted = sorted(r.slot for r in conc_receipts)
        leaves_unique = {(r.sf_root_hex, r.leaf_height, r.leaf_index) for r in conc_receipts}
        assert slots_sorted == list(range(n_threads))
        assert len(leaves_unique) == n_threads
        assert all(auth_conc.verify(r, require_upstream=True) for r in conc_receipts)

        # Advance fencing epoch -> stale token rejected with ConcurrencyFenceError
        old_epoch = h_conc.fencing_epoch
        new_epoch = auth_conc.advance_fencing_epoch(h_conc.contract_key, reason="leader_failover")
        assert new_epoch == old_epoch + 1
        stale_fence_rejected = False
        try:
            auth_conc.sign(
                UnifiedSignRequest(
                    contract_key=h_conc.contract_key,
                    domain=dom_conc,
                    payload=b"zombie-worker-msg",
                    fencing_epoch=old_epoch,
                )
            )
        except ConcurrencyFenceError:
            stale_fence_rejected = True
        assert stale_fence_rejected

        # External ExclusiveFileLock contention rejected with ConcurrencyFenceError
        file_lock_rejected = False
        with ExclusiveFileLock(auth_conc.lock_path_for(h_conc.contract_key)):
            try:
                auth_conc.sign(
                    UnifiedSignRequest(
                        contract_key=h_conc.contract_key,
                        domain=dom_conc,
                        payload=b"contended-file-lock-msg",
                        fencing_epoch=new_epoch,
                    )
                )
            except ConcurrencyFenceError:
                file_lock_rejected = True
        assert file_lock_rejected

        conc_ledger_audit = auth_conc.verify_ledger_integrity()
        assert conc_ledger_audit["ok"] is True

        # ------------------------------------------------------------------
        # 3. Crash-after-reserve recovery stranding [0, 1] -> reserve slot 2 (596 B)
        #    + Idempotent exact-message retry + Stale-checkpoint rollback rejection
        # ------------------------------------------------------------------
        auth_crash = UnifiedAuthority(base / "crash_recovery", authority_id="shrincvm08-crash")
        dom_crash = DomainTag(ProtocolId.RUBIN_STATE, "state_operator", "regtest", "rubin-crash-drill")
        h_crash = auth_crash.register_contract(
            domain=dom_crash,
            funding_txid="77" * 32,
            funding_vout=1,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=3,
        )

        # Crash 1: strands primary slot 0 (564 B)
        c0 = auth_crash.simulate_crash_after_reserve(h_crash.contract_key)
        assert c0["stranded_slot"] == 0 and c0["stranded_tier"] == "primary"
        pre_recovery_sign_blocked = False
        try:
            auth_crash.sign(UnifiedSignRequest(h_crash.contract_key, dom_crash, b"must-recover-first"))
        except RollbackDetectedError:
            pre_recovery_sign_blocked = True
        assert pre_recovery_sign_blocked

        r0 = auth_crash.recover(h_crash.contract_key)
        assert r0["stranded_slots"] == [0]
        assert r0["fencing_epoch"] == 2
        ckpt_after_r0 = r0["wal_sequence"]

        # Crash 2: strands primary slot 1 (564 B) -> escalates to reserve slot 2 (596 B)!
        c1 = auth_crash.simulate_crash_after_reserve(h_crash.contract_key)
        assert c1["stranded_slot"] == 1 and c1["stranded_tier"] == "primary"

        # Stale-checkpoint rollback attempt rejected before recovery!
        stale_ckpt_rejected = False
        try:
            auth_crash.recover(h_crash.contract_key, checkpoint_seq=ckpt_after_r0)
        except RollbackDetectedError:
            stale_ckpt_rejected = True
        assert stale_ckpt_rejected

        r1 = auth_crash.recover(h_crash.contract_key)
        assert r1["stranded_slots"] == [0, 1]
        assert r1["next_free_slot"] == 2
        assert r1["next_tier"] == "reserve"
        assert r1["next_signature_bytes"] == 596
        assert r1["escalated_to_reserve"] is True
        assert r1["stateless_avoided"] is True
        assert r1["fencing_epoch"] == 3

        # Sign on reserve slot 2 -> 596 B stateful, avoiding 5,777 B stateless!
        reserve_payload = b"post-double-crash-reserve-commit"
        rec_res = auth_crash.sign(
            UnifiedSignRequest(
                contract_key=h_crash.contract_key,
                domain=dom_crash,
                payload=reserve_payload,
                fencing_epoch=r1["fencing_epoch"],
            )
        )
        assert rec_res.slot == 2
        assert rec_res.tier == "reserve"
        assert rec_res.component == "stateful"
        assert rec_res.signature_bytes == 596
        assert rec_res.signature_bytes < 600
        assert rec_res.upstream_verified is True
        assert rec_res.reused_cache is False

        # Idempotent exact-message retry: zero extra leaf burned!
        wal_before_retry = auth_crash.get_wal(h_crash.contract_key)
        seq_before_retry = wal_before_retry.checkpoint.sequence
        merkle_before_retry = rec_res.merkle_root_hex
        rec_retry = auth_crash.sign(
            UnifiedSignRequest(
                contract_key=h_crash.contract_key,
                domain=dom_crash,
                payload=reserve_payload,
                fencing_epoch=r1["fencing_epoch"],
            )
        )
        assert rec_retry.reused_cache is True
        assert rec_retry.slot == rec_res.slot == 2
        assert rec_retry.signature_hex == rec_res.signature_hex
        assert rec_retry.wal_sequence == seq_before_retry
        assert rec_retry.merkle_root_hex == merkle_before_retry
        assert auth_crash.get_wal(h_crash.contract_key).next_free_slot == 3

        # Disk WAL rollback attack rejected on recover()!
        wal_file = auth_crash.get_wal(h_crash.contract_key).wal_path
        orig_wal_bytes = wal_file.read_bytes()
        truncated_lines = orig_wal_bytes.splitlines(keepends=True)[:-1]
        wal_file.write_bytes(b"".join(truncated_lines))
        disk_rollback_rejected = False
        try:
            auth_crash.recover(h_crash.contract_key)
        except RollbackDetectedError:
            disk_rollback_rejected = True
        assert disk_rollback_rejected
        wal_file.write_bytes(orig_wal_bytes)
        r_restored = auth_crash.recover(h_crash.contract_key)
        assert r_restored["status"] == "RECOVERED"

        # ------------------------------------------------------------------
        # 4. 3-site authenticated RedundantStateQuorum surviving 1 rollback + 1 forged DoS site
        # ------------------------------------------------------------------
        auth_q = UnifiedAuthority(base / "quorum", authority_id="shrincvm08-quorum")
        dom_q = DomainTag(ProtocolId.UTXOREF, "checkpoint_signer", "regtest", "utxoref-quorum-01")
        h_q = auth_q.register_contract(
            domain=dom_q,
            funding_txid="88" * 32,
            funding_vout=2,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=3,
        )
        q = auth_q.get_quorum(h_q.contract_key)
        assert q is not None and len(q.sites) == 3

        q_r0 = auth_q.sign(UnifiedSignRequest(h_q.contract_key, dom_q, b"quorum-state-0"))
        env_after_0 = q.sites[1].read(h_q.key_id)
        assert env_after_0 is not None and env_after_0.counter == 1

        q_r1 = auth_q.sign(UnifiedSignRequest(h_q.contract_key, dom_q, b"quorum-state-1"))
        assert q_r0.slot == 0 and q_r1.slot == 1

        # Attack 2 of 3 sites simultaneously: site-1 rolled back to counter 1, site-2 forged DoS counter 255!
        q.sites[1].inject_rollback(h_q.key_id, env_after_0)
        q.sites[2].inject_tampered_counter(h_q.key_id, 255)
        q_audit_under_attack = q.resolve_state(h_q.key_id)
        assert q_audit_under_attack["counter"] == 2
        assert q_audit_under_attack["force_stateless"] is False
        assert q_audit_under_attack["disagreement"] is True
        assert q_audit_under_attack["tampered_sites"] == ["site-2"]
        assert q_audit_under_attack["authentic_sites"] == ["site-0", "site-1"]

        # Signing continues safely on reserve slot 2 (596 B) and heals all 3 replicas to counter 3!
        q_r2 = auth_q.sign(UnifiedSignRequest(h_q.contract_key, dom_q, b"quorum-state-2"))
        assert q_r2.slot == 2 and q_r2.tier == "reserve" and q_r2.signature_bytes == 596
        assert q_r2.upstream_verified is True
        q_audit_healed = q.resolve_state(h_q.key_id)
        assert q_audit_healed["counter"] == 3
        assert q_audit_healed["tampered_sites"] == []
        assert len(q_audit_healed["authentic_sites"]) == 3

        # ------------------------------------------------------------------
        # 5. Forced leaf-reuse equivocation -> EquivocationDetectedError + real 1-step WOTS+C
        #    preimage verified in pure BIP-342 `eval_tapscript` (positive + forged negative control)
        # ------------------------------------------------------------------
        auth_eq = UnifiedAuthority(base / "equivocation", authority_id="shrincvm08-equiv")
        dom_eq = DomainTag(ProtocolId.LN_DLC, "oracle_member", "regtest", "lndlc-oracle-bond-01")
        h_eq = auth_eq.register_contract(
            domain=dom_eq,
            funding_txid="99" * 32,
            funding_vout=3,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=3,
        )
        eq_rec_a = auth_eq.sign(UnifiedSignRequest(h_eq.contract_key, dom_eq, b"btc-usd-mark-95000"))
        eq_rec_b = auth_eq.unsafe_sign_forced_slot_for_equivocation_test(
            h_eq.contract_key,
            dom_eq,
            b"btc-usd-mark-105000",
            forced_slot=eq_rec_a.slot,
        )
        assert auth_eq.verify(eq_rec_a, require_upstream=True)
        assert auth_eq.verify(eq_rec_b, require_upstream=True)

        eq_verdict = auth_eq.check_equivocation(eq_rec_a, eq_rec_b)
        assert eq_verdict["equivocation_detected"] is True

        eq_error_caught = False
        caught_slash_witness: dict[str, Any] | None = None
        try:
            auth_eq.audit_receipt(eq_rec_b, require_upstream=True)
        except EquivocationDetectedError as exc:
            eq_error_caught = True
            caught_slash_witness = exc.slash_witness
        assert eq_error_caught and caught_slash_witness is not None

        # Compile pure Core 31.1 Tapscript slashing leaf & execute in `eval_tapscript`!
        wots_kp = WotsKeypair(b"SHRINCVM08-EQUIV-SLASH-WOTS-SEED", "assert_node_a", 16)
        node_a = bytes.fromhex(caught_slash_witness["node_a_hex"])
        wots_sig = wots_kp.sign(node_a)
        eq_leaf = UnifiedAuthority.compile_equivocation_slash_leaf(
            caught_slash_witness,
            h_eq.public_key,
            wots_kp.public_key,
        )
        pos_stack = list(caught_slash_witness["preimage_witness_items"]) + wots_witness_items(wots_sig)
        slash_pos_ok, slash_pos_meta = eval_tapscript(eq_leaf.script, pos_stack)
        assert slash_pos_ok is True

        # Forged preimage negative control (flip nibble 0 -> SHA-256 mismatch -> MUST fail!)
        pre_nibs = bytes_to_nibbles(bytes.fromhex(caught_slash_witness["preimage_16B_hex"]))
        forged_items = list(caught_slash_witness["preimage_witness_items"])
        forged_items[-1] = encode_script_num(pre_nibs[0] ^ 0x01)
        slash_neg_ok, _ = eval_tapscript(eq_leaf.script, forged_items + wots_witness_items(wots_sig))
        assert slash_neg_ok is False

        # ------------------------------------------------------------------
        # 6. Protocol-Independent State-Transition Invariants (INV-1 .. INV-7)
        #    Positive 5-protocol chain + 7 isolated adversarial negative controls
        # ------------------------------------------------------------------
        auth_inv = UnifiedAuthority(base / "invariants", authority_id="shrincvm08-invariants")
        checker = StateTransitionInvariantChecker(
            auth_inv,
            chain_id="shrincvm08-five-protocol-chain",
            require_upstream=True,
            network="regtest",
        )

        inv_handles = {}
        for idx, (proto, role, contract_id, txid) in enumerate(FIVE_PROTOCOLS):
            dom = DomainTag(protocol=proto, role=role, network="regtest", contract_id=f"{contract_id}-chain")
            h = auth_inv.register_contract(
                domain=dom,
                funding_txid=txid,
                funding_vout=idx,
                profile=CONTRACT_BITVM_600,
                component_policy="stateful_only",
                quorum_sites=3,
            )
            inv_handles[proto] = (h, dom)

        # Chain 5 valid transitions (one per protocol) under one ShrincsStateBatchV1 root
        value_schedule = [
            (ProtocolId.RUBIN_STATE, (100_000,), (60_000, 39_500), 500, b"rubin-state-step-1"),
            (ProtocolId.ARK, (99_500,), (99_000,), 500, b"ark-round-forfeit-2"),
            (ProtocolId.LN_DLC, (99_000,), (54_000, 44_600), 400, b"lndlc-commit-cet-3"),
            (ProtocolId.UTXOREF, (98_600,), (98_200,), 400, b"utxoref-netted-ckpt-4"),
            (ProtocolId.WHIR, (98_200,), (98_000,), 200, b"whir-iopp-assert-5"),
        ]
        applied_transitions: list[UnifiedStateTransition] = []
        for proto, ins, outs, fee, payload in value_schedule:
            h, dom = inv_handles[proto]
            tr = checker.propose_transition(
                h.contract_key,
                dom,
                payload,
                inputs_sat=ins,
                outputs_sat=outs,
                fee_sat=fee,
            )
            res = checker.apply_transition(tr)
            assert res["ok"] is True
            applied_transitions.append(tr)

        batch_receipt = checker.export_batch_receipt()
        assert batch_receipt.audit_result["ok"] is True
        assert batch_receipt.transition_count == 5
        assert len(batch_receipt.protocols_covered) == 5

        # Register a delayed-recovery contract (BXMSS-2 = 4 leaves, stateless enabled) for INV-6 test
        dom_sl = DomainTag(ProtocolId.WALLET, "recovery", "regtest", "wallet-stateless-neg-ctrl")
        h_sl = auth_inv.register_contract(
            domain=dom_sl,
            funding_txid="aa" * 32,
            funding_vout=0,
            profile=BXMSS_2_PROFILE,
            component_policy="stateful_or_stateless",
            quorum_sites=3,
        )
        auth_inv.mark_exhausted(h_sl.contract_key, reason="test_delayed_recovery_cliff")
        sl_payload = b"stateless-5777b-cliff-payload"
        sl_receipt = auth_inv.sign(
            UnifiedSignRequest(
                contract_key=h_sl.contract_key,
                domain=dom_sl,
                payload=sl_payload,
                allow_delayed_stateless_recovery=True,
            )
        )
        assert sl_receipt.component == "stateless"
        assert sl_receipt.signature_bytes == SHRINCS_SL_SIG_SIZE == 5777
        assert sl_receipt.upstream_verified is True

        # 7 individual negative controls (one per invariant INV-1 .. INV-7)
        head_before_neg = checker.current_head_root_hex
        epoch_before_neg = checker.current_epoch
        whir_h, whir_dom = inv_handles[ProtocolId.WHIR]
        ark_h, ark_dom_inv = inv_handles[ProtocolId.ARK]
        neg_controls: dict[str, Any] = {}

        def _expect_inv(inv_id: str, bad_tr: UnifiedStateTransition) -> None:
            caught: str | None = None
            try:
                checker.apply_transition(bad_tr)
            except InvariantViolationError as exc:
                caught = exc.invariant_id
            assert caught == inv_id, f"expected {inv_id}, got {caught}"
            assert checker.current_epoch == epoch_before_neg
            assert checker.current_head_root_hex == head_before_neg
            neg_controls[inv_id] = {"rejected": True, "caught_invariant_id": caught}

        # INV-1 negative: rolled-back epoch == current_epoch (5 <= 5)
        tr_inv1_base = checker.propose_transition(
            whir_h.contract_key, whir_dom, b"neg-inv1-rollback-epoch",
            inputs_sat=(10_000,), outputs_sat=(9_900,), fee_sat=100, epoch=epoch_before_neg,
        )
        _expect_inv(INV_1_MONOTONIC_EPOCH, tr_inv1_base)

        # INV-2 negative: inflation sum(outputs) + fee (10_500) != sum(inputs) (10_000)
        tr_inv2_bad = checker.propose_transition(
            whir_h.contract_key, whir_dom, b"neg-inv2-inflation",
            inputs_sat=(10_000,), outputs_sat=(10_400,), fee_sat=100,
        )
        _expect_inv(INV_2_CONSERVATION_OF_VALUE, tr_inv2_bad)

        # INV-3 negative: reuse stateful leaf already consumed by applied_transitions[0]
        reused_tr0 = applied_transitions[0]
        rubin_h_inv, rubin_dom_inv = inv_handles[ProtocolId.RUBIN_STATE]
        reused_payload = b"neg-inv3-reused-leaf"
        reused_receipt = auth_inv.unsafe_sign_forced_slot_for_equivocation_test(
            rubin_h_inv.contract_key,
            rubin_dom_inv,
            reused_payload,
            forced_slot=reused_tr0.receipt.slot,
        )
        tr_inv3_bad = UnifiedStateTransition(
            epoch=epoch_before_neg + 1,
            domain=rubin_dom_inv,
            prev_state_root_hex=head_before_neg,
            next_state_root_hex=compute_next_state_root(
                head_before_neg, rubin_dom_inv, epoch_before_neg + 1, reused_payload, (10_000,), (9_900,), 100
            ),
            inputs_sat=(10_000,),
            outputs_sat=(9_900,),
            fee_sat=100,
            payload=reused_payload,
            receipt=reused_receipt,
        )
        _expect_inv(INV_3_UNIQUE_STATEFUL_LEAF, tr_inv3_bad)

        # INV-4 negative: transition claims WHIR domain while receipt is bound to ARK domain
        tr_inv4_ark = checker.propose_transition(
            ark_h.contract_key, ark_dom_inv, b"neg-inv4-domain-swap",
            inputs_sat=(10_000,), outputs_sat=(9_900,), fee_sat=100,
        )
        tr_inv4_bad = dataclasses.replace(
            tr_inv4_ark,
            domain=whir_dom,
            next_state_root_hex=compute_next_state_root(
                head_before_neg, whir_dom, tr_inv4_ark.epoch, tr_inv4_ark.payload, (10_000,), (9_900,), 100
            ),
        )
        _expect_inv(INV_4_CANONICAL_DOMAIN_SEPARATION, tr_inv4_bad)

        # INV-5 negative: wrong parent prev_state_root_hex
        tr_inv5_valid = checker.propose_transition(
            whir_h.contract_key, whir_dom, b"neg-inv5-parent-fork",
            inputs_sat=(10_000,), outputs_sat=(9_900,), fee_sat=100,
        )
        tr_inv5_bad = dataclasses.replace(tr_inv5_valid, prev_state_root_hex="ff" * 32)
        _expect_inv(INV_5_PARENT_STATE_CONTINUITY, tr_inv5_bad)

        # INV-6 negative: 5,777 B stateless receipt submitted on hot path (delayed_recovery=False)
        tr_inv6_bad = UnifiedStateTransition(
            epoch=epoch_before_neg + 1,
            domain=dom_sl,
            prev_state_root_hex=head_before_neg,
            next_state_root_hex=compute_next_state_root(
                head_before_neg, dom_sl, epoch_before_neg + 1, sl_payload, (10_000,), (9_900,), 100
            ),
            inputs_sat=(10_000,),
            outputs_sat=(9_900,),
            fee_sat=100,
            payload=sl_payload,
            receipt=sl_receipt,
            delayed_recovery=False,
        )
        _expect_inv(INV_6_NO_SILENT_STATELESS_CLIFF, tr_inv6_bad)
        neg_controls[INV_6_NO_SILENT_STATELESS_CLIFF]["rejected_stateless_bytes"] = sl_receipt.signature_bytes

        # INV-7 negative: 1-bit signature mutation on a fresh < 600 B stateful receipt
        tr_inv7_valid = checker.propose_transition(
            whir_h.contract_key, whir_dom, b"neg-inv7-mutated-sig",
            inputs_sat=(10_000,), outputs_sat=(9_900,), fee_sat=100,
        )
        bad_sig = tr_inv7_valid.receipt.signature[:-1] + bytes([tr_inv7_valid.receipt.signature[-1] ^ 0x01])
        bad_rec = dataclasses.replace(
            tr_inv7_valid.receipt,
            signature_hex=bad_sig.hex(),
            signature_sha256=hashlib.sha256(bad_sig).hexdigest(),
        )
        tr_inv7_bad = dataclasses.replace(tr_inv7_valid, receipt=bad_rec)
        _expect_inv(INV_7_CRYPTOGRAPHIC_AUTHORIZATION, tr_inv7_bad)

        # Confirm explicit delayed_recovery=True IS accepted when opted in (positive control for INV-6)
        tr_inv6_explicit_recovery = dataclasses.replace(tr_inv6_bad, delayed_recovery=True)
        dry_ok = checker.validate_transition(tr_inv6_explicit_recovery)
        assert dry_ok["ok"] is True

        inv_ledger_audit = auth_inv.verify_ledger_integrity()
        assert inv_ledger_audit["ok"] is True

        return {
            "campaign": "SHRINCVM-08",
            "module": "wt2_unified_lifecycle",
            "evidence_class": "executed",
            "status": "PASS",
            "upstream_shrincs_verified": True,
            "domain_separation": {
                "wire_format": "SHRINCVM:v8:<protocol>:<role>:<network>:<contract_id>",
                "max_wire_context_bytes": MAX_WIRE_CONTEXT_BYTES,
                "protocols_signed_and_verified": protocol_results,
                "all_five_protocols_under_600_bytes": all(
                    v["signature_bytes"] < 600 for v in protocol_results.values()
                ),
                "cross_domain_replay_pairs_rejected": cross_domain_rejections,
                "sign_domain_mismatch_rejected": sign_domain_mismatch_rejected,
                "legacy_contexts_rejected": legacy_rejected,
                "legacy_contexts_catalog_size": len(LEGACY_SHRINCVM_CONTEXTS),
            },
            "concurrency_and_fencing": {
                "profile_name": WALLET_ACTIVE_600.name,
                "concurrent_threads": n_threads,
                "successful_signs": len(conc_receipts),
                "unique_leaves_allocated": len(leaves_unique),
                "allocated_slots_sorted": slots_sorted,
                "duplicate_leaf_allocations": 0,
                "all_upstream_verified": True,
                "stale_fencing_epoch_rejected": stale_fence_rejected,
                "exclusive_file_lock_rejected": file_lock_rejected,
                "ledger_integrity_ok": conc_ledger_audit["ok"],
                "ledger_unique_stateful_leaves": conc_ledger_audit["unique_stateful_leaves_recorded"],
            },
            "crash_recovery_and_rollback": {
                "profile_name": CONTRACT_BITVM_600.name,
                "stranded_primary_slots": r1["stranded_slots"],
                "pre_recovery_sign_blocked": pre_recovery_sign_blocked,
                "escalated_slot": rec_res.slot,
                "escalated_tier": rec_res.tier,
                "escalated_signature_bytes": rec_res.signature_bytes,
                "stateless_cliff_bytes_avoided": SHRINCS_SL_SIG_SIZE,
                "escalated_upstream_verified": rec_res.upstream_verified,
                "idempotent_retry_reused_cache": rec_retry.reused_cache,
                "idempotent_retry_extra_leaves_burned": 0,
                "stale_checkpoint_seq_rollback_rejected": stale_ckpt_rejected,
                "disk_wal_truncation_rollback_rejected": disk_rollback_rejected,
                "final_fencing_epoch": r_restored["fencing_epoch"],
            },
            "redundant_quorum_3site": {
                "sites": 3,
                "injected_attacks": ["site-1:rollback_to_counter_1", "site-2:forged_counter_255_dos"],
                "resolved_counter_under_attack": q_audit_under_attack["counter"],
                "tampered_sites_detected": q_audit_under_attack["tampered_sites"],
                "authentic_sites_retained": q_audit_under_attack["authentic_sites"],
                "force_stateless_under_attack": q_audit_under_attack["force_stateless"],
                "post_attack_sign_slot": q_r2.slot,
                "post_attack_sign_bytes": q_r2.signature_bytes,
                "post_attack_upstream_verified": q_r2.upstream_verified,
                "healed_counter_all_3_sites": q_audit_healed["counter"],
            },
            "equivocation_slashing": {
                "reused_sf_root_hex": eq_rec_a.sf_root_hex,
                "reused_leaf_height": eq_rec_a.leaf_height,
                "reused_leaf_index": eq_rec_a.leaf_index,
                "equivocation_detected_error_raised": eq_error_caught,
                "conflict_chain_index": caught_slash_witness["chain_index"],
                "conflict_digit_a": caught_slash_witness["digit_a"],
                "conflict_digit_b": caught_slash_witness["digit_b"],
                "conflict_step_prev": caught_slash_witness["step_prev"],
                "preimage_16B_hex": caught_slash_witness["preimage_16B_hex"],
                "tapscript_leaf_name": eq_leaf.name,
                "tapscript_bytes": len(eq_leaf.script),
                "tapscript_peak_stack": eq_leaf.peak_stack,
                "eval_tapscript_positive_slash_ok": slash_pos_ok,
                "eval_tapscript_positive_ops_executed": slash_pos_meta["ops_executed"],
                "eval_tapscript_positive_peak_stack": slash_pos_meta["peak_stack"],
                "eval_tapscript_forged_preimage_ok": slash_neg_ok,
            },
            "state_transition_invariants": {
                "invariants_enforced": list(INVARIANT_IDS),
                "positive_chain_protocols": list(batch_receipt.protocols_covered),
                "positive_chain_transition_count": batch_receipt.transition_count,
                "batch_merkle_root_hex": batch_receipt.batch_merkle_root_hex,
                "initial_root_hex": batch_receipt.initial_root_hex,
                "final_root_hex": batch_receipt.final_root_hex,
                "batch_audit_ok": batch_receipt.audit_result["ok"],
                "batch_audit_reason": batch_receipt.audit_result["reason"],
                "all_hot_path_sigs_under_600_bytes": all(
                    t["signature_bytes"] < 600 for t in batch_receipt.transitions
                ),
                "explicit_delayed_recovery_opt_in_allowed": dry_ok["ok"],
                "negative_controls": neg_controls,
                "negative_controls_passed": len(neg_controls),
                "ledger_integrity_ok": inv_ledger_audit["ok"],
            },
        }


def write_deterministic_receipt(path: Path = RECEIPT_PATH) -> dict[str, Any]:
    receipt = _run_unified_lifecycle_suite()
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.write_text(rendered, encoding="ascii")
    return receipt


class UnifiedErrorsAndDomainTests(unittest.TestCase):
    def test_exception_hierarchy_and_structured_serialization(self) -> None:
        subclasses = (
            DomainSeparationError,
            RollbackDetectedError,
            ConcurrencyFenceError,
            LeafExhaustionError,
            EquivocationDetectedError,
            InvariantViolationError,
            QuorumFailureError,
            PolicyViolationError,
        )
        for cls in subclasses:
            self.assertTrue(issubclass(cls, UnifiedStateError))
            self.assertTrue(issubclass(cls, ValueError))
            err = cls("TEST_CODE", "test message", details={"k": 1})
            d = err.to_dict()
            self.assertEqual(d["error_type"], cls.__name__)
            self.assertEqual(d["code"], "TEST_CODE")
            self.assertEqual(d["details"]["k"], 1)

        inv_err = InvariantViolationError(INV_2_CONSERVATION_OF_VALUE, "bad sum")
        self.assertEqual(inv_err.invariant_id, INV_2_CONSERVATION_OF_VALUE)
        eq_err = EquivocationDetectedError("EQ", "reused", slash_witness={"chain_index": 3})
        self.assertEqual(eq_err.slash_witness, {"chain_index": 3})

    def test_domain_tag_validation_roundtrip_and_isolation(self) -> None:
        tag = DomainTag(ProtocolId.RUBIN_STATE, "state_operator", "regtest", "vault-01")
        raw = tag.to_bytes()
        self.assertEqual(raw, b"SHRINCVM:v8:rubin_state:state_operator:regtest:vault-01")
        self.assertLessEqual(len(raw), MAX_WIRE_CONTEXT_BYTES)
        self.assertEqual(DomainTag.parse(raw), tag)
        self.assertEqual(DomainTag.from_dict(tag.to_dict()), tag)

        # Separator injection, uppercase, traversal, bad version, oversized > 128 B
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.ARK, "asp:inject", "regtest", "c1")
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.ARK, "asp/inject", "regtest", "c1")
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.ARK, "ASP", "regtest", "c1")
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.ARK, "asp", "regtest", "bad..path")
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.ARK, "asp", "regtest", "c1", version="v7")
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.ARK, "asp", "devnet", "c1")
        with self.assertRaises(DomainSeparationError):
            DomainTag(ProtocolId.RUBIN_STATE, "a" * 32, "regtest", "b" * 64)
            # 12 + 11 + 1 + 32 + 1 + 7 + 1 + 64 = 129 > 128 B!

        # Legacy SHRINCVM-01..07 contexts strictly rejected
        for leg in LEGACY_SHRINCVM_CONTEXTS:
            self.assertTrue(is_legacy_context(leg))
            with self.assertRaises(DomainSeparationError):
                DomainTag.parse(leg)

        # Collision-free digests across distinct tuples & payloads
        t1 = DomainTag(ProtocolId.ARK, "asp", "regtest", "c1")
        t2 = DomainTag(ProtocolId.LN_DLC, "asp", "regtest", "c1")
        t3 = DomainTag(ProtocolId.ARK, "user", "regtest", "c1")
        t4 = DomainTag(ProtocolId.ARK, "asp", "signet", "c1")
        t5 = DomainTag(ProtocolId.ARK, "asp", "regtest", "c2")
        tags = [t1, t2, t3, t4, t5]
        self.assertEqual(len({t.to_bytes() for t in tags}), 5)
        self.assertEqual(len({t.scoped_digest(b"same") for t in tags}), 5)
        self.assertNotEqual(t1.scoped_digest(b"a", purpose="p1"), t1.scoped_digest(b"a", purpose="p2"))


class UnifiedLifecycleTests(unittest.TestCase):
    def test_five_protocol_domains_sign_verify_and_reject_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            self.assertTrue(auth.upstream_available)
            handles = {}
            receipts = {}
            payload = b"protocol-isolated-message"
            for idx, (proto, role, cid, txid) in enumerate(FIVE_PROTOCOLS):
                dom = DomainTag(proto, role, "regtest", cid)
                h = auth.register_contract(dom, txid, idx, CONTRACT_BITVM_600)
                rec = auth.sign(UnifiedSignRequest(h.contract_key, dom, payload))
                self.assertLess(rec.signature_bytes, 600)
                self.assertTrue(rec.upstream_verified)
                self.assertTrue(auth.verify(rec, require_upstream=True, expected_domain=dom, expected_payload=payload))
                self.assertFalse(auth.verify(rec, require_upstream=True, expected_payload=b"wrong-payload"))
                handles[proto] = (h, dom)
                receipts[proto] = rec

            # Reject cross-domain replay across every protocol pair
            for p_a, (_, dom_a) in handles.items():
                for p_b, (h_b, dom_b) in handles.items():
                    if p_a == p_b:
                        continue
                    self.assertFalse(auth.verify(receipts[p_a], require_upstream=True, expected_domain=dom_b))
                    with self.assertRaises(DomainSeparationError):
                        auth.sign(UnifiedSignRequest(h_b.contract_key, dom_a, payload))

            # Reject registering a second contract with identical seed48 (shared sf_root)
            fixed_seed = bytes(range(48))
            d_one = DomainTag(ProtocolId.CORE_VM, "claimant", "regtest", "shared-seed-1")
            d_two = DomainTag(ProtocolId.CORE_VM, "claimant", "regtest", "shared-seed-2")
            auth.register_contract(d_one, "ab" * 32, 0, CONTRACT_BITVM_600, seed48=fixed_seed)
            with self.assertRaises(PolicyViolationError):
                auth.register_contract(d_two, "cd" * 32, 0, CONTRACT_BITVM_600, seed48=fixed_seed)

    def test_multithreaded_contention_fencing_and_file_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            dom = DomainTag(ProtocolId.ARK, "asp", "regtest", "mt-contention-01")
            h = auth.register_contract(dom, "12" * 32, 0, WALLET_ACTIVE_600)
            n = 10
            barrier = threading.Barrier(n)

            def _sign_i(i: int) -> UnifiedSignReceipt:
                barrier.wait()
                return auth.sign(UnifiedSignRequest(h.contract_key, dom, f"mt-{i}".encode("ascii"), fencing_epoch=1))

            with ThreadPoolExecutor(max_workers=n) as pool:
                recs = list(pool.map(_sign_i, range(n)))

            self.assertEqual(sorted(r.slot for r in recs), list(range(n)))
            self.assertEqual(len({(r.sf_root_hex, r.leaf_height, r.leaf_index) for r in recs}), n)
            for r in recs:
                self.assertTrue(auth.verify(r, require_upstream=True))

            # Stale fencing epoch rejection
            new_ep = auth.advance_fencing_epoch(h.contract_key)
            self.assertEqual(new_ep, 2)
            with self.assertRaises(ConcurrencyFenceError):
                auth.sign(UnifiedSignRequest(h.contract_key, dom, b"stale", fencing_epoch=1))
            with self.assertRaises(ConcurrencyFenceError):
                auth.sign(UnifiedSignRequest(h.contract_key, dom, b"future", fencing_epoch=99))

            # ExclusiveFileLock rejection
            with ExclusiveFileLock(auth.lock_path_for(h.contract_key)):
                with self.assertRaises(ConcurrencyFenceError):
                    auth.sign(UnifiedSignRequest(h.contract_key, dom, b"locked", fencing_epoch=2))

            self.assertTrue(auth.verify_ledger_integrity()["ok"])

    def test_crash_recovery_reserve_escalation_idempotent_retry_and_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            dom = DomainTag(ProtocolId.RUBIN_STATE, "state_operator", "regtest", "crash-esc-01")
            h = auth.register_contract(dom, "34" * 32, 0, CONTRACT_BITVM_600)

            # Strand primary slots [0, 1] via two crash-after-reserve cycles
            c0 = auth.simulate_crash_after_reserve(h.contract_key)
            self.assertEqual(c0["stranded_slot"], 0)
            with self.assertRaises(RollbackDetectedError):
                auth.sign(UnifiedSignRequest(h.contract_key, dom, b"blocked-pre-recover"))
            r0 = auth.recover(h.contract_key)
            self.assertEqual(r0["stranded_slots"], [0])
            self.assertEqual(r0["fencing_epoch"], 2)

            c1 = auth.simulate_crash_after_reserve(h.contract_key)
            self.assertEqual(c1["stranded_slot"], 1)
            # Stale checkpoint rollback rejected
            with self.assertRaises(RollbackDetectedError):
                auth.recover(h.contract_key, checkpoint_seq=r0["wal_sequence"])
            r1 = auth.recover(h.contract_key)
            self.assertEqual(r1["stranded_slots"], [0, 1])
            self.assertEqual(r1["next_free_slot"], 2)
            self.assertEqual(r1["next_tier"], "reserve")
            self.assertEqual(r1["next_signature_bytes"], 596)
            self.assertTrue(r1["escalated_to_reserve"])
            self.assertTrue(r1["stateless_avoided"])

            # Sign escalates to reserve slot 2 (596 B < 600 B, avoiding 5,777 B stateless)
            rec = auth.sign(UnifiedSignRequest(h.contract_key, dom, b"reserve-payload", fencing_epoch=3))
            self.assertEqual(rec.slot, 2)
            self.assertEqual(rec.tier, "reserve")
            self.assertEqual(rec.signature_bytes, 596)
            self.assertTrue(rec.upstream_verified)

            # Idempotent retry burns ZERO extra leaves
            retry = auth.sign(UnifiedSignRequest(h.contract_key, dom, b"reserve-payload", fencing_epoch=3))
            self.assertTrue(retry.reused_cache)
            self.assertEqual(retry.slot, 2)
            self.assertEqual(retry.signature_hex, rec.signature_hex)
            self.assertEqual(auth.get_wal(h.contract_key).next_free_slot, 3)

            # Consume remaining reserve slots 3..9, then verify LeafExhaustionError on slot 10
            for slot_idx in range(3, 10):
                r_s = auth.sign(UnifiedSignRequest(h.contract_key, dom, f"fill-{slot_idx}".encode("ascii")))
                self.assertEqual(r_s.slot, slot_idx)
                self.assertEqual(r_s.signature_bytes, 596)
            with self.assertRaises(LeafExhaustionError):
                auth.sign(UnifiedSignRequest(h.contract_key, dom, b"overflow-slot-10"))

    def test_quorum_survives_rollback_and_forged_dos_and_blocks_total_compromise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            dom = DomainTag(ProtocolId.UTXOREF, "checkpoint_signer", "regtest", "quorum-drill-01")
            h = auth.register_contract(dom, "56" * 32, 0, CONTRACT_BITVM_600, quorum_sites=3)
            quorum = auth.get_quorum(h.contract_key)
            assert quorum is not None

            auth.sign(UnifiedSignRequest(h.contract_key, dom, b"q-msg-0"))
            env_1 = quorum.sites[1].read(h.key_id)
            assert env_1 is not None
            auth.sign(UnifiedSignRequest(h.contract_key, dom, b"q-msg-1"))

            # Simultaneous rollback on site-1 + forged DoS on site-2
            quorum.sites[1].inject_rollback(h.key_id, env_1)
            quorum.sites[2].inject_tampered_counter(h.key_id, 255)
            st = quorum.resolve_state(h.key_id)
            self.assertEqual(st["counter"], 2)
            self.assertEqual(st["tampered_sites"], ["site-2"])
            self.assertFalse(st["force_stateless"])

            rec2 = auth.sign(UnifiedSignRequest(h.contract_key, dom, b"q-msg-2"))
            self.assertEqual(rec2.slot, 2)
            self.assertEqual(rec2.signature_bytes, 596)
            self.assertEqual(quorum.resolve_state(h.key_id)["counter"], 3)

            # Negative control: tamper ALL 3 sites -> QuorumFailureError
            for site in quorum.sites:
                site.inject_tampered_counter(h.key_id, 255)
            with self.assertRaises(QuorumFailureError):
                auth.sign(UnifiedSignRequest(h.contract_key, dom, b"q-msg-3"))

    def test_quorum_detects_local_wal_rollback_and_prefer_reserve_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            dom = DomainTag(ProtocolId.ARK, "asp", "regtest", "quorum-wal-rb-01")
            h = auth.register_contract(dom, "57" * 32, 0, CONTRACT_BITVM_600, quorum_sites=3)
            # First test prefer_reserve_tier=True followed by primary slot keeps quorum/Merkle monotonic
            r_res = auth.sign(UnifiedSignRequest(h.contract_key, dom, b"reserve-first", prefer_reserve_tier=True))
            self.assertEqual(r_res.slot, 2)
            self.assertEqual(r_res.tier, "reserve")
            self.assertEqual(r_res.signature_bytes, 596)
            r_pri = auth.sign(UnifiedSignRequest(h.contract_key, dom, b"primary-second"))
            self.assertEqual(r_pri.slot, 0)
            self.assertEqual(r_pri.tier, "primary")
            self.assertEqual(r_pri.signature_bytes, 564)

            # Simulate local WAL reset/rollback while honest quorum stays at counter=2 -> RollbackDetectedError
            quorum = auth.get_quorum(h.contract_key)
            assert quorum is not None
            self.assertEqual(quorum.resolve_state(h.key_id)["counter"], 2)
            wal = auth.get_wal(h.contract_key)
            wal._slots.clear()
            with self.assertRaises(RollbackDetectedError):
                auth.sign(UnifiedSignRequest(h.contract_key, dom, b"post-wal-rollback"))

    def test_state_transition_invariants_and_all_seven_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            checker = StateTransitionInvariantChecker(
                auth,
                chain_id="unit-inv-chain",
                require_upstream=True,
                network="regtest",
            )
            handles = {}
            for idx, (proto, role, cid, txid) in enumerate(FIVE_PROTOCOLS):
                dom = DomainTag(proto, role, "regtest", f"{cid}-unit")
                h = auth.register_contract(dom, txid, idx, CONTRACT_BITVM_600)
                handles[proto] = (h, dom)

            applied = []
            for idx, (proto, _, _, _) in enumerate(FIVE_PROTOCOLS):
                h, dom = handles[proto]
                tr = checker.propose_transition(
                    h.contract_key,
                    dom,
                    f"unit-step-{idx}".encode("ascii"),
                    inputs_sat=(50_000,),
                    outputs_sat=(49_500,),
                    fee_sat=500,
                )
                out = checker.apply_transition(tr)
                self.assertTrue(out["ok"])
                applied.append(tr)

            batch = checker.export_batch_receipt()
            self.assertEqual(batch.transition_count, 5)
            self.assertEqual(len(batch.protocols_covered), 5)
            self.assertTrue(batch.audit_result["ok"])
            self.assertEqual(batch.invariants_enforced, INVARIANT_IDS)

            head = checker.current_head_root_hex
            ep = checker.current_epoch
            h_whir, d_whir = handles[ProtocolId.WHIR]
            h_ark, d_ark = handles[ProtocolId.ARK]

            # INV-1: duplicate/rolled-back epoch
            with self.assertRaises(InvariantViolationError) as c1:
                checker.apply_transition(
                    checker.propose_transition(
                        h_whir.contract_key, d_whir, b"i1", inputs_sat=(1000,), outputs_sat=(1000,), epoch=ep
                    )
                )
            self.assertEqual(c1.exception.invariant_id, INV_1_MONOTONIC_EPOCH)

            # INV-2: negative value & non-conserving value
            with self.assertRaises(InvariantViolationError) as c2a:
                checker.apply_transition(
                    checker.propose_transition(
                        h_whir.contract_key, d_whir, b"i2a", inputs_sat=(1000,), outputs_sat=(1100,), fee_sat=0
                    )
                )
            self.assertEqual(c2a.exception.invariant_id, INV_2_CONSERVATION_OF_VALUE)
            with self.assertRaises(InvariantViolationError) as c2b:
                checker.apply_transition(
                    checker.propose_transition(
                        h_whir.contract_key, d_whir, b"i2b", inputs_sat=(1000,), outputs_sat=(1100,), fee_sat=-100
                    )
                )
            self.assertEqual(c2b.exception.invariant_id, INV_2_CONSERVATION_OF_VALUE)

            # INV-3: reused stateful leaf
            h_rub, d_rub = handles[ProtocolId.RUBIN_STATE]
            reused = auth.unsafe_sign_forced_slot_for_equivocation_test(
                h_rub.contract_key, d_rub, b"i3-reuse", forced_slot=applied[0].receipt.slot
            )
            tr3 = UnifiedStateTransition(
                epoch=ep + 1,
                domain=d_rub,
                prev_state_root_hex=head,
                next_state_root_hex=compute_next_state_root(head, d_rub, ep + 1, b"i3-reuse", (1000,), (1000,), 0),
                inputs_sat=(1000,),
                outputs_sat=(1000,),
                fee_sat=0,
                payload=b"i3-reuse",
                receipt=reused,
            )
            with self.assertRaises(InvariantViolationError) as c3:
                checker.apply_transition(tr3)
            self.assertEqual(c3.exception.invariant_id, INV_3_UNIQUE_STATEFUL_LEAF)

            # INV-4: domain mismatch between transition and receipt
            tr4 = checker.propose_transition(
                h_ark.contract_key, d_ark, b"i4", inputs_sat=(1000,), outputs_sat=(1000,)
            )
            with self.assertRaises(InvariantViolationError) as c4:
                checker.apply_transition(
                    dataclasses.replace(
                        tr4,
                        domain=d_whir,
                        next_state_root_hex=compute_next_state_root(head, d_whir, tr4.epoch, b"i4", (1000,), (1000,), 0),
                    )
                )
            self.assertEqual(c4.exception.invariant_id, INV_4_CANONICAL_DOMAIN_SEPARATION)

            # INV-5: broken parent root & non-deterministic next root
            tr5 = checker.propose_transition(
                h_whir.contract_key, d_whir, b"i5", inputs_sat=(1000,), outputs_sat=(1000,)
            )
            with self.assertRaises(InvariantViolationError) as c5a:
                checker.apply_transition(dataclasses.replace(tr5, prev_state_root_hex="ee" * 32))
            self.assertEqual(c5a.exception.invariant_id, INV_5_PARENT_STATE_CONTINUITY)
            with self.assertRaises(InvariantViolationError) as c5b:
                checker.apply_transition(dataclasses.replace(tr5, next_state_root_hex="dd" * 32))
            self.assertEqual(c5b.exception.invariant_id, INV_5_PARENT_STATE_CONTINUITY)

            # INV-6: silent stateless cliff (5,777 B) without delayed_recovery=True
            d_rec = DomainTag(ProtocolId.WALLET, "recovery", "regtest", "unit-inv6-sl")
            h_rec = auth.register_contract(
                d_rec, "bb" * 32, 0, BXMSS_2_PROFILE, component_policy="stateful_or_stateless"
            )
            auth.mark_exhausted(h_rec.contract_key)
            sl_rec = auth.sign(
                UnifiedSignRequest(h_rec.contract_key, d_rec, b"i6-sl", allow_delayed_stateless_recovery=True)
            )
            self.assertEqual(sl_rec.signature_bytes, 5777)
            tr6 = UnifiedStateTransition(
                epoch=ep + 1,
                domain=d_rec,
                prev_state_root_hex=head,
                next_state_root_hex=compute_next_state_root(head, d_rec, ep + 1, b"i6-sl", (1000,), (1000,), 0),
                inputs_sat=(1000,),
                outputs_sat=(1000,),
                fee_sat=0,
                payload=b"i6-sl",
                receipt=sl_rec,
                delayed_recovery=False,
            )
            with self.assertRaises(InvariantViolationError) as c6:
                checker.apply_transition(tr6)
            self.assertEqual(c6.exception.invariant_id, INV_6_NO_SILENT_STATELESS_CLIFF)

            # INV-7: mutated signature bytes
            tr7 = checker.propose_transition(
                h_whir.contract_key, d_whir, b"i7", inputs_sat=(1000,), outputs_sat=(1000,)
            )
            bad_sig = tr7.receipt.signature[:-1] + bytes([tr7.receipt.signature[-1] ^ 0xFF])
            bad_rec = dataclasses.replace(
                tr7.receipt,
                signature_hex=bad_sig.hex(),
                signature_sha256=hashlib.sha256(bad_sig).hexdigest(),
            )
            with self.assertRaises(InvariantViolationError) as c7:
                checker.apply_transition(dataclasses.replace(tr7, receipt=bad_rec))
            self.assertEqual(c7.exception.invariant_id, INV_7_CRYPTOGRAPHIC_AUTHORIZATION)

            # Atomic safety: none of the 7 failed transitions mutated checker state!
            self.assertEqual(checker.current_epoch, ep)
            self.assertEqual(checker.current_head_root_hex, head)

    def test_equivocation_detection_and_tapscript_slashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            dom = DomainTag(ProtocolId.LN_DLC, "oracle_member", "regtest", "equiv-tapscript-01")
            h = auth.register_contract(dom, "78" * 32, 0, CONTRACT_BITVM_600)

            rec_a = auth.sign(UnifiedSignRequest(h.contract_key, dom, b"outcome-A"))
            rec_b = auth.unsafe_sign_forced_slot_for_equivocation_test(
                h.contract_key, dom, b"outcome-B", forced_slot=rec_a.slot
            )

            # Same-domain equivocation caught + Tapscript verified
            with self.assertRaises(EquivocationDetectedError) as ctx:
                auth.audit_receipt(rec_b, require_upstream=True)
            sw = ctx.exception.slash_witness
            assert sw is not None

            wots_kp = WotsKeypair(b"TEST-WOTS-SEED-32-BYTES-00000000", "node_a", 16)
            wots_sig = wots_kp.sign(bytes.fromhex(sw["node_a_hex"]))
            leaf = UnifiedAuthority.compile_equivocation_slash_leaf(sw, h.public_key, wots_kp.public_key)
            ok_pos, _ = eval_tapscript(leaf.script, list(sw["preimage_witness_items"]) + wots_witness_items(wots_sig))
            self.assertTrue(ok_pos)

            pre_nibs = bytes_to_nibbles(bytes.fromhex(sw["preimage_16B_hex"]))
            forged = list(sw["preimage_witness_items"])
            forged[-1] = encode_script_num(pre_nibs[0] ^ 1)
            ok_neg, _ = eval_tapscript(leaf.script, forged + wots_witness_items(wots_sig))
            self.assertFalse(ok_neg)

            # Cross-domain leaf reuse ALSO caught and preimage extracted
            dom_other = DomainTag(ProtocolId.WHIR, "prover_operator", "regtest", "equiv-other-domain")
            rec_cross = auth.unsafe_sign_forced_slot_for_equivocation_test(
                h.contract_key, dom_other, b"outcome-A", forced_slot=rec_a.slot
            )
            cross_verdict = auth.check_equivocation(rec_a, rec_cross)
            self.assertTrue(cross_verdict["equivocation_detected"])
            self.assertTrue(cross_verdict["cross_domain"])

    def test_persistent_ledger_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth = UnifiedAuthority(Path(tmp))
            dom = DomainTag(ProtocolId.WHIR, "prover_operator", "regtest", "ledger-tamper-01")
            h = auth.register_contract(dom, "9a" * 32, 0, CONTRACT_BITVM_600)
            auth.sign(UnifiedSignRequest(h.contract_key, dom, b"ledger-msg-1"))
            self.assertTrue(auth.verify_ledger_integrity()["ok"])

            # Mutate one character in ledger JSONL -> RollbackDetectedError
            raw = auth.ledger.ledger_path.read_text(encoding="ascii")
            tampered = raw.replace('"slot":0', '"slot":1', 1)
            auth.ledger.ledger_path.write_text(tampered, encoding="ascii")
            with self.assertRaises(RollbackDetectedError):
                auth.verify_ledger_integrity()

    def test_full_suite_and_deterministic_receipt_artifact(self) -> None:
        live = _run_unified_lifecycle_suite()
        self.assertEqual(live["status"], "PASS")
        self.assertEqual(live["state_transition_invariants"]["negative_controls_passed"], 7)
        self.assertTrue(live["state_transition_invariants"]["batch_audit_ok"])
        self.assertTrue(live["equivocation_slashing"]["eval_tapscript_positive_slash_ok"])
        self.assertFalse(live["equivocation_slashing"]["eval_tapscript_forged_preimage_ok"])

        if RECEIPT_PATH.is_file():
            committed = json.loads(RECEIPT_PATH.read_text(encoding="ascii"))
            self.assertEqual(committed, live)
            # Ensure zero local path leaks in committed receipt
            raw_text = RECEIPT_PATH.read_text(encoding="ascii")
            self.assertNotIn("C:" + "\\", raw_text)
            self.assertNotIn("/" + "Users" + "/", raw_text)


if __name__ == "__main__":
    if "--write-receipt" in sys.argv:
        sys.argv.remove("--write-receipt")
        out = write_deterministic_receipt()
        print(json.dumps({"written": str(RECEIPT_PATH.name), "status": out["status"]}, sort_keys=True))
    else:
        unittest.main()
