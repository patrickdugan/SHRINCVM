"""Comprehensive test suite and deterministic receipt generator for SHRINCVM-09 Core VM SDK.

Covers:
1. `AppId` injective mapping onto `ProtocolId`, `AssetFlow` strict non-negativity &
   conservation, `TypedStateSchema` strict typing + canonical zero-effect sentinel padding
   (positive + forged pad negative controls matching `LIGHTNINGER-BETA-01` `AB5`).
2. `SdkBoundaryFlags` hard-enforced `False` boundaries (`custody_authorized`, `mainnet_allowed`,
   `testnet4_deployment_approved`, `stock_consensus_verifies_whir_proof`) and fail-closed
   `AppAuthorizationPolicy` rejection of hostile/mainnet/testnet4/unapproved configurations.
3. All 9 formal invariants (`INV-1`..`INV-9`): positive 6-application transition chain
   (including canonical sentinel pad) anchored under one `ShrincsStateBatchV1` root +
   9 isolated adversarial negative controls breaking `INV-1` through `INV-9` one by one.
4. Bounded admission queue backpressure (`[202, 202, 202, 429]` pattern), per-outpoint
   lane serialization (`OutpointConcurrencyError` / `409`), value vs fee budget ceilings
   (`BudgetExceededError` / `422`), and proof-receipt gating (`require_proof=True`).
5. Abrupt crash + fresh restart recovery (`simulate_abrupt_crash` -> `restart_and_recover`):
   draining pending WAL item without loss/duplication, escalating stranded primary leaves
   onto `596 B` asymmetric reserve leaf (zero `5,777 B` stateless cliff), preserving
   cross-restart replay protection (`ReplayRejectedError` / `409`), rejecting broken state
   binding (`BrokenStateBindingError` / `422`), and rejecting stale-checkpoint / WAL
   truncation rollbacks (`RollbackDetectedError`).
6. `DurableDaStore` 1-bit flip tamper failing fresh startup closed (`DaIntegrityError` —
   matching `LIGHTNINGER-BETA-01` `SVC6`), missing blob detection, and path-traversal guard.
7. Equivocation detection & slashing bridge (`detect_and_build_slash`) compiling and
   executing live `DISPROVE_SHRINCS_EQUIVOCATION` Tapscript in `eval_tapscript` (positive
   slash + forged preimage negative control, both same-domain and cross-domain).
8. Comparable `VmResourceSnapshot` telemetry (`tracemalloc`, WAL/ledger/DA disk bytes,
   signature bytes, latency) and byte-deterministic JSON receipt (`sdk_core_vm.json`).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sdk.runtime import (  # noqa: E402
    DurableDaStore,
    SchemaTransitionHandler,
    ShrincsAppVm,
    TransitionHandler,
    VmSession,
    compute_outpoint_genesis_root,
)
from sdk.types import (  # noqa: E402
    APP_ID_TO_PROTOCOL_ID,
    CANONICAL_SENTINEL_ACTION,
    DEFAULT_BOUNDARY_FLAGS,
    INV_8_TYPED_SCHEMA_CONFORMANCE,
    INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
    SDK_INVARIANT_IDS,
    AppAuthorizationPolicy,
    AppId,
    AppTransition,
    AssetFlow,
    BackpressureQueueFullError,
    BrokenStateBindingError,
    BudgetExceededError,
    DaIntegrityError,
    HostilePolicyError,
    OutpointConcurrencyError,
    ReplayRejectedError,
    SchemaViolationError,
    SdkBoundaryFlags,
    SdkError,
    TransitionEnvelope,
    TypedStateSchema,
    VmResourceSnapshot,
    make_canonical_sentinel_state,
)
from state.profiles import (  # noqa: E402
    BXMSS_2_PROFILE,
    CONTRACT_BITVM_600,
    SHRINCS_SL_SIG_SIZE,
    WALLET_ACTIVE_600,
)
from unified.domain import DomainTag, ProtocolId  # noqa: E402
from unified.errors import (  # noqa: E402
    InvariantViolationError,
    RollbackDetectedError,
    UnifiedStateError,
)
from unified.lifecycle import (  # noqa: E402
    INV_1_MONOTONIC_EPOCH,
    INV_2_CONSERVATION_OF_VALUE,
    INV_3_UNIQUE_STATEFUL_LEAF,
    INV_4_CANONICAL_DOMAIN_SEPARATION,
    INV_5_PARENT_STATE_CONTINUITY,
    INV_6_NO_SILENT_STATELESS_CLIFF,
    INV_7_CRYPTOGRAPHIC_AUTHORIZATION,
    UnifiedSignRequest,
    compute_next_state_root,
)

RECEIPT_PATH = ROOT / "research" / "shrincvm09" / "results" / "sdk_core_vm.json"


def _build_standard_handlers() -> dict[AppId, SchemaTransitionHandler]:
    """Build deterministic typed handlers for all 6 `AppId` namespaces."""
    schemas = {
        AppId.RUBIN_STATE: TypedStateSchema(
            app_id=AppId.RUBIN_STATE,
            schema_version=1,
            required_fields={"step": int, "vault_root": str},
            optional_fields={"note": str},
        ),
        AppId.ARK: TypedStateSchema(
            app_id=AppId.ARK,
            schema_version=1,
            required_fields={"round_id": int, "vtxo_root": str},
            optional_fields={"forfeit_count": int},
        ),
        AppId.UTXOREF: TypedStateSchema(
            app_id=AppId.UTXOREF,
            schema_version=1,
            required_fields={"checkpoint_height": int, "payout_root": str},
            optional_fields={"freshness_blocks": int},
        ),
        AppId.LN_SETTLEMENT: TypedStateSchema(
            app_id=AppId.LN_SETTLEMENT,
            schema_version=1,
            required_fields={"channel_seq": int, "local_sat": int, "remote_sat": int},
            optional_fields={"oracle_price_usd": int},
        ),
        AppId.LIGHTNINGER_BETA: TypedStateSchema(
            app_id=AppId.LIGHTNINGER_BETA,
            schema_version=1,
            required_fields={"batch_slot": int, "channel_state_hash": str, "active": bool},
            optional_fields={"whir_profile": str},
        ),
        AppId.CUSTOM: TypedStateSchema(
            app_id=AppId.CUSTOM,
            schema_version=1,
            required_fields={"counter": int, "label": str},
            optional_fields={"tags": list},
        ),
    }
    return {app_id: SchemaTransitionHandler(schema) for app_id, schema in schemas.items()}


def _run_core_vm_suite() -> dict[str, Any]:
    """Execute the full deterministic SHRINCVM-09 Core VM verification suite."""
    handlers = _build_standard_handlers()

    with tempfile.TemporaryDirectory(prefix="shrincvm09-core-vm-") as tmp:
        base = Path(tmp)

        # ------------------------------------------------------------------
        # 1. Typed Schema, Canonical Sentinel Padding (AB5) & Hostile Policy
        # ------------------------------------------------------------------
        lb_schema = handlers[AppId.LIGHTNINGER_BETA].schema
        valid_state = {
            "batch_slot": 0,
            "channel_state_hash": "ab" * 32,
            "active": True,
            "whir_profile": "r1_f6_4_p16",
        }
        raw_a, dig_a = lb_schema.validate(valid_state)
        raw_b, dig_b = lb_schema.validate(dict(reversed(list(valid_state.items()))))
        assert raw_a == raw_b and dig_a == dig_b
        assert hashlib.sha256(raw_a).hexdigest() == dig_a

        sen_raw, sen_dig = lb_schema.validate(make_canonical_sentinel_state(), is_sentinel_pad=True)
        assert hashlib.sha256(sen_raw).hexdigest() == sen_dig

        forged_sentinel_cases = [
            ("forged_active_true", {**make_canonical_sentinel_state(), "active": True}),
            ("forged_delta_nonzero", {**make_canonical_sentinel_state(), "delta_sat": 100}),
            ("forged_extra_key", {**make_canonical_sentinel_state(), "smuggled": 1}),
            ("forged_wrong_tag", {**make_canonical_sentinel_state(), "pad_tag": "FAKE"}),
            ("forged_bool_as_int", {**make_canonical_sentinel_state(), "delta_sat": False}),
        ]
        forged_sentinel_rejected = 0
        for _, bad_s in forged_sentinel_cases:
            try:
                lb_schema.validate(bad_s, is_sentinel_pad=True)
            except SchemaViolationError as exc:
                assert exc.invariant_id == INV_8_TYPED_SCHEMA_CONFORMANCE
                forged_sentinel_rejected += 1
        assert forged_sentinel_rejected == len(forged_sentinel_cases)

        hostile_policy_cases: list[tuple[str, Any]] = [
            ("mainnet_allowed_network", lambda: AppAuthorizationPolicy(allowed_networks=("mainnet",))),
            ("testnet4_unapproved", lambda: AppAuthorizationPolicy(allowed_networks=("testnet4",))),
            ("reject_mainnet_false", lambda: AppAuthorizationPolicy(reject_mainnet=False)),
            ("hot_sig_600_cliff", lambda: AppAuthorizationPolicy(max_hot_sig_bytes=600)),
            ("upstream_verify_disabled", lambda: AppAuthorizationPolicy(require_upstream_verify=False)),
            ("zero_quorum_sites", lambda: AppAuthorizationPolicy(quorum_sites=0)),
            ("zero_max_value", lambda: AppAuthorizationPolicy(max_value_sat=0)),
            ("fee_exceeds_value", lambda: AppAuthorizationPolicy(max_value_sat=1000, max_fee_sat=1001)),
            ("boundary_custody_true", lambda: SdkBoundaryFlags(custody_authorized=True)),
            ("boundary_mainnet_true", lambda: SdkBoundaryFlags(mainnet_allowed=True)),
            ("boundary_testnet4_true", lambda: SdkBoundaryFlags(testnet4_deployment_approved=True)),
            ("boundary_whir_consensus_true", lambda: SdkBoundaryFlags(stock_consensus_verifies_whir_proof=True)),
        ]
        hostile_configs_rejected = 0
        for _, factory in hostile_policy_cases:
            try:
                factory()
            except HostilePolicyError as exc:
                assert exc.http_status == 403
                hostile_configs_rejected += 1
        assert hostile_configs_rejected == len(hostile_policy_cases)

        # ------------------------------------------------------------------
        # 2. All 9 Invariants: Positive 6-App Chain + 9 Isolated Negative Controls
        # ------------------------------------------------------------------
        vm_inv = ShrincsAppVm(
            base / "vm_invariants",
            policy=AppAuthorizationPolicy(
                allowed_networks=("regtest",),
                max_value_sat=5_000_000,
                max_fee_sat=5_000,
                max_queue_depth=8,
                max_hot_sig_bytes=599,
                component_policy="stateful_or_stateless",
                quorum_sites=3,
                require_upstream_verify=True,
                reject_mainnet=True,
            ),
            handlers=handlers,
            authority_id="shrincvm09-inv-authority",
            chain_id="shrincvm09-inv-chain",
        )

        app_specs: tuple[tuple[AppId, str, str, str, str, dict[str, Any], AssetFlow], ...] = (
            (
                AppId.RUBIN_STATE,
                "rubin-vault-09",
                f"{'11' * 32}:0",
                "state_operator",
                "advance_vault",
                {"step": 1, "vault_root": "a1" * 32, "note": "epoch-1"},
                AssetFlow(inputs_sat=(100_000,), outputs_sat=(99_000,), anchor_fee_sat=330, fee_sat=670),
            ),
            (
                AppId.ARK,
                "ark-round-09",
                f"{'22' * 32}:0",
                "asp",
                "refresh_round",
                {"round_id": 1, "vtxo_root": "b2" * 32, "forfeit_count": 2},
                AssetFlow(inputs_sat=(250_000,), outputs_sat=(248_500,), anchor_fee_sat=500, fee_sat=1_000),
            ),
            (
                AppId.UTXOREF,
                "utxoref-ckpt-09",
                f"{'33' * 32}:0",
                "checkpoint_signer",
                "seal_checkpoint",
                {"checkpoint_height": 100, "payout_root": "c3" * 32, "freshness_blocks": 6},
                AssetFlow(inputs_sat=(500_000,), outputs_sat=(499_000,), anchor_fee_sat=0, fee_sat=1_000),
            ),
            (
                AppId.LN_SETTLEMENT,
                "ln-channel-09",
                f"{'44' * 32}:0",
                "channel_long",
                "update_commitment",
                {"channel_seq": 1, "local_sat": 300_000, "remote_sat": 199_000, "oracle_price_usd": 95000},
                AssetFlow(inputs_sat=(500_000,), outputs_sat=(300_000, 199_000), anchor_fee_sat=330, fee_sat=670),
            ),
            (
                AppId.LIGHTNINGER_BETA,
                "lightninger-batch-09",
                f"{'55' * 32}:0",
                "batch_operator",
                "apply_channel_update",
                {"batch_slot": 0, "channel_state_hash": "d4" * 32, "active": True, "whir_profile": "r1_f6_4_p16"},
                AssetFlow(inputs_sat=(400_000,), outputs_sat=(399_000,), anchor_fee_sat=330, fee_sat=670),
            ),
            (
                AppId.CUSTOM,
                "custom-app-09",
                f"{'66' * 32}:0",
                "app_operator",
                "increment",
                {"counter": 1, "label": "custom-sdk-v9", "tags": ["pq", "shrincs"]},
                AssetFlow(inputs_sat=(50_000,), outputs_sat=(49_500,), anchor_fee_sat=0, fee_sat=500),
            ),
        )

        app_handles = {}
        app_commit_summaries: dict[str, Any] = {}
        for idx, (aid, cid, outpoint, role, action, state_in, flow) in enumerate(app_specs, start=1):
            h = vm_inv.register_contract(
                app_id=aid,
                contract_id=cid,
                funding_outpoint=outpoint,
                role=role,
                network="regtest",
                profile=CONTRACT_BITVM_600,
                component_policy="stateful_only",
                quorum_sites=3,
            )
            app_handles[aid] = (h, cid, outpoint)
            with vm_inv.open_session(aid, cid) as sess:
                res = sess.submit(
                    action=action,
                    state_input=state_in,
                    asset_flow=flow,
                    replay_nonce=f"pos-{aid.value}-01",
                )
                assert res.accepted and res.http_status == 200 and res.envelope is not None
                assert res.invariants_passed == SDK_INVARIANT_IDS
                assert res.envelope.sign_receipt.signature_bytes < 600
                assert res.envelope.sign_receipt.upstream_verified is True
                app_commit_summaries[aid.value] = {
                    "domain_wire": res.envelope.domain_tag.to_str(),
                    "envelope_sha256": res.envelope.envelope_sha256,
                    "epoch": res.epoch,
                    "protocol": res.envelope.domain_tag.protocol.value,
                    "signature_bytes": res.envelope.sign_receipt.signature_bytes,
                    "slot": res.envelope.sign_receipt.slot,
                    "tier": res.envelope.sign_receipt.tier,
                    "upstream_verified": res.envelope.sign_receipt.upstream_verified,
                }

        # Add one canonical zero-effect sentinel padding slot on LIGHTNINGER_BETA (slot 7)
        with vm_inv.open_session(AppId.LIGHTNINGER_BETA, "lightninger-batch-09") as lb_sess:
            sen_res = lb_sess.submit_sentinel_pad(replay_nonce="pos-lightninger-sentinel-01")
            assert sen_res.accepted and sen_res.envelope is not None
            assert sen_res.envelope.transition.is_sentinel_pad is True
            assert sen_res.envelope.transition.asset_flow.is_zero_effect is True
            assert sen_res.envelope.sign_receipt.signature_bytes < 600

        batch_pos = vm_inv.export_batch_receipt()
        assert batch_pos.committed_count == 7
        assert batch_pos.sentinel_pad_count == 1
        assert batch_pos.all_sigs_under_600_bytes is True
        assert batch_pos.all_upstream_verified is True
        assert batch_pos.batch_receipt.audit_result["ok"] is True

        # --- 9 Isolated Adversarial Negative Controls (INV-1 through INV-9) ---
        neg_controls: dict[str, dict[str, Any]] = {}
        head_epoch_before = vm_inv.current_epoch
        head_root_before = vm_inv.checker.current_head_root_hex

        lb_h, lb_cid, lb_op = app_handles[AppId.LIGHTNINGER_BETA]
        _, lb_tip = vm_inv.lane_tip(lb_op)
        custom_h, custom_cid, custom_op = app_handles[AppId.CUSTOM]
        _, custom_tip = vm_inv.lane_tip(custom_op)

        # Helper to sign an external envelope directly on authority for negative controls
        def _build_signed_env(
            tr: AppTransition,
            handle_obj,
            *,
            domain_override: DomainTag | None = None,
            forced_slot: int | None = None,
            receipt_override=None,
            next_root_override: str | None = None,
        ) -> TransitionEnvelope:
            _, s_sha = handlers[tr.app_id].schema.validate(tr.next_state, is_sentinel_pad=tr.is_sentinel_pad)
            payload = tr.canonical_payload_bytes(s_sha)
            dom = domain_override if domain_override is not None else handle_obj.domain
            if receipt_override is not None:
                rec = receipt_override
            elif forced_slot is not None:
                rec = vm_inv.authority.unsafe_sign_forced_slot_for_equivocation_test(
                    handle_obj.contract_key, dom, payload, forced_slot=forced_slot
                )
            else:
                rec = vm_inv.authority.sign(
                    UnifiedSignRequest(
                        contract_key=handle_obj.contract_key,
                        domain=dom,
                        payload=payload,
                        fencing_epoch=vm_inv.authority.current_fencing_epoch(handle_obj.contract_key),
                        allow_delayed_stateless_recovery=tr.delayed_recovery,
                    )
                )
            nxt = (
                next_root_override
                if next_root_override is not None
                else compute_next_state_root(
                    tr.prev_state_root,
                    dom,
                    tr.epoch,
                    payload,
                    tr.asset_flow.inputs_sat,
                    tr.asset_flow.outputs_sat,
                    tr.asset_flow.total_fees,
                )
            )
            return TransitionEnvelope(
                transition=tr,
                next_state_root=nxt,
                domain_tag=dom,
                sign_receipt=rec,
                state_payload_sha256=s_sha,
            )

        # INV-1: Non-monotonic duplicate epoch
        tr_inv1 = AppTransition(
            app_id=AppId.CUSTOM,
            contract_id=custom_cid,
            funding_outpoint=custom_op,
            epoch=head_epoch_before,  # duplicate!
            action="increment",
            prev_state_root=custom_tip,
            next_state={"counter": 2, "label": "bad-epoch"},
            asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
            replay_nonce="neg-inv1-epoch",
        )
        try:
            vm_inv.admit_pending(tr_inv1)
            raise AssertionError("INV-1 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_1_MONOTONIC_EPOCH
            neg_controls[INV_1_MONOTONIC_EPOCH] = {"rejected": True, "caught_id": exc.invariant_id}

        # INV-2: Non-conserving value (outputs + anchor_fee + fee != inputs)
        tr_inv2 = AppTransition(
            app_id=AppId.CUSTOM,
            contract_id=custom_cid,
            funding_outpoint=custom_op,
            epoch=head_epoch_before + 1,
            action="increment",
            prev_state_root=custom_tip,
            next_state={"counter": 2, "label": "inflated"},
            asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_900,), anchor_fee_sat=330, fee_sat=100),
            replay_nonce="neg-inv2-value",
        )
        try:
            vm_inv.admit_pending(tr_inv2)
            raise AssertionError("INV-2 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_2_CONSERVATION_OF_VALUE
            neg_controls[INV_2_CONSERVATION_OF_VALUE] = {"rejected": True, "caught_id": exc.invariant_id}

        # INV-3: Reused stateful leaf (forced slot 0 on LIGHTNINGER_BETA)
        tr_inv3 = AppTransition(
            app_id=AppId.LIGHTNINGER_BETA,
            contract_id=lb_cid,
            funding_outpoint=lb_op,
            epoch=head_epoch_before + 1,
            action="apply_channel_update",
            prev_state_root=lb_tip,
            next_state={"batch_slot": 2, "channel_state_hash": "e5" * 32, "active": True},
            asset_flow=AssetFlow(inputs_sat=(20_000,), outputs_sat=(19_500,), fee_sat=500),
            replay_nonce="neg-inv3-leaf-reuse",
        )
        env_inv3 = _build_signed_env(tr_inv3, lb_h, forced_slot=0)
        try:
            vm_inv.verify_and_apply_external_envelope(env_inv3)
            raise AssertionError("INV-3 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_3_UNIQUE_STATEFUL_LEAF
            neg_controls[INV_3_UNIQUE_STATEFUL_LEAF] = {"rejected": True, "caught_id": exc.invariant_id}

        # INV-4: Domain mismatch between envelope and registered contract
        tr_inv4 = AppTransition(
            app_id=AppId.LIGHTNINGER_BETA,
            contract_id=lb_cid,
            funding_outpoint=lb_op,
            epoch=head_epoch_before + 1,
            action="apply_channel_update",
            prev_state_root=lb_tip,
            next_state={"batch_slot": 3, "channel_state_hash": "f6" * 32, "active": True},
            asset_flow=AssetFlow(inputs_sat=(20_000,), outputs_sat=(19_500,), fee_sat=500),
            replay_nonce="neg-inv4-domain",
        )
        wrong_domain = AppId.ARK.build_domain_tag(role="asp", network="regtest", contract_id=lb_cid)
        env_inv4 = _build_signed_env(tr_inv4, lb_h, domain_override=wrong_domain, forced_slot=4)
        try:
            vm_inv.verify_and_apply_external_envelope(env_inv4)
            raise AssertionError("INV-4 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_4_CANONICAL_DOMAIN_SEPARATION
            neg_controls[INV_4_CANONICAL_DOMAIN_SEPARATION] = {"rejected": True, "caught_id": exc.invariant_id}

        # INV-5: Broken parent state continuity / tampered next_state_root
        tr_inv5 = AppTransition(
            app_id=AppId.LIGHTNINGER_BETA,
            contract_id=lb_cid,
            funding_outpoint=lb_op,
            epoch=head_epoch_before + 1,
            action="apply_channel_update",
            prev_state_root=lb_tip,
            next_state={"batch_slot": 4, "channel_state_hash": "12" * 32, "active": True},
            asset_flow=AssetFlow(inputs_sat=(20_000,), outputs_sat=(19_500,), fee_sat=500),
            replay_nonce="neg-inv5-continuity",
        )
        env_inv5 = _build_signed_env(tr_inv5, lb_h, forced_slot=5, next_root_override="ee" * 32)
        try:
            vm_inv.verify_and_apply_external_envelope(env_inv5)
            raise AssertionError("INV-5 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_5_PARENT_STATE_CONTINUITY
            neg_controls[INV_5_PARENT_STATE_CONTINUITY] = {"rejected": True, "caught_id": exc.invariant_id}

        # INV-6: Silent stateless cliff (5,777 B) without delayed_recovery=True
        sl_op = f"{'77' * 32}:0"
        sl_h = vm_inv.register_contract(
            app_id=AppId.CUSTOM,
            contract_id="custom-sl-cliff-09",
            funding_outpoint=sl_op,
            role="recovery",
            network="regtest",
            profile=BXMSS_2_PROFILE,
            component_policy="stateful_or_stateless",
            quorum_sites=3,
        )
        vm_inv.authority.mark_exhausted(sl_h.contract_key)
        _, sl_tip = vm_inv.lane_tip(sl_op)
        tr_inv6 = AppTransition(
            app_id=AppId.CUSTOM,
            contract_id="custom-sl-cliff-09",
            funding_outpoint=sl_op,
            epoch=head_epoch_before + 1,
            action="increment",
            prev_state_root=sl_tip,
            next_state={"counter": 9, "label": "silent-cliff"},
            asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
            replay_nonce="neg-inv6-stateless-cliff",
            delayed_recovery=False,
        )
        _, s_sha6 = handlers[AppId.CUSTOM].schema.validate(tr_inv6.next_state)
        sl_receipt = vm_inv.authority.sign(
            UnifiedSignRequest(
                contract_key=sl_h.contract_key,
                domain=sl_h.domain,
                payload=tr_inv6.canonical_payload_bytes(s_sha6),
                allow_delayed_stateless_recovery=True,
            )
        )
        assert sl_receipt.signature_bytes == SHRINCS_SL_SIG_SIZE == 5777
        env_inv6 = _build_signed_env(tr_inv6, sl_h, receipt_override=sl_receipt)
        try:
            vm_inv.verify_and_apply_external_envelope(env_inv6)
            raise AssertionError("INV-6 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_6_NO_SILENT_STATELESS_CLIFF
            neg_controls[INV_6_NO_SILENT_STATELESS_CLIFF] = {
                "rejected": True,
                "caught_id": exc.invariant_id,
                "rejected_stateless_bytes": sl_receipt.signature_bytes,
            }

        # INV-7: Mutated SHRINCS signature bytes rejected by upstream shrincs_verify
        tr_inv7 = AppTransition(
            app_id=AppId.LIGHTNINGER_BETA,
            contract_id=lb_cid,
            funding_outpoint=lb_op,
            epoch=head_epoch_before + 1,
            action="apply_channel_update",
            prev_state_root=lb_tip,
            next_state={"batch_slot": 5, "channel_state_hash": "34" * 32, "active": True},
            asset_flow=AssetFlow(inputs_sat=(20_000,), outputs_sat=(19_500,), fee_sat=500),
            replay_nonce="neg-inv7-bad-sig",
        )
        good_env7 = _build_signed_env(tr_inv7, lb_h, forced_slot=6)
        mut_sig = good_env7.sign_receipt.signature[:-1] + bytes([good_env7.sign_receipt.signature[-1] ^ 0xFF])
        bad_rec7 = dataclasses.replace(
            good_env7.sign_receipt,
            signature_hex=mut_sig.hex(),
            signature_sha256=hashlib.sha256(mut_sig).hexdigest(),
        )
        env_inv7 = dataclasses.replace(good_env7, sign_receipt=bad_rec7)
        try:
            vm_inv.verify_and_apply_external_envelope(env_inv7)
            raise AssertionError("INV-7 should have failed")
        except InvariantViolationError as exc:
            assert exc.invariant_id == INV_7_CRYPTOGRAPHIC_AUTHORIZATION
            neg_controls[INV_7_CRYPTOGRAPHIC_AUTHORIZATION] = {"rejected": True, "caught_id": exc.invariant_id}

        # INV-8: Forged sentinel pad slot with non-zero asset flow (AB5!)
        tr_inv8 = AppTransition(
            app_id=AppId.LIGHTNINGER_BETA,
            contract_id=lb_cid,
            funding_outpoint=lb_op,
            epoch=head_epoch_before + 1,
            action=CANONICAL_SENTINEL_ACTION,
            prev_state_root=lb_tip,
            next_state=make_canonical_sentinel_state(),
            asset_flow=AssetFlow(inputs_sat=(1_000,), outputs_sat=(1_000,), fee_sat=0),
            replay_nonce="neg-inv8-forged-sentinel",
            is_sentinel_pad=True,
        )
        try:
            vm_inv.admit_pending(tr_inv8)
            raise AssertionError("INV-8 should have failed")
        except SchemaViolationError as exc:
            assert exc.invariant_id == INV_8_TYPED_SCHEMA_CONFORMANCE
            assert exc.http_status == 422
            neg_controls[INV_8_TYPED_SCHEMA_CONFORMANCE] = {
                "rejected": True,
                "caught_id": exc.invariant_id,
                "http_status": exc.http_status,
            }

        # INV-9: Replay nonce + value budget + fee budget + broken causal binding
        tr_inv9_replay = AppTransition(
            app_id=AppId.CUSTOM,
            contract_id=custom_cid,
            funding_outpoint=custom_op,
            epoch=head_epoch_before + 1,
            action="increment",
            prev_state_root=custom_tip,
            next_state={"counter": 2, "label": "replay"},
            asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
            replay_nonce="pos-custom-01",  # already committed!
        )
        try:
            vm_inv.admit_pending(tr_inv9_replay)
            raise AssertionError("INV-9 replay should have failed")
        except ReplayRejectedError as exc:
            assert exc.invariant_id == INV_9_REPLAY_NONCE_AND_BUDGET_GUARD
            assert exc.http_status == 409

        tr_inv9_val_cap = AppTransition(
            app_id=AppId.CUSTOM,
            contract_id=custom_cid,
            funding_outpoint=custom_op,
            epoch=head_epoch_before + 1,
            action="increment",
            prev_state_root=custom_tip,
            next_state={"counter": 2, "label": "value-cap"},
            asset_flow=AssetFlow(inputs_sat=(5_000_001,), outputs_sat=(5_000_001,), fee_sat=0),
            replay_nonce="neg-inv9-val-cap",
        )
        try:
            vm_inv.admit_pending(tr_inv9_val_cap)
            raise AssertionError("INV-9 value budget should have failed")
        except BudgetExceededError as exc:
            assert exc.budget_kind == "value" and exc.http_status == 422

        tr_inv9_fee_cap = AppTransition(
            app_id=AppId.CUSTOM,
            contract_id=custom_cid,
            funding_outpoint=custom_op,
            epoch=head_epoch_before + 1,
            action="increment",
            prev_state_root=custom_tip,
            next_state={"counter": 2, "label": "fee-cap"},
            asset_flow=AssetFlow(inputs_sat=(20_000,), outputs_sat=(14_000,), anchor_fee_sat=1_000, fee_sat=5_000),
            replay_nonce="neg-inv9-fee-cap",
        )
        try:
            vm_inv.admit_pending(tr_inv9_fee_cap)
            raise AssertionError("INV-9 fee budget should have failed")
        except BudgetExceededError as exc:
            assert exc.budget_kind == "fee" and exc.http_status == 422

        neg_controls[INV_9_REPLAY_NONCE_AND_BUDGET_GUARD] = {
            "rejected": True,
            "caught_id": INV_9_REPLAY_NONCE_AND_BUDGET_GUARD,
            "replay_http_status": 409,
            "value_budget_http_status": 422,
            "fee_budget_http_status": 422,
        }

        # Atomic safety: ZERO mutation across all 9 negative controls!
        assert vm_inv.current_epoch == head_epoch_before
        assert vm_inv.checker.current_head_root_hex == head_root_before
        assert len(neg_controls) == 9

        # ------------------------------------------------------------------
        # 3. Bounded Queue Backpressure ([202, 202, 202, 429]) & Outpoint Lane Lock
        # ------------------------------------------------------------------
        vm_q = ShrincsAppVm(
            base / "vm_backpressure",
            policy=AppAuthorizationPolicy(max_queue_depth=3),
            handlers=handlers,
            authority_id="shrincvm09-bp-authority",
            chain_id="shrincvm09-bp-chain",
        )
        bp_statuses: list[int] = []
        bp_outpoints = [f"{(0x80 + i):02x}" * 32 + f":{i}" for i in range(4)]
        for i, op in enumerate(bp_outpoints):
            cid = f"bp-channel-{i:02d}"
            vm_q.register_contract(AppId.LIGHTNINGER_BETA, cid, op, role="batch_operator", network="regtest")
            _, tip = vm_q.lane_tip(op)
            tr = AppTransition(
                app_id=AppId.LIGHTNINGER_BETA,
                contract_id=cid,
                funding_outpoint=op,
                epoch=i + 1,
                action="apply_channel_update",
                prev_state_root=tip,
                next_state={"batch_slot": i, "channel_state_hash": f"{(0x10 + i):02x}" * 32, "active": True},
                asset_flow=AssetFlow(inputs_sat=(50_000,), outputs_sat=(49_500,), fee_sat=500),
                replay_nonce=f"bp-nonce-{i}",
            )
            try:
                res = vm_q.admit_pending(tr)
                bp_statuses.append(res.http_status)
            except BackpressureQueueFullError as exc:
                bp_statuses.append(exc.http_status)
        assert bp_statuses == [202, 202, 202, 429]

        # Overlapping pending admission on same outpoint (once slot freed) -> 409 OutpointConcurrencyError
        committed_first = vm_q.commit_pending(limit=1)
        assert len(committed_first) == 1 and committed_first[0].http_status == 200
        _, tip1 = vm_q.lane_tip(bp_outpoints[1])
        outpoint_conflict_status = 0
        try:
            vm_q.admit_pending(
                AppTransition(
                    app_id=AppId.LIGHTNINGER_BETA,
                    contract_id="bp-channel-01",
                    funding_outpoint=bp_outpoints[1],
                    epoch=vm_q.next_epoch,
                    action="apply_channel_update",
                    prev_state_root=tip1,
                    next_state={"batch_slot": 99, "channel_state_hash": "99" * 32, "active": True},
                    asset_flow=AssetFlow(inputs_sat=(50_000,), outputs_sat=(49_500,), fee_sat=500),
                    replay_nonce="bp-overlap-same-outpoint",
                )
            )
        except OutpointConcurrencyError as exc:
            outpoint_conflict_status = exc.http_status
        assert outpoint_conflict_status == 409

        # ------------------------------------------------------------------
        # 4. Abrupt Crash + Fresh Restart Recovery (596 B Reserve Leaf Escalation,
        #    Pending WAL Drain, Cross-Restart Replay & Rollback Rejection)
        # ------------------------------------------------------------------
        crash_dir = base / "vm_crash_recovery"
        crash_op = f"{'99' * 32}:0"
        vm_c1 = ShrincsAppVm(
            crash_dir,
            policy=AppAuthorizationPolicy(max_queue_depth=4),
            handlers=handlers,
            authority_id="shrincvm09-crash-auth",
            chain_id="shrincvm09-crash-chain",
        )
        h_crash = vm_c1.register_contract(
            AppId.LIGHTNINGER_BETA,
            "lb-crash-01",
            crash_op,
            role="batch_operator",
            network="regtest",
            profile=CONTRACT_BITVM_600,
        )

        # Commit tx1 on primary slot 0 (564 B)
        with vm_c1.open_session(AppId.LIGHTNINGER_BETA, "lb-crash-01") as csess:
            c_res1 = csess.submit(
                action="apply_channel_update",
                state_input={"batch_slot": 0, "channel_state_hash": "aa" * 32, "active": True},
                asset_flow=AssetFlow(inputs_sat=(100_000,), outputs_sat=(99_000,), anchor_fee_sat=330, fee_sat=670),
                replay_nonce="crash-nonce-01",
            )
            assert c_res1.envelope is not None
            assert c_res1.envelope.sign_receipt.slot == 0
            assert c_res1.envelope.sign_receipt.tier == "primary"
            assert c_res1.envelope.sign_receipt.signature_bytes == 564

            # Admit tx2 into app_wal.jsonl (pending!) BEFORE abrupt crash
            tr_pending = csess.prepare(
                action="apply_channel_update",
                state_input={"batch_slot": 1, "channel_state_hash": "bb" * 32, "active": True},
                asset_flow=AssetFlow(inputs_sat=(99_000,), outputs_sat=(98_000,), anchor_fee_sat=330, fee_sat=670),
                replay_nonce="crash-nonce-02",
            )
            admit_c2 = csess.admit(tr_pending)
            assert admit_c2.http_status == 202

        stale_wal_seq = vm_c1.app_wal.sequence - 1
        # Crash abruptly while stranding primary slot 1 (564 B)!
        crash_info = vm_c1.simulate_abrupt_crash(
            strand_contract_keys=(h_crash.contract_key,),
            reason="simulated_power_loss_after_reserve",
        )
        assert crash_info["stranded_contracts"][0]["stranded_slot"] == 1

        # Stale checkpoint rollback attempt rejected fail-closed!
        stale_ckpt_rejected = False
        try:
            ShrincsAppVm.restart_and_recover(
                crash_dir,
                handlers=handlers,
                policy=AppAuthorizationPolicy(max_queue_depth=4),
                authority_id="shrincvm09-crash-auth",
                chain_id="shrincvm09-crash-chain",
                checkpoint_seq=stale_wal_seq,
            )
        except RollbackDetectedError:
            stale_ckpt_rejected = True
        assert stale_ckpt_rejected

        # Fresh restart + automatic pending WAL drain onto 596 B reserve leaf (slot 2)!
        vm_c2, rec_report = ShrincsAppVm.restart_and_recover(
            crash_dir,
            handlers=handlers,
            policy=AppAuthorizationPolicy(max_queue_depth=4),
            authority_id="shrincvm09-crash-auth",
            chain_id="shrincvm09-crash-chain",
        )
        assert rec_report.status == "RECOVERED"
        assert rec_report.pending_drained_count == 1
        assert rec_report.stranded_slots_by_contract[h_crash.contract_key] == [1]
        assert h_crash.contract_key in rec_report.escalated_contracts
        assert rec_report.stateless_cliff_avoided is True
        assert rec_report.ledger_integrity_ok is True

        drained_env = rec_report.drained_results[0].envelope
        assert drained_env is not None
        assert drained_env.sign_receipt.slot == 2
        assert drained_env.sign_receipt.tier == "reserve"
        assert drained_env.sign_receipt.signature_bytes == 596
        assert drained_env.sign_receipt.upstream_verified is True

        # Cross-restart replay of pre-crash nonce rejected with ReplayRejectedError (409)
        _, tip_after_rec = vm_c2.lane_tip(crash_op)
        cross_restart_replay_status = 0
        try:
            vm_c2.admit_pending(
                AppTransition(
                    app_id=AppId.LIGHTNINGER_BETA,
                    contract_id="lb-crash-01",
                    funding_outpoint=crash_op,
                    epoch=vm_c2.next_epoch,
                    action="apply_channel_update",
                    prev_state_root=tip_after_rec,
                    next_state={"batch_slot": 2, "channel_state_hash": "cc" * 32, "active": True},
                    asset_flow=AssetFlow(inputs_sat=(98_000,), outputs_sat=(97_500,), fee_sat=500),
                    replay_nonce="crash-nonce-01",  # committed BEFORE crash!
                )
            )
        except ReplayRejectedError as exc:
            cross_restart_replay_status = exc.http_status
        assert cross_restart_replay_status == 409

        # Cross-restart broken state binding rejected with BrokenStateBindingError (422)
        broken_binding_status = 0
        try:
            vm_c2.admit_pending(
                AppTransition(
                    app_id=AppId.LIGHTNINGER_BETA,
                    contract_id="lb-crash-01",
                    funding_outpoint=crash_op,
                    epoch=vm_c2.next_epoch,
                    action="apply_channel_update",
                    prev_state_root=c_res1.envelope.next_state_root,  # stale tip before drained tx2!
                    next_state={"batch_slot": 2, "channel_state_hash": "cc" * 32, "active": True},
                    asset_flow=AssetFlow(inputs_sat=(98_000,), outputs_sat=(97_500,), fee_sat=500),
                    replay_nonce="crash-nonce-03-bad-tip",
                )
            )
        except BrokenStateBindingError as exc:
            broken_binding_status = exc.http_status
        assert broken_binding_status == 422

        # Fresh post-recovery transition succeeds on reserve slot 3 (596 B)
        with vm_c2.open_session(AppId.LIGHTNINGER_BETA, "lb-crash-01") as c2_sess:
            c_res3, snap_c3 = vm_c2.measure_operation(
                "post_recovery_commit",
                lambda: c2_sess.submit(
                    action="apply_channel_update",
                    state_input={"batch_slot": 2, "channel_state_hash": "cc" * 32, "active": True},
                    asset_flow=AssetFlow(inputs_sat=(98_000,), outputs_sat=(97_000,), anchor_fee_sat=330, fee_sat=670),
                    replay_nonce="crash-nonce-03",
                ),
            )
            assert c_res3.envelope is not None
            assert c_res3.envelope.sign_receipt.slot == 3
            assert c_res3.envelope.sign_receipt.signature_bytes == 596
            assert snap_c3.signature_bytes == 596
            assert snap_c3.total_disk_bytes == (
                snap_c3.wal_disk_bytes + snap_c3.ledger_disk_bytes + snap_c3.da_disk_bytes
            )

        recovered_batch = vm_c2.export_batch_receipt()
        assert recovered_batch.committed_count == 3
        assert recovered_batch.batch_receipt.audit_result["ok"] is True

        # ------------------------------------------------------------------
        # 5. 1-Bit DA Blob Tamper Failing Fresh Startup Closed (SVC6)
        # ------------------------------------------------------------------
        target_da_sha = drained_env.da_blob_sha256
        assert target_da_sha is not None
        blob_file = vm_c2.da_store.blob_path(target_da_sha)
        orig_blob = blob_file.read_bytes()
        flipped_blob = bytes([orig_blob[0] ^ 0x01]) + orig_blob[1:]
        blob_file.write_bytes(flipped_blob)

        da_1bit_tamper_rejected = False
        da_error_code = ""
        try:
            ShrincsAppVm.restart_and_recover(
                crash_dir,
                handlers=handlers,
                policy=AppAuthorizationPolicy(max_queue_depth=4),
                authority_id="shrincvm09-crash-auth",
                chain_id="shrincvm09-crash-chain",
            )
        except DaIntegrityError as exc:
            da_1bit_tamper_rejected = True
            da_error_code = exc.code
        assert da_1bit_tamper_rejected and da_error_code == "DA_BLOB_HASH_MISMATCH"
        blob_file.write_bytes(orig_blob)

        # ------------------------------------------------------------------
        # 6. Equivocation Detection & DISPROVE_SHRINCS_EQUIVOCATION Tapscript Slash
        # ------------------------------------------------------------------
        vm_eq = ShrincsAppVm(
            base / "vm_equivocation",
            handlers=handlers,
            authority_id="shrincvm09-eq-auth",
            chain_id="shrincvm09-eq-chain",
        )
        eq_op = f"{'ab' * 32}:0"
        h_eq = vm_eq.register_contract(
            AppId.LN_SETTLEMENT,
            "ln-slash-09",
            eq_op,
            role="channel_long",
            network="regtest",
            profile=CONTRACT_BITVM_600,
        )
        with vm_eq.open_session(AppId.LN_SETTLEMENT, "ln-slash-09") as eq_sess:
            eq_res_a = eq_sess.submit(
                action="update_commitment",
                state_input={"channel_seq": 1, "local_sat": 200_000, "remote_sat": 100_000},
                asset_flow=AssetFlow(inputs_sat=(301_000,), outputs_sat=(200_000, 100_000), fee_sat=1_000),
                replay_nonce="eq-nonce-a",
            )
            assert eq_res_a.envelope is not None

        forged_rec_b = vm_eq.authority.unsafe_sign_forced_slot_for_equivocation_test(
            h_eq.contract_key,
            h_eq.domain,
            b"SHRINCVM09-CONFLICTING-COMMITMENT-B",
            forced_slot=eq_res_a.envelope.sign_receipt.slot,
        )
        slash_res = vm_eq.detect_and_build_slash(eq_res_a.envelope, forged_rec_b, evaluate_tapscript=True)
        assert slash_res["equivocation_detected"] is True
        assert slash_res["eval_tapscript_positive_ok"] is True
        assert slash_res["eval_tapscript_forged_preimage_ok"] is False

        disk_summary_c2 = vm_c2.disk_usage_bytes()

        return {
            "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
            "campaign": "SHRINCVM-09",
            "crash_recovery_and_da": {
                "broken_state_binding_http_status": broken_binding_status,
                "cross_restart_replay_http_status": cross_restart_replay_status,
                "da_1bit_tamper_error_code": da_error_code,
                "da_1bit_tamper_rejected_fail_closed": da_1bit_tamper_rejected,
                "da_blobs_verified_on_restart": rec_report.da_blobs_verified,
                "disk_bytes_post_recovery": disk_summary_c2,
                "drained_sig_bytes": drained_env.sign_receipt.signature_bytes,
                "drained_slot": drained_env.sign_receipt.slot,
                "drained_tier": drained_env.sign_receipt.tier,
                "drained_upstream_verified": drained_env.sign_receipt.upstream_verified,
                "escalated_to_reserve": h_crash.contract_key in rec_report.escalated_contracts,
                "ledger_integrity_ok": rec_report.ledger_integrity_ok,
                "pending_drained_count": rec_report.pending_drained_count,
                "post_recovery_batch_count": recovered_batch.committed_count,
                "post_recovery_batch_merkle_root_hex": recovered_batch.batch_merkle_root_hex,
                "pre_crash_primary_sig_bytes": c_res1.envelope.sign_receipt.signature_bytes,
                "stale_checkpoint_rollback_rejected": stale_ckpt_rejected,
                "stateless_cliff_avoided": rec_report.stateless_cliff_avoided,
                "stateless_cliff_bytes": SHRINCS_SL_SIG_SIZE,
                "stranded_primary_slots": rec_report.stranded_slots_by_contract[h_crash.contract_key],
            },
            "equivocation_slashing": {
                "chain_index": slash_res["chain_index"],
                "digit_a": slash_res["digit_a"],
                "digit_b": slash_res["digit_b"],
                "equivocation_detected": slash_res["equivocation_detected"],
                "eval_tapscript_forged_preimage_ok": slash_res["eval_tapscript_forged_preimage_ok"],
                "eval_tapscript_positive_ok": slash_res["eval_tapscript_positive_ok"],
                "leaf_height": slash_res["leaf_height"],
                "leaf_index": slash_res["leaf_index"],
                "preimage_16B_hex": slash_res["preimage_16B_hex"],
                "sf_root_hex": slash_res["sf_root_hex"],
                "step_prev": slash_res["step_prev"],
                "tapscript_bytes": slash_res["tapscript_bytes"],
                "tapscript_leaf_name": slash_res["tapscript_leaf_name"],
                "tapscript_peak_stack": slash_res["tapscript_peak_stack"],
            },
            "evidence_class": "executed",
            "invariants_enforced": list(SDK_INVARIANT_IDS),
            "module": "wt1_core_vm",
            "multi_app_positive_chain": {
                "all_sigs_under_600_bytes": batch_pos.all_sigs_under_600_bytes,
                "all_upstream_verified": batch_pos.all_upstream_verified,
                "apps": app_commit_summaries,
                "batch_audit_ok": batch_pos.batch_receipt.audit_result["ok"],
                "batch_merkle_root_hex": batch_pos.batch_merkle_root_hex,
                "committed_count": batch_pos.committed_count,
                "da_blobs_verified": batch_pos.da_blobs_verified,
                "final_root_hex": batch_pos.final_root_hex,
                "initial_root_hex": batch_pos.initial_root_hex,
                "sentinel_pad_count": batch_pos.sentinel_pad_count,
            },
            "negative_controls": {
                "controls": neg_controls,
                "isolated_invariants_rejected": len(neg_controls),
            },
            "policy_and_schema": {
                "app_id_protocol_bijection_count": len(set(APP_ID_TO_PROTOCOL_ID.values())),
                "canonical_sentinel_sha256": sen_dig,
                "forged_sentinel_cases_rejected": forged_sentinel_rejected,
                "hostile_configs_rejected": hostile_configs_rejected,
                "schema_determinism_sha256": dig_a,
            },
            "queue_backpressure_and_lanes": {
                "max_queue_depth": 3,
                "observed_http_statuses": bp_statuses,
                "outpoint_overlap_http_status": outpoint_conflict_status,
            },
            "status": "PASS",
            "upstream_shrincs_verified": True,
        }


def write_deterministic_receipt(path: Path = RECEIPT_PATH) -> dict[str, Any]:
    """Run the deterministic Core VM suite and write canonical JSON receipt."""
    receipt = _run_core_vm_suite()
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.write_text(rendered, encoding="ascii", newline="\n")
    return receipt


class TestShrincVm09CoreVm(unittest.TestCase):
    """Unit and integration tests for SHRINCVM-09 Core VM (`sdk/types.py`, `sdk/runtime.py`)."""

    def test_app_id_bijection_and_domain_tags(self) -> None:
        self.assertEqual(len(AppId), 6)
        mapped = [aid.to_protocol_id() for aid in AppId]
        self.assertEqual(len(set(mapped)), len(AppId))
        for aid in AppId:
            tag = aid.build_domain_tag(role="operator", network="regtest", contract_id=f"c-{aid.value}")
            self.assertEqual(DomainTag.parse(tag.to_bytes()), tag)
            self.assertEqual(tag.protocol, aid.to_protocol_id())

    def test_asset_flow_validation_and_conservation(self) -> None:
        flow = AssetFlow(inputs_sat=(50_000, 50_000), outputs_sat=(98_500,), anchor_fee_sat=330, fee_sat=1_170)
        self.assertEqual(flow.total_in, 100_000)
        self.assertEqual(flow.total_out, 98_500)
        self.assertEqual(flow.total_fees, 1_500)
        self.assertTrue(flow.is_conserved)
        self.assertFalse(flow.is_zero_effect)

        unbalanced = AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_000,), anchor_fee_sat=330, fee_sat=500)
        self.assertFalse(unbalanced.is_conserved)

        zero_flow = AssetFlow(inputs_sat=(), outputs_sat=(), anchor_fee_sat=0, fee_sat=0)
        self.assertTrue(zero_flow.is_conserved)
        self.assertTrue(zero_flow.is_zero_effect)

        # Negative and bool-as-int values rejected
        with self.assertRaises(SchemaViolationError):
            AssetFlow(inputs_sat=(-1,), outputs_sat=(0,))
        with self.assertRaises(SchemaViolationError):
            AssetFlow(inputs_sat=(True,), outputs_sat=(1,))
        with self.assertRaises(SchemaViolationError):
            AssetFlow(inputs_sat=(100,), outputs_sat=(100,), anchor_fee_sat=-1)
        with self.assertRaises(SchemaViolationError):
            AssetFlow(inputs_sat=(100,), outputs_sat=(100,), fee_sat=False)

    def test_typed_schema_and_sentinel_padding(self) -> None:
        schema = TypedStateSchema(
            app_id=AppId.RUBIN_STATE,
            schema_version=1,
            required_fields={"step": int, "vault_root": str},
            optional_fields={"memo": str},
        )
        raw1, dig1 = schema.validate({"step": 1, "vault_root": "ab" * 32})
        raw2, dig2 = schema.validate({"vault_root": "ab" * 32, "step": 1})
        self.assertEqual(raw1, raw2)
        self.assertEqual(dig1, dig2)
        self.assertEqual(hashlib.sha256(raw1).hexdigest(), dig1)

        # Missing required field
        with self.assertRaises(SchemaViolationError):
            schema.validate({"step": 1})
        # Extra unknown field rejected
        with self.assertRaises(SchemaViolationError):
            schema.validate({"step": 1, "vault_root": "ab" * 32, "evil": 1})
        # Bool rejected for int field
        with self.assertRaises(SchemaViolationError):
            schema.validate({"step": True, "vault_root": "ab" * 32})
        # Bad optional field type
        with self.assertRaises(SchemaViolationError):
            schema.validate({"step": 1, "vault_root": "ab" * 32, "memo": 123})

        # Canonical sentinel pad positive & forged negative controls
        s_raw, s_dig = schema.validate(make_canonical_sentinel_state(), is_sentinel_pad=True)
        self.assertEqual(hashlib.sha256(s_raw).hexdigest(), s_dig)
        with self.assertRaises(SchemaViolationError):
            schema.validate({**make_canonical_sentinel_state(), "active": True}, is_sentinel_pad=True)
        with self.assertRaises(SchemaViolationError):
            schema.validate({**make_canonical_sentinel_state(), "delta_sat": 1}, is_sentinel_pad=True)
        with self.assertRaises(SchemaViolationError):
            schema.validate({**make_canonical_sentinel_state(), "extra": "x"}, is_sentinel_pad=True)

    def test_boundary_flags_and_hostile_policy_rejection(self) -> None:
        self.assertEqual(
            DEFAULT_BOUNDARY_FLAGS.to_dict(),
            {
                "custody_authorized": False,
                "mainnet_allowed": False,
                "testnet4_deployment_approved": False,
                "stock_consensus_verifies_whir_proof": False,
            },
        )
        for bad_kwargs in (
            {"custody_authorized": True},
            {"mainnet_allowed": True},
            {"testnet4_deployment_approved": True},
            {"stock_consensus_verifies_whir_proof": True},
        ):
            with self.assertRaises(HostilePolicyError) as ctx:
                SdkBoundaryFlags(**bad_kwargs)
            self.assertEqual(ctx.exception.http_status, 403)

        for bad_policy in (
            lambda: AppAuthorizationPolicy(allowed_networks=("mainnet",)),
            lambda: AppAuthorizationPolicy(allowed_networks=("regtest", "mainnet")),
            lambda: AppAuthorizationPolicy(allowed_networks=("testnet4",)),
            lambda: AppAuthorizationPolicy(reject_mainnet=False),
            lambda: AppAuthorizationPolicy(max_hot_sig_bytes=600),
            lambda: AppAuthorizationPolicy(max_hot_sig_bytes=547),
            lambda: AppAuthorizationPolicy(require_upstream_verify=False),
            lambda: AppAuthorizationPolicy(quorum_sites=0),
            lambda: AppAuthorizationPolicy(max_queue_depth=0),
            lambda: AppAuthorizationPolicy(max_value_sat=0),
            lambda: AppAuthorizationPolicy(max_fee_sat=-1),
            lambda: AppAuthorizationPolicy(max_value_sat=500, max_fee_sat=501),
            lambda: AppAuthorizationPolicy(component_policy="stateless_only"),
        ):
            with self.assertRaises(HostilePolicyError):
                bad_policy()

    def test_error_hierarchy_inherits_unified_state_error(self) -> None:
        for err_cls in (
            SdkError,
            SchemaViolationError,
            BudgetExceededError,
            BackpressureQueueFullError,
            ReplayRejectedError,
            BrokenStateBindingError,
            DaIntegrityError,
            HostilePolicyError,
            OutpointConcurrencyError,
        ):
            self.assertTrue(issubclass(err_cls, SdkError))
            self.assertTrue(issubclass(err_cls, UnifiedStateError))

    def test_durable_da_store_integrity_and_traversal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DurableDaStore(Path(tmp) / "da_store")
            d1 = store.put(b"deterministic-da-blob-payload-01")
            self.assertEqual(store.get(d1), b"deterministic-da-blob-payload-01")
            self.assertTrue(store.verify_all()["ok"])

            # Path traversal rejected
            with self.assertRaises(DaIntegrityError):
                store.get("../escape")

            # 1-bit flip fails get() AND startup verify_all() closed!
            p = store.blob_path(d1)
            orig = p.read_bytes()
            p.write_bytes(bytes([orig[0] ^ 0x80]) + orig[1:])
            with self.assertRaises(DaIntegrityError):
                store.get(d1)
            with self.assertRaises(DaIntegrityError):
                DurableDaStore(Path(tmp) / "da_store", verify_on_startup=True)

            # Deleting an indexed blob also fails startup closed!
            p.unlink()
            with self.assertRaises(DaIntegrityError):
                DurableDaStore(Path(tmp) / "da_store", verify_on_startup=True)

    def test_proof_requirement_hook_and_resource_telemetry(self) -> None:
        handlers = _build_standard_handlers()
        with tempfile.TemporaryDirectory() as tmp:
            op = f"{'cc' * 32}:0"
            vm = ShrincsAppVm(
                Path(tmp) / "vm_proof",
                handlers=handlers,
                proof_verifier=lambda tr, raw: hashlib.sha256(b"MOCK-PROOF:" + raw).hexdigest(),
            )
            vm.register_contract(AppId.CUSTOM, "custom-proof-01", op)
            with vm.open_session(AppId.CUSTOM, "custom-proof-01") as sess:
                res, snap = vm.measure_operation(
                    "proof_gated_submit",
                    lambda: sess.submit(
                        action="increment",
                        state_input={"counter": 1, "label": "with-proof"},
                        asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
                        replay_nonce="proof-nonce-01",
                        require_proof=True,
                    ),
                )
                self.assertTrue(res.accepted and res.envelope is not None)
                self.assertIsNotNone(res.envelope.proof_receipt_digest)
                self.assertIsInstance(snap, VmResourceSnapshot)
                self.assertGreater(snap.peak_memory_kib, 0.0)
                self.assertGreater(snap.wal_disk_bytes, 0)
                self.assertGreater(snap.ledger_disk_bytes, 0)
                self.assertGreater(snap.da_disk_bytes, 0)
                self.assertEqual(snap.signature_bytes, 564)
                self.assertGreaterEqual(snap.latency_ms, 0.0)

            # Without proof_verifier and without proof_receipt_digest -> fails closed!
            vm_no_pv = ShrincsAppVm(Path(tmp) / "vm_no_pv", handlers=handlers)
            vm_no_pv.register_contract(AppId.CUSTOM, "custom-noproof-01", op)
            with vm_no_pv.open_session(AppId.CUSTOM, "custom-noproof-01") as sess2:
                with self.assertRaises(SchemaViolationError):
                    sess2.submit(
                        action="increment",
                        state_input={"counter": 1, "label": "missing-proof"},
                        asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
                        replay_nonce="noproof-nonce-01",
                        require_proof=True,
                    )

    def test_wal_tamper_and_contract_wal_rollback_rejected_on_restart(self) -> None:
        handlers = _build_standard_handlers()
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "vm_rollback"
            op = f"{'dd' * 32}:0"
            vm = ShrincsAppVm(state_dir, handlers=handlers)
            h = vm.register_contract(AppId.CUSTOM, "custom-rb-01", op)
            with vm.open_session(AppId.CUSTOM, "custom-rb-01") as sess:
                sess.submit(
                    action="increment",
                    state_input={"counter": 1, "label": "step-1"},
                    asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
                    replay_nonce="rb-01",
                )

            # 1. Truncate app_wal.jsonl -> RollbackDetectedError against vm_checkpoint.json
            app_wal_path = state_dir / "app_wal.jsonl"
            orig_app_wal = app_wal_path.read_bytes()
            app_wal_path.write_bytes(b"".join(orig_app_wal.splitlines(keepends=True)[:-1]))
            with self.assertRaises(RollbackDetectedError):
                ShrincsAppVm.restart_and_recover(state_dir, handlers=handlers)
            app_wal_path.write_bytes(orig_app_wal)

            # 2. Mutate 1 byte in app_wal.jsonl -> RollbackDetectedError (hash chain broken)
            mutated_wal = orig_app_wal.replace(b'"counter":1', b'"counter":2', 1)
            app_wal_path.write_bytes(mutated_wal)
            with self.assertRaises(RollbackDetectedError):
                ShrincsAppVm.restart_and_recover(state_dir, handlers=handlers)
            app_wal_path.write_bytes(orig_app_wal)

            # 3. Truncate underlying SHRINCS contract DurableStateWAL -> RollbackDetectedError
            cwal_path = vm.authority.get_wal(h.contract_key).wal_path
            orig_cwal = cwal_path.read_bytes()
            cwal_path.write_bytes(b"".join(orig_cwal.splitlines(keepends=True)[:-1]))
            with self.assertRaises(RollbackDetectedError):
                ShrincsAppVm.restart_and_recover(state_dir, handlers=handlers)
            cwal_path.write_bytes(orig_cwal)

            # 4. Clean restart succeeds after restoring uncorrupted files
            vm_ok, rep = ShrincsAppVm.restart_and_recover(state_dir, handlers=handlers)
            self.assertEqual(rep.status, "RECOVERED")
            self.assertEqual(rep.committed_nonces_restored, 1)
            self.assertIn("rb-01", vm_ok.committed_nonces)

    def test_cross_domain_equivocation_slash_and_transition_handler_protocol(self) -> None:
        handlers = _build_standard_handlers()
        for h in handlers.values():
            self.assertIsInstance(h, TransitionHandler)

        with tempfile.TemporaryDirectory() as tmp:
            vm = ShrincsAppVm(Path(tmp) / "vm_cross_eq", handlers=handlers)
            op = f"{'ef' * 32}:0"
            h_rub = vm.register_contract(AppId.RUBIN_STATE, "rubin-eq-01", op)
            with vm.open_session(AppId.RUBIN_STATE, "rubin-eq-01") as sess:
                r_a = sess.submit(
                    action="advance_vault",
                    state_input={"step": 1, "vault_root": "12" * 32},
                    asset_flow=AssetFlow(inputs_sat=(10_000,), outputs_sat=(9_500,), fee_sat=500),
                    replay_nonce="eq-cross-01",
                )
                self.assertIsNotNone(r_a.envelope)
                assert r_a.envelope is not None

            other_dom = AppId.ARK.build_domain_tag(role="asp", network="regtest", contract_id="ark-cross-eq")
            r_cross = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_rub.contract_key,
                other_dom,
                b"CROSS-DOMAIN-FORGED-LEAF-REUSE",
                forced_slot=r_a.envelope.sign_receipt.slot,
            )
            slash = vm.detect_and_build_slash(r_a.envelope, r_cross, evaluate_tapscript=True)
            self.assertTrue(slash["equivocation_detected"])
            self.assertTrue(slash["cross_domain"])
            self.assertTrue(slash["eval_tapscript_positive_ok"])
            self.assertFalse(slash["eval_tapscript_forged_preimage_ok"])

    def test_full_suite_and_deterministic_receipt_artifact(self) -> None:
        live = _run_core_vm_suite()
        self.assertEqual(live["status"], "PASS")
        self.assertEqual(live["negative_controls"]["isolated_invariants_rejected"], 9)
        self.assertEqual(live["queue_backpressure_and_lanes"]["observed_http_statuses"], [202, 202, 202, 429])
        self.assertEqual(live["queue_backpressure_and_lanes"]["outpoint_overlap_http_status"], 409)
        self.assertTrue(live["crash_recovery_and_da"]["escalated_to_reserve"])
        self.assertEqual(live["crash_recovery_and_da"]["drained_sig_bytes"], 596)
        self.assertTrue(live["crash_recovery_and_da"]["da_1bit_tamper_rejected_fail_closed"])
        self.assertTrue(live["crash_recovery_and_da"]["stale_checkpoint_rollback_rejected"])
        self.assertTrue(live["equivocation_slashing"]["eval_tapscript_positive_ok"])
        self.assertFalse(live["equivocation_slashing"]["eval_tapscript_forged_preimage_ok"])

        if RECEIPT_PATH.is_file():
            committed = json.loads(RECEIPT_PATH.read_text(encoding="ascii"))
            self.assertEqual(committed, live)
            raw_text = RECEIPT_PATH.read_text(encoding="ascii")
            self.assertNotIn("C:" + "\\", raw_text)
            self.assertNotIn("/" + "Users" + "/", raw_text)
            self.assertNotIn("/" + "home" + "/", raw_text)


if __name__ == "__main__":
    if "--write-receipt" in sys.argv:
        sys.argv.remove("--write-receipt")
        out = write_deterministic_receipt()
        print(json.dumps({"status": out["status"], "written": str(RECEIPT_PATH.name)}, sort_keys=True))
    else:
        unittest.main()
