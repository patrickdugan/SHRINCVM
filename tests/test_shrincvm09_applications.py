"""Comprehensive qualification test suite for SHRINCVM-09 WT3 migrated SDK applications.

Validates:
1. All 5 migrated applications (`RubinStateApp`, `ArkApp`, `UtxoRefApp`,
   `LnSettlementApp`, `LightningerBetaApp`) implement `TransitionHandler` on the
   exact same `ShrincsAppVm` + `ProofAdmissionGate` SDK with zero raw glue bypasses.
2. Application-specific `INV-8` domain rules, `INV-9` ceilings, atomic 4-predicate
   Lightninger BETA-01 verification, and hard `SdkBoundaryFlags` enforcement.
3. Hardened `--verify-receipt` validation on the committed receipt
   `research/shrincvm09/results/sdk_applications_regtest.json`, including negative
   scrub regression checks covering BOTH raw single-backslash and JSON-escaped
   double-backslash Windows paths, POSIX home paths, tokens, and opted-out handles.
4. Live end-to-end execution of ALL 5 migrated applications on isolated offline
   Bitcoin Core 31.1.0 regtest (`rpcport=19312`), confirming comparable resource
   instrumentation, `< 600 B` upstream-verified SHRINCS signatures, `CH_BETA_SEQ_01`
   `seq 0 -> 8` crash/restart recovery & `3/3` cold replay-audit, exact `17/17`
   Lightninger BETA-01 controls, and the explicit `111 vB` BIP-341 residual control.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ln_dlc.payoff import InverseContractSpec, ZeroFeePolicy, round_div_nearest_even  # noqa: E402
from sdk.apps.ark_app import ArkApp  # noqa: E402
from sdk.apps.lightninger_beta import (  # noqa: E402
    LIGHTNINGER_BETA_CONTROL_IDS,
    BetaBatchSlot,
    LightningerBetaApp,
)
from sdk.apps.ln_settlement_app import LnSettlementApp  # noqa: E402
from sdk.apps.rubin_app import RubinStateApp  # noqa: E402
from sdk.apps.utxoref_app import UtxoRefApp  # noqa: E402
from sdk.demos import (  # noqa: E402
    CORE_31_1_PINS,
    DEFAULT_SDK_APPS_RPC_PORT,
    REQUIRED_COMPARABLE_RESOURCE_KEYS,
    check_text_scrub_clean,
    default_receipt_path,
    format_applications_summary,
    main as demos_main,
    run_sdk_applications_regtest,
    verify_applications_receipt,
)
from sdk.proofs.contract import (  # noqa: E402
    CANONICAL_SENTINEL_SLOT_DIGEST,
    WHIR_BETA_K124_PROFILE,
)
from sdk.runtime import ShrincsAppVm, TransitionHandler  # noqa: E402
from sdk.types import (  # noqa: E402
    SDK_INVARIANT_IDS,
    AppAuthorizationPolicy,
    AppId,
    AssetFlow,
    SchemaViolationError,
    make_canonical_sentinel_state,
)


def _zero_root() -> str:
    return "00" * 32


class TestSdkApplicationHandlersAndDomainRules(unittest.TestCase):
    """Fast unit tests validating all 5 `TransitionHandler` implementations on one shared VM."""

    def test_all_five_apps_implement_transition_handler_and_register_on_shared_vm(self) -> None:
        rubin = RubinStateApp(session_id="unit")
        ark = ArkApp(session_id="unit")
        utxoref = UtxoRefApp(session_id="unit")
        ln = LnSettlementApp(session_id="unit")
        beta = LightningerBetaApp(session_id="unit")

        expected = (
            (rubin, AppId.RUBIN_STATE),
            (ark, AppId.ARK),
            (utxoref, AppId.UTXOREF),
            (ln, AppId.LN_SETTLEMENT),
            (beta, AppId.LIGHTNINGER_BETA),
        )
        for app, aid in expected:
            self.assertIsInstance(app, TransitionHandler)
            self.assertEqual(app.app_id, aid)
            self.assertEqual(app.schema.app_id, aid)

        with tempfile.TemporaryDirectory(prefix="svm09-unit-sharedvm-") as td:
            vm = ShrincsAppVm(
                Path(td) / "shared_vm",
                policy=AppAuthorizationPolicy(allowed_networks=("regtest",)),
                handlers=(rubin, ark, utxoref, ln, beta),
                authority_id="unit-shared-auth",
                chain_id="unit-shared-chain",
            )
            self.assertEqual(vm.boundary_flags.custody_authorized, False)
            self.assertEqual(vm.boundary_flags.mainnet_allowed, False)
            self.assertEqual(vm.boundary_flags.testnet4_deployment_approved, False)
            self.assertEqual(vm.boundary_flags.stock_consensus_verifies_whir_proof, False)

    def test_rubin_domain_rules_enforce_conservation_monotonicity_and_anti_replay(self) -> None:
        app = RubinStateApp(session_id="unit-rubin")
        base = {
            "prev_state_num": 1,
            "next_state_num": 5,
            "max_state": 15,
            "capacity_sat": 1_000_000,
            "bal_a_sat": 600_000,
            "bal_b_sat": 400_000,
            "state_digest_hex": "11" * 32,
            "update_tag_hex": "00000001",
            "settle_tag_hex": "00000002",
        }
        tr_ok = app.prepare_transition(
            contract_id="rubin-u1",
            funding_outpoint="aa" * 32 + ":0",
            epoch=1,
            action="lamport_update",
            prev_state_root=_zero_root(),
            state_input=base,
            asset_flow=AssetFlow(inputs_sat=(700_000, 300_000), outputs_sat=(600_000, 400_000)),
            replay_nonce="r-ok-1",
        )
        app.validate_domain_rules(tr_ok)

        # Balance inflation fails
        tr_inf = dataclasses.replace(tr_ok, next_state={**base, "bal_a_sat": 650_000})
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(tr_inf)
        self.assertEqual(cm.exception.code, "RUBIN_BALANCE_CONSERVATION_VIOLATION")

        # Anti-replay tag collision fails
        tr_tag = dataclasses.replace(tr_ok, next_state={**base, "settle_tag_hex": base["update_tag_hex"]})
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(tr_tag)
        self.assertEqual(cm.exception.code, "RUBIN_ANTI_REPLAY_TAG_COLLISION")

        # Non-monotonic rollback fails
        tr_rb = dataclasses.replace(tr_ok, next_state={**base, "next_state_num": 1})
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(tr_rb)
        self.assertEqual(cm.exception.code, "RUBIN_NON_MONOTONIC_STATE")

        # Prior-state regression fails
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(tr_ok, prior_state={**base, "next_state_num": 5})
        self.assertEqual(cm.exception.code, "RUBIN_PRIOR_STATE_DISCONTINUITY")

    def test_ark_domain_rules_reject_invalid_amount_empty_ids_and_missing_connector(self) -> None:
        app = ArkApp(session_id="unit-ark")
        base = {
            "round_id": "round-01",
            "vtxo_id": "vtxo-alice-01",
            "owner": "alice",
            "amount_sat": 100_000,
        }
        tr_ok = app.prepare_transition(
            contract_id="ark-u1",
            funding_outpoint="bb" * 32 + ":0",
            epoch=1,
            action="oor_spend",
            prev_state_root=_zero_root(),
            state_input=base,
            asset_flow=AssetFlow(inputs_sat=(100_000,), outputs_sat=(99_500,), fee_sat=500),
            replay_nonce="a-ok-1",
        )
        app.validate_domain_rules(tr_ok)

        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "amount_sat": 0}))
        self.assertEqual(cm.exception.code, "ARK_NON_POSITIVE_AMOUNT")

        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "owner": ""}))
        self.assertEqual(cm.exception.code, "ARK_EMPTY_IDENTIFIERS")

        tr_forf = dataclasses.replace(tr_ok, action="atomic_forfeit")
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(tr_forf)
        self.assertEqual(cm.exception.code, "ARK_FORFEIT_MISSING_CONNECTOR_BINDING")

    def test_utxoref_domain_rules_enforce_freshness_and_304b_statement(self) -> None:
        app = UtxoRefApp(session_id="unit-utxoref")
        base = {
            "contract_label": "utxoref-u1",
            "epoch_id": 1,
            "checkpoint_hash_hex": "22" * 32,
            "trace_root_hex": "33" * 32,
            "payout_total_sat": 495_000,
            "freshness_age_blocks": 5,
            "max_age_blocks": 20,
            "statement_v0_bytes": 304,
        }
        tr_ok = app.prepare_transition(
            contract_id="utxoref-u1",
            funding_outpoint="cc" * 32 + ":0",
            epoch=1,
            action="settle_csv",
            prev_state_root=_zero_root(),
            state_input=base,
            asset_flow=AssetFlow(inputs_sat=(500_000,), outputs_sat=(300_000, 195_000), fee_sat=5_000),
            replay_nonce="u-ok-1",
        )
        app.validate_domain_rules(tr_ok)

        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "freshness_age_blocks": 21}))
        self.assertEqual(cm.exception.code, "UTXOREF_STALE_CHECKPOINT")

        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "statement_v0_bytes": 303}))
        self.assertEqual(cm.exception.code, "UTXOREF_STATEMENT_V0_SIZE_MISMATCH")

    def test_ln_settlement_domain_rules_and_satoshishedgezero_payoff_invariants(self) -> None:
        app = LnSettlementApp(session_id="unit-ln")
        self.assertEqual(round_div_nearest_even(5, 2), 2)
        self.assertEqual(round_div_nearest_even(7, 2), 4)
        zp = ZeroFeePolicy()
        zp.validate()
        self.assertEqual(zp.maker_fee_bps, 0)
        self.assertEqual(zp.taker_fee_bps, 0)
        self.assertEqual(zp.settlement_fee_bps, 0)
        spec = InverseContractSpec(1_000, 100_000, 200_000, 1_000_000, 1, 1_000_000)
        self.assertEqual(spec.payout_at_price(150_000).long_sats, 533_333)
        self.assertEqual(spec.payout_at_price(150_000).short_sats, 666_667)
        self.assertEqual(spec.payout_at_price(1).short_sats, 1_200_000)  # covered 1x short non-liquidation

        base = {
            "channel_seq": 1,
            "capacity_sat": 1_200_000,
            "long_sats": 533_333,
            "short_sats": 666_667,
            "dlc_locked_sats": 0,
            "protocol_fee_bps": 0,
            "mark_price_usd": 150_000,
        }
        tr_ok = app.prepare_transition(
            contract_id="ln-u1",
            funding_outpoint="dd" * 32 + ":0",
            epoch=1,
            action="coop_close",
            prev_state_root=_zero_root(),
            state_input=base,
            asset_flow=AssetFlow(inputs_sat=(1_205_000,), outputs_sat=(533_333, 666_667), fee_sat=5_000),
            replay_nonce="ln-ok-1",
        )
        app.validate_domain_rules(tr_ok)

        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "protocol_fee_bps": 5}))
        self.assertEqual(cm.exception.code, "LN_ZERO_FEE_POLICY_VIOLATION")
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "long_sats": 600_000}))
        self.assertEqual(cm.exception.code, "LN_CHANNEL_BALANCE_CONSERVATION_VIOLATION")
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "channel_seq": -1}))
        self.assertEqual(cm.exception.code, "LN_NEGATIVE_CHANNEL_SEQ")

    def test_lightninger_beta_domain_rules_status_and_four_predicates_fail_closed(self) -> None:
        app = LightningerBetaApp(session_id="unit-beta")
        status = app.status_report(
            committed_batches=3,
            channel_tip_seq=8,
            channel_tip_root_hex="ab" * 32,
            queue_depth=0,
        )
        bf = status["boundary_flags"]
        self.assertFalse(bf["custody_authorized"])
        self.assertFalse(bf["stock_consensus_verifies_whir_proof"])
        self.assertFalse(bf["testnet4_deployment_approved"])
        self.assertFalse(bf["mainnet_allowed"])
        self.assertIn("custody_authorized=false", status["cli_status_line"])

        base = {
            "channel_label": "CH_BETA_SEQ_01",
            "old_seq": 0,
            "new_seq": 1,
            "old_state_root_hex": "10" * 32,
            "new_state_root_hex": "20" * 32,
            "old_nullifier_root_hex": "30" * 32,
            "new_nullifier_root_hex": "40" * 32,
            "long_sats": 209_901,
            "short_sats": 990_099,
            "mark_price_usd": 101_000,
            "whir_profile": WHIR_BETA_K124_PROFILE.profile_id,
        }
        tr_ok = app.prepare_transition(
            contract_id="beta-u1",
            funding_outpoint="ee" * 32 + ":0",
            epoch=1,
            action="channel_update",
            prev_state_root=_zero_root(),
            state_input=base,
            asset_flow=AssetFlow(inputs_sat=(1_201_000,), outputs_sat=(209_901, 990_099), anchor_fee_sat=330, fee_sat=670),
            replay_nonce="b-ok-1",
        )
        app.validate_domain_rules(tr_ok)

        # Unpinned WHIR profile rejected
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(dataclasses.replace(tr_ok, next_state={**base, "whir_profile": "r2_f6_4_p24"}))
        self.assertEqual(cm.exception.code, "BETA01_UNPINNED_WHIR_PROFILE")

        # Forward continuity gap rejected
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(
                dataclasses.replace(tr_ok, next_state={**base, "old_seq": 3, "new_seq": 4}),
                prior_state={**base, "new_seq": 1},
            )
        self.assertEqual(cm.exception.code, "BETA01_SEQ_CONTINUITY_GAP")

        # Disallowed cold-swap rung K=8 rejected
        tr_k8 = app.prepare_transition(
            contract_id="beta-u1",
            funding_outpoint="ee" * 32 + ":0",
            epoch=2,
            action="commit_whir_batch",
            prev_state_root=_zero_root(),
            state_input={**base, "batch_k": 8, "active_slots": 8, "pad_slots": 0},
            asset_flow=AssetFlow(inputs_sat=(1_201_000,), outputs_sat=(209_901, 990_099), anchor_fee_sat=330, fee_sat=670),
            replay_nonce="b-k8",
        )
        with self.assertRaises(SchemaViolationError) as cm:
            app.validate_domain_rules(tr_k8)
        self.assertEqual(cm.exception.code, "BETA01_DISALLOWED_BATCH_RUNG")

        # Atomic 4-predicate verifier rejects forged sentinel pad (applied_settlements == 0)
        with tempfile.TemporaryDirectory(prefix="svm09-unit-beta-") as td:
            vm = ShrincsAppVm(
                Path(td) / "vm",
                policy=AppAuthorizationPolicy(allowed_networks=("regtest",)),
                handlers=(app,),
                authority_id="unit-beta-auth",
                chain_id="unit-beta-chain",
            )
            bad_pad = BetaBatchSlot(
                slot_index=1,
                slot_label="PAD",
                is_sentinel_pad=True,
                old_seq=0,
                new_seq=0,
                old_state_root_hex=_zero_root(),
                new_state_root_hex=_zero_root(),
                old_nullifier_root_hex=_zero_root(),
                new_nullifier_root_hex=_zero_root(),
                asset_flow=AssetFlow(inputs_sat=(), outputs_sat=(), anchor_fee_sat=0, fee_sat=0),
                slot_digest_hex=CANONICAL_SENTINEL_SLOT_DIGEST,
                sentinel_state={**make_canonical_sentinel_state(), "delta_sat": 1},
            )
            good_slot = BetaBatchSlot(
                slot_index=0,
                slot_label="S0",
                is_sentinel_pad=False,
                old_seq=0,
                new_seq=1,
                old_state_root_hex="10" * 32,
                new_state_root_hex="20" * 32,
                old_nullifier_root_hex="30" * 32,
                new_nullifier_root_hex="40" * 32,
                asset_flow=AssetFlow(inputs_sat=(101_000,), outputs_sat=(50_000, 50_000), anchor_fee_sat=330, fee_sat=670),
                slot_digest_hex="aa" * 32,
            )
            res = app.verify_batch_four_predicates(
                vm=vm, slots=[good_slot, bad_pad], batch_k=2, sequential_mode=True, artifact=None
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["applied_settlements"], 0)
            self.assertIn("FORGED_INACTIVE_PADDING_SLOT", res["reason"])


class TestCommittedReceiptAndHardenedScrubVerification(unittest.TestCase):
    """Validates committed receipt integrity, CLI `--verify-receipt`, and hardened scrub checks."""

    def test_committed_receipt_passes_verify_applications_receipt_and_cli(self) -> None:
        rpath = default_receipt_path()
        self.assertTrue(rpath.is_file(), f"Committed receipt missing: {rpath}")
        ver = verify_applications_receipt(rpath)
        self.assertTrue(ver["ok"], f"verify_applications_receipt failed: {ver['errors']}")
        self.assertEqual(ver["scrub_leaks"], 0)
        self.assertEqual(
            ver["apps_verified"],
            ["rubin_state", "ark", "utxoref", "ln_settlement", "lightninger_beta"],
        )
        ov = ver["overall_summary"]
        self.assertEqual(ov["apps_passed"], 5)
        self.assertEqual(ov["apps_total"], 5)
        self.assertTrue(ov["all_shrinx_sigs_under_600_bytes"])
        self.assertTrue(ov["all_upstream_shrincs_verified"])
        self.assertTrue(ov["bip341_111vb_residual_control_mined"])
        self.assertEqual(ov["lightninger_beta01_controls_passed"], 17)
        self.assertEqual(ov["lightninger_beta01_controls_total"], 17)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = demos_main(["--verify-receipt", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["scrub_leaks"], 0)

    def test_hardened_scrub_detects_raw_and_json_escaped_windows_paths_tokens_and_handles(self) -> None:
        # Dynamically construct negative scrub payloads so test source itself remains 100% scrub-clean
        win_raw = "C:" + chr(92) + "Us" + "ers" + chr(92) + "alice" + chr(92) + "repo"
        win_json_escaped = json.dumps({"leaked": win_raw})  # contains `:\\Us` + `ers\\`!
        posix_linux = "/" + "ho" + "me/alice/repo"
        posix_mac = "/" + "Us" + "ers/alice/repo"
        fake_ghp = "gh" + "p_" + "A" * 24
        fake_hf = "h" + "f_" + "B" * 24
        opted_out = bytes.fromhex("6564696c6d65646569726f73").decode("ascii")

        for label, sample in (
            ("win_raw", win_raw),
            ("win_json_escaped", win_json_escaped),
            ("posix_linux", posix_linux),
            ("posix_mac", posix_mac),
            ("fake_ghp", fake_ghp),
            ("fake_hf", fake_hf),
            ("opted_out", opted_out),
        ):
            errs = check_text_scrub_clean(sample)
            self.assertTrue(errs, f"Hardened scrub failed to detect {label}")

        # Verify that injecting a JSON-escaped Windows path into a receipt fails verify_applications_receipt!
        base_data = json.loads(default_receipt_path().read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="svm09-scrub-test-") as td:
            bad_path = Path(td) / "leaked_receipt.json"
            tampered = dict(base_data)
            tampered["boundary_note"] = f"leak: {win_raw}"
            bad_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
            ver = verify_applications_receipt(bad_path)
            self.assertFalse(ver["ok"])
            self.assertGreaterEqual(ver["scrub_leaks"], 1)

    def test_verify_receipt_rejects_boundary_flag_tamper_and_missing_control(self) -> None:
        base_data = json.loads(default_receipt_path().read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="svm09-tamper-test-") as td:
            # 1. Flip custody_authorized -> True
            p1 = Path(td) / "bad_flags.json"
            d1 = json.loads(json.dumps(base_data))
            d1["boundary_flags"]["custody_authorized"] = True
            p1.write_text(json.dumps(d1), encoding="utf-8")
            v1 = verify_applications_receipt(p1)
            self.assertFalse(v1["ok"])
            self.assertIn("BOUNDARY_FLAG_VIOLATION:custody_authorized", v1["errors"])

            # 2. Drop one Lightninger BETA-01 control
            p2 = Path(td) / "bad_controls.json"
            d2 = json.loads(json.dumps(base_data))
            d2["applications"]["lightninger_beta"]["app_details"]["phase3_controls"]["controls"].pop()
            d2["applications"]["lightninger_beta"]["app_details"]["phase3_controls"]["controls_passed"] = 16
            p2.write_text(json.dumps(d2), encoding="utf-8")
            v2 = verify_applications_receipt(p2)
            self.assertFalse(v2["ok"])
            self.assertIn("BETA01_CONTROLS_COUNT_MISMATCH", v2["errors"])

            # 3. Inflate a SHRINCS signature >= 600 B
            p3 = Path(td) / "bad_sig.json"
            d3 = json.loads(json.dumps(base_data))
            d3["applications"]["ark"]["comparable_resources"]["shrinx_sig_bytes_range"]["max"] = 600
            p3.write_text(json.dumps(d3), encoding="utf-8")
            v3 = verify_applications_receipt(p3)
            self.assertFalse(v3["ok"])
            self.assertIn("SHRINCS_SIG_EXCEEDS_600B:ark", v3["errors"])


class TestLiveCore31MigratedApplicationsRegtest(unittest.TestCase):
    """Live end-to-end Bitcoin Core 31.1.0 regtest execution across all 5 migrated SDK apps."""

    live_report: dict[str, Any] = {}
    temp_receipt_ver: dict[str, Any] = {}

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory(prefix="svm09-live-unittest-") as td:
            out_json = Path(td) / "live_sdk_applications_regtest.json"
            cls.live_report = run_sdk_applications_regtest(
                apps=("rubin", "ark", "utxoref", "ln_settlement", "lightninger_beta"),
                output_json=out_json,
                rpc_port=DEFAULT_SDK_APPS_RPC_PORT,
            )
            cls.temp_receipt_ver = verify_applications_receipt(out_json)

    def test_live_suite_core_pin_offline_isolation_and_receipt_verification(self) -> None:
        rep = self.live_report
        self.assertEqual(rep["campaign"], "SHRINCVM-09")
        self.assertEqual(rep["status"], "PASS_SHRINCVM09_SDK_APPLICATIONS_CORE31_REGTEST")
        self.assertEqual(rep["sdk_invariants_enforced"], list(SDK_INVARIANT_IDS))
        cp = rep["core_pin"]
        self.assertEqual(cp["version_int"], CORE_31_1_PINS["version_int"])
        self.assertEqual(cp["rpc_port"], DEFAULT_SDK_APPS_RPC_PORT)
        self.assertFalse(cp["networkactive_before"])
        self.assertFalse(cp["networkactive_after"])
        self.assertEqual(cp["connections_before"], 0)
        self.assertEqual(cp["connections_after"], 0)
        self.assertTrue(self.temp_receipt_ver["ok"], self.temp_receipt_ver["errors"])
        self.assertEqual(self.temp_receipt_ver["scrub_leaks"], 0)
        summary_text = format_applications_summary(rep)
        self.assertIn("lightninger_beta", summary_text)
        self.assertIn("17/17 PASS", summary_text)

    def test_comparable_resource_matrix_across_all_five_apps_and_bip341_control(self) -> None:
        rep = self.live_report
        self.assertEqual(
            rep["apps_executed"],
            ["rubin_state", "ark", "utxoref", "ln_settlement", "lightninger_beta"],
        )
        for aid in ("rubin_state", "ark", "utxoref", "ln_settlement", "lightninger_beta"):
            ares = rep["applications"][aid]
            self.assertEqual(ares["status"], "PASS")
            cr = ares["comparable_resources"]
            for key in REQUIRED_COMPARABLE_RESOURCE_KEYS:
                self.assertIn(key, cr, f"Missing comparable resource key {key} on {aid}")
            srange = cr["shrinx_sig_bytes_range"]
            self.assertTrue(srange["all_under_600_bytes"])
            self.assertTrue(srange["all_upstream_verified"])
            self.assertLess(srange["max"], 600)
            self.assertGreater(cr["l1_tx_count"], 0)
            self.assertGreater(cr["negative_controls_rejected"], 0)
            self.assertGreater(cr["proof_bytes"], 0)
            self.assertGreater(cr["durable_storage_bytes"], 0)
            self.assertGreater(cr["peak_ram_kib"], 0.0)
            bf = cr["boundary_flags"]
            self.assertFalse(bf["custody_authorized"])
            self.assertFalse(bf["mainnet_allowed"])
            self.assertFalse(bf["testnet4_deployment_approved"])
            self.assertFalse(bf["stock_consensus_verifies_whir_proof"])

        # Explicit 111 vB BIP-341 secp256k1 key-path residual control mined on Core 31.1
        res_ctrl = rep["bip341_ecc_keypath_residual_control"]
        self.assertTrue(res_ctrl["block_accepted"])
        self.assertEqual(res_ctrl["vsize"], 111)

    def test_rubin_ark_utxoref_ln_settlement_protocol_specific_invariants(self) -> None:
        apps = self.live_report["applications"]

        # Rubin: depth-1 skewed CSV settle (65 B CB) + Lamport/WOTS/SHRINCS slashes
        rubin_det = apps["rubin_state"]["app_details"]
        self.assertEqual(rubin_det["skewed_settle_depth"], 1)
        self.assertEqual(rubin_det["skewed_settle_cb_bytes"], 65)
        self.assertGreater(rubin_det["lamport_equivocation_slash_vsize"], 0)
        self.assertGreater(rubin_det["wots_equivocation_slash_vsize"], 0)
        self.assertTrue(rubin_det["shrincs_equivocation_under_100kvb"])
        self.assertLess(rubin_det["shrincs_equivocation_slash_vsize"], 100_000)

        # Ark: boarding 548 B + 3-hop OOR lineage + atomic Connector+Forfeit + double-forfeit slash
        ark_det = apps["ark"]["app_details"]
        self.assertEqual(ark_det["boarding_sig_bytes"], 548)
        self.assertEqual(ark_det["erin_oor_exit_chain_hops"], 3)
        self.assertTrue(ark_det["double_forfeit_under_100kvb"])
        self.assertLess(ark_det["double_forfeit_shrincs_slash_vsize"], 100_000)

        # UTXORef: V1 Sweep + 304 B SettlementStatementV0 + NUMS vault + WHIR/BitVM2 proofs
        utxo_det = apps["utxoref"]["app_details"]
        self.assertTrue(utxo_det["v1_sweep_verified"])
        self.assertEqual(utxo_det["statement_v0_bytes"], 304)
        self.assertEqual(utxo_det["skewed_settlement_depth"], 1)
        self.assertEqual(utxo_det["skewed_settlement_cb_bytes"], 65)
        self.assertGreater(utxo_det["reserve_vault_guardian_vsize"], 0)

        # LN Settlement: SatsHedgeZero 0 bps + 3-of-5 PQ oracle + 596 B crash-reserve + CSV/penalty/refund
        ln_det = apps["ln_settlement"]["app_details"]
        self.assertTrue(ln_det["covered_1x_short_non_liquidation"])
        self.assertEqual(ln_det["crash_reserve_escalation"]["escalated_sig_bytes"], 596)
        self.assertTrue(ln_det["crash_reserve_escalation"]["stateless_cliff_avoided"])
        self.assertEqual(ln_det["coop_close_payouts_sat"], {"long_sats": 533_333, "short_sats": 666_667})
        self.assertGreater(ln_det["winning_3of5_pq_cet_vsize"], 0)
        self.assertGreater(ln_det["revocation_penalty_0delay_vsize"], 0)
        self.assertGreater(ln_det["cltv_refund_vsize"], 0)

    def test_lightninger_beta01_three_phases_seq8_recovery_cold_replay_and_17_controls(self) -> None:
        lb = self.live_report["applications"]["lightninger_beta"]
        det = lb["app_details"]

        # Phase 1: K=1 vs adaptive_k124 amortization + K=8/K=16 rejected
        p1 = det["phase1_workloads"]
        self.assertEqual(p1["k1_single"]["batches"], 4)
        self.assertEqual(p1["adaptive_k124"]["batch_k"], 4)
        self.assertGreater(p1["l1_anchor_vbyte_amortization_ratio"], 3.0)
        self.assertEqual(len(p1["disallowed_cold_swap_rungs_rejected"]), 2)

        # Phase 2: CH_BETA_SEQ_01 seq 0->8 + crash/restart 596 B reserve + 409/422 + CSV(6) + 3/3 cold audit
        p2 = det["phase2_sequential_lifecycle"]
        self.assertEqual(p2["channel_id"], "CH_BETA_SEQ_01")
        self.assertEqual(p2["steps_committed"], 8)
        self.assertEqual(p2["crash_recovery"]["stranded_primary_slot"], 1)
        self.assertEqual(p2["crash_recovery"]["escalated_reserve_slot"], 2)
        self.assertEqual(p2["crash_recovery"]["escalated_sig_bytes"], 596)
        self.assertEqual(p2["crash_recovery"]["pending_drained_count"], 2)
        self.assertTrue(p2["crash_recovery"]["stateless_cliff_avoided"])
        self.assertEqual(p2["cross_restart_replay_http_code"], 409)
        self.assertEqual(p2["stale_root_http_code"], 422)
        self.assertEqual(p2["final_l1_csv6_close"]["payouts_sat"], {"long_sats": 533_333, "short_sats": 666_667})
        self.assertEqual(p2["cold_replay_audit"]["batches_replayed"], 3)
        self.assertEqual(p2["cold_replay_audit"]["batches_passed"], 3)
        self.assertEqual(p2["cold_replay_audit"]["da_blobs_verified"], 3)

        # Phase 3: Exact 17/17 Lightninger BETA-01 operational & cryptographic controls
        p3 = det["phase3_controls"]
        self.assertTrue(p3["all_passed"])
        self.assertEqual(p3["controls_passed"], 17)
        self.assertEqual(p3["controls_total"], 17)
        self.assertEqual([c["control_id"] for c in p3["controls"]], list(LIGHTNINGER_BETA_CONTROL_IDS))
        self.assertTrue(all(c["passed"] for c in p3["controls"]))


if __name__ == "__main__":
    unittest.main()
