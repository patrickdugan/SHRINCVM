"""SHRINCVM-09 WT4 independent assurance, hosted Core 31.1 CI & classical quantification tests.

Verifies with ZERO skipped tests and ZERO external pip dependencies:
1. Live cross-application Core 31.1.0 regtest integration on dedicated port `19322`
   (single `ShrincsAppVm` hosting all 5 app handlers, `137 vB` skewed depth-1 Take +
   premature CSV rejection, `~65.4 kvB < 100 kvB` cross-app SHRINCS equivocation slash +
   forged preimage rejection, and explicit `111 vB` BIP-341 key-path residual control).
2. Deterministic `python -B -m sdk.assurance --check` exact match against committed
   `research/shrincvm09/results/sdk_assurance.json` plus fail-closed tamper controls.
3. Per-application compatibility & residual classical-security quantification completeness
   across all 5 migrated SDK applications (`rubin_state`, `ark`, `utxoref`, `ln_settlement`,
   `lightninger_beta`), including Tier 1 & Tier 2 soft-fork unlock deltas.
4. `tools/fetch_core31.py --check` & `.github/workflows/shrincvm09.yml` zero-suppression
   audit (including synthetic CI suppression, ordering, and low-timeout negative controls).
5. Synthetic overclaim, closed-trap, and raw + JSON-escaped double-backslash scrub
   negative controls.
6. All 6 prior frozen replay bundles (`bundle01/02/05/06/07/08`), `tools/replay.py` (`34/34`),
   and all 3 prior SHRINCVM-09 campaign receipts (`sdk_core_vm`, `sdk_proof_backend`,
   `sdk_applications_regtest`) intact.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.native_bitvm import CORE_31_1_PINS  # noqa: E402
from tools import fetch_core31  # noqa: E402
from sdk.assurance import (  # noqa: E402
    ALLOWED_CORE31_BINARY_SHAS,
    CI_SUPPRESSION_PATTERNS,
    DEFAULT_ASSURANCE_RECEIPT_REL,
    DEFAULT_ASSURANCE_REPORT_REL,
    DEFAULT_INTEGRATION_RPC_PORT,
    EXPECTED_LIVE_CONSENSUS_INVARIANTS,
    EXPECTED_SDK_APPS,
    SHRINCVM09_WORKFLOW_REQUIRED_SNIPPETS,
    audit_shrincvm09_ci_workflows,
    audit_shrincvm09_overclaims_traps_and_scrub,
    audit_text_for_hardened_scrub,
    audit_text_for_sdk_overclaims_and_traps,
    audit_workflow_text,
    build_per_app_compatibility_and_classical_matrix,
    check_sdk_assurance_receipt,
    main as assurance_main,
    run_live_sdk_integration_regtest,
    verify_all_prior_bundles_and_sdk_receipts,
    verify_live_integration_payload,
)


class TestLiveCrossAppCore31Integration(unittest.TestCase):
    """Live isolated Bitcoin Core 31.1.0 cross-app integration test on dedicated port 19322."""

    def test_live_cross_app_vm_settlement_slash_and_bip341_residual_on_port_19322(self) -> None:
        live = run_live_sdk_integration_regtest(rpc_port=DEFAULT_INTEGRATION_RPC_PORT)

        # Structural & pin verification
        ver = verify_live_integration_payload(live)
        self.assertTrue(ver["ok"], f"Live integration validation failed: {ver['errors']}")
        self.assertEqual(live["deterministic_consensus_invariants"], EXPECTED_LIVE_CONSENSUS_INVARIANTS)

        cp = live["core_pin"]
        self.assertEqual(cp["version_int"], CORE_31_1_PINS["version_int"])
        self.assertIn(cp["bitcoind_sha256"], ALLOWED_CORE31_BINARY_SHAS)
        self.assertEqual(cp["rpc_port"], 19322)
        self.assertFalse(cp["networkactive_before"])
        self.assertFalse(cp["networkactive_after"])
        self.assertEqual(cp["connections_before"], 0)
        self.assertEqual(cp["connections_after"], 0)

        # 1. Single ShrincsAppVm hosting all 5 handlers with zero cross-app domain collision
        cvm = live["cross_app_vm"]
        self.assertEqual(tuple(cvm["apps_hosted"]), EXPECTED_SDK_APPS)
        self.assertEqual(len(set(cvm["domain_wires"].values())), 5)
        self.assertEqual(len(set(cvm["protocol_ids"].values())), 5)
        self.assertEqual(cvm["batch_committed_count"], 5)
        self.assertTrue(cvm["all_sigs_under_600_bytes"])
        self.assertTrue(cvm["all_upstream_verified"])
        self.assertGreaterEqual(cvm["da_blobs_verified"], 10)

        # 2. Live 137 vB skewed depth-1 Take + premature CSV rejection
        tk = live["settlement_take_depth1"]
        self.assertEqual(tk["take_vsize_vb"], 137)
        self.assertEqual(tk["take_weight_wu"], 548)
        self.assertEqual(tk["control_block_bytes"], 65)
        self.assertIn("non-BIP68-final", str(tk["premature_csv_reject_reason"]))

        # 3. Live cross-app SHRINCS leaf-reuse equivocation slash (< 100 kvB) + forged preimage rejected
        sl = live["cross_app_equivocation_slash"]
        self.assertTrue(sl["cross_domain"])
        self.assertNotEqual(sl["domain_a"], sl["domain_b"])
        self.assertTrue(sl["slash_under_100kvb"])
        self.assertGreaterEqual(sl["slash_vsize_vb"], 60_000)
        self.assertLess(sl["slash_vsize_vb"], 100_000)
        self.assertTrue(bool(sl["forged_preimage_reject_reason"]))

        # 4. Live explicit 111 vB BIP-341 ECC key-path residual control
        kp = live["bip341_residual_control"]
        self.assertTrue(kp["block_accepted"])
        self.assertEqual(kp["vsize_vb"], 111)
        self.assertEqual(kp["weight_wu"], 444)

        # Ensure live execution payload itself contains zero scrub leaks
        self.assertEqual(
            audit_text_for_hardened_scrub(json.dumps(live, sort_keys=True), source_label="live_integration_json"),
            [],
        )


class TestDeterministicAssuranceAndPerAppClassicalMatrix(unittest.TestCase):
    """Verify deterministic `sdk.assurance --check` and exhaustive 5-app classical quantification."""

    def test_cli_check_matches_committed_sdk_assurance_receipt_deterministically(self) -> None:
        receipt_path = ROOT / DEFAULT_ASSURANCE_RECEIPT_REL
        self.assertTrue(receipt_path.is_file(), f"Committed receipt missing: {receipt_path}")

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            rc = assurance_main(["--check", "--json"])
        self.assertEqual(rc, 0, f"sdk.assurance --check failed: {stderr_buf.getvalue()} / {stdout_buf.getvalue()}")

        out = json.loads(stdout_buf.getvalue())
        self.assertTrue(out["ok"], f"Errors: {out.get('errors')}")
        self.assertEqual(out["status"], "PASS_SHRINCVM09_SDK_ASSURANCE")
        self.assertEqual(out["errors"], [])

        s = out["summary"]
        self.assertTrue(s["all_gates_passed"])
        self.assertEqual(s["apps_evaluated_count"], 5)
        self.assertTrue(s["all_five_apps_conformant"])
        self.assertEqual(s["prior_frozen_bundles_verified"], 6)
        self.assertEqual(s["prior_frozen_bundles_total"], 6)
        self.assertEqual(s["offline_replay_cases_passed"], 34)
        self.assertEqual(s["sdk_campaign_receipts_verified"], 3)
        self.assertEqual(s["lightninger_beta01_controls_passed"], 17)
        self.assertEqual(s["lightninger_beta01_controls_total"], 17)
        self.assertEqual(s["overclaim_and_trap_findings_count"], 0)
        self.assertEqual(s["scrub_violations_count"], 0)
        self.assertFalse(s["custody_authorized"])
        self.assertFalse(s["mainnet_allowed"])
        self.assertFalse(s["testnet4_deployment_approved"])
        self.assertFalse(s["stock_consensus_verifies_whir_proof"])

    def test_tampered_sdk_assurance_receipt_fails_closed(self) -> None:
        committed = json.loads((ROOT / DEFAULT_ASSURANCE_RECEIPT_REL).read_text(encoding="utf-8"))

        def _check_mutated(mut: dict) -> dict:
            with tempfile.TemporaryDirectory(prefix="svm09-assure-tamper-") as td:
                p = Path(td) / "sdk_assurance.json"
                p.write_text(json.dumps(mut, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                return check_sdk_assurance_receipt(ROOT, receipt_path=p)

        # 1. Tampered content_sha256
        m1 = json.loads(json.dumps(committed))
        m1["content_sha256"] = "00" * 32
        r1 = _check_mutated(m1)
        self.assertFalse(r1["ok"])
        self.assertTrue(any(e.startswith("CONTENT_SHA256_MISMATCH:") for e in r1["errors"]))

        # 2. Tampered live integration BIP-341 vsize
        m2 = json.loads(json.dumps(committed))
        m2["live_regtest_integration_execution"]["bip341_residual_control"]["vsize_vb"] = 999
        r2 = _check_mutated(m2)
        self.assertFalse(r2["ok"])
        self.assertIn("LIVE_BIP341_RESIDUAL_INVALID", r2["errors"])

        # 3. Injected JSON-escaped Windows user path
        m3 = json.loads(json.dumps(committed))
        m3["live_regtest_integration_execution"]["status_note"] = "C:" + "\\Users" + "\\synthetic\\leak"
        r3 = _check_mutated(m3)
        self.assertFalse(r3["ok"])
        self.assertIn("SCRUB_VIOLATION:WINDOWS_USER_JSON_ESCAPED_PATH", r3["errors"])

    def test_per_app_compatibility_and_classical_security_matrix_completeness(self) -> None:
        mat = build_per_app_compatibility_and_classical_matrix(ROOT)
        self.assertTrue(mat["passed"])
        self.assertEqual(tuple(mat["apps_evaluated"]), EXPECTED_SDK_APPS)
        self.assertEqual(mat["apps_count"], 5)

        expected_impl_counts = {
            "rubin_state": (4, 4, 0, 8),
            "ark": (1, 9, 10, 20),
            "utxoref": (3, 4, 5, 12),
            "ln_settlement": (3, 6, 4, 13),
            "lightninger_beta": (4, 3, 2, 9),
        }
        for aid, (exp_nat, exp_hyb, exp_cls, exp_tot) in expected_impl_counts.items():
            app = mat["applications"][aid]
            self.assertTrue(app["overall_conformant"], f"{aid} not conformant")
            vm_c = app["sdk_core_vm_conformance"]
            self.assertTrue(vm_c["transition_handler_protocol_ok"])
            self.assertTrue(vm_c["invariants_all_9_enforced"])
            self.assertTrue(vm_c["shrinx_sig_bytes_range"]["all_under_600_bytes"])
            self.assertTrue(vm_c["shrinx_sig_bytes_range"]["all_upstream_verified"])
            self.assertTrue(vm_c["da_integrity_fail_closed"])

            pg_c = app["proof_admission_gate_conformance"]
            self.assertEqual(pg_c["wots_chain_bytes"], 32)
            self.assertTrue(pg_c["meets_strict_100b_floor"])
            self.assertTrue(pg_c["untweaked_wots_16b_rejected"])
            self.assertTrue(pg_c["cold_replay_verified"])

            oc = app["operation_classification"]
            c = oc["counts_by_class"]
            self.assertEqual((c["SHRINCS-native"], c["hybrid"], c["classical-required"], oc["implemented_total"]), (exp_nat, exp_hyb, exp_cls, exp_tot))
            self.assertGreaterEqual(c["unsupported"], 7)
            self.assertEqual(len(oc["operations"]), exp_tot)

            rc = app["residual_classical_security_assumptions"]
            # (a) BIP-341 key-path CRQC residual at 111 vB
            self.assertTrue(rc["a_bip341_keypath_crqc_residual"]["present"])
            self.assertEqual(rc["a_bip341_keypath_crqc_residual"]["demonstrated_live_vsize_vb"], 111)
            # (b) BIP-340 Schnorr direct L1 spend dependency
            self.assertTrue(rc["b_bip340_schnorr_l1_spend_dependency"]["present"])
            # (c) Covenant-less presigning setup dependency
            self.assertTrue(rc["c_covenantless_presigning_setup_dependency"]["present"])
            # (d) Off-chain WHIR vs L1 consensus boundary
            self.assertFalse(rc["d_offchain_whir_vs_l1_consensus_boundary"]["stock_consensus_verifies_whir_proof"])
            # (e) Hardware monotonic NV boundary
            self.assertFalse(rc["e_hardware_monotonic_nv_boundary"]["hardware_monotonic_nv_qualified"])
            # (f) Tier 1 & Tier 2 soft-fork unlock deltas
            sf = rc["f_soft_fork_unlock_deltas"]
            t1 = sf["tier1_bip360_p2mr_plus_covenants"]
            t2 = sf["tier2_plus_bip363_op_checkshrincs"]
            self.assertEqual(t1["post_tier1_pq_covenant_ops"], exp_nat + t1["total_blockers_retired"])
            self.assertEqual(t2["post_tier2_native_ops"], exp_tot)
            self.assertEqual(t2["post_tier2_share_pct"], 100.0)

        # Verify aggregate 5-app totals and 105-path inventory cross-check
        agg = mat["aggregate_five_app_summary"]
        self.assertEqual(agg["implemented_operations_total"], 62)
        self.assertEqual(agg["counts_by_class_implemented"], {"SHRINCS-native": 15, "hybrid": 26, "classical-required": 21})
        self.assertEqual(agg["tier1_unlock"]["blockers_retired"], 23)
        self.assertEqual(agg["tier2_unlock"]["blockers_retired"], 24)
        self.assertEqual(agg["tier2_unlock"]["post_tier2_count"], 62)
        self.assertTrue(mat["repo_105_path_inventory_cross_check"]["ast_verification_passed"])
        self.assertEqual(mat["repo_105_path_inventory_cross_check"]["total_paths"], 105)


class TestHostedCore31CiAndZeroSuppressionAudit(unittest.TestCase):
    """Verify `tools/fetch_core31.py --check`, `.github/workflows/shrincvm09.yml` & synthetic suppression traps."""

    def test_fetch_core31_check_and_real_shrincvm09_workflow_pass(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            rc = fetch_core31.main(["--check"])
        self.assertEqual(rc, 0, f"fetch_core31 --check failed: {stderr_buf.getvalue()}")
        payload = json.loads(stdout_buf.getvalue())
        self.assertTrue(payload["verified"])
        self.assertEqual(payload["version_int"], 310100)
        self.assertEqual(audit_text_for_hardened_scrub(stdout_buf.getvalue(), source_label="fetch_core31_out"), [])

        ci_res = audit_shrincvm09_ci_workflows(ROOT)
        self.assertTrue(ci_res["passed"], f"CI audit failed: {ci_res['errors']}")
        self.assertTrue(ci_res["local_provisioned_binary_verified"])
        self.assertTrue(ci_res["shrincvm09_workflow"]["ok"])
        self.assertEqual(ci_res["shrincvm09_workflow"]["suppression_patterns_found"], [])
        for wf_rel, wf_data in ci_res["frozen_workflows"].items():
            self.assertTrue(wf_data["ok"], f"Frozen workflow {wf_rel} failed: {wf_data}")

    def test_synthetic_ci_suppression_and_misconfiguration_negative_controls(self) -> None:
        real_yaml = (ROOT / ".github/workflows/shrincvm09.yml").read_text(encoding="utf-8")

        # 1. Every synthetic suppression pattern must fail audit_workflow_text
        suppression_injections = (
            ("CONTINUE_ON_ERROR_TRUE", "\n      - name: Sneaky\n        continue-on-error: true\n        run: echo ok\n"),
            ("SHELL_OR_TRUE", "\n        run: python -B -m unittest tests/test_shrincvm09_assurance.py || true\n"),
            ("UNITTEST_SKIP", "\n        run: python -c 'import unittest; unittest.skip(\"no core\")'\n"),
            ("PYTEST_OR_FILTER_EXCLUDE", "\n        run: pytest -k 'not regtest'\n"),
            ("SKIP_ENV_FLAG", "\n        run: SKIP_CORE31=1 python -B -m unittest\n"),
        )
        for expected_code, snippet in suppression_injections:
            res = audit_workflow_text(
                real_yaml + snippet,
                workflow_label="synthetic_suppressed.yml",
                required_snippets=SHRINCVM09_WORKFLOW_REQUIRED_SNIPPETS,
                min_timeout_minutes=35,
                require_bundles_before_tests=True,
            )
            self.assertFalse(res["ok"], f"Suppression {expected_code} was not caught")
            self.assertIn(f"TEST_SUPPRESSION_FOUND:{expected_code}", res["errors"])
            self.assertTrue(any(code == expected_code for code, _ in CI_SUPPRESSION_PATTERNS))

        # 2. Low timeout (< 35 min) fails
        low_timeout = real_yaml.replace("timeout-minutes: 35", "timeout-minutes: 10")
        res_tm = audit_workflow_text(
            low_timeout,
            workflow_label="synthetic_low_timeout.yml",
            required_snippets=SHRINCVM09_WORKFLOW_REQUIRED_SNIPPETS,
            min_timeout_minutes=35,
            require_bundles_before_tests=True,
        )
        self.assertFalse(res_tm["ok"])
        self.assertIn("TIMEOUT_BELOW_MINIMUM:35", res_tm["errors"])

        # 3. Missing Core 31.1 check fails
        no_core_check = real_yaml.replace("python -B tools/fetch_core31.py --check", "echo skipped")
        res_nc = audit_workflow_text(
            no_core_check,
            workflow_label="synthetic_no_core31_check.yml",
            required_snippets=SHRINCVM09_WORKFLOW_REQUIRED_SNIPPETS,
            min_timeout_minutes=35,
            require_bundles_before_tests=True,
        )
        self.assertFalse(res_nc["ok"])
        self.assertTrue(any("fetch_core31.py --check" in e for e in res_nc["errors"]))

        # 4. Frozen bundles checked AFTER SDK tests fails ordering rule
        swapped = "python -B -m unittest tests/test_shrincvm09_core_vm.py\npython -B tools/bundle08.py --check\n"
        res_ord = audit_workflow_text(swapped, workflow_label="synthetic_bad_order.yml", require_bundles_before_tests=True)
        self.assertFalse(res_ord["ok"])
        self.assertIn("FROZEN_BUNDLES_NOT_VERIFIED_BEFORE_SDK_TESTS", res_ord["errors"])


class TestOverclaimClosedTrapAndHardenedScrubNegativeControls(unittest.TestCase):
    """Verify real SHRINCVM-09 artifacts pass clean & synthetic overclaims/traps/leaks fail closed."""

    def test_real_shrincvm09_deliverables_and_report_pass_overclaim_trap_and_scrub_audit(self) -> None:
        self.assertTrue((ROOT / DEFAULT_ASSURANCE_REPORT_REL).is_file(), "ASSURANCE_REPORT.md missing")
        res = audit_shrincvm09_overclaims_traps_and_scrub(ROOT)
        self.assertTrue(
            res["passed"],
            f"Real SHRINCVM-09 audit failed: findings={res['overclaim_and_trap_findings']}, scrub={res['scrub_violations']}",
        )
        self.assertEqual(res["overclaim_and_trap_findings"], [])
        self.assertEqual(res["scrub_violations"], [])
        self.assertIn(DEFAULT_ASSURANCE_REPORT_REL.as_posix(), res["files_audited"])

        # Also check this test file itself passes hardened scrub hygiene
        test_raw = (ROOT / "tests/test_shrincvm09_assurance.py").read_text(encoding="utf-8")
        self.assertEqual(
            audit_text_for_hardened_scrub(test_raw, source_label="tests/test_shrincvm09_assurance.py", is_python_source=True),
            [],
        )

    def test_synthetic_overclaim_and_closed_trap_negative_controls(self) -> None:
        synthetic_bad_prose = {
            "PRODUCTION_CUSTODY_READY": "SHRINCVM-09 SDK is production custody qualified for mainnet deployment.",
            "HIDDEN_BIP341_RESIDUAL": "NUMS internal key completely eliminates CRQC key-path bypass on Core 31.1.",
            "STOCK_CONSENSUS_WHIR_OVERCLAIM": "Unmodified Bitcoin Core 31.1 natively verifies WHIR proofs on L1.",
            "CLOSED_TRAP_16B_UNTWEAKED_WOTS": "We recommend adopting 16 B untweaked WOTS for smaller Assert txs.",
            "CLOSED_TRAP_M_NEQ_2_POW_B": "We adopt M=640 for faster signing.",
            "CLOSED_TRAP_L_IN_2_4": "We select L=4 for compact trees.",
            "CLOSED_TRAP_U_LT_16": "We enable U=8 in the hot path.",
            "CLOSED_TRAP_SMGRID_IN_WOTS": "We adopt SmGrid-in-WOTS for faster proofs.",
            "CLOSED_TRAP_RELAXED_WHIR_R2_F6_4_P24": "We recommend adopting r2_f6_4_p24 for batch proving.",
            "CLOSED_TRAP_COLD_SWAP_RUNG_K8_K16": "We recommend enabling cold-swap to K=16 on 10 GiB hosts.",
        }
        for expected_code, sentence in synthetic_bad_prose.items():
            hits = audit_text_for_sdk_overclaims_and_traps(sentence, source_label=f"synth_{expected_code}")
            codes = {h["code"] for h in hits}
            self.assertIn(expected_code, codes, f"Failed to catch {expected_code} in {sentence!r}; got {hits}")

        # Passing injected bad prose into full auditor must fail overall gate
        full_bad = audit_shrincvm09_overclaims_traps_and_scrub(
            ROOT,
            extra_texts={"injected_overclaim.md": "custody_authorized=true and stock_consensus_verifies_whir_proof=true."},
        )
        self.assertFalse(full_bad["passed"])
        self.assertGreaterEqual(len(full_bad["overclaim_and_trap_findings"]), 2)

        # Explicit negated boundary statements must NOT false-positive
        safe_prose = (
            "Production custody is not qualified (custody_authorized=false, mainnet_allowed=false). "
            "Unmodified Bitcoin Core 31.1 does not natively verify WHIR proofs (stock_consensus_verifies_whir_proof=false). "
            "Closed parameter traps 16 B untweaked WOTS, M=640, L=4, U=8, SmGrid-in-WOTS, and r2_f6_4_p24 are strictly rejected."
        )
        self.assertEqual(audit_text_for_sdk_overclaims_and_traps(safe_prose, source_label="safe_disclaimer"), [])

    def test_synthetic_raw_and_json_escaped_double_backslash_scrub_controls(self) -> None:
        win_raw = "C:" + "\\Users" + "\\alice\\secret\\repo"
        win_json_escaped = json.dumps({"path": win_raw})  # JSON-escapes single backslashes to double backslashes
        win_fwd = "C:" + "/Users" + "/alice/secret/repo"
        posix_home = "/home" + "/alice/repo"
        macos_user = "/Users" + "/alice/repo"
        fake_gh = "ghp_" + "A" * 24
        fake_hf = "hf_" + "B" * 24
        opted_out = bytes.fromhex("6564696c6d65646569726f73").decode("ascii")
        ext_handle = "@" + "external_reviewer"

        cases = (
            ("WINDOWS_USER_RAW_PATH", win_raw),
            ("WINDOWS_USER_JSON_ESCAPED_PATH", win_json_escaped),
            ("WINDOWS_USER_FWD_PATH", win_fwd),
            ("POSIX_HOME_PATH", posix_home),
            ("MACOS_USER_PATH", macos_user),
            ("GITHUB_PAT", fake_gh),
            ("HF_TOKEN", fake_hf),
            ("OPTOUT_HANDLE", f"thanks to {opted_out}"),
            ("EXTERNAL_AT_HANDLE", f"cc {ext_handle}"),
        )
        for expected_code, payload in cases:
            hits = audit_text_for_hardened_scrub(payload, source_label=f"synth_{expected_code}")
            codes = {h["code"] for h in hits}
            self.assertIn(expected_code, codes, f"Scrub missed {expected_code} in {payload!r}; got {hits}")

        # Verify full auditor fails closed on JSON-escaped double-backslash path leak
        bad_scrub = audit_shrincvm09_overclaims_traps_and_scrub(
            ROOT,
            extra_texts={"injected_receipt.json": win_json_escaped},
        )
        self.assertFalse(bad_scrub["passed"])
        self.assertTrue(any(v["code"] == "WINDOWS_USER_JSON_ESCAPED_PATH" for v in bad_scrub["scrub_violations"]))


class TestAllSixPriorFrozenBundlesIntact(unittest.TestCase):
    """Confirm all 6 prior frozen bundles (01/02/05/06/07/08), replay.py, and WT1-WT3 receipts remain intact."""

    def test_all_six_prior_bundles_replay_and_sdk_campaign_receipts_verify(self) -> None:
        res = verify_all_prior_bundles_and_sdk_receipts(ROOT)
        self.assertTrue(res["passed"], f"Prior bundle/receipt replay failed: {json.dumps(res, indent=2)}")

        pb = res["prior_bundles"]
        self.assertTrue(pb["ok"])
        self.assertEqual(pb["bundles_verified"], 6)
        self.assertEqual(pb["bundles_total"], 6)
        by_id = {b["bundle_id"]: b for b in pb["bundles"]}
        self.assertEqual(set(by_id.keys()), {"bundle01", "bundle02", "bundle05", "bundle06", "bundle07", "bundle08"})
        for bid in ("bundle01", "bundle02", "bundle07"):
            self.assertEqual(by_id[bid]["mode"], "verify_archive")
            self.assertTrue(by_id[bid]["ok"])
        for bid in ("bundle05", "bundle06", "bundle08"):
            self.assertEqual(by_id[bid]["mode"], "check_tree")
            self.assertTrue(by_id[bid]["ok"])

        rep = res["offline_replay_py"]
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["cases_passed"], 34)
        self.assertEqual(rep["cases_total"], 34)

        c31 = res["fetch_core31_check"]
        self.assertTrue(c31["ok"])
        self.assertTrue(c31["local_provisioned_binary_verified"])

        rec = res["sdk_campaign_receipts"]
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["receipts_verified"], 3)
        self.assertEqual(rec["receipts_total"], 3)
        self.assertTrue(rec["sdk_core_vm"]["ok"])
        self.assertTrue(rec["sdk_proof_backend"]["ok"])
        self.assertTrue(rec["sdk_applications_regtest"]["ok"])


if __name__ == "__main__":
    unittest.main()
