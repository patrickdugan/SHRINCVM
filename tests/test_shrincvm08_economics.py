"""Unit and live Bitcoin Core 31.1 integration tests for SHRINCVM-08 Proof Economics & Benchmark Frontier.

Verifies:
1. Committed `research/shrincvm08/results/proof_economics.json` receipt structure,
   deterministic consensus digest, strict separation of consensus/mathematical invariants
   from host-calibrated wall-clock ms / RAM, and scrub cleanliness (zero local paths,
   zero secrets/credentials, zero external handles).
2. Exact consensus byte, witness weight (WU / vB), gate count, chunk count, batching
   amortization, and state-storage monotonicity invariants across all 8 dimensions:
   - Compacted-240 < Unpruned-480 (chunks, Assert vSize, Assert txs, BitVM3 AND & MiB)
   - Skewed depth-1 Take (137 vB / 548 WU) < Balanced depth-9 Take (202 vB / 806 WU)
   - Cached signing < Uncached signing (compressions & wall-clock ms)
   - CONTRACT_BITVM_600 (564/596 B) < 600 B << 5,777 B stateless SLH-DSA
   - Height-27 hardware device NV anchor == 32 B constant across N in {1..10000}
   - SCZ1 compression roundtrip & high ratio at N=10,000
   - Batch root amortization strictly decreasing across N in {1, 4, 16, 64}
3. Cross-platform `bitcoind` binary lookup supporting both POSIX `bitcoind` and
   Windows `bitcoind.exe`.
4. Live execution of the benchmark harness functions including live isolated Bitcoin
   Core 31.1.0 regtest settlement verification (`rpcport=19222`, `-listen=0 -networkactive=0`)
   confirming all 5 settlement pairs mine and both live negative controls are rejected.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.reference import load_reference  # noqa: E402
from unified.benchmarks import (  # noqa: E402
    BENCHMARK_SCHEMA_VERSION,
    DEFAULT_BENCH_RPC_PORT,
    _extract_deterministic_consensus_payload,
    benchmark_batching_economics,
    benchmark_core31_settlement_latency,
    benchmark_peak_ram,
    benchmark_proof_and_circuit_economics,
    benchmark_signing_and_verification,
    benchmark_state_storage_growth,
    benchmark_witness_weight_and_block_capacity,
    resolve_bitcoind_path,
    resolve_reference_dir,
)

RECEIPT_PATH = ROOT / "research" / "shrincvm08" / "results" / "proof_economics.json"
REPORT_PATH = ROOT / "research" / "shrincvm08" / "BENCHMARK_FRONTIER.md"

FORBIDDEN_SCRUB_PATTERNS = (
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"[A-Za-z]:/Users/", re.IGNORECASE),
    re.compile(r"/home/[a-zA-Z0-9._-]+/"),
    re.compile(r"/Users/[a-zA-Z0-9._-]+/"),
    re.compile(r"edilmedeiros", re.IGNORECASE),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"rpcpassword", re.IGNORECASE),
)


class TestShrincvm08ProofEconomicsReceipt(unittest.TestCase):
    """Validate committed `proof_economics.json` receipt, invariants, and scrub hygiene."""

    @classmethod
    def setUpClass(cls) -> None:
        assert RECEIPT_PATH.is_file(), f"missing benchmark receipt: {RECEIPT_PATH}"
        assert REPORT_PATH.is_file(), f"missing benchmark frontier report: {REPORT_PATH}"
        cls.raw_json = RECEIPT_PATH.read_text(encoding="utf-8")
        cls.raw_md = REPORT_PATH.read_text(encoding="utf-8")
        cls.data = json.loads(cls.raw_json)

    def test_schema_pins_and_evidence_separation(self) -> None:
        d = self.data
        self.assertEqual(d["schema_version"], BENCHMARK_SCHEMA_VERSION)
        self.assertEqual(d["campaign"], "SHRINCVM-08")
        self.assertEqual(d["status"], "PASS_ALL_8_DIMENSIONS_EXECUTED_ON_PINNED_CORE31_AND_SHRINCS")
        self.assertFalse(d["evidence_separation_policy"]["linear_shadow_price_extrapolation"])
        self.assertEqual(d["upstream_pins"]["bitcoin_core_version"], "31.1")
        self.assertEqual(d["upstream_pins"]["bitcoin_core_version_int"], 310100)
        self.assertEqual(d["upstream_pins"]["shrincs_commit"], "9a04e765197b8699ba694a9e4be7e29d257aae34")

        # Verify deterministic consensus digest matches canonical hash of deterministic fields only
        payload = _extract_deterministic_consensus_payload(d)
        expected_digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        ).hexdigest()
        self.assertEqual(d["deterministic_consensus_digest_sha256"], expected_digest)

        expected_dims = {
            "1_signing_latency_and_sig_bytes",
            "2_verification_latency",
            "3_proof_and_circuit_economics",
            "4_batching_economics",
            "5_consensus_witness_weight_and_block_capacity",
            "6_peak_ram_tracemalloc",
            "7_state_storage_growth",
            "8_core31_regtest_end_to_end_settlement",
        }
        self.assertEqual(set(d["dimensions"].keys()), expected_dims)

    def test_receipt_and_report_scrub_clean(self) -> None:
        for label, text in (("proof_economics.json", self.raw_json), ("BENCHMARK_FRONTIER.md", self.raw_md)):
            for pat in FORBIDDEN_SCRUB_PATTERNS:
                self.assertIsNone(pat.search(text), f"scrub violation {pat.pattern} found in {label}")

    def test_dim1_and_dim2_signing_verification_monotonicity(self) -> None:
        d1 = self.data["dimensions"]["1_signing_latency_and_sig_bytes"]
        inv1 = d1["consensus_and_mathematical_invariants"]
        cal1 = d1["host_calibration_ms"]

        self.assertEqual(inv1["classical_bip340_schnorr_sig_bytes"], 64)
        self.assertEqual(inv1["wallet_single_utxo_600_hot_sig_bytes"], 548)
        self.assertEqual(inv1["contract_bitvm_600_primary_sig_bytes"], 564)
        self.assertEqual(inv1["contract_bitvm_600_reserve_sig_bytes"], 596)
        self.assertEqual(inv1["wallet_active_600_primary_sig_bytes"], 580)
        self.assertEqual(inv1["bxmss_4_sig_bytes"], 596)
        self.assertEqual(inv1["emergency_stateless_slh_dsa_sig_bytes"], 5777)

        # Hot & contract signatures strictly < 600 B << 5,777 B stateless
        self.assertLess(inv1["contract_bitvm_600_primary_sig_bytes"], 600)
        self.assertLess(inv1["contract_bitvm_600_reserve_sig_bytes"], 600)
        self.assertLess(inv1["contract_bitvm_600_reserve_sig_bytes"] * 9, inv1["emergency_stateless_slh_dsa_sig_bytes"])

        # Cached strictly faster than uncached (both algorithmic compressions and wall-clock)
        self.assertLess(
            inv1["wallet_single_utxo_600_cached_compressions_est"],
            inv1["wallet_single_utxo_600_uncached_compressions_est"],
        )
        self.assertLess(
            cal1["cached_wallet_single_utxo_600"]["median_ms"],
            cal1["uncached_wallet_single_utxo_600"]["median_ms"],
        )
        self.assertGreater(cal1["cached_vs_uncached_wall_speedup_x"], 5.0)
        # BDS traversal strictly smaller than full BXMSS-4 tree cache
        self.assertLess(inv1["bxmss_4_bds_peak_state_bytes"], inv1["bxmss_4_full_cache_bytes"])
        self.assertEqual(inv1["bxmss_4_bds_final_state_bytes"], 92)
        # UnifiedAuthority persistence safety overhead strictly positive
        self.assertGreater(cal1["unified_authority_safety_overhead_vs_raw_cached_ms"], 0.0)
        # Stateless SLH-DSA executed and verified
        self.assertEqual(cal1["emergency_stateless_slh_dsa"]["evidence_class"], "executed")
        self.assertTrue(cal1["emergency_stateless_slh_dsa"]["upstream_verified"])

        d2 = self.data["dimensions"]["2_verification_latency"]
        self.assertTrue(d2["consensus_and_mathematical_invariants"]["all_positive_verifications_passed"])
        self.assertLess(
            d2["host_calibration_ms"]["local_fxmss_verify_548b"]["median_ms"],
            d2["host_calibration_ms"]["upstream_shrincs_verify_stateless_5777b"]["host_calibration_ms"]["median_ms"],
        )

    def test_dim3_compaction_and_circuit_monotonicity(self) -> None:
        inv3 = self.data["dimensions"]["3_proof_and_circuit_economics"]["consensus_and_mathematical_invariants"]
        # WHIR control & multi-round checks
        whir_ctrl = inv3["whir_pinned_control_spartan_14d6da42"]
        self.assertEqual(whir_ctrl["proof_bytes"], 1896)
        self.assertEqual(whir_ctrl["checks_passed"], 24)
        self.assertEqual(whir_ctrl["transcript_events"], 215)

        whir_mr = inv3["whir_multiround_pow_iopp"]
        self.assertEqual(whir_mr["num_variables"], 6)
        self.assertEqual(whir_mr["pow_bits"], 8)
        self.assertGreater(whir_mr["pow_checks"], 0)
        self.assertGreater(whir_mr["proof_only_bytes"], 0)

        # BitVM2 compacted-240 strictly dominates unpruned-480
        b2 = inv3["bitvm2_dag_compaction"]
        self.assertEqual(b2["unpruned_total_chunks"], 507)
        self.assertEqual(b2["compacted_total_chunks"], 268)
        self.assertLess(b2["compacted_total_chunks"], b2["unpruned_total_chunks"])
        ch = b2["chained_assert_frontier_derived"]
        self.assertEqual(ch["unpruned_480_total_vsize"], 809378)
        self.assertEqual(ch["compacted_240_total_vsize"], 491782)
        self.assertLess(ch["compacted_240_total_vsize"], ch["unpruned_480_total_vsize"])
        self.assertLess(ch["compacted_240_tx_count"], ch["unpruned_480_tx_count"])
        self.assertTrue(ch["negative_ctrl_16b_untweaked_rejected"])

        # BitVM3 compacted 240-step strictly dominates SHRINCVM-05 501-block baseline
        b3 = inv3["bitvm3_oblivious_verifiers_and_garbled_circuits"]
        self.assertEqual(b3["shrincvm05_baseline_501blk"]["and_gates"], 11_434_868)
        self.assertEqual(b3["shrincvm08_migrated_240step"]["and_gates"], 7_082_362)
        self.assertLess(
            b3["shrincvm08_migrated_240step"]["and_gates"],
            b3["shrincvm05_baseline_501blk"]["and_gates"],
        )
        self.assertLess(
            b3["shrincvm08_migrated_240step"]["half_gates_table_bytes"],
            b3["shrincvm05_baseline_501blk"]["half_gates_table_bytes"],
        )
        self.assertEqual(b3["garbled_state_leaf_increment"]["and_gates"], 45_918)
        self.assertEqual(b3["garbled_whir_koalabear_sumcheck_add"]["and_gates"], 226)
        self.assertEqual(b3["garbled_whir_koalabear_sumcheck_add"]["half_gates_table_bytes"], 7232)

    def test_dim4_batching_amortization_and_dim5_witness_weights(self) -> None:
        rows4 = self.data["dimensions"]["4_batching_economics"]["consensus_and_mathematical_invariants"]["rows"]
        self.assertEqual([r["batch_size_n"] for r in rows4], [1, 4, 16, 64])
        amortized = [r["amortized_batch_root_bytes_per_tx"] for r in rows4]
        self.assertEqual(amortized, [32.0, 8.0, 2.0, 0.5])
        self.assertTrue(all(r["all_sigs_under_600b"] for r in rows4))
        self.assertTrue(all(r["height27_device_nv_anchor_bytes"] == 32 for r in rows4))
        self.assertTrue(all(r["invariants_enforced_count"] == 7 for r in rows4))

        inv5 = self.data["dimensions"]["5_consensus_witness_weight_and_block_capacity"][
            "consensus_and_mathematical_invariants"
        ]
        by_id = {s["scenario_id"]: s for s in inv5["scenarios"]}
        # Strict consensus vSize ordering
        self.assertEqual(by_id["taproot_p2tr_keypath_classical"]["vsize_vb"], 111)
        self.assertEqual(by_id["taproot_skewed_depth1_take_migrated"]["vsize_vb"], 137)
        self.assertGreater(
            by_id["taproot_balanced_depth9_take_unmigrated"]["vsize_vb"],
            by_id["taproot_skewed_depth1_take_migrated"]["vsize_vb"],
        )
        self.assertEqual(by_id["p2mr_wallet_single_utxo_600_hot"]["vsize_vb"], 254)
        self.assertEqual(by_id["p2mr_wallet_single_utxo_600_reserve"]["vsize_vb"], 282)
        self.assertEqual(by_id["p2mr_contract_bitvm_600_primary"]["vsize_vb"], 258)
        self.assertEqual(by_id["p2mr_contract_bitvm_600_reserve"]["vsize_vb"], 266)
        self.assertEqual(by_id["p2mr_stateless_slh_dsa_fallback"]["vsize_vb"], 1562)
        self.assertGreater(inv5["key_deltas"]["p2mr_stateless_vs_wallet_hot_vsize_ratio"], 6.0)
        self.assertLess(
            by_id["bitvm2_chained_assert_compacted_240"]["vsize_vb"],
            by_id["bitvm2_chained_assert_unpruned_480"]["vsize_vb"],
        )
        # All single-tx scenarios strictly fit Core 31.1 100 kvB standardness
        self.assertTrue(all(s["fits_core31_100kvb_standardness"] for s in inv5["scenarios"]))

    def test_dim6_ram_dim7_storage_and_dim8_core31_invariants(self) -> None:
        ram6 = self.data["dimensions"]["6_peak_ram_tracemalloc"]["workloads"]
        for key in (
            "fxmss_keygen_contract_bitvm_600",
            "cached_signing_contract_bitvm_600",
            "unified_authority_64tx_batch",
            "whir_multiround_prove",
            "whir_multiround_verify",
            "bitvm2_compacted_240_dag_build_and_audit",
            "bitvm3_migrated_240step_oblivious_verify",
        ):
            self.assertIn(key, ram6)
            self.assertGreater(ram6[key]["peak_bytes"], 0)
        self.assertLess(
            ram6["bitvm3_migrated_240step_oblivious_verify"]["peak_bytes"],
            ram6["bitvm3_baseline_501blk_oblivious_verify"]["peak_bytes"],
        )

        inv7 = self.data["dimensions"]["7_state_storage_growth"]["consensus_and_mathematical_invariants"]
        scales = inv7["counter_and_anchor_scaling"]
        self.assertEqual([r["num_keys_n"] for r in scales], [1, 10, 100, 1000, 10000])
        self.assertTrue(inv7["device_nv_anchor_is_constant_32b"])
        self.assertTrue(all(r["height27_hardware_nv_anchor_bytes"] == 32 for r in scales))
        row_10k = scales[-1]
        self.assertGreater(row_10k["scz1_sparse_compression_ratio"], 100.0)
        self.assertGreater(row_10k["scz1_dense_compression_ratio"], 100.0)
        self.assertLess(row_10k["scz1_sparse_1pct_bytes"], row_10k["raw_counters_bytes"])
        wal_g = inv7["durable_wal_and_ledger_growth"]
        self.assertGreater(wal_g["measured_wal_slope_bytes_per_tx"], 0.0)
        self.assertGreater(wal_g["measured_ledger_slope_bytes_per_tx"], 0.0)
        # Monotonic WAL & ledger disk growth across N=1, 10, 100
        pts = wal_g["measured_points"]
        self.assertEqual([p["signed_transitions"] for p in pts], [1, 10, 100])
        self.assertLess(pts[0]["combined_durable_bytes"], pts[1]["combined_durable_bytes"])
        self.assertLess(pts[1]["combined_durable_bytes"], pts[2]["combined_durable_bytes"])

        d8 = self.data["dimensions"]["8_core31_regtest_end_to_end_settlement"]
        self.assertEqual(d8["core_pin"]["rpc_port"], DEFAULT_BENCH_RPC_PORT)
        self.assertFalse(d8["core_pin"]["networkactive_before"])
        self.assertFalse(d8["core_pin"]["networkactive_after"])
        self.assertEqual(d8["core_pin"]["connections_before"], 0)
        self.assertEqual(d8["core_pin"]["connections_after"], 0)
        sc8 = {s["scenario_id"]: s for s in d8["consensus_and_mathematical_invariants"]["scenarios"]}
        self.assertEqual(len(sc8), 5)
        self.assertTrue(all(s["all_mempool_allowed"] and s["all_block_accepted"] for s in sc8.values()))
        self.assertEqual(sc8["classical_p2tr_keypath_spend"]["vsize_vb"], 111)
        self.assertEqual(sc8["migrated_skewed_depth1_take"]["vsize_vb"], 137)
        self.assertGreater(sc8["unmigrated_balanced_depth9_take"]["vsize_vb"], 137)
        self.assertEqual(sc8["migrated_whir_sumcheck_disprove"]["vsize_vb"], 1717)
        self.assertGreater(sc8["migrated_shrincs_equivocation_disprove"]["vsize_vb"], 65_000)
        self.assertLess(sc8["migrated_shrincs_equivocation_disprove"]["vsize_vb"], 100_000)
        negs8 = d8["consensus_and_mathematical_invariants"]["negative_controls_rejected"]
        self.assertEqual(len(negs8), 2)
        self.assertTrue(all(not n["mempool_allowed"] for n in negs8))


class TestShrincvm08BenchmarkHarnessExecution(unittest.TestCase):
    """Live execution tests of `unified/benchmarks.py` including isolated Core 31.1 regtest."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ref_module, _ = load_reference(resolve_reference_dir(ROOT))

    def test_cross_platform_bitcoind_resolution(self) -> None:
        # Must locate the real pinned binary in this checkout
        resolved = resolve_bitcoind_path(ROOT)
        self.assertTrue(resolved.is_file(), f"expected bitcoind at {resolved}")

        # Must resolve POSIX `bitcoind` when only `bitcoind` exists (e.g. Linux/macOS)
        with tempfile.TemporaryDirectory(prefix="svm08-posix-bin-") as td:
            posix_bin = Path(td) / ".deps" / "core31" / "bitcoin-31.1" / "bin" / "bitcoind"
            posix_bin.parent.mkdir(parents=True, exist_ok=True)
            posix_bin.write_bytes(b"stub")
            self.assertEqual(resolve_bitcoind_path(Path(td)), posix_bin)

        # Must resolve Windows `bitcoind.exe` when only `bitcoind.exe` exists
        with tempfile.TemporaryDirectory(prefix="svm08-win-bin-") as td:
            win_bin = Path(td) / ".deps" / "core31" / "bitcoin-31.1" / "bin" / "bitcoind.exe"
            win_bin.parent.mkdir(parents=True, exist_ok=True)
            win_bin.write_bytes(b"stub")
            self.assertEqual(resolve_bitcoind_path(Path(td)), win_bin)

    def test_live_harness_dimensions_1_to_7_smoke(self) -> None:
        d1, d2 = benchmark_signing_and_verification(
            self.ref_module, fast_mode=True, include_stateless_sign=False
        )
        self.assertLess(
            d1["host_calibration_ms"]["cached_wallet_single_utxo_600"]["median_ms"],
            d1["host_calibration_ms"]["uncached_wallet_single_utxo_600"]["median_ms"],
        )
        self.assertTrue(d2["consensus_and_mathematical_invariants"]["all_positive_verifications_passed"])

        d3 = benchmark_proof_and_circuit_economics(self.ref_module, fast_mode=True)
        inv3 = d3["consensus_and_mathematical_invariants"]
        self.assertEqual(inv3["bitvm2_dag_compaction"]["compacted_total_chunks"], 268)
        self.assertEqual(
            inv3["bitvm3_oblivious_verifiers_and_garbled_circuits"]["shrincvm08_migrated_240step"]["and_gates"],
            7_082_362,
        )

        d4 = benchmark_batching_economics(self.ref_module, batch_sizes=(1, 4, 16))
        self.assertEqual(
            [r["amortized_batch_root_bytes_per_tx"] for r in d4["consensus_and_mathematical_invariants"]["rows"]],
            [32.0, 8.0, 2.0],
        )

        d6 = benchmark_peak_ram(self.ref_module)
        self.assertLess(
            d6["workloads"]["bitvm3_migrated_240step_oblivious_verify"]["peak_bytes"],
            d6["workloads"]["bitvm3_baseline_501blk_oblivious_verify"]["peak_bytes"],
        )

        d7 = benchmark_state_storage_growth(self.ref_module, key_scales=(1, 10, 100, 1000, 10000), wal_tx_scales=(1, 10, 100))
        self.assertTrue(d7["consensus_and_mathematical_invariants"]["device_nv_anchor_is_constant_32b"])

    def test_live_core31_regtest_settlement_pairs_on_port_19222(self) -> None:
        d8 = benchmark_core31_settlement_latency(
            self.ref_module,
            bitcoind_path=resolve_bitcoind_path(ROOT),
            rpc_port=DEFAULT_BENCH_RPC_PORT,
            trials_per_scenario=1,
        )
        self.assertEqual(d8["core_pin"]["version_int"], 310100)
        self.assertFalse(d8["core_pin"]["networkactive_before"])
        self.assertFalse(d8["core_pin"]["networkactive_after"])
        self.assertEqual(d8["core_pin"]["connections_before"], 0)
        self.assertEqual(d8["core_pin"]["connections_after"], 0)

        sc = {s["scenario_id"]: s for s in d8["consensus_and_mathematical_invariants"]["scenarios"]}
        self.assertEqual(sc["classical_p2tr_keypath_spend"]["vsize_vb"], 111)
        self.assertEqual(sc["migrated_skewed_depth1_take"]["vsize_vb"], 137)
        self.assertEqual(sc["unmigrated_balanced_depth9_take"]["vsize_vb"], 202)
        self.assertEqual(sc["migrated_whir_sumcheck_disprove"]["vsize_vb"], 1717)
        self.assertGreater(sc["migrated_shrincs_equivocation_disprove"]["vsize_vb"], 65_000)
        self.assertLess(sc["migrated_shrincs_equivocation_disprove"]["vsize_vb"], 100_000)
        self.assertTrue(all(s["all_mempool_allowed"] and s["all_block_accepted"] for s in sc.values()))
        self.assertEqual(len(d8["consensus_and_mathematical_invariants"]["negative_controls_rejected"]), 2)

        d5 = benchmark_witness_weight_and_block_capacity(d8)
        self.assertEqual(
            d5["consensus_and_mathematical_invariants"]["key_deltas"]["skewed_depth1_vs_balanced_depth9_vsize_saved"],
            65,
        )


if __name__ == "__main__":
    unittest.main()
