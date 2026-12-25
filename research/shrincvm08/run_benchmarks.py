#!/usr/bin/env python3
"""CLI runner for SHRINCVM-08 Proof Economics & Benchmark Frontier.

Executes all 8 proof economics dimensions against pinned upstream `shrincs-bip@9a04e765`
and isolated pinned Bitcoin Core 31.1.0 regtest (`rpcport=19222`, `-listen=0 -networkactive=0`),
writing the scrubbed machine-readable receipt to
`research/shrincvm08/results/proof_economics.json`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from unified.benchmarks import (  # noqa: E402
    DEFAULT_BENCH_RPC_PORT,
    resolve_bitcoind_path,
    resolve_reference_dir,
    run_all_benchmarks,
)

DEFAULT_OUTPUT_PATH = ROOT / "research" / "shrincvm08" / "results" / "proof_economics.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SHRINCVM-08 Proof Economics & Benchmark Frontier.")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Path for machine-readable JSON benchmark receipt.",
    )
    parser.add_argument(
        "--bitcoind",
        type=Path,
        default=None,
        help="Optional path to pinned Bitcoin Core 31.1.0 bitcoind binary.",
    )
    parser.add_argument(
        "--reference",
        type=Path,
        default=None,
        help="Optional path to pinned .deps/shrincs-bip checkout.",
    )
    parser.add_argument(
        "--rpc-port",
        type=int,
        default=DEFAULT_BENCH_RPC_PORT,
        help=f"Isolated regtest RPC port (default: {DEFAULT_BENCH_RPC_PORT}).",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=3,
        help="Number of live Core 31.1 settlement trials per scenario (default: 3).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Reduced iteration count mode for quick smoke checks.",
    )
    parser.add_argument(
        "--skip-stateless-sign",
        action="store_true",
        help="Skip live 5,777 B SLH-DSA signing (~13 s in pure Python).",
    )
    args = parser.parse_args(argv)

    bd_path = args.bitcoind or resolve_bitcoind_path(ROOT)
    ref_path = args.reference or resolve_reference_dir(ROOT)

    report = run_all_benchmarks(
        bitcoind_path=bd_path,
        reference_path=ref_path,
        rpc_port=args.rpc_port,
        fast_mode=args.fast,
        include_stateless_sign=not args.skip_stateless_sign,
        trials_per_core31_scenario=args.trials,
        output_json=args.output,
    )

    dims = report["dimensions"]
    summary = {
        "status": report["status"],
        "deterministic_consensus_digest_sha256": report["deterministic_consensus_digest_sha256"],
        "dim1_cached_548b_median_ms": dims["1_signing_latency_and_sig_bytes"]["host_calibration_ms"][
            "cached_wallet_single_utxo_600"
        ]["median_ms"],
        "dim1_unified_authority_564b_median_ms": dims["1_signing_latency_and_sig_bytes"]["host_calibration_ms"][
            "migrated_unified_authority_sign"
        ]["median_ms"],
        "dim3_bitvm2_chunks_before_after": [
            dims["3_proof_and_circuit_economics"]["consensus_and_mathematical_invariants"]["bitvm2_dag_compaction"][
                "unpruned_total_chunks"
            ],
            dims["3_proof_and_circuit_economics"]["consensus_and_mathematical_invariants"]["bitvm2_dag_compaction"][
                "compacted_total_chunks"
            ],
        ],
        "dim3_bitvm3_and_before_after": [
            dims["3_proof_and_circuit_economics"]["consensus_and_mathematical_invariants"][
                "bitvm3_oblivious_verifiers_and_garbled_circuits"
            ]["shrincvm05_baseline_501blk"]["and_gates"],
            dims["3_proof_and_circuit_economics"]["consensus_and_mathematical_invariants"][
                "bitvm3_oblivious_verifiers_and_garbled_circuits"
            ]["shrincvm08_migrated_240step"]["and_gates"],
        ],
        "dim7_device_nv_constant_32b": dims["7_state_storage_growth"]["consensus_and_mathematical_invariants"][
            "device_nv_anchor_is_constant_32b"
        ],
        "dim8_core31_scenarios_mined": len(
            dims["8_core31_regtest_end_to_end_settlement"]["consensus_and_mathematical_invariants"]["scenarios"]
        ),
        "dim8_core31_rpc_port": dims["8_core31_regtest_end_to_end_settlement"]["core_pin"]["rpc_port"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
