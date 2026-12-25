"""Single-command unified SHRINCVM-08 multi-protocol demonstration CLI.

Usage:
  python -B -m unified.demo                        # Run live Journeys A & B on Core 31.1 regtest (port 19212)
  python -B -m unified.demo --write-receipt        # Run live journeys & write research/shrincvm08/results/unified_journey_regtest.json
  python -B -m unified.demo --verify-receipt       # Verify committed receipt integrity, invariants & scrub hygiene
  python -B -m unified.demo --json --rpc-port 19212

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .journey import (
    DEFAULT_JOURNEY_RPC_PORT,
    default_receipt_path,
    run_unified_journeys_regtest,
    verify_journey_receipt,
)


def format_journey_summary_table(report: dict[str, Any]) -> str:
    """Render a concise, high-signal plain-text summary table of Journeys A & B."""
    cp = report["core_pin"]
    ja = report["journey_a_cooperative_proof_verified"]
    jb = report["journey_b_adversarial_dispute_and_slashing"]
    ov = report["overall_summary"]
    hops = ja["hops"]
    scen = jb["scenarios"]

    lines: list[str] = [
        "=== SHRINCVM-08 Unified Multi-Protocol Regtest Summary ===",
        f"Status:       {report['status']}",
        f"Core Pin:     Bitcoin Core {cp['version']} (int={cp['version_int']}, port={cp['rpc_port']}, offline={not cp['networkactive_before'] and not cp['networkactive_after']})",
        f"SHRINCS Pin:  commit={report['shrincs_reference_pin']['commit'][:12]} | all <600B={ja['all_hot_path_sigs_under_600_bytes']} | upstream={ja['all_upstream_verified']}",
        f"State Batch:  protocols={','.join(ja['protocols_covered'])} | transitions={ja['summary']['transitions_applied']} | audit={ja['state_batch']['audit_result']['reason']}",
        f"Batch Root:   {ja['summary']['batch_merkle_root_hex']}",
        "",
        "--- Journey A: Cooperative Proof-Verified Continuous Flow (1,200,000 sat principal) ---",
        f"{'Hop':<22} | {'Sig B':>5} | {'Key Tx vSize':>12} | {'Txid (prefix)':<16} | Outcome",
        "-" * 92,
        (
            f"{'1. Ark Refresh':<22} | {hops['hop_1_ark']['forfeit_sig_bytes']:>5} | "
            f"{hops['hop_1_ark']['atomic_forfeit_vsize']:>9} vB | "
            f"{hops['hop_1_ark']['atomic_forfeit_txid'][:16]} | "
            "2-in atomic Connector+Forfeit mined (2 ctrls rejected)"
        ),
        (
            f"{'2a. Rubin Lamport':<22} | {hops['hop_2_rubin_state']['lamport_sig_bytes']:>5} | "
            f"{hops['hop_2_rubin_state']['lamport_vsize']:>9} vB | "
            f"{hops['hop_2_rubin_state']['lamport_txid'][:16]} | "
            "OP_SHA256 Lamport 1->2 mined (rollback rejected)"
        ),
        (
            f"{'2b. Rubin WOTS Ladder':<22} | {hops['hop_2_rubin_state']['wots_sig_bytes']:>5} | "
            f"{hops['hop_2_rubin_state']['wots_vsize']:>9} vB | "
            f"{hops['hop_2_rubin_state']['wots_txid'][:16]} | "
            "Monotonic WOTS 2->3 -> (200k/1000k) mined (inflation rejected)"
        ),
        (
            f"{'3. SatsHedgeZero DLC':<22} | {hops['hop_3_ln_dlc']['settled_sig_bytes']:>5} | "
            f"{hops['hop_3_ln_dlc']['coop_close_vsize']:>9} vB | "
            f"{hops['hop_3_ln_dlc']['coop_close_txid'][:16]} | "
            f"Crash slots [0,1]->slot {hops['hop_3_ln_dlc']['settled_slot']} ({hops['hop_3_ln_dlc']['settled_tier']}) | "
            "533,333/666,667 mined"
        ),
        (
            f"{'4. WHIR IOPP Take':<22} | {hops['hop_4_whir_verifier']['whir_attest_sig_bytes']:>5} | "
            f"{hops['hop_4_whir_verifier']['skewed_depth1_take_vsize']:>9} vB | "
            f"{hops['hop_4_whir_verifier']['skewed_depth1_take_txid'][:16]} | "
            "Control+Fresh PoW WHIR verified | depth-1 Take mined"
        ),
        (
            f"{'5. UTXORef V2 Settle':<22} | {hops['hop_5_utxoref_v2']['checkpoint_sig_bytes']:>5} | "
            f"{hops['hop_5_utxoref_v2']['coop_csv_settlement_vsize']:>9} vB | "
            f"{hops['hop_5_utxoref_v2']['coop_csv_settlement_txid'][:16]} | "
            "CSV settle (533,333/666,667) + NUMS ReserveVault audited"
        ),
        "",
        "--- Journey B: Adversarial Dispute Resolution, Equivocation Slashing & Residual Boundary ---",
        f"{'Scenario':<30} | {'Tx vSize':>12} | {'Txid (prefix)':<16} | Enforcement Result",
        "-" * 92,
        (
            f"{'B1. Ark Unilateral CSV Exit':<30} | {scen['b1_ark_unilateral_csv_exit']['post_csv_exit_vsize']:>9} vB | "
            f"{scen['b1_ark_unilateral_csv_exit']['post_csv_exit_txid'][:16]} | "
            f"Premature rejected ({scen['b1_ark_unilateral_csv_exit']['premature_reject_reason']}); post-CSV mined"
        ),
        (
            f"{'B2. LN-DLC 3-of-5 PQ CET':<30} | {scen['b2_lndlc_forced_3of5_pq_cet']['winning_cet_vsize']:>9} vB | "
            f"{scen['b2_lndlc_forced_3of5_pq_cet']['winning_cet_txid'][:16]} | "
            "Premature/wrong-CET/2-of-5 rejected; winning PQ CET mined"
        ),
        (
            f"{'B3. LN-DLC Revocation Penalty':<30} | {scen['b3_lndlc_revocation_penalty']['penalty_sweep_vsize']:>9} vB | "
            f"{scen['b3_lndlc_revocation_penalty']['penalty_sweep_txid'][:16]} | "
            "0-delay full penalty sweep mined (2 controls rejected)"
        ),
        (
            f"{'B4. WHIR Sumcheck Slash':<30} | {scen['b4_whir_forged_sumcheck_slash']['slash_vsize']:>9} vB | "
            f"{scen['b4_whir_forged_sumcheck_slash']['slash_txid'][:16]} | "
            "Forged KoalaBear sumcheck slashed via DISPROVE_WHIR_SUMCHECK_ADD"
        ),
        (
            f"{'B5. Cross-Proto SHRINCS Slash':<30} | {scen['b5_cross_protocol_shrincs_equivocation_slash']['slash_vsize']:>9} vB | "
            f"{scen['b5_cross_protocol_shrincs_equivocation_slash']['slash_txid'][:16]} | "
            "Ark/LN-DLC leaf reuse slashed (<100 kvB, forged preimage rejected)"
        ),
        (
            f"{'B6. Domain-Replay Guard':<30} | {'(pre-tx)':>12} | {'n/a':<16} | "
            f"Pre-sign, verify, tampered, & INV-4 rejected={jb['summary']['cross_protocol_domain_replay_rejected']}"
        ),
        (
            f"{'B7. BIP-341 ECC Residual':<30} | {scen['b7_bip341_ecc_keypath_residual_control']['keypath_bypass_vsize']:>9} vB | "
            f"{scen['b7_bip341_ecc_keypath_residual_control']['keypath_bypass_txid'][:16]} | "
            "Explicit BIP-341 key-path bypass mined (requires BIP-360 P2MR)"
        ),
        "",
        (
            f"Totals: {ov['total_tx_checks']} tx checks | "
            f"{ov['total_positive_txs_mined']} positive mined | "
            f"{ov['total_negative_controls_rejected']} negative controls rejected | "
            f"BIP-341 residual control={ov['bip341_ecc_keypath_residual_demonstrated']}"
        ),
        f"Invariants Enforced (7/7): {', '.join(ja['invariants_enforced'])}",
        f"Residual Boundary: {report['boundary_note']}",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -B -m unified.demo",
        description="Run or verify SHRINCVM-08 unified 5-protocol journeys on isolated Bitcoin Core 31.1 regtest.",
    )
    parser.add_argument(
        "--rpc-port",
        type=int,
        default=DEFAULT_JOURNEY_RPC_PORT,
        help=f"Isolated regtest RPC port (default: {DEFAULT_JOURNEY_RPC_PORT})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of the summary table",
    )
    parser.add_argument(
        "--write-receipt",
        action="store_true",
        help="Write canonical receipt JSON to --receipt-path (default: research/shrincvm08/results/unified_journey_regtest.json)",
    )
    parser.add_argument(
        "--verify-receipt",
        action="store_true",
        help="Verify existing committed receipt JSON without spawning bitcoind",
    )
    parser.add_argument(
        "--receipt-path",
        type=Path,
        default=None,
        help="Override receipt file path",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    receipt_path = args.receipt_path or default_receipt_path()

    if args.verify_receipt:
        ver = verify_journey_receipt(receipt_path)
        if args.json:
            print(json.dumps(ver, indent=2, sort_keys=True))
        else:
            status = "PASS" if ver["ok"] else "FAIL"
            print(f"[unified.demo --verify-receipt] {status} | sha256={ver.get('receipt_sha256', '')[:16]}")
            if ver["ok"]:
                ov = ver["overall_summary"]
                ja_s = ver["journey_a_summary"]
                jb_s = ver["journey_b_summary"]
                print(
                    f"  Totals: {ov['total_tx_checks']} tx checks "
                    f"({ov['total_positive_txs_mined']} positive mined, "
                    f"{ov['total_negative_controls_rejected']} negative rejected, "
                    f"1 BIP-341 residual control)"
                )
                print(
                    f"  Key vSizes: WHIR Take={ja_s['whir_take_vsize']} vB | "
                    f"UTXORef Settle={ja_s['utxoref_settlement_vsize']} vB | "
                    f"WHIR Slash={jb_s['whir_sumcheck_slash_vsize']} vB | "
                    f"SHRINCS Equiv Slash={jb_s['shrincs_equivocation_slash_vsize']} vB | "
                    f"BIP-341 Residual={jb_s['bip341_keypath_residual_vsize']} vB"
                )
            else:
                print(f"  Errors: {ver.get('errors') or ver.get('reason')}")
        return 0 if ver["ok"] else 1

    out = receipt_path if args.write_receipt else None
    report = run_unified_journeys_regtest(output_json=out, rpc_port=args.rpc_port)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_journey_summary_table(report))
        if out is not None:
            print(f"\nReceipt written cleanly ({out.name}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
