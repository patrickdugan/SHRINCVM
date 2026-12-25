"""Command-line utility for SHRINCS ~600-byte wallet state management (`python -m state`)."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from .bitvm_bridge import discrete_parameter_frontier_audit
from .profiles import CONTRACT_BITVM_600, PROFILE_REGISTRY, WALLET_SINGLE_UTXO_600, audit_configuration_safety
from .storage import ContractScope
from .wallet import ShrincsWalletStateManager, WalletStateError, detect_shrincs_equivocation, shrimps_tier_advisor


def _cmd_profiles() -> int:
    rows = [p.summary_dict() for p in PROFILE_REGISTRY.values()]
    print(json.dumps({"profiles": rows}, indent=2, sort_keys=True))
    return 0


def _cmd_demo_wallet() -> int:
    with tempfile.TemporaryDirectory(prefix="shrincs-state-demo-") as td:
        seed = bytes(range(32))
        mgr = ShrincsWalletStateManager(seed, Path(td) / "genesis", default_profile=WALLET_SINGLE_UTXO_600)
        addr = mgr.derive_receive_address()
        scope = ContractScope("regtest", "11" * 32, 0, "demo-utxo-01", component_policy="stateful_only")
        ctx = b"SHRINCS:wallet:demo"

        out1 = mgr.sign_spend(addr.key_id, b"tx-spend-01", ctx, scope)
        # Crash after reserve on tx-rbf-01 -> leaf 1 stranded; retry advances to leaf 2 (580 B < 600 B!)
        crashed = False
        try:
            mgr.sign_spend(addr.key_id, b"tx-rbf-01", ctx, scope, stop_at="after_reserve")
        except WalletStateError:
            crashed = True
        mgr.simulate_process_restart(addr.key_id)
        out2 = mgr.sign_spend(addr.key_id, b"tx-rbf-01", ctx, scope)

        # Reverse lookup pubkey origin in O(1)
        rev = mgr.reverse_lookup_pubkey(addr.public_key)
        # Restored device subaccount policy check
        restored = ShrincsWalletStateManager.restore_from_seed(
            seed, Path(td) / "restored", entropy32=bytes([0xAB] * 32)
        )
        blocked_before_6_confs = False
        try:
            restored.derive_receive_address()
        except WalletStateError:
            blocked_before_6_confs = True
        restored.subaccount.record_announcement_confirmations(6)
        restored_addr = restored.derive_receive_address()

        print(
            json.dumps(
                {
                    "first_spend_bytes": out1.signature_bytes,
                    "first_spend_slot": out1.slot,
                    "crash_injected": crashed,
                    "post_crash_retry_slot": out2.slot,
                    "post_crash_retry_bytes": out2.signature_bytes,
                    "reverse_lookup_path": rev[0].display_path if rev else None,
                    "restored_blocked_before_6_confs": blocked_before_6_confs,
                    "restored_new_subaccount_path": restored_addr.origin.display_path,
                    "shrimps_backup_tier": shrimps_tier_advisor(1024, 1),
                },
                indent=2,
                sort_keys=True,
            )
        )
    return 0


def _cmd_frontier() -> int:
    print(json.dumps(discrete_parameter_frontier_audit(), indent=2, sort_keys=True))
    return 0


def _cmd_security_check(args: argparse.Namespace) -> int:
    report = audit_configuration_safety(
        wots_chain_bytes=args.wots_chain_bytes,
        wots_is_tweaked=args.tweaked,
        total_chain_links=args.chain_links,
        fts_ring_size_M=args.fts_m,
        fts_middle_rounds_L=args.fts_l,
        fts_u_param=args.fts_u,
        use_smgrid_in_wots=args.smgrid_wots,
        bxmss_depth=args.bxmss_depth,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["safe"] else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m state", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("profiles", help="List curated ~600 B SHRINCS FXMSS profiles and P2MR vSizes")
    sub.add_parser("demo-wallet", help="Run synthetic ~600 B wallet lifecycle, crash-reserve & restore demo")
    sub.add_parser("frontier", help="Print discrete BitVM2 Assert compaction and WOTS frontier audit")

    sc = sub.add_parser("security-check", help="Audit parameters against Yukon closed traps & WOTS 2/R floor")
    sc.add_argument("--wots-chain-bytes", type=int, default=32)
    sc.add_argument("--tweaked", action="store_true")
    sc.add_argument("--chain-links", type=int, default=142_800)
    sc.add_argument("--fts-m", type=int, default=None)
    sc.add_argument("--fts-l", type=int, default=None)
    sc.add_argument("--fts-u", type=int, default=None)
    sc.add_argument("--smgrid-wots", action="store_true")
    sc.add_argument("--bxmss-depth", type=int, default=None)

    args = parser.parse_args(argv)
    if args.command == "profiles":
        return _cmd_profiles()
    if args.command == "demo-wallet":
        return _cmd_demo_wallet()
    if args.command == "frontier":
        return _cmd_frontier()
    if args.command == "security-check":
        return _cmd_security_check(args)
    return 1
