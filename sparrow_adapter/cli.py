"""Deterministic JSON CLI bridge for Sparrow Wallet (Java/Drongo) <-> SHRINCVM Stateful SHRINCS.

Invoked directly by Sparrow's `ShrincsVmBridge` (via `ProcessBuilder`) or standalone CLI:
  python -B -m sparrow_adapter.cli create-vault --work-dir <dir> --vault-id <id> --profile <p> --mode <m> [--seed-hex <hex>]
  python -B -m sparrow_adapter.cli sign-psbt --work-dir <dir> --vault-id <id> --mode <m> --profile <p> --txid <hex> --vout <n> --in-sat <n> --out-sat <n> [--rbf] [--app-id <id>]
  python -B -m sparrow_adapter.cli dispatch-app --work-dir <dir> --host-id <id> --app <app> --mode <m> --txid <hex> [--amount-sat <n>]
  python -B -m sparrow_adapter.cli compare-modes [--no-bitvm3]
  python -B -m sparrow_adapter.cli verify-psbt --psbt-b64 <b64>

All commands emit strict single-object ASCII JSON to stdout and exit 0 on success (nonzero +
structured JSON `{"ok": false, "error_code": ..., "error": ...}` on fail-closed rejection).
Zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import secrets
import sys
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from shrincvm.bitvm.taproot import BIP341_NUMS_X  # noqa: E402
from state.profiles import fxmss_profile_verify_stateful  # noqa: E402
from sdk.types import DEFAULT_BOUNDARY_FLAGS  # noqa: E402

from .app_host import SparrowShrincsAppHost, resolve_app_id
from .psbt import (
    RBF_SEQUENCE,
    SparrowPsbtError,
    SparrowPsbtInputSpec,
    SparrowPsbtOutputSpec,
    parse_sparrow_shrincs_psbt,
)
from .state_modes import (
    StateEnforcementMode,
    StateModeError,
    TransitionPredicateKind,
    run_head_to_head_mode_comparison,
)
from .vault import (
    SPARROW_SHRINCS_CTX,
    SparrowShrincsVault,
)


def _seed_from_arg(seed_hex: str | None) -> bytes:
    if seed_hex:
        raw = bytes.fromhex(seed_hex)
        if len(raw) < 16:
            raise ValueError("SEED_HEX_TOO_SHORT")
        return hashlib.sha256(raw).digest()
    return secrets.token_bytes(32)


def _dummy_p2tr_spk(tag: str) -> bytes:
    x = hashlib.sha256(b"SPARROW-DEST-SPK/v1\x00" + tag.encode("utf-8")).digest()
    return b"\x51\x20" + x


def cmd_create_vault(args: argparse.Namespace) -> dict[str, Any]:
    seed = _seed_from_arg(args.seed_hex)
    vault = SparrowShrincsVault(
        vault_id=args.vault_id,
        vault_dir=Path(args.work_dir),
        master_seed=seed,
        network=args.network,
        profile_name=args.profile,
        state_mode=StateEnforcementMode(args.mode),
        include_bitvm3_state_increment=bool(args.with_bitvm3),
    )
    return {
        "ok": True,
        "command": "create-vault",
        "vault_id": vault.vault_id,
        "vault_file": str(vault.vault_file.name),
        "network": vault.network,
        "state_mode": vault.controller.mode.value,
        "profile_name": vault.profile.name,
        "primary_leaves": len(vault.profile.primary_leaves),
        "reserve_leaves": len(vault.profile.reserve_leaves),
        "min_sig_bytes": vault.profile.min_signature_bytes,
        "max_sig_bytes": vault.profile.max_signature_bytes,
        "pubkey48_hex": vault.address.public_key.hex(),
        "origin_path": vault.address.origin.display_path,
        "script_pubkey_hex": vault.output_script_pubkey.hex(),
        "descriptor_summary": vault.output_descriptor_summary,
        "state_root_hex": vault.state_root,
        "merkle_nv_anchor_hex": vault.merkle_root_hex,
        "watch_only": vault.export_watch_only(),
        "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
    }


def cmd_sign_psbt(args: argparse.Namespace) -> dict[str, Any]:
    seed = _seed_from_arg(args.seed_hex)
    vault = SparrowShrincsVault(
        vault_id=args.vault_id,
        vault_dir=Path(args.work_dir),
        master_seed=seed,
        network=args.network,
        profile_name=args.profile,
        state_mode=StateEnforcementMode(args.mode),
        include_bitvm3_state_increment=bool(args.with_bitvm3),
    )
    vault.register_funding_utxo(
        funding_txid=args.txid,
        funding_vout=args.vout,
        amount_sat=args.in_sat,
    )
    dest_spk = bytes.fromhex(args.dest_spk_hex) if args.dest_spk_hex else _dummy_p2tr_spk(args.vault_id)
    inp = SparrowPsbtInputSpec(
        txid_hex=args.txid,
        vout=args.vout,
        amount_sat=args.in_sat,
        script_pubkey=vault.output_script_pubkey,
        sequence=RBF_SEQUENCE if args.rbf else 0xFFFFFFFF,
    )
    out = SparrowPsbtOutputSpec(amount_sat=args.out_sat, script_pubkey=dest_spk, label="sparrow-spend")

    pred = TransitionPredicateKind(args.predicate_kind)
    first = vault.sign_psbt_spend(
        inputs=[inp],
        outputs=[out],
        tx_purpose="sparrow_spend",
        next_fsm_state="ACTIVE_SPEND",
        app_id=args.app_id,
        predicate_kind=pred,
        require_rbf=bool(args.rbf),
        force_zk_checkpoint=bool(args.force_zk),
    )

    rbf_receipt: dict[str, Any] | None = None
    if args.rbf and args.rbf_bump_fee_sat > 0:
        bumped_out = SparrowPsbtOutputSpec(
            amount_sat=args.out_sat - args.rbf_bump_fee_sat,
            script_pubkey=dest_spk,
            label="sparrow-rbf-bump",
        )
        second = vault.sign_psbt_spend(
            inputs=[inp],
            outputs=[bumped_out],
            tx_purpose="sparrow_rbf_bump",
            next_fsm_state="RBF_BUMP",
            app_id=args.app_id,
            require_rbf=True,
        )
        rbf_receipt = second.to_dict()

    return {
        "ok": True,
        "command": "sign-psbt",
        "spend": first.to_dict(),
        "rbf_bump": rbf_receipt,
        "watch_only": vault.export_watch_only(),
        "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
    }


def cmd_dispatch_app(args: argparse.Namespace) -> dict[str, Any]:
    seed = _seed_from_arg(args.seed_hex)
    host = SparrowShrincsAppHost(
        host_id=args.host_id,
        work_dir=Path(args.work_dir),
        master_seed=seed,
        network=args.network,
        profile_name=args.profile,
        state_mode=StateEnforcementMode(args.mode),
        include_bitvm3_state_increment=bool(args.with_bitvm3),
    )
    binding = host.bind_funding_utxo(
        funding_txid=args.txid,
        funding_vout=0,
        amount_sat=max(args.amount_sat + 50_000, 1_000_000),
    )
    apps_to_run = (
        ["rubin_state", "ark", "utxoref", "ln_settlement", "lightninger_beta"]
        if args.app == "all"
        else [resolve_app_id(args.app).value]
    )
    dispatched = []
    for app_name in apps_to_run:
        rec = host.dispatch_app_transition(
            app_name,
            amount_sat=args.amount_sat,
            fee_sat=args.fee_sat,
            predicate_kind=TransitionPredicateKind(args.predicate_kind),
            force_zk_checkpoint=bool(args.force_zk),
        )
        dispatched.append(rec.to_dict())

    return {
        "ok": True,
        "command": "dispatch-app",
        "binding": binding,
        "host_summary": host.summary(),
        "dispatches": dispatched,
        "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
    }


def cmd_compare_modes(args: argparse.Namespace) -> dict[str, Any]:
    rep = run_head_to_head_mode_comparison(include_bitvm3_garbled=not args.no_bitvm3)
    return {
        "ok": True,
        "command": "compare-modes",
        "comparison": rep.to_dict(),
    }


def cmd_verify_psbt(args: argparse.Namespace) -> dict[str, Any]:
    raw = base64.b64decode(args.psbt_b64.strip())
    parsed = parse_sparrow_shrincs_psbt(raw)
    inputs_checked = 0
    all_have_sig = True
    for rec in parsed["inputs"]:
        sig_len = rec.get("signature_bytes", 0)
        if sig_len <= 0 or "pubkey48_hex" not in rec or "state_root_hex" not in rec:
            all_have_sig = False
        inputs_checked += 1
    return {
        "ok": all_have_sig and inputs_checked > 0,
        "command": "verify-psbt",
        "inputs_checked": inputs_checked,
        "parsed": parsed,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create-vault")
    c.add_argument("--work-dir", required=True)
    c.add_argument("--vault-id", default="sparrow-vault-01")
    c.add_argument("--network", default="regtest")
    c.add_argument("--profile", default="wallet_single_utxo_600")
    c.add_argument("--mode", default="hybrid_escalating", choices=["fsm_only", "zk_bound", "hybrid_escalating"])
    c.add_argument("--seed-hex", default=None)
    c.add_argument("--with-bitvm3", action="store_true")

    s = sub.add_parser("sign-psbt")
    s.add_argument("--work-dir", required=True)
    s.add_argument("--vault-id", default="sparrow-vault-01")
    s.add_argument("--network", default="regtest")
    s.add_argument("--profile", default="wallet_single_utxo_600")
    s.add_argument("--mode", default="hybrid_escalating", choices=["fsm_only", "zk_bound", "hybrid_escalating"])
    s.add_argument("--seed-hex", default=None)
    s.add_argument("--txid", default="11" * 32)
    s.add_argument("--vout", type=int, default=0)
    s.add_argument("--in-sat", type=int, default=500_000)
    s.add_argument("--out-sat", type=int, default=498_000)
    s.add_argument("--dest-spk-hex", default=None)
    s.add_argument("--app-id", default="sparrow_wallet")
    s.add_argument("--predicate-kind", default="enumerated_fsm")
    s.add_argument("--rbf", action="store_true")
    s.add_argument("--rbf-bump-fee-sat", type=int, default=0)
    s.add_argument("--force-zk", action="store_true")
    s.add_argument("--with-bitvm3", action="store_true")

    d = sub.add_parser("dispatch-app")
    d.add_argument("--work-dir", required=True)
    d.add_argument("--host-id", default="sparrow-host-01")
    d.add_argument("--network", default="regtest")
    d.add_argument("--profile", default="contract_bitvm_600")
    d.add_argument("--mode", default="hybrid_escalating", choices=["fsm_only", "zk_bound", "hybrid_escalating"])
    d.add_argument("--app", default="all")
    d.add_argument("--seed-hex", default=None)
    d.add_argument("--txid", default="22" * 32)
    d.add_argument("--amount-sat", type=int, default=200_000)
    d.add_argument("--fee-sat", type=int, default=1_000)
    d.add_argument("--predicate-kind", default="enumerated_fsm")
    d.add_argument("--force-zk", action="store_true")
    d.add_argument("--with-bitvm3", action="store_true")

    m = sub.add_parser("compare-modes")
    m.add_argument("--no-bitvm3", action="store_true")

    v = sub.add_parser("verify-psbt")
    v.add_argument("--psbt-b64", required=True)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "create-vault":
            out = cmd_create_vault(args)
        elif args.cmd == "sign-psbt":
            out = cmd_sign_psbt(args)
        elif args.cmd == "dispatch-app":
            out = cmd_dispatch_app(args)
        elif args.cmd == "compare-modes":
            out = cmd_compare_modes(args)
        elif args.cmd == "verify-psbt":
            out = cmd_verify_psbt(args)
        else:
            raise ValueError(f"UNKNOWN_CMD:{args.cmd}")
        print(json.dumps(out, sort_keys=True))
        return 0 if out.get("ok", False) else 1
    except (StateModeError, SparrowPsbtError) as exc:
        print(json.dumps({"ok": False, "error_code": exc.code, "error": str(exc)}, sort_keys=True))
        return 2
    except Exception as exc:
        print(json.dumps({"ok": False, "error_code": type(exc).__name__, "error": str(exc)}, sort_keys=True))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
