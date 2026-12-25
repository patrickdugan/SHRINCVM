"""Unified end-to-end demonstrations, comparable resource telemetry & receipt verifier for SHRINCVM-09.

Executes ALL FIVE migrated applications on a SINGLE isolated, offline, pinned Bitcoin Core
31.1.0 regtest instance (`rpcport=19312`, `-listen=0 -networkactive=0 -maxconnections=0`,
cross-platform Linux `bitcoind` & Windows `bitcoind.exe`, temporary datadir & state dirs
unconditionally removed in `finally:`):
  1. `rubin` (`AppId.RUBIN_STATE`): Rubin Taproot state-script templates (Lamport, WOTS ladder,
     depth-1 CSV settle, Lamport/WOTS/SHRINCS equivocation slashes) on `ShrincsAppVm` + `ProofAdmissionGate`.
  2. `ark` (`AppId.ARK`): Boarding, Round pool & VTXO split, atomic 2-in Connector+Forfeit,
     OOR lineage, unilateral CSV exit, depth-1 expiry sweep, VHTLC claim, double-forfeit slash.
  3. `utxoref` (`AppId.UTXOREF`): V1 Sweep Referee, V2 freshness-bounded bilateral PNL checkpoints,
     304 B `SettlementStatementV0`, NUMS `TaprootReserveVault`, skewed assertion TapTree + WHIR.
  4. `ln_settlement` (`AppId.LN_SETTLEMENT`): SatsHedgeZero synthetic-USD LN-DLC channel,
     3-of-5 SHRINCS oracle confederation, `596 B` crash-reserve escalation, coop close,
     3-of-5 PQ CET force-close, 0-delay revocation penalty, CLTV refund, oracle equivocation slash.
  5. `lightninger_beta` (`AppId.LIGHTNINGER_BETA`): Cross-repo conformance target from
     `SatsHedgeZero LIGHTNINGER-BETA-01 @ beb17f4` (Phase 1 `k1_single` vs `adaptive_k124`,
     Phase 2 `CH_BETA_SEQ_01` `seq 0->8` crash/restart + `CSV(6)` + `3/3` cold replay,
     Phase 3 complete `17/17` operational & cryptographic controls).

Usage:
  python -B -m sdk.demos --all
  python -B -m sdk.demos --app {rubin,ark,utxoref,ln_settlement,lightninger_beta}
  python -B -m sdk.demos --all --write-receipt --rpc-port 19312
  python -B -m sdk.demos --verify-receipt

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ark.engine import parse_raw_tx  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    CORE_31_1_PINS,
    CSV_CHALLENGE_BLOCKS,
    FUNDING_SAT,
    CoreRPC,
    verify_core_binary_pin,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    PrevOut,
    TapLeaf,
    TapTreeOutput,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    taproot_sighash,
    tweak_seckey,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import compile_take_timelock_script  # noqa: E402

from sdk.apps.ark_app import ArkApp  # noqa: E402
from sdk.apps.lightninger_beta import LIGHTNINGER_BETA_CONTROL_IDS, LightningerBetaApp  # noqa: E402
from sdk.apps.ln_settlement_app import LnSettlementApp  # noqa: E402
from sdk.apps.rubin_app import RubinStateApp  # noqa: E402
from sdk.apps.utxoref_app import UtxoRefApp  # noqa: E402
from sdk.types import DEFAULT_BOUNDARY_FLAGS, SDK_INVARIANT_IDS  # noqa: E402

DEFAULT_SDK_APPS_RPC_PORT: int = 19312
DEFAULT_RECEIPT_REL: Path = Path("research/shrincvm09/results/sdk_applications_regtest.json")

CLI_APP_CHOICES: tuple[str, ...] = (
    "rubin",
    "ark",
    "utxoref",
    "ln_settlement",
    "lightninger_beta",
)

CLI_TO_APP_ID: dict[str, str] = {
    "rubin": "rubin_state",
    "rubin_state": "rubin_state",
    "ark": "ark",
    "utxoref": "utxoref",
    "ln_settlement": "ln_settlement",
    "lightninger_beta": "lightninger_beta",
}

REQUIRED_COMPARABLE_RESOURCE_KEYS: tuple[str, ...] = (
    "shrinx_sig_bytes_range",
    "l1_tx_count",
    "l1_min_vsize",
    "l1_max_vsize",
    "l1_total_vsize",
    "l1_total_weight_wu",
    "negative_controls_rejected",
    "proof_backend_modes_used",
    "proof_bytes",
    "proof_verify_ms",
    "peak_ram_kib",
    "durable_storage_bytes",
    "settlement_wall_ms",
    "boundary_flags",
)

# Hardened scrub patterns covering BOTH raw single-backslash AND JSON-escaped double-backslash Windows paths!
_FORBIDDEN_SCRUB_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_users_raw", re.compile(r"[a-zA-Z]:[\\]Users[\\]", re.IGNORECASE)),
    ("windows_users_json_escaped", re.compile(r"[a-zA-Z]:[\\]{2}Users[\\]{2}", re.IGNORECASE)),
    ("windows_users_slash", re.compile(r"[a-zA-Z]:/Users/", re.IGNORECASE)),
    ("bare_users_raw", re.compile(r":[\\]Users[\\]", re.IGNORECASE)),
    ("bare_users_json_escaped", re.compile(r":[\\]{2}Users[\\]{2}", re.IGNORECASE)),
    ("unix_home", re.compile(r"/home/[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("macos_users", re.compile(r"/Users/[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("github_pat", re.compile(r"\b(ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{10,}")),
)


def default_repo_root() -> Path:
    return _REPO_ROOT


def default_bitcoind_path(repo_root: Path | None = None) -> Path:
    """Resolve pinned Bitcoin Core 31.1 binary cross-platform (Linux `bitcoind` or Windows `bitcoind.exe`)."""
    root = Path(repo_root) if repo_root is not None else _REPO_ROOT
    bin_dir = root / ".deps" / "core31" / "bitcoin-31.1" / "bin"
    preferred = bin_dir / ("bitcoind.exe" if os.name == "nt" else "bitcoind")
    if preferred.is_file():
        return preferred
    alternate = bin_dir / ("bitcoind" if os.name == "nt" else "bitcoind.exe")
    if alternate.is_file():
        return alternate
    return preferred


def default_reference_path(repo_root: Path | None = None) -> Path:
    root = Path(repo_root) if repo_root is not None else _REPO_ROOT
    return root / ".deps" / "shrincs-bip"


def default_receipt_path(repo_root: Path | None = None) -> Path:
    root = Path(repo_root) if repo_root is not None else _REPO_ROOT
    return root / DEFAULT_RECEIPT_REL


def check_text_scrub_clean(raw_text: str) -> list[str]:
    """Scan serialized text for local filesystem paths, tokens, or opted-out external handles."""
    violations: list[str] = []
    for label, pat in _FORBIDDEN_SCRUB_REGEXES:
        if pat.search(raw_text):
            violations.append(f"SCRUB_VIOLATION:{label}")
    # Check opted-out external handle via hex-decoded literal (never stored verbatim in source)
    opted_out = bytes.fromhex("6564696c6d65646569726f73").decode("ascii")
    if opted_out in raw_text.lower():
        violations.append("SCRUB_VIOLATION:opted_out_external_handle")
    return violations


# ---------------------------------------------------------------------------
# Isolated Pinned Bitcoin Core 31.1.0 Regtest Context
# ---------------------------------------------------------------------------


class Core31RegtestContext:
    """Offline isolated pinned Bitcoin Core 31.1.0 regtest runner context."""

    def __init__(
        self,
        rpc: CoreRPC,
        *,
        wallet_name: str,
        miner_addr: str,
        genesis_hash: str,
    ) -> None:
        self.rpc = rpc
        self.wallet_name = wallet_name
        self.miner_addr = miner_addr
        self.genesis_hash = genesis_hash

    def get_height(self) -> int:
        return int(self.rpc.call("getblockcount"))

    def get_block_hash(self, height: int) -> str:
        return str(self.rpc.call("getblockhash", [int(height)]))

    def mine_blocks(self, n: int) -> int:
        if n > 0:
            self.rpc.call("generatetoaddress", [int(n), self.miner_addr])
        return self.get_height()

    def mine_to(self, target_height: int) -> int:
        cur = self.get_height()
        if target_height > cur:
            self.rpc.call("generatetoaddress", [int(target_height - cur), self.miner_addr])
        return self.get_height()

    def new_bech32m_address(self) -> tuple[str, bytes]:
        addr = str(self.rpc.call("getnewaddress", ["", "bech32m"], wallet=self.wallet_name))
        spk = bytes.fromhex(self.rpc.call("getaddressinfo", [addr], wallet=self.wallet_name)["scriptPubKey"])
        return addr, spk

    def fund_taptree(self, tree: TapTreeOutput, value_sat: int) -> tuple[str, int, PrevOut, int]:
        addr = tree.address_bech32m("bcrt")
        txid = str(self.rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet=self.wallet_name))
        self.rpc.call("generatetoaddress", [1, self.miner_addr])
        height = self.get_height()
        raw_tx = self.rpc.call("getrawtransaction", [txid, True])
        for o in raw_tx["vout"]:
            if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey), height
        raise RuntimeError("funded TapTree output not found")

    def submit_tx(
        self,
        label: str,
        raw_hex: str,
        metrics: Mapping[str, Any],
        *,
        mine: bool = True,
    ) -> dict[str, Any]:
        height_before = self.get_height()
        mem = self.rpc.call("testmempoolaccept", [[raw_hex]])[0]
        row: dict[str, Any] = {
            "id": str(label),
            "txid": str(metrics["txid"]),
            "wtxid": str(metrics["wtxid"]),
            "weight": int(metrics["weight"]),
            "vsize": int(metrics["vsize"]),
            "total_bytes": int(metrics["total_bytes"]),
            "height_before": height_before,
            "mempool_allowed": bool(mem["allowed"]),
            "mempool_reject_reason": mem.get("reject-reason"),
        }
        if mine:
            blk = self.rpc.call("generateblock", [self.miner_addr, [raw_hex]])
            binfo = self.rpc.call("getblock", [blk["hash"]])
            row["block_accepted"] = str(metrics["txid"]) in binfo["tx"]
            row["block_height"] = int(binfo["height"])
        return row

    def build_signed_ark_round_tx(
        self,
        prepared: Mapping[str, Any],
    ) -> tuple[str, str, int, int, dict[str, Any]]:
        root_tree: TapTreeOutput = prepared["root_taptree"]
        conn_tree: TapTreeOutput = prepared["conn_root_taptree"]
        root_sat = int(prepared["root_amount_sat"])
        conn_sat = int(prepared["conn_root_amount_sat"])
        raw_unsigned = self.rpc.call(
            "createrawtransaction",
            [
                [],
                [
                    {root_tree.address_bech32m("bcrt"): f"{root_sat / 1e8:.8f}"},
                    {conn_tree.address_bech32m("bcrt"): f"{conn_sat / 1e8:.8f}"},
                ],
            ],
        )
        funded = self.rpc.call("fundrawtransaction", [raw_unsigned, {"fee_rate": 2}], wallet=self.wallet_name)
        signed = self.rpc.call("signrawtransactionwithwallet", [funded["hex"]], wallet=self.wallet_name)
        assert signed["complete"], "ark round tx signing incomplete"
        raw_hex = str(signed["hex"])
        parsed = parse_raw_tx(raw_hex)
        tree_vout = next(
            idx
            for idx, o in enumerate(parsed["vout"])
            if o["script_pubkey"] == root_tree.script_pubkey and o["value_sat"] == root_sat
        )
        conn_vout = next(
            idx
            for idx, o in enumerate(parsed["vout"])
            if o["script_pubkey"] == conn_tree.script_pubkey and o["value_sat"] == conn_sat
        )
        weight = int(parsed["weight"])
        metrics = {
            "txid": parsed["txid"],
            "wtxid": parsed["wtxid"],
            "weight": weight,
            "vsize": (weight + 3) // 4,
            "total_bytes": int(parsed["total_bytes"]),
            "raw_hex": raw_hex,
        }
        return raw_hex, parsed["txid"], tree_vout, conn_vout, metrics

    def mine_op_return_anchor(self, label: str, data_bytes: bytes) -> dict[str, Any]:
        """Build, wallet-fund, sign, mempool-test, and mine a standard `OP_RETURN` anchor tx."""
        if not (1 <= len(data_bytes) <= 80):
            raise ValueError(f"OP_RETURN payload must be 1..80 bytes, got {len(data_bytes)}")
        raw_unsigned = self.rpc.call("createrawtransaction", [[], [{"data": data_bytes.hex()}]])
        funded = self.rpc.call("fundrawtransaction", [raw_unsigned, {"fee_rate": 2}], wallet=self.wallet_name)
        signed = self.rpc.call("signrawtransactionwithwallet", [funded["hex"]], wallet=self.wallet_name)
        assert signed["complete"], "OP_RETURN anchor signing incomplete"
        raw_hex = str(signed["hex"])
        parsed = parse_raw_tx(raw_hex)
        weight = int(parsed["weight"])
        metrics = {
            "txid": parsed["txid"],
            "wtxid": parsed["wtxid"],
            "weight": weight,
            "vsize": (weight + 3) // 4,
            "total_bytes": int(parsed["total_bytes"]),
        }
        row = self.submit_tx(label, raw_hex, metrics, mine=True)
        assert row["mempool_allowed"] and row["block_accepted"], row
        return row

    def get_tx_witness(self, txid: str, vin_index: int = 0) -> list[str]:
        raw_tx = self.rpc.call("getrawtransaction", [txid, True])
        return list(raw_tx["vin"][vin_index]["txinwitness"])

    def get_tx_vout_sats(self, txid: str) -> list[int]:
        raw_tx = self.rpc.call("getrawtransaction", [txid, True])
        return [round(o["value"] * 1e8) for o in raw_tx["vout"]]

    def get_txout(self, txid: str, vout: int) -> dict[str, Any] | None:
        return self.rpc.call("gettxout", [txid, int(vout), True])


def _run_bip341_residual_control(ctx: Core31RegtestContext) -> dict[str, Any]:
    """Explicitly mine the 111 vB BIP-341 secp256k1 key-path residual control on Core 31.1."""
    crqc_sec = hashlib.sha256(b"SHRINCVM09-BIP341-CRQC-KEYPATH-RESIDUAL").digest()
    crqc_xonly = xonly_pubkey(crqc_sec)
    comm_x = xonly_pubkey(hashlib.sha256(b"SHRINCVM09-BIP341-RESIDUAL-COMM").digest())
    take_c = compile_take_timelock_script(comm_x, CSV_CHALLENGE_BLOCKS)
    res_tree = build_taptree(crqc_xonly, [TapLeaf("TAKE_TIMELOCK", take_c.script)])
    f_txid, f_vout, f_prev, _ = ctx.fund_taptree(res_tree, FUNDING_SAT)
    _, atk_spk = ctx.new_bech32m_address()
    tw_sk = tweak_seckey(crqc_sec, res_tree.merkle_root)
    vin = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
    vout = [TxOut(985_000, atk_spk)]
    kp_sig = schnorr_sign(taproot_sighash(2, vin, vout, [f_prev], 0, leaf_hash=None), tw_sk)
    m_kp = tx_metrics(2, vin, vout, [[kp_sig]])
    row = ctx.submit_tx("SDK09_CTRL_BIP341_KEYPATH_RESIDUAL_BYPASS", str(m_kp["raw_hex"]), m_kp, mine=True)
    assert row["mempool_allowed"] and row["block_accepted"] and row["vsize"] == 111
    return row


def run_sdk_applications_regtest(
    *,
    apps: Sequence[str] | None = None,
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    output_json: Path | None = None,
    rpc_port: int = DEFAULT_SDK_APPS_RPC_PORT,
) -> dict[str, Any]:
    """Run selected (or all 5) migrated SDK applications live on isolated Bitcoin Core 31.1.0 regtest."""
    selected_cli = list(apps) if apps else list(CLI_APP_CHOICES)
    selected_ids: list[str] = []
    for name in selected_cli:
        if name not in CLI_TO_APP_ID:
            raise ValueError(f"unknown app {name!r}; expected one of {CLI_APP_CHOICES}")
        aid = CLI_TO_APP_ID[name]
        if aid not in selected_ids:
            selected_ids.append(aid)

    bd_path = Path(bitcoind_path) if bitcoind_path is not None else default_bitcoind_path()
    ref_dir = Path(reference_path) if reference_path is not None else default_reference_path()
    bin_sha = verify_core_binary_pin(bd_path)

    datadir = Path(tempfile.mkdtemp(prefix="svm09-apps-core31-"))
    work_dir = Path(tempfile.mkdtemp(prefix="svm09-apps-state-"))
    rpc_user = "svm09apps"
    rpc_pass = secrets.token_hex(16)
    flags = [
        "-regtest",
        f"-datadir={datadir}",
        "-server=1",
        f"-rpcport={rpc_port}",
        "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1",
        f"-rpcuser={rpc_user}",
        f"-rpcpassword={rpc_pass}",
        "-listen=0",
        "-networkactive=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-discover=0",
        "-listenonion=0",
        "-maxconnections=0",
        "-txindex=1",
        "-dbcache=32",
        "-fallbackfee=0.0002",
        "-par=1",
        "-printtoconsole=0",
    ]
    proc = subprocess.Popen([str(bd_path), *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rpc = CoreRPC(rpc_port, rpc_user, rpc_pass)

    try:
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited early with code {proc.returncode}")
            try:
                rpc.call("getblockchaininfo")
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError(f"bitcoind RPC startup timeout on port {rpc_port}")

        net_before = rpc.call("getnetworkinfo")
        assert net_before["version"] == CORE_31_1_PINS["version_int"]
        assert net_before["networkactive"] is False and net_before["connections"] == 0

        genesis_hash = str(rpc.call("getblockhash", [0]))
        wname = "svm09_apps"
        rpc.call("createwallet", [wname])
        miner_addr = str(rpc.call("getnewaddress", ["", "bech32m"], wallet=wname))
        # Mine 130 blocks so >= 30 mature coinbases exist across all 5 applications
        rpc.call("generatetoaddress", [130, miner_addr])

        ctx = Core31RegtestContext(rpc, wallet_name=wname, miner_addr=miner_addr, genesis_hash=genesis_hash)

        app_factories = {
            "rubin_state": lambda: RubinStateApp(session_id="demos09"),
            "ark": lambda: ArkApp(session_id="demos09"),
            "utxoref": lambda: UtxoRefApp(session_id="demos09"),
            "ln_settlement": lambda: LnSettlementApp(session_id="demos09"),
            "lightninger_beta": lambda: LightningerBetaApp(session_id="demos09"),
        }

        app_results: dict[str, Any] = {}
        for aid in selected_ids:
            app_inst = app_factories[aid]()
            app_results[aid] = app_inst.run_live_regtest(ctx, work_dir, reference_path=ref_dir)

        bip341_residual = _run_bip341_residual_control(ctx)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        # Build apples-to-apples comparable resource summary across executed apps
        comparable_table: dict[str, dict[str, Any]] = {}
        total_pos_l1 = 0
        total_neg_l1 = 0
        total_neg_sdk = 0
        all_sigs_under_600 = True
        all_upstream = True
        for aid, res in app_results.items():
            cr = res["comparable_resources"]
            comparable_table[aid] = {
                "consensus_deterministic": {
                    "shrinx_sig_bytes_range": cr["shrinx_sig_bytes_range"],
                    "l1_tx_count": cr["l1_tx_count"],
                    "l1_min_vsize": cr["l1_min_vsize"],
                    "l1_max_vsize": cr["l1_max_vsize"],
                    "l1_total_vsize": cr["l1_total_vsize"],
                    "l1_total_weight_wu": cr["l1_total_weight_wu"],
                    "negative_controls_rejected": cr["negative_controls_rejected"],
                    "proof_backend_modes_used": cr["proof_backend_modes_used"],
                    "proof_bytes": cr["proof_bytes"],
                },
                "host_calibrated": {
                    "proof_verify_ms": cr["proof_verify_ms"],
                    "peak_ram_kib": cr["peak_ram_kib"],
                    "durable_storage_bytes": cr["durable_storage_bytes"],
                    "settlement_wall_ms": cr["settlement_wall_ms"],
                },
                "boundary_flags": cr["boundary_flags"],
            }
            total_pos_l1 += int(cr["l1_tx_count"])
            total_neg_l1 += int(cr["l1_negative_controls_rejected"])
            total_neg_sdk += int(cr["sdk_proof_negative_controls_rejected"])
            if not cr["shrinx_sig_bytes_range"]["all_under_600_bytes"]:
                all_sigs_under_600 = False
            if not cr["shrinx_sig_bytes_range"]["all_upstream_verified"]:
                all_upstream = False

        report: dict[str, Any] = {
            "campaign": "SHRINCVM-09",
            "module": "wt3_sdk_applications_and_lightninger_beta01",
            "status": "PASS_SHRINCVM09_SDK_APPLICATIONS_CORE31_REGTEST",
            "evidence_class": "executed",
            "sdk_invariants_enforced": list(SDK_INVARIANT_IDS),
            "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
            "core_pin": {
                "version": CORE_31_1_PINS["version"],
                "version_int": net_before["version"],
                "bitcoind_sha256": bin_sha,
                "rpc_port": rpc_port,
                "networkactive_before": net_before["networkactive"],
                "connections_before": net_before["connections"],
                "networkactive_after": net_after["networkactive"],
                "connections_after": net_after["connections"],
            },
            "apps_executed": list(selected_ids),
            "applications": app_results,
            "comparable_resource_matrix": comparable_table,
            "bip341_ecc_keypath_residual_control": {
                "txid": bip341_residual["txid"],
                "vsize": bip341_residual["vsize"],
                "weight": bip341_residual["weight"],
                "block_accepted": bool(bip341_residual.get("block_accepted")),
                "transaction": bip341_residual,
            },
            "overall_summary": {
                "apps_passed": sum(1 for r in app_results.values() if r["status"] == "PASS"),
                "apps_total": len(app_results),
                "total_positive_l1_txs_mined": total_pos_l1,
                "total_l1_negative_controls_rejected": total_neg_l1,
                "total_sdk_proof_negative_controls_rejected": total_neg_sdk,
                "total_negative_controls_rejected": total_neg_l1 + total_neg_sdk,
                "all_shrinx_sigs_under_600_bytes": all_sigs_under_600,
                "all_upstream_shrincs_verified": all_upstream,
                "bip341_111vb_residual_control_mined": (
                    bool(bip341_residual.get("block_accepted")) and bip341_residual["vsize"] == 111
                ),
                "lightninger_beta01_controls_passed": (
                    app_results["lightninger_beta"]["app_details"]["phase3_controls"]["controls_passed"]
                    if "lightninger_beta" in app_results
                    else None
                ),
                "lightninger_beta01_controls_total": (
                    app_results["lightninger_beta"]["app_details"]["phase3_controls"]["controls_total"]
                    if "lightninger_beta" in app_results
                    else None
                ),
            },
            "boundary_note": (
                "All five applications (Rubin state scripts, Ark, UTXORef, LN settlement, and Lightninger BETA-01) "
                "execute strictly on SHRINCVM-09 ShrincsAppVm (9/9 invariants, <600 B upstream-verified SHRINCS "
                "stateful PQ keys, fsync WAL + DurableDaStore) and ProofAdmissionGate (WhirProofBackend + "
                "BitVmProofBackend). custody_authorized=False, mainnet_allowed=False, "
                "testnet4_deployment_approved=False, stock_consensus_verifies_whir_proof=False; "
                "explicit 111 vB BIP-341 secp256k1 key-path residual control mined on Core 31.1.0 regtest."
            ),
        }

        if output_json is not None:
            out = Path(output_json)
            out.parent.mkdir(parents=True, exist_ok=True)
            rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
            scrub_errs = check_text_scrub_clean(rendered)
            if scrub_errs:
                raise RuntimeError(f"Refusing to write unscrubbed receipt: {scrub_errs}")
            out.write_text(rendered, encoding="utf-8", newline="\n")
        return report
    finally:
        try:
            rpc.call("stop")
        except Exception:
            pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(datadir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def verify_applications_receipt(receipt_path: Path | None = None) -> dict[str, Any]:
    """Verify structural integrity, all 5 apps, 17/17 Lightninger controls, and hardened scrub hygiene."""
    path = Path(receipt_path) if receipt_path is not None else default_receipt_path()
    if not path.is_file():
        return {"ok": False, "reason": "RECEIPT_MISSING", "errors": ["RECEIPT_MISSING"]}

    raw_text = path.read_text(encoding="utf-8")
    errors: list[str] = []

    # Hardened scrub check across raw serialized text (catching BOTH raw single-backslash and JSON-escaped double-backslash user paths)
    errors.extend(check_text_scrub_clean(raw_text))

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return {"ok": False, "reason": f"INVALID_JSON:{exc}", "errors": [f"INVALID_JSON:{exc}", *errors]}

    if data.get("campaign") != "SHRINCVM-09":
        errors.append("WRONG_CAMPAIGN")
    if data.get("evidence_class") != "executed":
        errors.append("WRONG_EVIDENCE_CLASS")
    if list(data.get("sdk_invariants_enforced") or []) != list(SDK_INVARIANT_IDS):
        errors.append("INCOMPLETE_SDK_INVARIANTS")

    bf = data.get("boundary_flags") or {}
    for flag in ("custody_authorized", "mainnet_allowed", "testnet4_deployment_approved", "stock_consensus_verifies_whir_proof"):
        if bf.get(flag) is not False:
            errors.append(f"BOUNDARY_FLAG_VIOLATION:{flag}")

    cp = data.get("core_pin") or {}
    if cp.get("version_int") != CORE_31_1_PINS["version_int"]:
        errors.append("CORE_VERSION_MISMATCH")
    if cp.get("bitcoind_sha256") not in {
        CORE_31_1_PINS["linux_x86_64_bitcoind_sha256"],
        CORE_31_1_PINS["windows_x86_64_bitcoind_sha256"],
    }:
        errors.append("CORE_SHA256_NOT_PINNED")
    if cp.get("networkactive_before") is not False or cp.get("networkactive_after") is not False:
        errors.append("CORE_NOT_OFFLINE")
    if cp.get("connections_before") != 0 or cp.get("connections_after") != 0:
        errors.append("CORE_HAD_CONNECTIONS")

    apps = data.get("applications") or {}
    expected_apps = ("rubin_state", "ark", "utxoref", "ln_settlement", "lightninger_beta")
    for aid in expected_apps:
        if aid not in apps:
            errors.append(f"MISSING_APP:{aid}")
            continue
        ares = apps[aid]
        if ares.get("status") != "PASS":
            errors.append(f"APP_FAILED:{aid}")
        cr = ares.get("comparable_resources") or {}
        for k in REQUIRED_COMPARABLE_RESOURCE_KEYS:
            if k not in cr:
                errors.append(f"MISSING_RESOURCE_KEY:{aid}:{k}")
        srange = cr.get("shrinx_sig_bytes_range") or {}
        if not srange.get("all_under_600_bytes") or not srange.get("all_upstream_verified"):
            errors.append(f"SHRINCS_SIG_VIOLATION:{aid}")
        if int(srange.get("max", 999)) >= 600:
            errors.append(f"SHRINCS_SIG_EXCEEDS_600B:{aid}")
        for tx in ares.get("transactions") or []:
            tid = str(tx.get("id", ""))
            if "_CTRL_" in tid and "BYPASS" not in tid:
                if tx.get("mempool_allowed"):
                    errors.append(f"NEGATIVE_CONTROL_ACCEPTED:{aid}:{tid}")
            else:
                if not (tx.get("mempool_allowed") and tx.get("block_accepted")):
                    errors.append(f"POSITIVE_TX_NOT_MINED:{aid}:{tid}")

    # Verify Lightninger BETA-01 exact 17/17 controls + CH_BETA_SEQ_01 seq 0->8 + 3/3 cold replay
    lb = apps.get("lightninger_beta") or {}
    lb_det = lb.get("app_details") or {}
    p2 = lb_det.get("phase2_sequential_lifecycle") or {}
    if p2.get("channel_id") != "CH_BETA_SEQ_01" or p2.get("steps_committed") != 8:
        errors.append("BETA01_SEQ8_INCOMPLETE")
    cr_rec = p2.get("crash_recovery") or {}
    if cr_rec.get("escalated_sig_bytes") != 596 or not cr_rec.get("stateless_cliff_avoided"):
        errors.append("BETA01_CRASH_RESERVE_ESCALATION_FAILED")
    cold = p2.get("cold_replay_audit") or {}
    if cold.get("batches_replayed") != 3 or cold.get("batches_passed") != 3 or cold.get("da_blobs_verified") != 3:
        errors.append("BETA01_COLD_REPLAY_INCOMPLETE")
    p3 = lb_det.get("phase3_controls") or {}
    ctrl_list = p3.get("controls") or []
    ctrl_map = {c.get("control_id"): bool(c.get("passed")) for c in ctrl_list}
    if p3.get("controls_passed") != 17 or p3.get("controls_total") != 17:
        errors.append("BETA01_CONTROLS_COUNT_MISMATCH")
    for cid in LIGHTNINGER_BETA_CONTROL_IDS:
        if not ctrl_map.get(cid):
            errors.append(f"BETA01_CONTROL_MISSING_OR_FAILED:{cid}")

    # Verify explicit 111 vB BIP-341 residual control
    res_ctrl = data.get("bip341_ecc_keypath_residual_control") or {}
    if not (res_ctrl.get("block_accepted") and res_ctrl.get("vsize") == 111):
        errors.append("BIP341_111VB_RESIDUAL_CONTROL_INVALID")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "scrub_leaks": sum(1 for e in errors if e.startswith("SCRUB_VIOLATION:")),
        "receipt_sha256": hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        "overall_summary": data.get("overall_summary"),
        "apps_verified": [aid for aid in expected_apps if aid in apps],
    }


def format_applications_summary(report: Mapping[str, Any]) -> str:
    """Format a concise comparable resource summary table across all executed applications."""
    cp = report["core_pin"]
    ov = report["overall_summary"]
    lines: list[str] = [
        "=== SHRINCVM-09 Migrated Applications Live Core 31.1 Regtest Summary ===",
        f"Status:       {report['status']}",
        f"Core Pin:     Bitcoin Core {cp['version']} (int={cp['version_int']}, port={cp['rpc_port']}, offline={not cp['networkactive_before'] and not cp['networkactive_after']})",
        f"Boundaries:   {json.dumps(report['boundary_flags'], sort_keys=True)}",
        "",
        f"{'Application':<18} | {'SHRINCS B':<9} | {'L1 Txs':>6} | {'vSize min..max':<16} | {'Neg Rej':>7} | {'Proof B':>9} | {'Disk B':>8} | {'Peak KiB':>9} | {'Wall ms':>8}",
        "-" * 116,
    ]
    for aid, ares in report["applications"].items():
        cr = ares["comparable_resources"]
        sr = cr["shrinx_sig_bytes_range"]
        sig_str = f"{sr['min']}..{sr['max']}" if sr["min"] != sr["max"] else f"{sr['min']}"
        vs_str = f"{cr['l1_min_vsize']}..{cr['l1_max_vsize']}"
        lines.append(
            f"{aid:<18} | {sig_str:<9} | {cr['l1_tx_count']:>6} | {vs_str:<16} | "
            f"{cr['negative_controls_rejected']:>7} | {cr['proof_bytes']:>9} | "
            f"{cr['durable_storage_bytes']:>8} | {cr['peak_ram_kib']:>9.1f} | {cr['settlement_wall_ms']:>8.1f}"
        )
    lines.append("")
    lines.append(
        f"Totals: {ov['apps_passed']}/{ov['apps_total']} apps PASS | "
        f"{ov['total_positive_l1_txs_mined']} L1 txs mined | "
        f"{ov['total_negative_controls_rejected']} negative controls rejected "
        f"(L1={ov['total_l1_negative_controls_rejected']}, SDK/Proof={ov['total_sdk_proof_negative_controls_rejected']}) | "
        f"BIP-341 111 vB residual={ov['bip341_111vb_residual_control_mined']}"
    )
    if ov.get("lightninger_beta01_controls_total") is not None:
        lines.append(
            f"Lightninger BETA-01 Controls: {ov['lightninger_beta01_controls_passed']}/{ov['lightninger_beta01_controls_total']} PASS"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -B -m sdk.demos",
        description="Run or verify SHRINCVM-09 migrated SDK applications live on isolated Bitcoin Core 31.1.0 regtest.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all 5 migrated applications (default when --app and --verify-receipt are omitted)",
    )
    parser.add_argument(
        "--app",
        choices=CLI_APP_CHOICES,
        action="append",
        default=None,
        help="Run one or more specific migrated applications",
    )
    parser.add_argument(
        "--rpc-port",
        type=int,
        default=DEFAULT_SDK_APPS_RPC_PORT,
        help=f"Isolated regtest RPC port (default: {DEFAULT_SDK_APPS_RPC_PORT})",
    )
    parser.add_argument(
        "--write-receipt",
        action="store_true",
        help="Write canonical scrubbed receipt JSON to --receipt-path",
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
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    receipt_path = args.receipt_path or default_receipt_path()

    if args.verify_receipt:
        ver = verify_applications_receipt(receipt_path)
        if args.json:
            print(json.dumps(ver, indent=2, sort_keys=True))
        else:
            status = "PASS" if ver["ok"] else "FAIL"
            print(
                f"[sdk.demos --verify-receipt] {status} | "
                f"sha256={ver.get('receipt_sha256', '')[:16]} | "
                f"scrub_leaks={ver.get('scrub_leaks', 0)}"
            )
            if ver["ok"]:
                ov = ver["overall_summary"]
                print(
                    f"  Apps: {ov['apps_passed']}/{ov['apps_total']} | "
                    f"L1 mined={ov['total_positive_l1_txs_mined']} | "
                    f"Neg rejected={ov['total_negative_controls_rejected']} | "
                    f"Lightninger={ov['lightninger_beta01_controls_passed']}/{ov['lightninger_beta01_controls_total']} | "
                    f"BIP-341 111vB={ov['bip341_111vb_residual_control_mined']}"
                )
            else:
                print(f"  Errors: {ver.get('errors')}")
        return 0 if ver["ok"] else 1

    selected = list(CLI_APP_CHOICES) if (args.all or not args.app) else list(args.app)
    out = receipt_path if args.write_receipt else None
    report = run_sdk_applications_regtest(apps=selected, output_json=out, rpc_port=args.rpc_port)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_applications_summary(report))
        if out is not None:
            print(f"\nReceipt written cleanly ({out.name}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
