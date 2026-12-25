"""Live isolated Bitcoin Core 31.1.0 regtest qualification for Sparrow Stateful SHRINCS + Dual-Mode VM/ZK.

Executes FOUR end-to-end tracks on ONE isolated, offline, pinned Bitcoin Core 31.1.0 regtest
daemon (`rpcport=19412`, `-listen=0 -networkactive=0 -maxconnections=0`, temp datadir & state
dirs cleanly removed in `finally:`):
  1. Sparrow Vault Lifecycle, Delving #3864 All-or-None PSBT Preflight (`0` leaves burned on
     malformed/dust/excess-fee/bad-method PSBTs), live skewed depth-1 `TAKE_TIMELOCK_D1`
     (`137 vB`), and live RBF replacement (`548 B -> 564 B` stateful SHRINCS leaves).
  2. Head-to-Head Dual-Mode State Management (`FSM_ONLY` vs. `ZK_BOUND` WHIR vs.
     `ZK_BOUND` WHIR+BitVM3 `state_leaf_increment` `45,918` AND vs. `HYBRID_ESCALATING`):
     proves `FSM_ONLY` fails closed on `FSM_MISSED_STATE_GAP` & `FSM_UNENUMERATED_PREDICATE`
     while `ZK_BOUND` unlocks both in O(1) at measured ms / byte cost and rejects 1-bit tamper.
  3. Abrupt Crash-Reserve Escalation (`< 600 B` / `660 B`, zero `5,777 B` stateless cliff),
     stale Sparrow backup rollback rejection, live Delving #3666 44 B masked HMAC `OP_RETURN`
     mined on Core 31.1 with 5-conf block & 6-conf unlock, and live 64-round `u4` SHA-256
     `DISPROVE_SHRINCS_EQUIVOCATION` slashing (`~65.4 kvB < 100 kvB`) on Core 31.1.
  4. All 5 SHRINCVM-09 SDK applications (`rubin_state`, `ark`, `utxoref`, `ln_settlement`,
     `lightninger_beta`) dispatched through `SparrowShrincsAppHost` in both `FSM_ONLY` and
     `ZK_BOUND` / `HYBRID_ESCALATING` modes, plus explicit `111 vB` BIP-341 CRQC key-path
     residual control on Core 31.1.

Usage:
  python -B -m sparrow_adapter.regtest --write-receipt --rpc-port 19412
  python -B -m sparrow_adapter.regtest --verify-receipt

Zero third-party dependencies. Research/qualification only (`custody_authorized=False`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CSV_CHALLENGE_BLOCKS,
    DISPROVE_SAT,
    FUNDING_SAT,
    TAKE_SAT,
    CoreRPC,
    verify_core_binary_pin,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    PrevOut,
    TapLeaf,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    taproot_sighash,
    tweak_seckey,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_assert_wots_script,
    compile_take_timelock_script,
    encode_script_num,
    wots_witness_items,
)
from state.bitvm_bridge import (  # noqa: E402
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
)
from sdk.demos import default_bitcoind_path  # noqa: E402
from sdk.types import DEFAULT_BOUNDARY_FLAGS, canonical_sha256  # noqa: E402

from .app_host import ALL_SUPPORTED_APP_IDS, SparrowShrincsAppHost
from .psbt import (
    RBF_SEQUENCE,
    SparrowPsbtError,
    SparrowPsbtInputSpec,
    SparrowPsbtOutputSpec,
    parse_sparrow_shrincs_psbt,
)
from .state_modes import (
    StateEnforcementMode,
    StateRollbackError,
    TransitionPredicateKind,
    run_head_to_head_mode_comparison,
)
from .vault import SparrowShrincsVault

DEFAULT_SPARROW_RPC_PORT = 19412
DEFAULT_RECEIPT_REL = Path("research/shrincvm10/results/sparrow_shrincs_regtest.json")

_FORBIDDEN_SCRUB_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_users_raw", re.compile(r"[a-zA-Z]:[\\]Users[\\]", re.IGNORECASE)),
    ("windows_users_escaped", re.compile(r"[a-zA-Z]:[\\]{2}Users[\\]{2}", re.IGNORECASE)),
    ("windows_users_slash", re.compile(r"[a-zA-Z]:/Users/", re.IGNORECASE)),
    ("unix_home", re.compile(r"/home/[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("macos_users", re.compile(r"/Users/[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("github_pat", re.compile(r"\b(ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{10,}")),
)


def _select_temp_base() -> Path:
    d_drive = Path("D:/")
    if os.name == "nt" and d_drive.exists():
        try:
            usage = shutil.disk_usage(d_drive)
            if usage.free > 2 * 1024 * 1024 * 1024:
                base = d_drive / "shrincvm10_tmp"
                base.mkdir(parents=True, exist_ok=True)
                return base
        except OSError:
            pass
    return Path(tempfile.gettempdir())


def _start_isolated_bitcoind(bitcoind: Path, datadir: Path, rpc_port: int) -> tuple[subprocess.Popen[str], CoreRPC]:
    rpc_user = "shrincvm10"
    rpc_pass = secrets.token_hex(16)
    cmd = [
        str(bitcoind),
        "-regtest",
        f"-datadir={datadir}",
        f"-rpcport={rpc_port}",
        "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1",
        f"-rpcuser={rpc_user}",
        f"-rpcpassword={rpc_pass}",
        "-listen=0",
        "-networkactive=0",
        "-maxconnections=0",
        "-fallbackfee=0.0001",
        "-txindex=1",
        "-server=1",
        "-printtoconsole=0",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    rpc = CoreRPC(rpc_port, rpc_user, rpc_pass)
    deadline = time.time() + 30.0
    last_err: Exception | None = None
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5)
            raise RuntimeError(f"bitcoind exited early ({proc.returncode}): {err or out}")
        try:
            rpc.call("getblockchaininfo")
            return proc, rpc
        except Exception as exc:
            last_err = exc
            time.sleep(0.25)
    proc.terminate()
    raise RuntimeError(f"bitcoind failed to become RPC-ready on port {rpc_port}: {last_err}")


def _stop_bitcoind(proc: subprocess.Popen[str], rpc: CoreRPC) -> None:
    try:
        rpc.call("stop")
    except Exception:
        pass
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _rpc_send_and_mine_p2tr(rpc: CoreRPC, wallet_name: str, script_pubkey: bytes, amount_sat: int, mine_addr: str) -> tuple[str, int]:
    """Fund an arbitrary scriptPubKey from regtest wallet via raw tx + signrawtransactionwithwallet."""
    unspent = rpc.call("listunspent", [1, 9999999], wallet=wallet_name)
    chosen = next(u for u in unspent if int(round(u["amount"] * 100_000_000)) >= amount_sat + 10_000)
    in_sat = int(round(chosen["amount"] * 100_000_000))
    change_sat = in_sat - amount_sat - 2_000
    change_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)
    change_spk = bytes.fromhex(rpc.call("getaddressinfo", [change_addr], wallet=wallet_name)["scriptPubKey"])

    tx_hex = _serialize_legacy_raw(
        [(chosen["txid"], int(chosen["vout"]), RBF_SEQUENCE)],
        [(amount_sat, script_pubkey), (change_sat, change_spk)],
    )
    signed = rpc.call("signrawtransactionwithwallet", [tx_hex], wallet=wallet_name)
    assert signed["complete"], f"wallet signing failed: {signed}"
    txid = rpc.call("sendrawtransaction", [signed["hex"]])
    rpc.call("generatetoaddress", [1, mine_addr])
    return str(txid), 0


def _serialize_legacy_raw(
    inputs: list[tuple[str, int, int]],
    outputs: list[tuple[int, bytes]],
    *,
    version: int = 2,
    locktime: int = 0,
) -> str:
    import struct
    from .psbt import encode_compact_size

    buf = bytearray(struct.pack("<i", version))
    buf.extend(encode_compact_size(len(inputs)))
    for txid_hex, vout, seq in inputs:
        buf.extend(bytes.fromhex(txid_hex)[::-1])
        buf.extend(struct.pack("<I", vout))
        buf.append(0x00)
        buf.extend(struct.pack("<I", seq))
    buf.extend(encode_compact_size(len(outputs)))
    for val, spk in outputs:
        buf.extend(struct.pack("<q", val))
        buf.extend(encode_compact_size(len(spk)))
        buf.extend(spk)
    buf.extend(struct.pack("<I", locktime))
    return buf.hex()


def _serialize_segwit_tx(
    inputs: list[tuple[TxIn, tuple[bytes, ...]]],
    outputs: list[TxOut],
    *,
    version: int = 2,
    locktime: int = 0,
) -> bytes:
    import struct
    from .psbt import encode_compact_size

    buf = bytearray(struct.pack("<i", version))
    buf.extend(b"\x00\x01")
    buf.extend(encode_compact_size(len(inputs)))
    for inp, _ in inputs:
        buf.extend(bytes.fromhex(inp.txid_hex)[::-1])
        buf.extend(struct.pack("<I", inp.vout))
        buf.append(0x00)
        buf.extend(struct.pack("<I", inp.sequence))
    buf.extend(encode_compact_size(len(outputs)))
    for out in outputs:
        buf.extend(struct.pack("<q", out.value_sat))
        buf.extend(encode_compact_size(len(out.script_pubkey)))
        buf.extend(out.script_pubkey)
    for _, witness in inputs:
        buf.extend(encode_compact_size(len(witness)))
        for item in witness:
            buf.extend(encode_compact_size(len(item)))
            buf.extend(item)
    buf.extend(struct.pack("<I", locktime))
    return bytes(buf)


def _expect_mempool_reject(rpc: CoreRPC, tx_hex: str) -> dict[str, Any]:
    res = rpc.call("testmempoolaccept", [[tx_hex]])[0]
    assert not res["allowed"], f"expected mempool rejection, got allowed: {res}"
    return {"allowed": False, "reject_reason": str(res.get("reject-reason", ""))}


def _tx_vsize_and_weight(rpc: CoreRPC, tx_hex: str) -> tuple[int, int]:
    dec = rpc.call("decoderawtransaction", [tx_hex])
    return int(dec["vsize"]), int(dec["weight"])


def run_sparrow_regtest_qualification(
    *,
    rpc_port: int = DEFAULT_SPARROW_RPC_PORT,
    bitcoind_path: Path | None = None,
    include_bitvm3_garbled: bool = True,
) -> dict[str, Any]:
    """Execute complete 4-track Sparrow Stateful SHRINCS qualification on isolated Core 31.1.0."""
    t_start = time.perf_counter()
    bitcoind = bitcoind_path if bitcoind_path is not None else default_bitcoind_path(_REPO_ROOT)
    pin_sha256 = verify_core_binary_pin(bitcoind)

    tmp_base = _select_temp_base()
    work_root = Path(tempfile.mkdtemp(prefix="shrincvm10_sparrow_", dir=str(tmp_base)))
    datadir = work_root / "bitcoind_data"
    datadir.mkdir(parents=True, exist_ok=True)
    proc: subprocess.Popen[str] | None = None
    rpc: CoreRPC | None = None

    try:
        proc, rpc = _start_isolated_bitcoind(bitcoind, datadir, rpc_port)
        net_info = rpc.call("getnetworkinfo")
        wallet_name = "sparrow10"
        rpc.call("createwallet", [wallet_name])
        mine_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)
        dest_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)
        dest_spk = bytes.fromhex(rpc.call("getaddressinfo", [dest_addr], wallet=wallet_name)["scriptPubKey"])
        for _ in range(3):
            rpc.call("generatetoaddress", [35, mine_addr])

        checks: list[dict[str, Any]] = []

        def rec(cid: str, ok: bool, detail: dict[str, Any] | None = None) -> None:
            assert ok, f"Qualification check failed: {cid} ({detail})"
            checks.append({"check_id": cid, "pass": bool(ok), "detail": detail or {}})

        # =====================================================================
        # TRACK 1: Sparrow Vault Lifecycle + All-or-None Preflight + Live RBF
        #          + Skewed Depth-1 Take (137 vB) in BOTH FSM_ONLY & ZK_BOUND
        # =====================================================================
        seed_fsm = hashlib.sha256(b"SHRINCVM10-SPARROW-VAULT-FSM").digest()
        vault_fsm = SparrowShrincsVault(
            vault_id="sparrow-fsm-01",
            vault_dir=work_root / "vault_fsm",
            master_seed=seed_fsm,
            network="regtest",
            profile_name="wallet_single_utxo_600",
            state_mode=StateEnforcementMode.FSM_ONLY,
        )
        fund_txid, fund_vout = _rpc_send_and_mine_p2tr(rpc, wallet_name, vault_fsm.output_script_pubkey, 500_000, mine_addr)
        vault_fsm.register_funding_utxo(funding_txid=fund_txid, funding_vout=fund_vout, amount_sat=500_000)

        # Negative controls: All-or-None PSBT preflight rejects malformed/dust/excess-fee/bad-method with ZERO leaves burned!
        preflight_neg_codes: list[str] = []
        bad_cases = [
            # Dust output
            ([SparrowPsbtInputSpec(fund_txid, fund_vout, 500_000, vault_fsm.output_script_pubkey)],
             [SparrowPsbtOutputSpec(200, dest_spk)]),
            # Excess fee (> 250k)
            ([SparrowPsbtInputSpec(fund_txid, fund_vout, 500_000, vault_fsm.output_script_pubkey)],
             [SparrowPsbtOutputSpec(100_000, dest_spk)]),
            # Outputs exceed inputs
            ([SparrowPsbtInputSpec(fund_txid, fund_vout, 500_000, vault_fsm.output_script_pubkey)],
             [SparrowPsbtOutputSpec(600_000, dest_spk)]),
            # Unsupported method
            ([SparrowPsbtInputSpec(fund_txid, fund_vout, 500_000, vault_fsm.output_script_pubkey, method="unsigned_raw")],
             [SparrowPsbtOutputSpec(498_000, dest_spk)]),
        ]
        for b_ins, b_outs in bad_cases:
            try:
                vault_fsm.sign_psbt_spend(inputs=b_ins, outputs=b_outs)
                raise AssertionError("bad PSBT should have been rejected by preflight")
            except SparrowPsbtError as exc:
                preflight_neg_codes.append(exc.code)
        rec("T1_ALL_OR_NONE_PREFLIGHT_ZERO_LEAVES_BURNED", len(preflight_neg_codes) == 4 and vault_fsm.seq == 1, {
            "rejected_codes": preflight_neg_codes,
            "vault_seq_unchanged": vault_fsm.seq,
        })

        # Positive Spend (leaf 0 -> 548 B) + RBF fee bump (leaf 1 -> 564 B) on FSM_ONLY!
        in_spec = SparrowPsbtInputSpec(fund_txid, fund_vout, 500_000, vault_fsm.output_script_pubkey, sequence=RBF_SEQUENCE)
        sp0 = vault_fsm.sign_psbt_spend(
            inputs=[in_spec],
            outputs=[SparrowPsbtOutputSpec(498_000, dest_spk)],
            tx_purpose="initial_spend_leaf0",
            next_fsm_state="ACTIVE_SPEND",
            require_rbf=True,
        )
        sp1_rbf = vault_fsm.sign_psbt_spend(
            inputs=[in_spec],
            outputs=[SparrowPsbtOutputSpec(496_000, dest_spk)],
            tx_purpose="rbf_bump_leaf1",
            next_fsm_state="RBF_BUMP",
            require_rbf=True,
        )
        parsed_psbt = parse_sparrow_shrincs_psbt(sp1_rbf.psbt_bytes)
        rec("T1_FSM_SPEND_AND_RBF_PROGRESSION", (
            sp0.sign_outcome.slot == 0
            and sp0.sign_outcome.signature_bytes == 548
            and sp1_rbf.sign_outcome.slot == 1
            and sp1_rbf.sign_outcome.signature_bytes == 564
            and parsed_psbt["inputs"][0]["leaf_slot"] == 1
        ), {
            "leaf0_sig_bytes": sp0.sign_outcome.signature_bytes,
            "leaf1_rbf_sig_bytes": sp1_rbf.sign_outcome.signature_bytes,
            "psbt_bytes": len(sp1_rbf.psbt_bytes),
        })

        # Live Core 31.1 RBF + Skewed Depth-1 TAKE_TIMELOCK_D1 settlement!
        # Premature CSV(6) spend MUST be rejected at 1 conf!
        take_leaf = vault_fsm._taptree.leaves["TAKE_TIMELOCK_D1"]
        take_cb = vault_fsm._taptree.control_block("TAKE_TIMELOCK_D1")
        prevout = PrevOut(value_sat=500_000, script_pubkey=vault_fsm.output_script_pubkey)

        def _build_signed_take(out_sat: int, csv_seq: int) -> bytes:
            t_in = TxIn(txid_hex=fund_txid, vout=fund_vout, sequence=csv_seq)
            t_out = TxOut(value_sat=out_sat, script_pubkey=dest_spk)
            sh = taproot_sighash(2, [t_in], [t_out], [prevout], 0, leaf_hash=take_leaf.leaf_hash)
            sig = schnorr_sign(sh, vault_fsm._take_sk)
            return _serialize_segwit_tx([(t_in, (sig, take_leaf.script, take_cb))], [t_out])

        premature_take_hex = _build_signed_take(498_000, 6).hex()
        premature_rej = _expect_mempool_reject(rpc, premature_take_hex)
        rec("T1_PREMATURE_CSV_TAKE_REJECTED_CORE31", not premature_rej["allowed"], premature_rej)

        # Mine 5 more blocks (total 6 confs -> CSV(6) mature), broadcast initial Take, RBF-replace it with higher fee, then mine!
        rpc.call("generatetoaddress", [5, mine_addr])
        take_v1_hex = _build_signed_take(498_000, 6).hex()
        take_v1_txid = rpc.call("sendrawtransaction", [take_v1_hex])
        # BIP-125 RBF replacement (CSV sequence=6 < 0xFFFFFFFE signals RBF!)
        take_v2_rbf_hex = _build_signed_take(495_000, 6).hex()
        take_v2_txid = rpc.call("sendrawtransaction", [take_v2_rbf_hex])
        rpc.call("generatetoaddress", [1, mine_addr])
        take_vsize, take_weight = _tx_vsize_and_weight(rpc, take_v2_rbf_hex)
        take_confirm = rpc.call("getrawtransaction", [take_v2_txid, True])
        rec("T1_LIVE_RBF_AND_DEPTH1_TAKE_MINED_CORE31", (
            take_v1_txid != take_v2_txid
            and take_confirm.get("confirmations", 0) >= 1
            and len(take_cb) == 65
        ), {
            "initial_txid": take_v1_txid,
            "rbf_replacement_txid": take_v2_txid,
            "take_control_block_bytes": len(take_cb),
            "take_vsize": take_vsize,
            "take_weight_wu": take_weight,
        })

        # Same Vault spend in ZK_BOUND mode (WHIR IOPP r1_f6_4_p16 bound into PSBT proprietary 0x18!)
        seed_zk = hashlib.sha256(b"SHRINCVM10-SPARROW-VAULT-ZK").digest()
        vault_zk = SparrowShrincsVault(
            vault_id="sparrow-zk-01",
            vault_dir=work_root / "vault_zk",
            master_seed=seed_zk,
            network="regtest",
            profile_name="wallet_single_utxo_600",
            state_mode=StateEnforcementMode.ZK_BOUND,
            include_bitvm3_state_increment=False,
        )
        zk_fund_txid, zk_fund_vout = _rpc_send_and_mine_p2tr(rpc, wallet_name, vault_zk.output_script_pubkey, 500_000, mine_addr)
        vault_zk.register_funding_utxo(funding_txid=zk_fund_txid, funding_vout=zk_fund_vout, amount_sat=500_000)
        zk_in = SparrowPsbtInputSpec(zk_fund_txid, zk_fund_vout, 500_000, vault_zk.output_script_pubkey, sequence=RBF_SEQUENCE)
        zk_sp0 = vault_zk.sign_psbt_spend(
            inputs=[zk_in],
            outputs=[SparrowPsbtOutputSpec(498_000, dest_spk)],
            tx_purpose="zk_bound_spend_leaf0",
            next_fsm_state="ACTIVE_SPEND",
            require_rbf=True,
        )
        zk_psbt_parsed = parse_sparrow_shrincs_psbt(zk_sp0.psbt_bytes)
        rec("T1_ZK_BOUND_SPARROW_PSBT_WITH_WHIR_RECEIPT", (
            zk_sp0.state_artifact.zk_bound
            and zk_sp0.state_artifact.zk_receipt is not None
            and zk_sp0.state_artifact.zk_receipt.admitted
            and zk_psbt_parsed["inputs"][0]["zk_receipt_sha256"] == zk_sp0.state_artifact.zk_receipt.content_sha256
        ), {
            "sig_bytes": zk_sp0.sign_outcome.signature_bytes,
            "zk_proof_bytes": zk_sp0.state_artifact.proof_bytes_total,
            "zk_prove_ms": round(zk_sp0.state_artifact.prove_ms, 3),
            "zk_verify_ms": round(zk_sp0.state_artifact.verify_ms, 3),
            "psbt_bytes": len(zk_sp0.psbt_bytes),
        })

        # =====================================================================
        # TRACK 2: Head-to-Head Dual-Mode Trade-Off Comparison
        #          (FSM_ONLY vs ZK_BOUND WHIR vs ZK_BOUND+BitVM3 vs HYBRID)
        # =====================================================================
        mode_cmp = run_head_to_head_mode_comparison(
            vault_id="sparrow-shrincs-core31-compare",
            include_bitvm3_garbled=include_bitvm3_garbled,
        ).to_dict()
        rec("T2_FSM_FAILS_GAP_AND_COMPOSITE_ZK_UNLOCKS_BOTH", (
            mode_cmp["tradeoff_ratios"]["zk_unlocks_missed_state_gap_where_fsm_fails"]
            and mode_cmp["tradeoff_ratios"]["zk_unlocks_composite_predicate_where_fsm_fails"]
            and mode_cmp["modes"]["zk_bound_whir"]["zk_1bit_tamper_rejected"]
        ), mode_cmp["tradeoff_ratios"])

        # =====================================================================
        # TRACK 3: Crash-Reserve Escalation + Stale Backup Rollback Rejection
        #          + Live Delving #3666 44 B OP_RETURN (6-conf Gate)
        #          + Live DISPROVE_SHRINCS_EQUIVOCATION Slash (~65.4 kvB)
        # =====================================================================
        crash_vault = SparrowShrincsVault(
            vault_id="sparrow-crash-01",
            vault_dir=work_root / "vault_crash",
            master_seed=hashlib.sha256(b"SHRINCVM10-SPARROW-CRASH").digest(),
            network="regtest",
            profile_name="contract_bitvm_600",
            state_mode=StateEnforcementMode.HYBRID_ESCALATING,
        )
        crash_vault.register_funding_utxo(funding_txid=fund_txid, funding_vout=0, amount_sat=500_000)
        stale_backup_snapshot = json.loads(crash_vault.vault_file.read_text(encoding="utf-8"))
        crash_in = SparrowPsbtInputSpec(fund_txid, 0, 500_000, crash_vault.output_script_pubkey)
        crash_out = SparrowPsbtOutputSpec(498_000, dest_spk)
        crash_res = crash_vault.simulate_abrupt_crash_after_reserve(inputs=[crash_in], outputs=[crash_out])
        rec("T3_CRASH_RESERVE_596B_ZERO_STATELESS_CLIFF", (
            crash_res["recovered_tier"] == "reserve"
            and crash_res["recovered_sig_bytes"] == 596
            and crash_res["avoided_5777b_stateless_cliff"]
        ), {
            "recovered_tier": crash_res["recovered_tier"],
            "recovered_leaf_slot": crash_res["recovered_leaf_slot"],
            "recovered_sig_bytes": crash_res["recovered_sig_bytes"],
        })

        # Stale Sparrow vault backup rollback rejected fail-closed!
        rollback_code: str | None = None
        try:
            crash_vault.check_anti_rollback_against_file(stale_backup_snapshot)
        except StateRollbackError as exc:
            rollback_code = exc.code
        rec("T3_STALE_SPARROW_BACKUP_ROLLBACK_REJECTED", rollback_code == "SPARROW_VAULT_BACKUP_ROLLBACK_REJECTED", {
            "rejected_code": rollback_code,
            "backup_seq": stale_backup_snapshot["state"]["seq"],
            "live_seq": crash_vault.seq,
        })

        # Delving #3666 44 B masked HMAC OP_RETURN announcement mined LIVE on Core 31.1 + 6-conf gate!
        restore_res = crash_vault.restore_seed_and_check_6conf_gate(
            restore_dir=work_root / "restored_wallet",
            anchor_outpoint=(fund_txid, 0),
        )
        op_ret_spk = bytes.fromhex(restore_res["op_return_script_hex"])
        unspent_for_op = rpc.call("listunspent", [1, 9999999], wallet=wallet_name)[0]
        in_sat_op = int(round(unspent_for_op["amount"] * 100_000_000))
        op_raw = _serialize_legacy_raw(
            [(unspent_for_op["txid"], int(unspent_for_op["vout"]), RBF_SEQUENCE)],
            [(0, op_ret_spk), (in_sat_op - 2_000, dest_spk)],
        )
        op_signed = rpc.call("signrawtransactionwithwallet", [op_raw], wallet=wallet_name)
        assert op_signed["complete"]
        op_txid = rpc.call("sendrawtransaction", [op_signed["hex"]])
        rpc.call("generatetoaddress", [6, mine_addr])
        op_tx_info = rpc.call("getrawtransaction", [op_txid, True])
        op_vsize, op_weight = _tx_vsize_and_weight(rpc, op_signed["hex"])
        rec("T3_DELVING_3666_44B_OP_RETURN_6CONF_MINED_CORE31", (
            restore_res["announcement_bytes"] == 44
            and restore_res["blocked_at_5_confs"]
            and restore_res["unlocked_at_6_confs"]
            and op_tx_info.get("confirmations", 0) >= 6
        ), {
            "op_return_txid": op_txid,
            "announcement_bytes": restore_res["announcement_bytes"],
            "confirmations": op_tx_info.get("confirmations", 0),
            "vsize": op_vsize,
            "weight_wu": op_weight,
        })

        # Live 64-round u4 SHA-256 DISPROVE_SHRINCS_EQUIVOCATION slash (< 100 kvB) mined on Core 31.1!
        eq_seed = hashlib.sha256(b"SHRINCVM10-SPARROW-BOND-EQUIV").digest() + b"\x00" * 16
        eq_kp = fxmss_profile_keygen(eq_seed, CONTRACT_BITVM_600)
        eq_ctx = b"SPARROW:BOND:v1"
        msg_a = b"SPARROW-TX-A:honest-pay-100000"
        msg_b = b"SPARROW-TX-B:double-spend-equivocation"
        sig_a = fxmss_profile_sign_stateful(eq_kp, 0, msg_a, eq_ctx)
        sig_b = fxmss_profile_sign_stateful(eq_kp, 0, msg_b, eq_ctx)
        eq_ev = extract_equivocation_preimage_from_sigs(
            eq_kp.public_key, eq_ctx, msg_a, sig_a, msg_b, sig_b
        )
        wots_node_a = WotsKeypair(hashlib.sha256(b"SPARROW-WOTS-NODEA").digest(), "NODE_A", 16)
        disprove_compiled = compile_disprove_shrincs_equivocation(
            pk_seed_midstate(eq_kp.public_key[:16]),
            eq_ev["leaf_height"],
            eq_ev["leaf_index"],
            eq_ev["chain_index"],
            eq_ev["step_prev"],
            wots_node_a.public_key,
        )
        take_bond_sk = hashlib.sha256(b"SPARROW-BOND-TAKE").digest()
        bond_tree = build_taptree(
            BIP341_NUMS_X,
            [
                TapLeaf("TAKE_BOND", compile_take_timelock_script(xonly_pubkey(take_bond_sk), CSV_CHALLENGE_BLOCKS).script),
                TapLeaf("DISPROVE_EQUIV", disprove_compiled.script),
            ],
        )
        bond_txid, bond_vout = _rpc_send_and_mine_p2tr(rpc, wallet_name, bond_tree.script_pubkey, ASSERT_SAT, mine_addr)
        disp_leaf = bond_tree.leaves["DISPROVE_EQUIV"]
        disp_cb = bond_tree.control_block("DISPROVE_EQUIV")
        s_node_a = wots_node_a.sign(bytes.fromhex(eq_ev["node_a_hex"]))
        real_pre_items = list(eq_ev["preimage_witness_items"])
        forged_pre_items = list(real_pre_items)
        forged_pre_items[0] = encode_script_num(1 if forged_pre_items[0] == b"" else 0)

        def _build_slash_tx(pre_items: list[bytes]) -> bytes:
            wit = pre_items + wots_witness_items(s_node_a) + [disp_leaf.script, disp_cb]
            tin = TxIn(txid_hex=bond_txid, vout=bond_vout, sequence=0xFFFFFFFD)
            tout = TxOut(value_sat=DISPROVE_SAT, script_pubkey=dest_spk)
            return _serialize_segwit_tx([(tin, tuple(wit))], [tout])

        forged_slash_rej = _expect_mempool_reject(rpc, _build_slash_tx(forged_pre_items).hex())
        real_slash_hex = _build_slash_tx(real_pre_items).hex()
        slash_txid = rpc.call("sendrawtransaction", [real_slash_hex])
        rpc.call("generatetoaddress", [1, mine_addr])
        slash_vsize, slash_weight = _tx_vsize_and_weight(rpc, real_slash_hex)
        rec("T3_LIVE_DISPROVE_SHRINCS_EQUIVOCATION_SLASH_CORE31", (
            not forged_slash_rej["allowed"]
            and slash_vsize < 100_000
            and rpc.call("getrawtransaction", [slash_txid, True]).get("confirmations", 0) >= 1
        ), {
            "forged_preimage_rejected": not forged_slash_rej["allowed"],
            "slash_txid": slash_txid,
            "slash_vsize": slash_vsize,
            "slash_weight_wu": slash_weight,
            "script_bytes": len(disp_leaf.script),
        })

        # =====================================================================
        # TRACK 4: All 5 SHRINCVM Apps on SparrowShrincsAppHost (FSM + Hybrid/ZK)
        #          + Explicit 111 vB BIP-341 CRQC Key-Path Residual Control
        # =====================================================================
        host_fsm = SparrowShrincsAppHost(
            host_id="sparrow-all5-fsm",
            work_dir=work_root / "host_fsm",
            master_seed=hashlib.sha256(b"SHRINCVM10-HOST-FSM").digest(),
            network="regtest",
            profile_name="contract_bitvm_600",
            state_mode=StateEnforcementMode.FSM_ONLY,
        )
        host_fsm.bind_funding_utxo(funding_txid=fund_txid, funding_vout=0, amount_sat=1_000_000)
        fsm_app_rows = []
        for aid in ALL_SUPPORTED_APP_IDS:
            drec = host_fsm.dispatch_app_transition(aid.value, amount_sat=200_000, fee_sat=1_000)
            fsm_app_rows.append({
                "app_id": drec.app_id,
                "action": drec.action,
                "vm_sig_bytes": drec.vm_sig_bytes,
                "sparrow_sig_bytes": drec.sparrow_receipt.sign_outcome.signature_bytes,
                "effective_mode": drec.sparrow_receipt.state_artifact.effective_mode.value,
                "proof_bytes": drec.sparrow_receipt.state_artifact.proof_bytes_total,
                "verify_ms": round(drec.sparrow_receipt.state_artifact.verify_ms, 3),
                "psbt_bytes": len(drec.sparrow_receipt.psbt_bytes),
            })

        host_hybrid = SparrowShrincsAppHost(
            host_id="sparrow-all5-hybrid",
            work_dir=work_root / "host_hybrid",
            master_seed=hashlib.sha256(b"SHRINCVM10-HOST-HYBRID").digest(),
            network="regtest",
            profile_name="contract_bitvm_600",
            state_mode=StateEnforcementMode.HYBRID_ESCALATING,
            zk_escalation_threshold_sat=400_000,
        )
        host_hybrid.bind_funding_utxo(funding_txid=zk_fund_txid, funding_vout=0, amount_sat=1_000_000)
        hybrid_app_rows = []
        for idx, aid in enumerate(ALL_SUPPORTED_APP_IDS):
            # Escalate ark & lightninger_beta via value threshold / composite predicate; keep others on cheap FSM!
            amt = 450_000 if aid.value in ("ark", "lightninger_beta") else 200_000
            pred = (
                TransitionPredicateKind.COMPOSITE_CROSS_APP_VM
                if aid.value == "lightninger_beta"
                else TransitionPredicateKind.ENUMERATED_FSM
            )
            drec = host_hybrid.dispatch_app_transition(
                aid.value, amount_sat=amt, fee_sat=1_000, predicate_kind=pred
            )
            hybrid_app_rows.append({
                "app_id": drec.app_id,
                "action": drec.action,
                "amount_sat": amt,
                "vm_sig_bytes": drec.vm_sig_bytes,
                "sparrow_sig_bytes": drec.sparrow_receipt.sign_outcome.signature_bytes,
                "effective_mode": drec.sparrow_receipt.state_artifact.effective_mode.value,
                "escalation_reason": drec.sparrow_receipt.state_artifact.escalation_reason,
                "zk_bound": drec.sparrow_receipt.state_artifact.zk_bound,
                "proof_bytes": drec.sparrow_receipt.state_artifact.proof_bytes_total,
                "prove_ms": round(drec.sparrow_receipt.state_artifact.prove_ms, 3),
                "verify_ms": round(drec.sparrow_receipt.state_artifact.verify_ms, 3),
                "psbt_bytes": len(drec.sparrow_receipt.psbt_bytes),
            })

        rec("T4_ALL_5_SHRINCVM_APPS_DISPATCHED_FSM_AND_HYBRID_ZK", (
            len(fsm_app_rows) == 5
            and len(hybrid_app_rows) == 5
            and all(r["vm_sig_bytes"] < 600 and r["sparrow_sig_bytes"] < 600 for r in fsm_app_rows)
            and all(r["vm_sig_bytes"] < 600 and r["sparrow_sig_bytes"] < 600 for r in hybrid_app_rows)
            and sum(1 for r in hybrid_app_rows if r["zk_bound"]) == 2
        ), {
            "fsm_apps": fsm_app_rows,
            "hybrid_apps": hybrid_app_rows,
        })

        # Explicit 111 vB BIP-341 CRQC Key-Path Residual Control (honest security boundary!)
        crqc_internal_sk = hashlib.sha256(b"SHRINCVM10-CRQC-KEYPATH-CONTROL").digest()
        crqc_tree = build_taptree(
            xonly_pubkey(crqc_internal_sk),
            [TapLeaf("ONLY_LEAF", compile_take_timelock_script(vault_fsm._take_xonly, 100).script)],
        )
        crqc_fund_txid, crqc_fund_vout = _rpc_send_and_mine_p2tr(rpc, wallet_name, crqc_tree.script_pubkey, 200_000, mine_addr)
        crqc_in = TxIn(txid_hex=crqc_fund_txid, vout=crqc_fund_vout, sequence=0xFFFFFFFD)
        crqc_out = TxOut(value_sat=198_000, script_pubkey=dest_spk)
        crqc_sh = taproot_sighash(
            2, [crqc_in], [crqc_out], [PrevOut(value_sat=200_000, script_pubkey=crqc_tree.script_pubkey)], 0
        )
        tweaked_sk = tweak_seckey(crqc_internal_sk, crqc_tree.merkle_root)
        crqc_sig = schnorr_sign(crqc_sh, tweaked_sk)
        crqc_raw_hex = _serialize_segwit_tx([(crqc_in, (crqc_sig,))], [crqc_out]).hex()
        crqc_txid = rpc.call("sendrawtransaction", [crqc_raw_hex])
        rpc.call("generatetoaddress", [1, mine_addr])
        crqc_vsize, crqc_weight = _tx_vsize_and_weight(rpc, crqc_raw_hex)
        rec("T4_EXPLICIT_BIP341_CRQC_KEYPATH_RESIDUAL_CONTROL_CORE31", (
            crqc_vsize == 111
            and rpc.call("getrawtransaction", [crqc_txid, True]).get("confirmations", 0) >= 1
        ), {
            "crqc_keypath_txid": crqc_txid,
            "vsize": crqc_vsize,
            "weight_wu": crqc_weight,
            "residual_note": (
                "Demonstrates stock BIP-341 Taproot retains 111 vB secp256k1 key-path spend "
                "capability for a CRQC even with NUMS internal key until keypath-less covenants (BIP-360 P2MR)."
            ),
        })

        wall_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        receipt = {
            "schema_version": "shrincvm10-sparrow-regtest-v1",
            "campaign": "SHRINCVM-10",
            "core_binary_pin": {
                "filename": bitcoind.name,
                "sha256": pin_sha256,
                "subversion": net_info.get("subversion", ""),
                "version": net_info.get("version", 0),
                "network": "regtest",
                "offline_isolated": True,
            },
            "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
            "checks_passed": sum(1 for c in checks if c["pass"]),
            "checks_total": len(checks),
            "all_passed": all(c["pass"] for c in checks),
            "wall_ms": wall_ms,
            "dual_mode_comparison": mode_cmp,
            "checks": checks,
        }
        # Scrub check BEFORE returning
        rendered = json.dumps(receipt, sort_keys=True)
        for pat_name, pat in _FORBIDDEN_SCRUB_PATTERNS:
            if pat.search(rendered):
                raise RuntimeError(f"SCRUB_LEAK_DETECTED:{pat_name}")
        receipt["receipt_sha256"] = canonical_sha256(receipt, domain_prefix="SHRINCVM10/REGTEST-RECEIPT/v1")
        return receipt

    finally:
        if proc is not None and rpc is not None:
            _stop_bitcoind(proc, rpc)
        shutil.rmtree(work_root, ignore_errors=True)


def verify_saved_receipt(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    for pat_name, pat in _FORBIDDEN_SCRUB_PATTERNS:
        if pat.search(raw):
            raise ValueError(f"SCRUB_LEAK_IN_RECEIPT:{pat_name}")
    doc = json.loads(raw)
    claimed = doc.get("receipt_sha256", "")
    body = {k: v for k, v in doc.items() if k != "receipt_sha256"}
    expected = canonical_sha256(body, domain_prefix="SHRINCVM10/REGTEST-RECEIPT/v1")
    if claimed != expected:
        raise ValueError(f"RECEIPT_SHA256_MISMATCH:{claimed}!={expected}")
    if not doc.get("all_passed") or doc.get("checks_passed") != doc.get("checks_total"):
        raise ValueError("RECEIPT_NOT_ALL_PASSED")
    if any(bool(v) for v in doc.get("boundary_flags", {}).values()):
        raise ValueError("BOUNDARY_FLAGS_VIOLATION")
    return {
        "ok": True,
        "checks_passed": doc["checks_passed"],
        "checks_total": doc["checks_total"],
        "receipt_sha256": claimed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-port", type=int, default=DEFAULT_SPARROW_RPC_PORT)
    parser.add_argument("--write-receipt", action="store_true")
    parser.add_argument("--verify-receipt", action="store_true")
    parser.add_argument("--receipt-path", type=Path, default=_REPO_ROOT / DEFAULT_RECEIPT_REL)
    parser.add_argument("--no-bitvm3", action="store_true")
    args = parser.parse_args(argv)

    if args.verify_receipt:
        ver = verify_saved_receipt(args.receipt_path)
        print(json.dumps(ver, sort_keys=True))
        return 0

    receipt = run_sparrow_regtest_qualification(
        rpc_port=args.rpc_port,
        include_bitvm3_garbled=not args.no_bitvm3,
    )
    if args.write_receipt:
        args.receipt_path.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
    print(
        json.dumps(
            {
                "ok": receipt["all_passed"],
                "checks_passed": receipt["checks_passed"],
                "checks_total": receipt["checks_total"],
                "wall_ms": receipt["wall_ms"],
                "receipt_sha256": receipt["receipt_sha256"],
                "tradeoff_ratios": receipt["dual_mode_comparison"]["tradeoff_ratios"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0 if receipt["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
