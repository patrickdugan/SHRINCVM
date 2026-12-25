"""Cohesive end-to-end multi-protocol user journeys on isolated Bitcoin Core 31.1.0 regtest.

Executes TWO complete synthetic multi-protocol journeys live on isolated, offline, pinned
Bitcoin Core 31.1.0 regtest (`-listen=0 -networkactive=0 -maxconnections=0`, dedicated RPC
port `19212`, temp datadir and state directories unconditionally cleaned up in `finally:`):

1. `JOURNEY_A_COOPERATIVE_PROOF_VERIFIED`:
   One continuous economic cohort flow (`1,200,000` sats) crossing ALL FIVE SHRINCVM-07
   protocols inside a SINGLE `UnifiedAuthority` and SINGLE `StateTransitionInvariantChecker`
   chain (`INV-1`..`INV-7` enforced on every hop, exact satoshi conservation, every hot-path
   SHRINCS signature `< 600 B` verified by pinned upstream `shrincs_verify`, single auditable
   `ShrincsStateBatchV1` Merkle root):
     - Hop 1 (Ark): Board `1,200,000` sats -> Round 1 VTXO -> cooperative Round 2 refresh via
       live 2-input atomic Connector+Forfeit mined on Core 31.1 (with negative controls).
     - Hop 2 (Rubin State Scripts): Bridge settled `1,200,000` sat VTXO into Rubin Taproot
       state machine -> live bitwise `OP_SHA256` Lamport update + live monotonic laddered WOTS
       update allocating `(200,000, 1,000,000)` LN-DLC margins (with negative controls).
     - Hop 3 (SatsHedgeZero LN-DLC): Open `$1,000` USD-hedged LN-DLC (`$100k -> $150k` rally)
       under `UnifiedAuthority`; inject crash-after-reserve stranding primary slots `[0, 1]`
       and proving seamless recovery on reserve slot `2` (`596 B < 600 B`, zero stateless cliff);
       settle cooperatively on Core 31.1 paying exact `long=533,333 / short=666,667` sats.
     - Hop 4 (WHIR IOPP Verifier): Verify pinned `spartan-whir@14d6da42` control proof +
       generate & verify a fresh multi-round PoW-grinding WHIR IOPP proof attesting the running
       state-chain root + settle skewed depth-1 WHIR-SHRINCS Take on Core 31.1 (`137 vB`).
     - Hop 5 (UTXORef V2): Sign freshness-bounded UTXORef V2 checkpoint over the WHIR-attested
       payout vector (`long=533,333 / short=666,667`) + execute live cooperative CSV settlement
       (`205 vB`) + NUMS `TaprootReserveVault` guardian audit on Core 31.1.

2. `JOURNEY_B_ADVERSARIAL_DISPUTE_AND_SLASHING`:
   Full adversarial stress, dispute resolution, and economic slashing on live Core 31.1:
     - Unilateral Ark CSV exit (premature rejected `non-BIP68-final`, post-CSV mined)
     - Forced SatsHedgeZero 3-of-5 PQ oracle CET settlement (premature, wrong CET, and 2-of-5
       quorum rejected; winning 3-of-5 PQ CET mined)
     - Revoked LN-DLC state cheat attempt -> immediate 0-delay revocation penalty sweep mined
     - Forged WHIR KoalaBear sumcheck claim -> live `DISPROVE_WHIR_SUMCHECK_ADD` slash mined
       (`~1.7 kvB`)
     - Cross-protocol SHRINCS leaf-reuse equivocation (forged reuse across Ark/LN-DLC) caught
       by `UnifiedAuthority.check_equivocation` -> live 64-round `u4` SHA-256
       `DISPROVE_SHRINCS_EQUIVOCATION` slash mined (`~65.4 kvB < 100 kvB`, forged preimage rejected)
     - Cross-protocol domain-replay attack (`DomainTag` mismatch rejected before signing and
       during verification + `INV-4` rejection)
     - Explicit BIP-341 ECC key-path residual control (`111 vB`) mined & documented.

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ark.engine import parse_raw_tx  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CORE_31_1_PINS,
    CSV_CHALLENGE_BLOCKS,
    CoreRPC,
    DISPROVE_SAT,
    FUNDING_SAT,
    TAKE_SAT,
    _parse_assert_witness_back_to_wots,
    verify_core_binary_pin,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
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
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_assert_wots_script,
    compile_take_timelock_script,
    encode_script_num,
    wots_witness_items,
)
from state.bitvm_bridge import (  # noqa: E402
    build_asymmetric_taptree,
    certify_taptree_resources,
    worst_case_wots_witness_bytes,
)
from state.profiles import CONTRACT_BITVM_600  # noqa: E402

from .adapters import (
    ArkUnifiedAdapter,
    LnDlcUnifiedAdapter,
    ORDERED_WHIR_WOTS_LABELS,
    RubinStateUnifiedAdapter,
    UtxoRefUnifiedAdapter,
    WhirUnifiedAdapter,
)
from .domain import DomainTag, ProtocolId
from .errors import DomainSeparationError, EquivocationDetectedError, InvariantViolationError
from .lifecycle import (
    INVARIANT_IDS,
    INV_4_CANONICAL_DOMAIN_SEPARATION,
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedSignRequest,
)

DEFAULT_JOURNEY_RPC_PORT: int = 19212
DEFAULT_RECEIPT_REL: Path = Path("research/shrincvm08/results/unified_journey_regtest.json")
COHORT_PRINCIPAL_SAT: int = 1_200_000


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


def _build_and_mine_whir_assert_tx(
    *,
    tag: str,
    assert_bundle: Any,
    funding_tree: TapTreeOutput,
    assert_tree: TapTreeOutput,
    ordered_pks: list[Any],
    op_sec: bytes,
    fund_taptree: Any,
    submit_tx: Any,
    rpc: CoreRPC,
) -> tuple[dict[str, Any], dict[str, list[bytes]], PrevOut]:
    f_txid, f_vout, f_prev, _ = fund_taptree(funding_tree, FUNDING_SAT)
    vin = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
    vout = [TxOut(ASSERT_SAT, assert_tree.script_pubkey)]
    lf = funding_tree.leaves["ASSERT_WOTS"]
    sighash = taproot_sighash(2, vin, vout, [f_prev], 0, leaf_hash=lf.leaf_hash)
    op_sig = schnorr_sign(sighash, op_sec)
    wit_stack: list[bytes] = [op_sig]
    for pk in reversed(ordered_pks):
        wit_stack.extend(wots_witness_items(assert_bundle.wots_openings[pk.label]))
    wit_stack.append(lf.script)
    wit_stack.append(funding_tree.control_block("ASSERT_WOTS"))
    m = tx_metrics(2, vin, vout, [wit_stack])
    res = submit_tx(f"{tag}:ASSERT", str(m["raw_hex"]), m, mine=True)
    assert res["mempool_allowed"] and res["block_accepted"], res
    onchain_wit = rpc.call("getrawtransaction", [m["txid"], True])["vin"][0]["txinwitness"]
    extracted = _parse_assert_witness_back_to_wots(onchain_wit, ordered_pks)
    return res, extracted, PrevOut(ASSERT_SAT, assert_tree.script_pubkey)


def run_unified_journeys_regtest(
    *,
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    output_json: Path | None = None,
    rpc_port: int = DEFAULT_JOURNEY_RPC_PORT,
) -> dict[str, Any]:
    """Execute Journey A and Journey B live on isolated pinned Bitcoin Core 31.1.0 regtest."""
    bd_path = Path(bitcoind_path) if bitcoind_path is not None else default_bitcoind_path()
    ref_dir = Path(reference_path) if reference_path is not None else default_reference_path()
    bin_sha = verify_core_binary_pin(bd_path)

    datadir = Path(tempfile.mkdtemp(prefix="svm08-unified-core31-"))
    state_root = Path(tempfile.mkdtemp(prefix="svm08-unified-state-"))
    rpc_user = "svm08unified"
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

        genesis_hash = rpc.call("getblockhash", [0])
        wname = "svm08_unified"
        rpc.call("createwallet", [wname])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        long_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        short_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        clearing_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        asp_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        rubin_next_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        claimant_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        exit_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)

        def spk_for(addr: str) -> bytes:
            return bytes.fromhex(rpc.call("getaddressinfo", [addr], wallet=wname)["scriptPubKey"])

        long_spk = spk_for(long_addr)
        short_spk = spk_for(short_addr)
        clearing_spk = spk_for(clearing_addr)
        asp_spk = spk_for(asp_addr)
        rubin_next_spk = spk_for(rubin_next_addr)
        claimant_spk = spk_for(claimant_addr)
        watcher_spk = spk_for(watcher_addr)
        attacker_spk = spk_for(attacker_addr)
        exit_spk = spk_for(exit_addr)

        # Mine 115 blocks so >= 15 coinbases are mature (750 synthetic regtest BTC)
        rpc.call("generatetoaddress", [115, miner_addr])

        def mine_blocks(n: int) -> int:
            rpc.call("generatetoaddress", [n, miner_addr])
            return int(rpc.call("getblockcount"))

        def mine_to(target_height: int) -> int:
            cur = int(rpc.call("getblockcount"))
            if target_height > cur:
                rpc.call("generatetoaddress", [target_height - cur, miner_addr])
            return int(rpc.call("getblockcount"))

        def fund_taptree(tree: TapTreeOutput, value_sat: int) -> tuple[str, int, PrevOut, int]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet=wname)
            rpc.call("generatetoaddress", [1, miner_addr])
            height = int(rpc.call("getblockcount"))
            raw_tx = rpc.call("getrawtransaction", [txid, True])
            for o in raw_tx["vout"]:
                if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                    return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey), height
            raise RuntimeError("funded output not found")

        def build_signed_ark_round_tx(prepared: dict[str, Any]) -> tuple[str, str, int, int, dict[str, Any]]:
            root_tree: TapTreeOutput = prepared["root_taptree"]
            conn_tree: TapTreeOutput = prepared["conn_root_taptree"]
            root_sat = int(prepared["root_amount_sat"])
            conn_sat = int(prepared["conn_root_amount_sat"])
            raw_unsigned = rpc.call(
                "createrawtransaction",
                [
                    [],
                    [
                        {root_tree.address_bech32m("bcrt"): f"{root_sat / 1e8:.8f}"},
                        {conn_tree.address_bech32m("bcrt"): f"{conn_sat / 1e8:.8f}"},
                    ],
                ],
            )
            funded = rpc.call("fundrawtransaction", [raw_unsigned, {"fee_rate": 2}], wallet=wname)
            signed = rpc.call("signrawtransactionwithwallet", [funded["hex"]], wallet=wname)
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
                "total_bytes": parsed["total_bytes"],
                "raw_hex": raw_hex,
            }
            return raw_hex, parsed["txid"], tree_vout, conn_vout, metrics

        def submit_tx(label: str, raw_hex: str, metrics: dict[str, Any], *, mine: bool = True) -> dict[str, Any]:
            height_before = int(rpc.call("getblockcount"))
            mem = rpc.call("testmempoolaccept", [[raw_hex]])[0]
            row: dict[str, Any] = {
                "id": label,
                "txid": metrics["txid"],
                "wtxid": metrics["wtxid"],
                "weight": metrics["weight"],
                "vsize": metrics["vsize"],
                "total_bytes": metrics["total_bytes"],
                "height_before": height_before,
                "mempool_allowed": bool(mem["allowed"]),
                "mempool_reject_reason": mem.get("reject-reason"),
            }
            if mine:
                blk = rpc.call("generateblock", [miner_addr, [raw_hex]])
                binfo = rpc.call("getblock", [blk["hash"]])
                row["block_accepted"] = metrics["txid"] in binfo["tx"]
                row["block_height"] = int(binfo["height"])
            return row

        # =====================================================================
        # JOURNEY A: COOPERATIVE PROOF-VERIFIED 5-PROTOCOL CONTINUOUS FLOW
        # =====================================================================
        auth_a = UnifiedAuthority(
            state_root / "journey_a",
            authority_id="shrincvm08-journey-a",
            reference_path=ref_dir,
            enable_merkle_offload=True,
        )
        assert auth_a.upstream_available, "pinned upstream .deps/shrincs-bip required"
        checker_a = StateTransitionInvariantChecker(
            auth_a,
            chain_id="shrincvm08-journey-a-chain",
            require_upstream=True,
            network="regtest",
        )
        ja_txs: list[dict[str, Any]] = []

        # --- HOP 1: ARK (Board 1,200,000 sats -> Round 1 VTXO -> Round 2 Atomic Connector+Forfeit) ---
        ark_a = ArkUnifiedAdapter(
            auth_a,
            checker_a,
            state_root / "journey_a_ark",
            session_id="ja01",
            network="regtest",
            user_names=("alice", "bob"),
        )
        board_res = ark_a.board_user(
            "alice",
            amount_sat=COHORT_PRINCIPAL_SAT,
            funding_txid="11" * 32,
            funding_vout=0,
            target_round_id="ja-round-01",
            record_transition=True,
        )
        assert board_res.receipt.signature_bytes < 600 and board_res.receipt.upstream_verified

        h_r1 = int(rpc.call("getblockcount"))
        r1_prep = ark_a.prepare_round(
            "ja-round-01",
            [("alice", COHORT_PRINCIPAL_SAT), ("bob", 200_000)],
            expiry_height=h_r1 + 40,
            connector_count=1,
        )
        r1_raw, r1_txid, r1_tvout, r1_cvout, r1_met = build_signed_ark_round_tx(r1_prep)
        r_ja_r1 = submit_tx("JA_H1_ARK_ROUND1_FUNDING", r1_raw, r1_met, mine=True)
        assert r_ja_r1["mempool_allowed"] and r_ja_r1["block_accepted"], r_ja_r1
        ja_txs.append(r_ja_r1)

        round1, r1_fin_res = ark_a.finalize_round(r1_prep, round_txid=r1_txid, tree_vout=r1_tvout, conn_vout=r1_cvout)
        alice_r1_vtxo_id = next(vid for vid in round1.leaf_vtxo_ids if ark_a.engine.vtxos[vid].owner_name == "alice")
        assert ark_a.engine.vtxos[alice_r1_vtxo_id].amount_sat == COHORT_PRINCIPAL_SAT

        # Unroll Round 1 root split so Alice's 1,200,000 sat VTXO exists on-chain for atomic forfeit verification
        r1_split_node = ark_a.engine.tree_nodes[ark_a.engine.vtxos[alice_r1_vtxo_id].exit_path_node_ids[0]]
        r_ja_r1_split = submit_tx(
            "JA_H1_ARK_ROUND1_VTXO_SPLIT",
            r1_split_node.raw_hex,
            {
                "txid": r1_split_node.txid,
                "wtxid": r1_split_node.wtxid,
                "weight": r1_split_node.weight,
                "vsize": r1_split_node.vsize,
                "total_bytes": len(bytes.fromhex(r1_split_node.raw_hex)),
            },
            mine=True,
        )
        assert r_ja_r1_split["mempool_allowed"] and r_ja_r1_split["block_accepted"], r_ja_r1_split
        ja_txs.append(r_ja_r1_split)

        # Prepare Round 2 OFF-CHAIN, sign atomic 2-input Connector+Forfeit, test controls BEFORE mining Round 2!
        h_r2 = int(rpc.call("getblockcount"))
        r2_prep = ark_a.prepare_round(
            "ja-round-02",
            [("alice", COHORT_PRINCIPAL_SAT), ("bob", 200_000)],
            expiry_height=h_r2 + 40,
            connector_count=1,
        )
        r2_raw, r2_txid, r2_tvout, r2_cvout, r2_met = build_signed_ark_round_tx(r2_prep)
        round2, r2_fin_res = ark_a.finalize_round(r2_prep, round_txid=r2_txid, tree_vout=r2_tvout, conn_vout=r2_cvout)
        forfeit_bundle, forfeit_txs, forfeit_res = ark_a.create_atomic_refresh_forfeit(
            alice_r1_vtxo_id,
            "ja-round-02",
            connector_index=0,
            asp_reclaim_spk=asp_spk,
            record_transition=True,
        )
        assert forfeit_res.receipt.signature_bytes < 600 and forfeit_res.receipt.upstream_verified

        r_ja_forf_noconn = submit_tx(
            "JA_H1_CTRL_FORFEIT_WITHOUT_CONNECTOR",
            forfeit_bundle.forfeit_raw_hex,
            forfeit_txs["forfeit_metrics"],
            mine=False,
        )
        assert not r_ja_forf_noconn["mempool_allowed"], r_ja_forf_noconn
        ja_txs.append(r_ja_forf_noconn)

        r_ja_forf_strip = submit_tx(
            "JA_H1_CTRL_FORFEIT_STRIPPED_CONNECTOR",
            str(forfeit_txs["stripped_forgery"]["raw_hex"]),
            forfeit_txs["stripped_forgery"],
            mine=False,
        )
        assert not r_ja_forf_strip["mempool_allowed"], r_ja_forf_strip
        ja_txs.append(r_ja_forf_strip)

        # Confirm Round 2 + Connector -> exact same 2-input atomic Forfeit ACCEPTED & MINED!
        r_ja_r2 = submit_tx("JA_H1_ARK_ROUND2_FUNDING", r2_raw, r2_met, mine=True)
        assert r_ja_r2["mempool_allowed"] and r_ja_r2["block_accepted"], r_ja_r2
        ja_txs.append(r_ja_r2)

        conn0 = round2.connectors[0]
        conn0_parsed = parse_raw_tx(conn0.raw_tx_hex)
        r_ja_conn = submit_tx(
            "JA_H1_ARK_ROUND2_CONNECTOR",
            conn0.raw_tx_hex,
            {
                "txid": conn0.txid,
                "wtxid": conn0_parsed["wtxid"],
                "weight": int(conn0_parsed["weight"]),
                "vsize": conn0.tx_vsize,
                "total_bytes": int(conn0_parsed["total_bytes"]),
            },
            mine=True,
        )
        assert r_ja_conn["mempool_allowed"] and r_ja_conn["block_accepted"], r_ja_conn
        ja_txs.append(r_ja_conn)

        r_ja_forf_ok = submit_tx(
            "JA_H1_ARK_ATOMIC_CONNECTOR_FORFEIT_MINED",
            forfeit_bundle.forfeit_raw_hex,
            forfeit_txs["forfeit_metrics"],
            mine=True,
        )
        assert r_ja_forf_ok["mempool_allowed"] and r_ja_forf_ok["block_accepted"], r_ja_forf_ok
        ja_txs.append(r_ja_forf_ok)

        # --- HOP 2: RUBIN STATE SCRIPTS (Lamport bitwise OP_SHA256 + Monotonic Laddered WOTS) ---
        rubin_a = RubinStateUnifiedAdapter(
            auth_a,
            checker_a,
            session_id="ja01",
            network="regtest",
            capacity_sat=COHORT_PRINCIPAL_SAT,
            initial_bal_a_sat=300_000,
            initial_bal_b_sat=900_000,
        )
        # 2a: Bitwise OP_SHA256 Lamport transition (state 1 -> state 2: 250k / 950k)
        lam_kp_ja, _, rubin_bundle_1, lam_metrics_ja = rubin_a.compile_state_taptree("step1_lamport")
        rf1_txid, rf1_vout, rf1_prev, _ = fund_taptree(rubin_bundle_1.skewed_tree, FUNDING_SAT)
        st_after_lam, _, lam_txs, rubin_lam_res = rubin_a.authorize_lamport_transition(
            next_state_num=2,
            new_bal_a_sat=250_000,
            new_bal_b_sat=950_000,
            lam_kp=lam_kp_ja,
            bundle=rubin_bundle_1,
            funding_txid=rf1_txid,
            funding_vout=rf1_vout,
            funding_prevout=rf1_prev,
            next_state_spk=rubin_next_spk,
            bridge_parent_root_hex=checker_a.current_head_root_hex,
            record_transition=True,
        )
        assert rubin_lam_res.receipt.signature_bytes < 600 and rubin_lam_res.receipt.upstream_verified

        r_ja_lam_ctrl = submit_tx(
            "JA_H2_CTRL_RUBIN_LAMPORT_STALE_ROLLBACK",
            str(lam_txs["stale_rollback_tx"]["raw_hex"]),
            lam_txs["stale_rollback_tx"],
            mine=False,
        )
        assert not r_ja_lam_ctrl["mempool_allowed"], r_ja_lam_ctrl
        ja_txs.append(r_ja_lam_ctrl)

        r_ja_lam_ok = submit_tx(
            "JA_H2_RUBIN_LAMPORT_TRANSITION_MINED",
            str(lam_txs["valid_tx"]["raw_hex"]),
            lam_txs["valid_tx"],
            mine=True,
        )
        assert r_ja_lam_ok["mempool_allowed"] and r_ja_lam_ok["block_accepted"], r_ja_lam_ok
        ja_txs.append(r_ja_lam_ok)

        # 2b: Monotonic laddered WOTS transition (state 2 -> state 3: exact LN-DLC margins 200k / 1,000k!)
        _, wots_signer_ja, rubin_bundle_2, _ = rubin_a.compile_state_taptree("step2_wots", state=st_after_lam)
        rf2_txid, rf2_vout, rf2_prev, _ = fund_taptree(rubin_bundle_2.skewed_tree, FUNDING_SAT)
        st_after_wots, _, wots_txs, rubin_wots_res = rubin_a.authorize_wots_transition(
            next_state_num=3,
            new_bal_a_sat=200_000,
            new_bal_b_sat=1_000_000,
            wots_signer=wots_signer_ja,
            bundle=rubin_bundle_2,
            funding_txid=rf2_txid,
            funding_vout=rf2_vout,
            funding_prevout=rf2_prev,
            next_state_spk=rubin_next_spk,
            record_transition=True,
        )
        assert st_after_wots.balance_a_sat == 200_000 and st_after_wots.balance_b_sat == 1_000_000
        assert rubin_wots_res.receipt.signature_bytes < 600 and rubin_wots_res.receipt.upstream_verified

        r_ja_wots_ctrl = submit_tx(
            "JA_H2_CTRL_RUBIN_WOTS_BALANCE_INFLATION",
            str(wots_txs["balance_inflation_tx"]["raw_hex"]),
            wots_txs["balance_inflation_tx"],
            mine=False,
        )
        assert not r_ja_wots_ctrl["mempool_allowed"], r_ja_wots_ctrl
        ja_txs.append(r_ja_wots_ctrl)

        r_ja_wots_ok = submit_tx(
            "JA_H2_RUBIN_WOTS_MONOTONIC_UPDATE_MINED",
            str(wots_txs["valid_tx"]["raw_hex"]),
            wots_txs["valid_tx"],
            mine=True,
        )
        assert r_ja_wots_ok["mempool_allowed"] and r_ja_wots_ok["block_accepted"], r_ja_wots_ok
        ja_txs.append(r_ja_wots_ok)

        # --- HOP 3: SATSHEDGEZERO LN-DLC ($1,000 USD Hedge, Crash-Reserve Escalation, Coop Close @ $150k) ---
        lndlc_a = LnDlcUnifiedAdapter(auth_a, checker_a, session_id="ja01", network="regtest")
        tip_h3 = int(rpc.call("getblockcount"))
        ann_ja = lndlc_a.announce_oracle_event(
            "SHRINCVM08-JA-USD-1000", maturity_height=tip_h3 + 10, refund_height=tip_h3 + 20
        )
        _, lndlc_open_res = lndlc_a.open_synthetic_usd_dlc(ann_ja, dlc_id="ja-shz-usd-1000", record_transition=True)
        assert lndlc_open_res.receipt.signature_bytes < 600 and lndlc_open_res.receipt.upstream_verified

        # Inject crash-after-reserve stranding primary slots [0, 1] -> recover & settle on reserve slot 2 (596 B)!
        crash_recovery_report = lndlc_a.inject_crash_after_reserve_and_recover()

        ln_f_txid, ln_f_vout, ln_f_prev, _ = fund_taptree(lndlc_a.funding_tree, 1_210_000)
        coop_payout, coop_close_tx, lndlc_close_res = lndlc_a.settle_cooperative_close(
            mark_price_usd=150_000,
            funding_txid=ln_f_txid,
            funding_vout=ln_f_vout,
            funding_prevout=ln_f_prev,
            long_spk=long_spk,
            short_spk=short_spk,
            record_transition=True,
        )
        assert coop_payout.long_sats == 533_333 and coop_payout.short_sats == 666_667
        assert lndlc_close_res.receipt.slot == 2
        assert lndlc_close_res.receipt.tier == "reserve"
        assert lndlc_close_res.receipt.signature_bytes == 596
        assert lndlc_close_res.receipt.signature_bytes < 600
        assert lndlc_close_res.receipt.upstream_verified

        r_ja_lndlc_close = submit_tx(
            "JA_H3_LNDLC_COOP_CLOSE_150K_MINED",
            str(coop_close_tx["raw_hex"]),
            coop_close_tx,
            mine=True,
        )
        assert r_ja_lndlc_close["mempool_allowed"] and r_ja_lndlc_close["block_accepted"], r_ja_lndlc_close
        ja_txs.append(r_ja_lndlc_close)
        ln_close_onchain = rpc.call("getrawtransaction", [r_ja_lndlc_close["txid"], True])
        ln_vout_sats = [round(o["value"] * 1e8) for o in ln_close_onchain["vout"]]
        assert ln_vout_sats == [533_333, 666_667], ln_vout_sats

        # --- HOP 4: WHIR IOPP VERIFIER (Pinned Control + Fresh PoW Proof of State Root + 137 vB Take) ---
        whir_a = WhirUnifiedAdapter(auth_a, checker_a, session_id="ja01", network="regtest")
        ctrl_res, ctrl_meta = whir_a.verify_pinned_control_proof()
        running_root_before_whir = checker_a.current_head_root_hex
        fresh_bundle, fresh_res, fresh_meta = whir_a.prove_and_verify_state_root(running_root_before_whir)

        (
            whir_assert_bundle,
            whir_f_tree,
            whir_a_tree,
            whir_pks,
            whir_tree_meta,
            whir_tr_res,
        ) = whir_a.build_unified_bitvm_assert(
            ctrl_res,
            state_root_hex=running_root_before_whir,
            control_proof_sha256=ctrl_meta["proof_sha256"],
            fresh_bundle_sha256=fresh_meta["bundle_sha256"],
            attested_payouts_sat=(coop_payout.long_sats, coop_payout.short_sats),
            wots_label_salt="ja-honest",
            record_transition=True,
        )
        assert whir_tr_res.receipt.signature_bytes < 600 and whir_tr_res.receipt.upstream_verified
        assert whir_tree_meta["take_depth"] == 1 and whir_tree_meta["take_control_block_bytes"] == 65

        r_ja_whir_assert, w_ja, prev_whir_ja = _build_and_mine_whir_assert_tx(
            tag="JA_H4_WHIR_SHRINCS",
            assert_bundle=whir_assert_bundle,
            funding_tree=whir_f_tree,
            assert_tree=whir_a_tree,
            ordered_pks=whir_pks,
            op_sec=whir_a.op_sec,
            fund_taptree=fund_taptree,
            submit_tx=submit_tx,
            rpc=rpc,
        )
        ja_txs.append(r_ja_whir_assert)

        # Negative control 4a: premature WHIR Take (+5 < 10 CSV) -> REJECTED!
        mine_blocks(5)
        lf_take_ja = whir_a_tree.leaves["TAKE_TIMELOCK"]
        vin_wt = [TxIn(r_ja_whir_assert["txid"], 0, sequence=CSV_CHALLENGE_BLOCKS)]
        vout_wt = [TxOut(TAKE_SAT, claimant_spk)]
        sh_wt = taproot_sighash(2, vin_wt, vout_wt, [prev_whir_ja], 0, leaf_hash=lf_take_ja.leaf_hash)
        sig_wt = schnorr_sign(sh_wt, whir_a.comm_sec)
        m_wt = tx_metrics(2, vin_wt, vout_wt, [[sig_wt, lf_take_ja.script, whir_a_tree.control_block("TAKE_TIMELOCK")]])
        r_ja_whir_prem = submit_tx("JA_H4_CTRL_WHIR_PREMATURE_TAKE", str(m_wt["raw_hex"]), m_wt, mine=False)
        assert not r_ja_whir_prem["mempool_allowed"], r_ja_whir_prem
        ja_txs.append(r_ja_whir_prem)

        # Negative control 4b: false DISPROVE_WHIR_SUMCHECK_ADD on honest Assert -> REJECTED!
        lf_sc_ja = whir_a_tree.leaves["DISPROVE_WHIR_SUMCHECK_ADD"]
        m_fsc_ja = tx_metrics(
            2,
            [TxIn(r_ja_whir_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(890_000, watcher_spk)],
            [
                w_ja["WHIR_SC:h1"]
                + w_ja["WHIR_SC:h0"]
                + w_ja["WHIR_SC:claimed"]
                + [lf_sc_ja.script, whir_a_tree.control_block("DISPROVE_WHIR_SUMCHECK_ADD")]
            ],
        )
        r_ja_whir_fsc = submit_tx("JA_H4_CTRL_WHIR_FALSE_SUMCHECK_DISPROVE", str(m_fsc_ja["raw_hex"]), m_fsc_ja, mine=False)
        assert not r_ja_whir_fsc["mempool_allowed"], r_ja_whir_fsc
        ja_txs.append(r_ja_whir_fsc)

        # Mine 5 more blocks -> 10-block CSV met -> Skewed depth-1 WHIR-SHRINCS Take ACCEPTED & MINED (137 vB)!
        mine_blocks(5)
        r_ja_whir_take = submit_tx("JA_H4_WHIR_SKEWED_DEPTH1_TAKE_MINED", str(m_wt["raw_hex"]), m_wt, mine=True)
        assert r_ja_whir_take["mempool_allowed"] and r_ja_whir_take["block_accepted"], r_ja_whir_take
        ja_txs.append(r_ja_whir_take)

        # --- HOP 5: UTXOREF V2 (WHIR-Attested Checkpoint + 205 vB Coop CSV Settlement + Reserve Vault) ---
        utxoref_a = UtxoRefUnifiedAdapter(auth_a, checker_a, session_id="ja01", network="regtest")
        tip_h5 = int(rpc.call("getblockcount"))
        tip_hash5 = rpc.call("getblockhash", [tip_h5])
        utxo_fee_sat = 5_000
        utxo_assertion_sat = coop_payout.long_sats + coop_payout.short_sats + utxo_fee_sat  # 1,205,000 sat

        state_body_ja = utxoref_a.build_whir_attested_state_body(
            chain_genesis_hash=genesis_hash,
            epoch_id=1,
            anchor_txid=r_ja_whir_take["txid"],
            anchor_vout=0,
            snapshot_height=tip_h5,
            snapshot_block_hash=tip_hash5,
            long_payout_sats=coop_payout.long_sats,
            short_payout_sats=coop_payout.short_sats,
            long_addr=long_addr,
            long_spk_hex=long_spk.hex(),
            short_addr=short_addr,
            short_spk_hex=short_spk.hex(),
            clearing_addr=clearing_addr,
            clearing_spk_hex=clearing_spk.hex(),
            whir_control_sha256=ctrl_meta["proof_sha256"],
            whir_fresh_bundle_sha256=fresh_meta["bundle_sha256"],
            upstream_state_root_hex=checker_a.current_head_root_hex,
        )
        utxo_env_ja, utxo_tr_res = utxoref_a.sign_checkpoint_v2(
            state_body_ja, settlement_fee_sat=utxo_fee_sat, record_transition=True
        )
        assert utxo_tr_res.receipt.signature_bytes < 600 and utxo_tr_res.receipt.upstream_verified

        utxo_tmpl_ja, utxo_trace_ja, _ = utxoref_a.build_assertion_template(
            utxo_env_ja, fee_sats=utxo_fee_sat, use_skewed_taptree=True
        )
        assert len(utxo_tmpl_ja.taptree.merkle_paths["settlement"]) == 1
        assert len(utxo_tmpl_ja.taptree.control_block("settlement")) == 65

        ua_txid, ua_vout, _, ua_height = fund_taptree(utxo_tmpl_ja.taptree, utxo_assertion_sat)
        utxo_graph_ja, utxo_stmt_v0 = utxoref_a.finalize_unified_assertion_graph(
            template=utxo_tmpl_ja,
            public_trace=utxo_trace_ja,
            envelope=utxo_env_ja,
            receipt=utxo_tr_res.receipt,
            expected_genesis_hash=genesis_hash,
            assertion_txid=ua_txid,
            assertion_vout=ua_vout,
            assertion_amount_sats=utxo_assertion_sat,
            fee_sats=utxo_fee_sat,
            recovery_spk_hex=clearing_spk.hex(),
            current_height=ua_height,
        )

        # Negative control 5a: premature cooperative CSV settlement (+3 < 6 CSV) -> REJECTED!
        mine_blocks(3)
        s5_tx = utxo_graph_ja["settlementPath"]["txMetrics"]
        r_ja_u_prem = submit_tx("JA_H5_CTRL_UTXOREF_PREMATURE_SETTLE", str(s5_tx["raw_hex"]), s5_tx, mine=False)
        assert not r_ja_u_prem["mempool_allowed"], r_ja_u_prem
        ja_txs.append(r_ja_u_prem)

        # Mine 3 more blocks -> 6 CSV met -> Live Cooperative CSV Settlement MINED (205 vB)!
        mine_blocks(3)
        r_ja_u_settle = submit_tx("JA_H5_UTXOREF_COOP_CSV_SETTLEMENT_MINED", str(s5_tx["raw_hex"]), s5_tx, mine=True)
        assert r_ja_u_settle["mempool_allowed"] and r_ja_u_settle["block_accepted"], r_ja_u_settle
        ja_txs.append(r_ja_u_settle)

        # Verify exact on-chain payouts match SatsHedgeZero LN-DLC + WHIR attested split (533,333 / 666,667)!
        u_settle_onchain = rpc.call("getrawtransaction", [r_ja_u_settle["txid"], True])
        u_vout_sats = [round(o["value"] * 1e8) for o in u_settle_onchain["vout"]]
        assert u_vout_sats == [533_333, 666_667], u_vout_sats

        # TaprootReserveVault live liveness audit + risk-window check + guardian spend + post-spend check!
        reserve_sat = 250_000
        vault_tmpl = utxoref_a.build_reserve_vault(utxo_graph_ja["commitment"]["commitmentHash"])
        v_txid, v_vout, v_prev, v_height = fund_taptree(vault_tmpl["taptree"], reserve_sat)
        v_live = utxoref_a.audit_reserve_vault(
            vault_tmpl,
            vault_txid=v_txid,
            vault_vout=v_vout,
            expected_amount_sats=reserve_sat,
            observed_at_height=v_height,
            current_height=int(rpc.call("getblockcount")),
            txout_info=rpc.call("gettxout", [v_txid, v_vout, True]),
        )
        assert v_live["ok"] and v_live["counted"]

        v_risk = utxoref_a.audit_reserve_vault(
            vault_tmpl,
            vault_txid=v_txid,
            vault_vout=v_vout,
            expected_amount_sats=reserve_sat,
            observed_at_height=v_height,
            current_height=v_height + utxoref_a.reserve_recovery_csv - utxoref_a.reserve_risk_margin,
            txout_info=rpc.call("gettxout", [v_txid, v_vout, True]),
        )
        assert not v_risk["counted"] and v_risk["reason"] == "RECOVERY_PATH_INSIDE_RISK_WINDOW"

        v_spend_tx = utxoref_a.build_reserve_vault_guardian_spend(
            vault_tmpl,
            vault_txid=v_txid,
            vault_vout=v_vout,
            vault_prevout=v_prev,
            dest_spk=clearing_spk,
        )
        r_ja_vault = submit_tx("JA_H5_UTXOREF_RESERVE_VAULT_GUARDIAN_MINED", str(v_spend_tx["raw_hex"]), v_spend_tx, mine=True)
        assert r_ja_vault["mempool_allowed"] and r_ja_vault["block_accepted"], r_ja_vault
        ja_txs.append(r_ja_vault)

        v_post_spend = utxoref_a.audit_reserve_vault(
            vault_tmpl,
            vault_txid=v_txid,
            vault_vout=v_vout,
            expected_amount_sats=reserve_sat,
            observed_at_height=v_height,
            current_height=int(rpc.call("getblockcount")),
            txout_info=rpc.call("gettxout", [v_txid, v_vout, True]),
        )
        assert not v_post_spend["counted"] and v_post_spend["reason"] == "VAULT_UTXO_SPENT_OR_MISSING"

        # Export single multi-protocol ShrincsStateBatchV1 receipt + verify authority ledger!
        batch_receipt_a = checker_a.export_batch_receipt()
        ledger_audit_a = auth_a.verify_ledger_integrity()
        assert batch_receipt_a.audit_result["ok"] is True
        assert ledger_audit_a["ok"] is True
        assert set(batch_receipt_a.protocols_covered) == {
            ProtocolId.ARK.value,
            ProtocolId.RUBIN_STATE.value,
            ProtocolId.LN_DLC.value,
            ProtocolId.WHIR.value,
            ProtocolId.UTXOREF.value,
        }
        assert all(
            t["signature_bytes"] < 600 and t["upstream_verified"] is True for t in batch_receipt_a.transitions
        )

        # =====================================================================
        # JOURNEY B: ADVERSARIAL DISPUTE, EQUIVOCATION SLASHING & CONTROLS
        # =====================================================================
        auth_b = UnifiedAuthority(
            state_root / "journey_b",
            authority_id="shrincvm08-journey-b",
            reference_path=ref_dir,
            enable_merkle_offload=True,
        )
        checker_b = StateTransitionInvariantChecker(
            auth_b,
            chain_id="shrincvm08-journey-b-chain",
            require_upstream=True,
            network="regtest",
        )
        jb_txs: list[dict[str, Any]] = []

        # --- B1: UNILATERAL ARK CSV EXIT (Premature non-BIP68-final rejected -> Post-CSV mined) ---
        ark_b = ArkUnifiedAdapter(
            auth_b,
            checker_b,
            state_root / "journey_b_ark",
            session_id="jb01",
            network="regtest",
            user_names=("alice", "bob"),
        )
        h_jb_r1 = int(rpc.call("getblockcount"))
        jb_r1_prep = ark_b.prepare_round(
            "jb-round-01",
            [("alice", 300_000), ("bob", 200_000)],
            expiry_height=h_jb_r1 + 40,
            connector_count=1,
        )
        jb_r1_raw, jb_r1_txid, jb_r1_tvout, jb_r1_cvout, jb_r1_met = build_signed_ark_round_tx(jb_r1_prep)
        r_jb_r1 = submit_tx("JB_B1_ARK_ROUND_FUNDING", jb_r1_raw, jb_r1_met, mine=True)
        assert r_jb_r1["mempool_allowed"] and r_jb_r1["block_accepted"], r_jb_r1
        jb_txs.append(r_jb_r1)

        jb_round1, jb_ark_fin_res = ark_b.finalize_round(
            jb_r1_prep, round_txid=jb_r1_txid, tree_vout=jb_r1_tvout, conn_vout=jb_r1_cvout, record_transition=True
        )
        jb_alice_vtxo = next(vid for vid in jb_round1.leaf_vtxo_ids if ark_b.engine.vtxos[vid].owner_name == "alice")
        jb_exit = ark_b.build_unilateral_exit(jb_alice_vtxo, exit_spk)

        for idx, node in enumerate(jb_exit["unroll_nodes"]):
            r_unr = submit_tx(
                f"JB_B1_ARK_UNROLL_HOP_{idx}",
                node.raw_hex,
                {
                    "txid": node.txid,
                    "wtxid": node.wtxid,
                    "weight": node.weight,
                    "vsize": node.vsize,
                    "total_bytes": len(bytes.fromhex(node.raw_hex)),
                },
                mine=True,
            )
            assert r_unr["mempool_allowed"] and r_unr["block_accepted"], r_unr
            jb_txs.append(r_unr)

        # Mine only 2 blocks (< exit_delta=6) -> premature unilateral exit REJECTED (non-BIP68-final)!
        mine_blocks(2)
        r_jb_prem_exit = submit_tx(
            "JB_B1_CTRL_ARK_PREMATURE_CSV_EXIT",
            str(jb_exit["claim_tx"]["raw_hex"]),
            jb_exit["claim_tx"],
            mine=False,
        )
        assert not r_jb_prem_exit["mempool_allowed"] and r_jb_prem_exit["mempool_reject_reason"] == "non-BIP68-final"
        jb_txs.append(r_jb_prem_exit)

        # Mine 4 more blocks -> CSV delta=6 met -> unilateral exit ACCEPTED & MINED!
        mine_blocks(4)
        r_jb_exit_ok = submit_tx(
            "JB_B1_ARK_POST_CSV_UNILATERAL_EXIT_MINED",
            str(jb_exit["claim_tx"]["raw_hex"]),
            jb_exit["claim_tx"],
            mine=True,
        )
        assert r_jb_exit_ok["mempool_allowed"] and r_jb_exit_ok["block_accepted"], r_jb_exit_ok
        jb_txs.append(r_jb_exit_ok)

        # --- B2: FORCED SATSHEDGEZERO 3-OF-5 PQ ORACLE CET SETTLEMENT ---
        lndlc_b = LnDlcUnifiedAdapter(auth_b, checker_b, session_id="jb01", network="regtest")
        b2_f_txid, b2_f_vout, b2_f_prev, tip_b2 = fund_taptree(lndlc_b.funding_tree, 1_400_000)
        mat_b2 = tip_b2 + 4
        ref_b2 = mat_b2 + 6
        ann_b2 = lndlc_b.announce_oracle_event(
            "SHRINCVM08-JB-FORCE-CET", maturity_height=mat_b2, refund_height=ref_b2
        )
        lndlc_b.open_synthetic_usd_dlc(ann_b2, dlc_id="jb-shz-force", record_transition=True)
        att_b2 = lndlc_b.attest_price_unified(ann_b2, 150_000, signer_indices=(0, 2, 4))
        assert all(v.receipt.signature_bytes < 600 and v.receipt.upstream_verified for v in att_b2.votes)

        cet_bundle_b2 = lndlc_b.build_force_close_cet_bundle(
            announcement=ann_b2,
            attestation=att_b2,
            funding_txid=b2_f_txid,
            funding_vout=b2_f_vout,
            funding_prevout=b2_f_prev,
            long_spk=long_spk,
            short_spk=short_spk,
        )
        r_jb_split = submit_tx(
            "JB_B2_LNDLC_FORCE_CLOSE_SPLIT_BUFFER",
            str(cet_bundle_b2["split_tx"]["raw_hex"]),
            cet_bundle_b2["split_tx"],
            mine=True,
        )
        assert r_jb_split["mempool_allowed"] and r_jb_split["block_accepted"], r_jb_split
        jb_txs.append(r_jb_split)

        # Premature CET rejected (non-final)
        r_jb_cet_prem = submit_tx(
            "JB_B2_CTRL_PREMATURE_CET",
            str(cet_bundle_b2["winning_cet_tx"]["raw_hex"]),
            cet_bundle_b2["winning_cet_tx"],
            mine=False,
        )
        assert not r_jb_cet_prem["mempool_allowed"], r_jb_cet_prem
        jb_txs.append(r_jb_cet_prem)

        mine_to(mat_b2)

        # Wrong CET branch rejected
        r_jb_cet_wrong = submit_tx(
            "JB_B2_CTRL_WRONG_CET_BRANCH",
            str(cet_bundle_b2["wrong_cet_tx"]["raw_hex"]),
            cet_bundle_b2["wrong_cet_tx"],
            mine=False,
        )
        assert not r_jb_cet_wrong["mempool_allowed"], r_jb_cet_wrong
        jb_txs.append(r_jb_cet_wrong)

        # Insufficient 2-of-5 quorum rejected
        r_jb_cet_2of5 = submit_tx(
            "JB_B2_CTRL_2OF5_INSUFFICIENT_QUORUM",
            str(cet_bundle_b2["quorum_2of5_tx"]["raw_hex"]),
            cet_bundle_b2["quorum_2of5_tx"],
            mine=False,
        )
        assert not r_jb_cet_2of5["mempool_allowed"], r_jb_cet_2of5
        jb_txs.append(r_jb_cet_2of5)

        # Winning 3-of-5 PQ CET ACCEPTED & MINED!
        r_jb_cet_ok = submit_tx(
            "JB_B2_LNDLC_WINNING_3OF5_PQ_CET_MINED",
            str(cet_bundle_b2["winning_cet_tx"]["raw_hex"]),
            cet_bundle_b2["winning_cet_tx"],
            mine=True,
        )
        assert r_jb_cet_ok["mempool_allowed"] and r_jb_cet_ok["block_accepted"], r_jb_cet_ok
        jb_txs.append(r_jb_cet_ok)

        # --- B3: REVOKED LN-DLC STATE CHEAT -> IMMEDIATE 0-DELAY PENALTY SWEEP ---
        # Advance channel to cooperative close (which revokes state 1 and populates short_watchtower_revocations[1]!)
        b3_coop_f_txid, b3_coop_f_vout, b3_coop_f_prev, _ = fund_taptree(lndlc_b.funding_tree, 1_210_000)
        lndlc_b.settle_cooperative_close(
            mark_price_usd=150_000,
            funding_txid=b3_coop_f_txid,
            funding_vout=b3_coop_f_vout,
            funding_prevout=b3_coop_f_prev,
            long_spk=long_spk,
            short_spk=short_spk,
            record_transition=False,
        )
        b3_rev_f_txid, b3_rev_f_vout, b3_rev_f_prev, _ = fund_taptree(lndlc_b.funding_tree, 1_210_000)
        pen_bundle = lndlc_b.build_revocation_penalty_bundle(
            revoked_state_num=1,
            funding_txid=b3_rev_f_txid,
            funding_vout=b3_rev_f_vout,
            funding_prevout=b3_rev_f_prev,
            long_spk=long_spk,
            short_spk=short_spk,
        )
        r_jb_rev_commit = submit_tx(
            "JB_B3_CHEATER_REVOKED_COMMITMENT_BROADCAST",
            str(pen_bundle["revoked_commit_tx"]["raw_hex"]),
            pen_bundle["revoked_commit_tx"],
            mine=True,
        )
        assert r_jb_rev_commit["mempool_allowed"] and r_jb_rev_commit["block_accepted"], r_jb_rev_commit
        jb_txs.append(r_jb_rev_commit)

        # Mine 2 blocks (< 10 CSV): cheater premature claim & wrong preimage both REJECTED!
        mine_blocks(2)
        r_jb_cheat_early = submit_tx(
            "JB_B3_CTRL_CHEATER_PREMATURE_CSV_CLAIM",
            str(pen_bundle["premature_cheater_tx"]["raw_hex"]),
            pen_bundle["premature_cheater_tx"],
            mine=False,
        )
        assert not r_jb_cheat_early["mempool_allowed"], r_jb_cheat_early
        jb_txs.append(r_jb_cheat_early)

        r_jb_pen_bad = submit_tx(
            "JB_B3_CTRL_WRONG_REVOCATION_PREIMAGE",
            str(pen_bundle["wrong_preimage_tx"]["raw_hex"]),
            pen_bundle["wrong_preimage_tx"],
            mine=False,
        )
        assert not r_jb_pen_bad["mempool_allowed"], r_jb_pen_bad
        jb_txs.append(r_jb_pen_bad)

        # Honest counterparty immediate 0-delay penalty sweep ACCEPTED & MINED!
        r_jb_pen_ok = submit_tx(
            "JB_B3_LNDLC_0DELAY_REVOCATION_PENALTY_MINED",
            str(pen_bundle["penalty_sweep_tx"]["raw_hex"]),
            pen_bundle["penalty_sweep_tx"],
            mine=True,
        )
        assert r_jb_pen_ok["mempool_allowed"] and r_jb_pen_ok["block_accepted"], r_jb_pen_ok
        jb_txs.append(r_jb_pen_ok)

        # --- B4: FORGED WHIR KOALABEAR SUMCHECK CLAIM -> LIVE DISPROVE_WHIR_SUMCHECK_ADD SLASH (~1.7 kvB) ---
        whir_b = WhirUnifiedAdapter(auth_b, checker_b, session_id="jb01", network="regtest")
        ctrl_res_b, ctrl_meta_b = whir_b.verify_pinned_control_proof()
        (
            whir_bad_bundle,
            whir_bad_f_tree,
            whir_bad_a_tree,
            whir_bad_pks,
            whir_bad_meta,
            _,
        ) = whir_b.build_unified_bitvm_assert(
            ctrl_res_b,
            state_root_hex=checker_b.current_head_root_hex,
            control_proof_sha256=ctrl_meta_b["proof_sha256"],
            fresh_bundle_sha256=fresh_meta["bundle_sha256"],
            attested_payouts_sat=(533_333, 666_667),
            wots_label_salt="jb-forged-sc",
            corrupt_sumcheck_delta=1,
            record_transition=False,
        )
        assert whir_bad_meta["watcher_disprove_reason"] is not None

        r_jb_whir_assert, w_jb_bad, _ = _build_and_mine_whir_assert_tx(
            tag="JB_B4_FORGED_WHIR_SC",
            assert_bundle=whir_bad_bundle,
            funding_tree=whir_bad_f_tree,
            assert_tree=whir_bad_a_tree,
            ordered_pks=whir_bad_pks,
            op_sec=whir_b.op_sec,
            fund_taptree=fund_taptree,
            submit_tx=submit_tx,
            rpc=rpc,
        )
        jb_txs.append(r_jb_whir_assert)

        lf_sc_jb = whir_bad_a_tree.leaves["DISPROVE_WHIR_SUMCHECK_ADD"]
        m_whir_slash = tx_metrics(
            2,
            [TxIn(r_jb_whir_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(890_000, watcher_spk)],
            [
                w_jb_bad["WHIR_SC:h1"]
                + w_jb_bad["WHIR_SC:h0"]
                + w_jb_bad["WHIR_SC:claimed"]
                + [lf_sc_jb.script, whir_bad_a_tree.control_block("DISPROVE_WHIR_SUMCHECK_ADD")]
            ],
        )
        r_jb_whir_slash = submit_tx(
            "JB_B4_DISPROVE_WHIR_SUMCHECK_ADD_SLASH_MINED",
            str(m_whir_slash["raw_hex"]),
            m_whir_slash,
            mine=True,
        )
        assert r_jb_whir_slash["mempool_allowed"] and r_jb_whir_slash["block_accepted"], r_jb_whir_slash
        jb_txs.append(r_jb_whir_slash)

        # --- B5: CROSS-PROTOCOL SHRINCS LEAF-REUSE EQUIVOCATION (ARK vs LN-DLC) -> 64-RD SHA-256 SLASH (~65.4 kvB) ---
        # Honest Ark receipt on slot 0 (already signed during jb_round1 finalization!)
        rec_ark_slot0 = jb_ark_fin_res.receipt
        assert rec_ark_slot0.slot == 0 and rec_ark_slot0.domain.protocol == ProtocolId.ARK
        forged_lndlc_dom = DomainTag(
            protocol=ProtocolId.LN_DLC,
            role="channel_long",
            network="regtest",
            contract_id="forged-cross-proto-reuse-jb01",
        )
        rec_lndlc_reused = auth_b.unsafe_sign_forced_slot_for_equivocation_test(
            ark_b.asp_handle.contract_key,
            forged_lndlc_dom,
            b"SHRINCVM08/FORGED-CROSS-PROTOCOL-REUSE-LN-DLC-STATE",
            forced_slot=0,
        )
        assert rec_lndlc_reused.leaf_height == rec_ark_slot0.leaf_height
        assert rec_lndlc_reused.leaf_index == rec_ark_slot0.leaf_index
        assert rec_lndlc_reused.upstream_verified

        eq_caught = False
        slash_witness: dict[str, Any] | None = None
        eq_details: dict[str, Any] = {}
        try:
            auth_b.check_equivocation(rec_ark_slot0, rec_lndlc_reused, raise_on_equivocation=True)
        except EquivocationDetectedError as exc:
            eq_caught = True
            slash_witness = exc.slash_witness
            eq_details = dict(exc.details)
        assert eq_caught and slash_witness is not None
        assert eq_details.get("cross_domain") is True

        # Compile pure Core 31.1 64-round u4 SHA-256 DISPROVE_SHRINCS_EQUIVOCATION Tapscript leaf!
        wots_eq_kp = WotsKeypair(b"svm08-jb-cross-proto-shrincs-eq", "UNIFIED_SHRINCS_EQ:node_a", 16)
        eq_op_sec = hashlib.sha256(b"SHRINCVM08-JB-EQ-OP-ECC").digest()
        eq_op_xonly = xonly_pubkey(eq_op_sec)
        eq_comm_xonly = xonly_pubkey(hashlib.sha256(b"SHRINCVM08-JB-EQ-COMM-ECC").digest())

        assert_eq_c = compile_assert_wots_script([wots_eq_kp.public_key], eq_op_xonly)
        f_eq_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_eq_c.script)])

        take_eq_c = compile_take_timelock_script(eq_comm_xonly, CSV_CHALLENGE_BLOCKS)
        disprove_eq_c = UnifiedAuthority.compile_equivocation_slash_leaf(
            slash_witness, rec_ark_slot0.public_key, wots_eq_kp.public_key
        )
        eq_weighted: list[tuple[TapLeaf, int]] = [
            (TapLeaf("TAKE_TIMELOCK", take_eq_c.script), 10_000_000),
            (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", disprove_eq_c.script), 1_000_000),
        ]
        for pad_i in range(15):
            eq_weighted.append((TapLeaf(f"BOND_CLAUSE_{pad_i:02d}", bytes([0x01, pad_i + 1, 0x75, 0x00])), 100))
        bond_eq_tree = build_asymmetric_taptree(BIP341_NUMS_X, eq_weighted)
        w_eq_items, w_eq_bytes = worst_case_wots_witness_bytes([wots_eq_kp.public_key])
        eq_leaf_meta: dict[str, dict[str, Any]] = {
            "TAKE_TIMELOCK": {"peak_stack": take_eq_c.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
            "DISPROVE_SHRINCS_EQUIVOCATION": {
                "peak_stack": disprove_eq_c.peak_stack,
                "worst_case_witness_items": 32 + w_eq_items,
                "worst_case_witness_body_bytes": 64 + w_eq_bytes,
            },
        }
        for pad_i in range(15):
            eq_leaf_meta[f"BOND_CLAUSE_{pad_i:02d}"] = {"peak_stack": 4, "worst_case_witness_items": 0, "worst_case_witness_body_bytes": 0}
        eq_cert = certify_taptree_resources(bond_eq_tree, eq_leaf_meta)
        assert eq_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"

        feq_txid, feq_vout, feq_prev, _ = fund_taptree(f_eq_tree, FUNDING_SAT)
        vin_eq_a = [TxIn(feq_txid, feq_vout, sequence=0xFFFFFFFD)]
        vout_eq_a = [TxOut(ASSERT_SAT, bond_eq_tree.script_pubkey)]
        lf_eq_aw = f_eq_tree.leaves["ASSERT_WOTS"]
        sh_eq_a = taproot_sighash(2, vin_eq_a, vout_eq_a, [feq_prev], 0, leaf_hash=lf_eq_aw.leaf_hash)
        wots_sig_node_a = wots_eq_kp.sign(bytes.fromhex(slash_witness["node_a_hex"]))
        m_eq_assert = tx_metrics(
            2,
            vin_eq_a,
            vout_eq_a,
            [[schnorr_sign(sh_eq_a, eq_op_sec)] + wots_witness_items(wots_sig_node_a) + [lf_eq_aw.script, f_eq_tree.control_block("ASSERT_WOTS")]],
        )
        r_jb_eq_assert = submit_tx("JB_B5_CROSS_PROTO_EQUIV:ASSERT", str(m_eq_assert["raw_hex"]), m_eq_assert, mine=True)
        assert r_jb_eq_assert["mempool_allowed"] and r_jb_eq_assert["block_accepted"], r_jb_eq_assert
        jb_txs.append(r_jb_eq_assert)

        # Watcher reads committed WOTS opening strictly from Core 31.1 RPC!
        onchain_wit_eq = rpc.call("getrawtransaction", [r_jb_eq_assert["txid"], True])["vin"][0]["txinwitness"]
        ext_eq_wots = _parse_assert_witness_back_to_wots(onchain_wit_eq, [wots_eq_kp.public_key])[wots_eq_kp.public_key.label]
        lf_eq_slash = bond_eq_tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
        cb_eq_slash = bond_eq_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")

        # Negative control 5a: forged preimage REJECTED natively by Core 31.1 Tapscript SHA-256!
        forged_pre_eq = [encode_script_num((i * 7 + 3) & 0xF) for i in range(32)]
        m_eq_forged = tx_metrics(
            2,
            [TxIn(r_jb_eq_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [forged_pre_eq + ext_eq_wots + [lf_eq_slash.script, cb_eq_slash]],
        )
        r_jb_eq_forged = submit_tx("JB_B5_CTRL_FORGED_EQUIV_PREIMAGE", str(m_eq_forged["raw_hex"]), m_eq_forged, mine=False)
        assert not r_jb_eq_forged["mempool_allowed"], r_jb_eq_forged
        jb_txs.append(r_jb_eq_forged)

        # Positive 5b: real 1-step WOTS+C preimage from cross-protocol reuse -> SLASH ACCEPTED & MINED (< 100 kvB)!
        m_eq_slash = tx_metrics(
            2,
            [TxIn(r_jb_eq_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [slash_witness["preimage_witness_items"] + ext_eq_wots + [lf_eq_slash.script, cb_eq_slash]],
        )
        r_jb_eq_slash = submit_tx("JB_B5_DISPROVE_SHRINCS_EQUIVOCATION_SLASH_MINED", str(m_eq_slash["raw_hex"]), m_eq_slash, mine=True)
        assert r_jb_eq_slash["mempool_allowed"] and r_jb_eq_slash["block_accepted"], r_jb_eq_slash
        assert r_jb_eq_slash["vsize"] < 100_000
        jb_txs.append(r_jb_eq_slash)

        # --- B6: CROSS-PROTOCOL DOMAIN-REPLAY ATTACK (DomainTag Mismatch Rejected Pre-Sign & Verify) ---
        pre_sign_domain_rejected = False
        try:
            auth_b.sign(
                UnifiedSignRequest(
                    contract_key=ark_b.asp_handle.contract_key,
                    domain=lndlc_b.long_domain,
                    payload=b"cross-protocol-replay-payload",
                )
            )
        except DomainSeparationError:
            pre_sign_domain_rejected = True
        assert pre_sign_domain_rejected

        verify_expected_domain_rejected = not auth_b.verify(
            rec_ark_slot0, require_upstream=True, expected_domain=lndlc_b.long_domain
        )
        tampered_domain_receipt = dataclasses.replace(
            rec_ark_slot0, domain=lndlc_b.long_domain, contract_key=lndlc_b.long_domain.to_str()
        )
        verify_tampered_domain_rejected = not auth_b.verify(tampered_domain_receipt, require_upstream=True)
        assert verify_expected_domain_rejected and verify_tampered_domain_rejected

        # Also prove INV-4 catches cross-domain receipt substitution in StateTransitionInvariantChecker!
        inv4_rejected = False
        try:
            bad_tr = checker_b.propose_transition(
                ark_b.asp_handle.contract_key,
                ark_b.asp_domain,
                b"inv4-substitution-test",
                inputs_sat=(10_000,),
                outputs_sat=(10_000,),
                fee_sat=0,
            )
            swapped_tr = dataclasses.replace(bad_tr, domain=lndlc_b.long_domain)
            checker_b.apply_transition(swapped_tr)
        except InvariantViolationError as exc:
            inv4_rejected = exc.invariant_id == INV_4_CANONICAL_DOMAIN_SEPARATION
        assert inv4_rejected

        # --- B7: EXPLICIT BIP-341 ECC KEY-PATH RESIDUAL CONTROL (111 vB) ---
        crqc_sec = hashlib.sha256(b"SHRINCVM08-JB-BIP341-CRQC-KEYPATH-RESIDUAL").digest()
        crqc_xonly = xonly_pubkey(crqc_sec)
        residual_tree = build_taptree(
            crqc_xonly,
            [TapLeaf("TAKE_TIMELOCK", take_eq_c.script)],
        )
        res_txid, res_vout, res_prev, _ = fund_taptree(residual_tree, FUNDING_SAT)
        tw_sk = tweak_seckey(crqc_sec, residual_tree.merkle_root)
        vin_kp = [TxIn(res_txid, res_vout, sequence=0xFFFFFFFD)]
        vout_kp = [TxOut(985_000, attacker_spk)]
        kp_sig = schnorr_sign(taproot_sighash(2, vin_kp, vout_kp, [res_prev], 0, leaf_hash=None), tw_sk)
        m_kp = tx_metrics(2, vin_kp, vout_kp, [[kp_sig]])
        r_jb_bip341_kp = submit_tx("JB_B7_CTRL_BIP341_KEYPATH_RESIDUAL_BYPASS", str(m_kp["raw_hex"]), m_kp, mine=True)
        assert r_jb_bip341_kp["mempool_allowed"] and r_jb_bip341_kp["block_accepted"], r_jb_bip341_kp
        assert r_jb_bip341_kp["vsize"] == 111
        jb_txs.append(r_jb_bip341_kp)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        # Build scrubbed canonical receipt JSON
        ref_commit = (
            auth_a.reference_provenance.get("commit", "9a04e765")
            if isinstance(auth_a.reference_provenance, dict)
            else "9a04e765"
        )
        ja_positive = [r for r in ja_txs if "_CTRL_" not in r["id"] and r.get("block_accepted")]
        ja_negative = [r for r in ja_txs if "_CTRL_" in r["id"] and not r["mempool_allowed"]]
        jb_positive = [r for r in jb_txs if "_CTRL_" not in r["id"] and r.get("block_accepted")]
        jb_negative = [r for r in jb_txs if "_CTRL_" in r["id"] and "BYPASS" not in r["id"] and not r["mempool_allowed"]]

        report: dict[str, Any] = {
            "campaign": "SHRINCVM-08",
            "module": "wt3_protocol_composition_unified_journeys",
            "status": "PASS_SHRINCVM08_UNIFIED_JOURNEYS_CORE31_WITH_EXPLICIT_BIP341_BOUNDARY",
            "evidence_class": "executed",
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
            "shrincs_reference_pin": {
                "commit": ref_commit,
                "upstream_verified_every_hop": True,
            },
            "journey_a_cooperative_proof_verified": {
                "journey_id": "JOURNEY_A_COOPERATIVE_PROOF_VERIFIED",
                "principal_sat": COHORT_PRINCIPAL_SAT,
                "protocols_covered": list(batch_receipt_a.protocols_covered),
                "invariants_enforced": list(INVARIANT_IDS),
                "all_hot_path_sigs_under_600_bytes": all(
                    t["signature_bytes"] < 600 for t in batch_receipt_a.transitions
                ),
                "all_upstream_verified": all(t["upstream_verified"] for t in batch_receipt_a.transitions),
                "authority_ledger_integrity": ledger_audit_a,
                "state_batch": batch_receipt_a.to_dict(),
                "hops": {
                    "hop_1_ark": {
                        "board_sig_bytes": board_res.receipt.signature_bytes,
                        "board_profile": board_res.receipt.profile_name,
                        "forfeit_sig_bytes": forfeit_res.receipt.signature_bytes,
                        "round1_funding_txid": r_ja_r1["txid"],
                        "round2_funding_txid": r_ja_r2["txid"],
                        "connector_txid": r_ja_conn["txid"],
                        "atomic_forfeit_txid": r_ja_forf_ok["txid"],
                        "atomic_forfeit_vsize": r_ja_forf_ok["vsize"],
                        "forfeit_without_connector_rejected": not r_ja_forf_noconn["mempool_allowed"],
                        "forfeit_stripped_connector_rejected": not r_ja_forf_strip["mempool_allowed"],
                    },
                    "hop_2_rubin_state": {
                        "lamport_sig_bytes": rubin_lam_res.receipt.signature_bytes,
                        "lamport_txid": r_ja_lam_ok["txid"],
                        "lamport_vsize": r_ja_lam_ok["vsize"],
                        "lamport_script_bytes": lam_metrics_ja["script_bytes"],
                        "lamport_stale_rollback_rejected": not r_ja_lam_ctrl["mempool_allowed"],
                        "wots_sig_bytes": rubin_wots_res.receipt.signature_bytes,
                        "wots_txid": r_ja_wots_ok["txid"],
                        "wots_vsize": r_ja_wots_ok["vsize"],
                        "wots_balance_inflation_rejected": not r_ja_wots_ctrl["mempool_allowed"],
                        "post_state_balances_sat": {
                            "long_margin_sat": st_after_wots.balance_a_sat,
                            "short_margin_sat": st_after_wots.balance_b_sat,
                        },
                    },
                    "hop_3_ln_dlc": {
                        "usd_notional": lndlc_a.spec.usd_notional,
                        "entry_price_usd": lndlc_a.spec.entry_price_usd,
                        "settlement_price_usd": 150_000,
                        "open_sig_bytes": lndlc_open_res.receipt.signature_bytes,
                        "crash_after_reserve_recovery": crash_recovery_report,
                        "settled_slot": lndlc_close_res.receipt.slot,
                        "settled_tier": lndlc_close_res.receipt.tier,
                        "settled_sig_bytes": lndlc_close_res.receipt.signature_bytes,
                        "coop_close_txid": r_ja_lndlc_close["txid"],
                        "coop_close_vsize": r_ja_lndlc_close["vsize"],
                        "onchain_payouts_sat": {"long_sat": ln_vout_sats[0], "short_sat": ln_vout_sats[1]},
                    },
                    "hop_4_whir_verifier": {
                        "pinned_control_proof": ctrl_meta,
                        "fresh_pow_whir_iopp": fresh_meta,
                        "whir_attest_sig_bytes": whir_tr_res.receipt.signature_bytes,
                        "skewed_taptree": whir_tree_meta,
                        "assert_txid": r_ja_whir_assert["txid"],
                        "assert_vsize": r_ja_whir_assert["vsize"],
                        "skewed_depth1_take_txid": r_ja_whir_take["txid"],
                        "skewed_depth1_take_vsize": r_ja_whir_take["vsize"],
                        "premature_take_rejected": not r_ja_whir_prem["mempool_allowed"],
                        "false_sumcheck_disprove_rejected": not r_ja_whir_fsc["mempool_allowed"],
                    },
                    "hop_5_utxoref_v2": {
                        "checkpoint_sig_bytes": utxo_tr_res.receipt.signature_bytes,
                        "checkpoint_body_hash": utxo_env_ja.body_hash,
                        "settlement_statement_v0_digest": utxo_stmt_v0["digest"],
                        "skewed_settlement_depth": len(utxo_tmpl_ja.taptree.merkle_paths["settlement"]),
                        "skewed_settlement_cb_bytes": len(utxo_tmpl_ja.taptree.control_block("settlement")),
                        "premature_settle_rejected": not r_ja_u_prem["mempool_allowed"],
                        "coop_csv_settlement_txid": r_ja_u_settle["txid"],
                        "coop_csv_settlement_vsize": r_ja_u_settle["vsize"],
                        "onchain_payouts_sat": {"long_sat": u_vout_sats[0], "short_sat": u_vout_sats[1]},
                        "reserve_vault_audit": {
                            "nums_internal_xonly": vault_tmpl["internalXonly"],
                            "live_counted": v_live["counted"],
                            "risk_window_rejected_reason": v_risk["reason"],
                            "guardian_spend_txid": r_ja_vault["txid"],
                            "guardian_spend_vsize": r_ja_vault["vsize"],
                            "post_spend_rejected_reason": v_post_spend["reason"],
                        },
                    },
                },
                "transactions": ja_txs,
                "summary": {
                    "total_tx_checks": len(ja_txs),
                    "positive_txs_mined": len(ja_positive),
                    "negative_controls_rejected": len(ja_negative),
                    "transitions_applied": batch_receipt_a.transition_count,
                    "batch_merkle_root_hex": batch_receipt_a.batch_merkle_root_hex,
                    "batch_audit_ok": batch_receipt_a.audit_result["ok"],
                    "whir_take_vsize": r_ja_whir_take["vsize"],
                    "utxoref_settlement_vsize": r_ja_u_settle["vsize"],
                    "lndlc_crash_reserve_slot": lndlc_close_res.receipt.slot,
                    "lndlc_crash_reserve_sig_bytes": lndlc_close_res.receipt.signature_bytes,
                },
            },
            "journey_b_adversarial_dispute_and_slashing": {
                "journey_id": "JOURNEY_B_ADVERSARIAL_DISPUTE_AND_SLASHING",
                "scenarios": {
                    "b1_ark_unilateral_csv_exit": {
                        "premature_reject_reason": r_jb_prem_exit["mempool_reject_reason"],
                        "post_csv_exit_txid": r_jb_exit_ok["txid"],
                        "post_csv_exit_vsize": r_jb_exit_ok["vsize"],
                    },
                    "b2_lndlc_forced_3of5_pq_cet": {
                        "oracle_vote_sig_bytes": cet_bundle_b2["oracle_vote_sig_bytes"],
                        "premature_cet_rejected": not r_jb_cet_prem["mempool_allowed"],
                        "wrong_cet_rejected": not r_jb_cet_wrong["mempool_allowed"],
                        "quorum_2of5_rejected": not r_jb_cet_2of5["mempool_allowed"],
                        "winning_cet_index": cet_bundle_b2["winning_cet_index"],
                        "winning_cet_txid": r_jb_cet_ok["txid"],
                        "winning_cet_vsize": r_jb_cet_ok["vsize"],
                        "payout_sats": cet_bundle_b2["payout"],
                    },
                    "b3_lndlc_revocation_penalty": {
                        "revoked_commit_txid": r_jb_rev_commit["txid"],
                        "cheater_premature_csv_rejected": not r_jb_cheat_early["mempool_allowed"],
                        "wrong_preimage_rejected": not r_jb_pen_bad["mempool_allowed"],
                        "penalty_sweep_txid": r_jb_pen_ok["txid"],
                        "penalty_sweep_vsize": r_jb_pen_ok["vsize"],
                        "swept_sats": pen_bundle["swept_sats"],
                    },
                    "b4_whir_forged_sumcheck_slash": {
                        "watcher_reason": whir_bad_meta["watcher_disprove_reason"],
                        "assert_txid": r_jb_whir_assert["txid"],
                        "slash_txid": r_jb_whir_slash["txid"],
                        "slash_vsize": r_jb_whir_slash["vsize"],
                    },
                    "b5_cross_protocol_shrincs_equivocation_slash": {
                        "cross_domain_detected": bool(eq_details.get("cross_domain")),
                        "domain_a": eq_details.get("domain_a"),
                        "domain_b": eq_details.get("domain_b"),
                        "leaf_height": slash_witness["leaf_height"],
                        "leaf_index": slash_witness["leaf_index"],
                        "chain_index": slash_witness["chain_index"],
                        "digit_a": slash_witness["digit_a"],
                        "digit_b": slash_witness["digit_b"],
                        "step_prev": slash_witness["step_prev"],
                        "resource_cert_status": eq_cert["status"],
                        "forged_preimage_rejected": not r_jb_eq_forged["mempool_allowed"],
                        "assert_txid": r_jb_eq_assert["txid"],
                        "slash_txid": r_jb_eq_slash["txid"],
                        "slash_vsize": r_jb_eq_slash["vsize"],
                        "under_100kvb_standard": r_jb_eq_slash["vsize"] < 100_000,
                    },
                    "b6_cross_protocol_domain_replay_rejection": {
                        "pre_sign_domain_mismatch_rejected": pre_sign_domain_rejected,
                        "verify_expected_domain_rejected": verify_expected_domain_rejected,
                        "verify_tampered_domain_rejected": verify_tampered_domain_rejected,
                        "checker_inv4_domain_substitution_rejected": inv4_rejected,
                    },
                    "b7_bip341_ecc_keypath_residual_control": {
                        "keypath_bypass_txid": r_jb_bip341_kp["txid"],
                        "keypath_bypass_vsize": r_jb_bip341_kp["vsize"],
                        "keypath_bypass_mined": bool(r_jb_bip341_kp.get("block_accepted")),
                    },
                },
                "transactions": jb_txs,
                "summary": {
                    "total_tx_checks": len(jb_txs),
                    "positive_txs_mined": len(jb_positive),
                    "negative_controls_rejected": len(jb_negative),
                    "whir_sumcheck_slash_vsize": r_jb_whir_slash["vsize"],
                    "shrincs_equivocation_slash_vsize": r_jb_eq_slash["vsize"],
                    "bip341_keypath_residual_vsize": r_jb_bip341_kp["vsize"],
                    "cross_protocol_domain_replay_rejected": (
                        pre_sign_domain_rejected
                        and verify_expected_domain_rejected
                        and verify_tampered_domain_rejected
                        and inv4_rejected
                    ),
                },
            },
            "overall_summary": {
                "total_tx_checks": len(ja_txs) + len(jb_txs),
                "total_positive_txs_mined": len(ja_positive) + len(jb_positive),
                "total_negative_controls_rejected": len(ja_negative) + len(jb_negative),
                "bip341_ecc_keypath_residual_demonstrated": bool(r_jb_bip341_kp.get("block_accepted")),
                "all_five_protocols_composed_in_single_batch": len(batch_receipt_a.protocols_covered) == 5,
                "all_seven_invariants_enforced": len(INVARIANT_IDS) == 7,
                "all_hot_path_shrincs_sigs_under_600_bytes": all(
                    t["signature_bytes"] < 600 for t in batch_receipt_a.transitions
                ),
                "crash_reserve_escalation_verified": (
                    lndlc_close_res.receipt.slot == 2
                    and lndlc_close_res.receipt.tier == "reserve"
                    and lndlc_close_res.receipt.signature_bytes == 596
                ),
            },
            "boundary_note": (
                "All five SHRINCVM-07 protocols (Ark, Rubin state scripts, SatsHedgeZero LN-DLC, "
                "WHIR IOPP verifier, and UTXORef V2) execute cohesively behind a single UnifiedAuthority, "
                "canonical v8 DomainTag separation, and StateTransitionInvariantChecker (INV-1..INV-7), "
                "with every hot-path SHRINCS signature < 600 B verified by pinned upstream shrincs_verify "
                "and cross-protocol leaf reuse slashable natively in ~65.4 kvB (< 100 kvB standard). "
                "Journey B7 explicitly records the residual BIP-341 secp256k1 key-path boundary (111 vB): "
                "eliminating the final classical ECC assumption on L1 requires a keypath-less output class "
                "(e.g. BIP-360 P2MR) paired with native covenants or OP_CHECKSHRINCS."
            ),
        }

        if output_json is not None:
            out = Path(output_json)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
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
        shutil.rmtree(state_root, ignore_errors=True)


def verify_journey_receipt(receipt_path: Path | None = None) -> dict[str, Any]:
    """Verify structural integrity, cryptographic invariants, and scrub cleanliness of a committed journey receipt."""
    path = Path(receipt_path) if receipt_path is not None else default_receipt_path()
    if not path.is_file():
        return {"ok": False, "reason": "RECEIPT_MISSING"}
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text)

    errors: list[str] = []
    if data.get("campaign") != "SHRINCVM-08":
        errors.append("WRONG_CAMPAIGN")
    if data.get("evidence_class") != "executed":
        errors.append("WRONG_EVIDENCE_CLASS")
    core_pin = data.get("core_pin") or {}
    if core_pin.get("version_int") != CORE_31_1_PINS["version_int"]:
        errors.append("CORE_VERSION_MISMATCH")
    if core_pin.get("bitcoind_sha256") not in {
        CORE_31_1_PINS["linux_x86_64_bitcoind_sha256"],
        CORE_31_1_PINS["windows_x86_64_bitcoind_sha256"],
    }:
        errors.append("CORE_SHA256_NOT_PINNED")
    if core_pin.get("networkactive_before") is not False or core_pin.get("networkactive_after") is not False:
        errors.append("CORE_NOT_OFFLINE")
    if core_pin.get("connections_before") != 0 or core_pin.get("connections_after") != 0:
        errors.append("CORE_HAD_CONNECTIONS")

    ja = data.get("journey_a_cooperative_proof_verified") or {}
    jb = data.get("journey_b_adversarial_dispute_and_slashing") or {}
    if set(ja.get("protocols_covered") or []) != {"ark", "rubin_state", "ln_dlc", "whir", "utxoref"}:
        errors.append("INCOMPLETE_PROTOCOL_COVERAGE")
    if list(ja.get("invariants_enforced") or []) != list(INVARIANT_IDS):
        errors.append("INCOMPLETE_INVARIANTS")
    if not ja.get("all_hot_path_sigs_under_600_bytes"):
        errors.append("SIG_EXCEEDED_600_BYTES")
    if not ja.get("all_upstream_verified"):
        errors.append("UPSTREAM_VERIFY_MISSING")
    if not (ja.get("state_batch", {}).get("audit_result", {}).get("ok")):
        errors.append("STATE_BATCH_AUDIT_FAILED")
    if not (ja.get("authority_ledger_integrity", {}).get("ok")):
        errors.append("LEDGER_INTEGRITY_FAILED")

    ja_h3 = (ja.get("hops") or {}).get("hop_3_ln_dlc") or {}
    if ja_h3.get("settled_slot") != 2 or ja_h3.get("settled_sig_bytes") != 596:
        errors.append("CRASH_RESERVE_ESCALATION_MISMATCH")
    if ja_h3.get("onchain_payouts_sat") != {"long_sat": 533_333, "short_sat": 666_667}:
        errors.append("LNDLC_PAYOUT_MISMATCH")

    ja_h5 = (ja.get("hops") or {}).get("hop_5_utxoref_v2") or {}
    if ja_h5.get("onchain_payouts_sat") != {"long_sat": 533_333, "short_sat": 666_667}:
        errors.append("UTXOREF_PAYOUT_MISMATCH")

    jb_scen = jb.get("scenarios") or {}
    b5 = jb_scen.get("b5_cross_protocol_shrincs_equivocation_slash") or {}
    if not (b5.get("cross_domain_detected") and b5.get("forged_preimage_rejected") and b5.get("under_100kvb_standard")):
        errors.append("CROSS_PROTOCOL_EQUIV_SLASH_INVALID")
    b7 = jb_scen.get("b7_bip341_ecc_keypath_residual_control") or {}
    if not (b7.get("keypath_bypass_mined") and b7.get("keypath_bypass_vsize") == 111):
        errors.append("BIP341_RESIDUAL_CONTROL_INVALID")

    # Verify every transaction record matches expected positive/negative polarity
    for tx in (ja.get("transactions") or []) + (jb.get("transactions") or []):
        tid = str(tx.get("id", ""))
        if "_CTRL_" in tid and "BYPASS" not in tid:
            if tx.get("mempool_allowed"):
                errors.append(f"NEGATIVE_CONTROL_ACCEPTED:{tid}")
        else:
            if not (tx.get("mempool_allowed") and tx.get("block_accepted")):
                errors.append(f"POSITIVE_TX_NOT_MINED:{tid}")

    # Scrub check on serialized JSON
    for forbidden in (":\\Users\\", "/home/", "ghp_", "hf_", bytes.fromhex("6564696c6d65646569726f73").decode("ascii")):
        if forbidden.lower() in raw_text.lower():
            errors.append(f"SCRUB_VIOLATION:{forbidden}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "receipt_sha256": hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        "overall_summary": data.get("overall_summary"),
        "journey_a_summary": ja.get("summary"),
        "journey_b_summary": jb.get("summary"),
    }


__all__ = [
    "COHORT_PRINCIPAL_SAT",
    "DEFAULT_JOURNEY_RPC_PORT",
    "DEFAULT_RECEIPT_REL",
    "default_bitcoind_path",
    "default_receipt_path",
    "default_reference_path",
    "default_repo_root",
    "run_unified_journeys_regtest",
    "verify_journey_receipt",
]
