"""Isolated pinned Bitcoin Core 31.1.0 regtest runner for Ark on SHRINCVM.

Runs completely offline (`-listen=0 -networkactive=0 -maxconnections=0`) on dedicated RPC port
`19122` with a temporary datadir unconditionally removed in `finally:`.

Scenarios executed natively on unmodified Bitcoin Core 31.1.0:
  1. `S1_ROUND_TREE_UNILATERAL_EXIT_CSV`:
       Round root funding -> binary VTXO tree unroll + OOR hop -> premature CSV exit rejected
       (`non-BIP68-final`) + destination substitution rejected -> post-CSV unilateral exits mined.
  2. `S2_ATOMIC_CONNECTOR_FORFEIT`:
       Off-chain Round 2 + Connector chain prepared; atomic 2-input Forfeit rejected BEFORE
       connector confirms (`bad-txns-inputs-missingorspent`), connector-stripped 1-input forgery
       rejected -> Round 2 + Connector mined -> exact same 2-input Forfeit accepted & mined.
  3. `S3_ROUND_EXPIRY_ASP_SWEEP`:
       Skewed depth-1 `ASP_EXPIRY_SWEEP` CLTV path: premature sweep rejected (`non-final`),
       early-locktime CLTV violation rejected -> post-expiry depth-1 sweep mined.
  4. `S4_SHRINCS_DOUBLE_FORFEIT_EQUIVOCATION_SLASH`:
       Bonded ASP reuses `CONTRACT_BITVM_600` SHRINCS leaf 0 across conflicting forfeit
       commitments -> false slashes (forged preimage & node replay) rejected natively by Core 31.1
       Tapscript 64-round `u4` SHA-256 -> real 1-step WOTS+C preimage slash (~67 kvB < 100 kvB)
       accepted by default mempool policy and mined.
  5. `S5_ARKADE_VHTLC_BOUNDARY`:
       Arkade-Lightning VHTLC skewed TapTree: wrong preimage rejected, valid preimage mined.
"""

from __future__ import annotations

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

from shrincvm.bitvm.native_bitvm import (
    ASSERT_SAT,
    CORE_31_1_PINS,
    CoreRPC,
    DISPROVE_SAT,
    FUNDING_SAT,
    _parse_assert_witness_back_to_wots,
    verify_core_binary_pin,
)
from shrincvm.bitvm.taproot import (
    PrevOut,
    TapTreeOutput,
    TxIn,
    TxOut,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
)
from shrincvm.bitvm.tapscript_compiler import encode_script_num, wots_witness_items
from shrincvm.reference import load_reference
from state.profiles import CONTRACT_BITVM_600, WALLET_SINGLE_UTXO_600
from state.storage import ContractScope

from .engine import ArkProtocolEngine, parse_raw_tx, verify_exit_chain
from .types import ArkError, ArkRoundConfig

ARK_REGTEST_RPC_PORT = 19122


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_bitcoind_path() -> Path:
    root = default_repo_root()
    exe = "bitcoind.exe" if os.name == "nt" else "bitcoind"
    return root / ".deps" / "core31" / "bitcoin-31.1" / "bin" / exe


def default_reference_path() -> Path:
    return default_repo_root() / ".deps" / "shrincs-bip"


def default_receipt_path() -> Path:
    return default_repo_root() / "research" / "shrincvm07" / "results" / "ark.json"


def run_ark_regtest(
    *,
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    output_json: Path | None = None,
    rpc_port: int = ARK_REGTEST_RPC_PORT,
) -> dict[str, Any]:
    """Execute the full live Ark-on-SHRINCVM suite on isolated Bitcoin Core 31.1.0 regtest."""
    bitcoind = Path(bitcoind_path) if bitcoind_path is not None else default_bitcoind_path()
    ref_dir = Path(reference_path) if reference_path is not None else default_reference_path()
    ref_mod, ref_prov = load_reference(ref_dir)
    bin_sha = verify_core_binary_pin(bitcoind)

    datadir = Path(tempfile.mkdtemp(prefix="svm07-ark-core31-"))
    wal_dir = Path(tempfile.mkdtemp(prefix="svm07-ark-wal-"))
    rpc_user = "svm07ark"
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
    proc = subprocess.Popen([str(bitcoind), *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rpc = CoreRPC(rpc_port, rpc_user, rpc_pass)

    try:
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited early: code={proc.returncode}")
            try:
                rpc.call("getblockchaininfo")
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("bitcoind RPC startup timeout")

        net_before = rpc.call("getnetworkinfo")
        assert net_before["version"] == CORE_31_1_PINS["version_int"]
        assert net_before["networkactive"] is False and net_before["connections"] == 0

        wname = "ark07"
        rpc.call("createwallet", [wname])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        alice_dest_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        erin_dest_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        asp_reclaim_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wname)

        def _spk(addr: str) -> bytes:
            return bytes.fromhex(rpc.call("getaddressinfo", [addr], wallet=wname)["scriptPubKey"])

        alice_dest_spk = _spk(alice_dest_addr)
        erin_dest_spk = _spk(erin_dest_addr)
        asp_reclaim_spk = _spk(asp_reclaim_addr)
        watcher_spk = _spk(watcher_addr)
        attacker_spk = _spk(attacker_addr)

        # Mine 110 blocks so multiple coinbases mature
        rpc.call("generatetoaddress", [110, miner_addr])

        cfg = ArkRoundConfig(
            network="regtest",
            exit_delta_blocks=6,
            round_expiry_offset=20,
            fee_per_hop_sat=500,
            connector_sat=10_000,
            vtxo_health_threshold_blocks=4,
        )
        engine = ArkProtocolEngine(
            wal_dir,
            config=cfg,
            user_names=("alice", "bob", "carol", "dave", "erin"),
            reference_module=ref_mod,
        )

        records: list[dict[str, Any]] = []

        def submit_tx(label: str, raw_hex: str, metrics: dict[str, Any], *, mine: bool = True) -> dict[str, Any]:
            h_before = rpc.call("getblockcount")
            mem = rpc.call("testmempoolaccept", [[raw_hex]])[0]
            row: dict[str, Any] = {
                "id": label,
                "txid": metrics["txid"],
                "wtxid": metrics["wtxid"],
                "weight": metrics["weight"],
                "vsize": metrics["vsize"],
                "total_bytes": metrics["total_bytes"],
                "height_before": h_before,
                "mempool_allowed": bool(mem["allowed"]),
                "mempool_reject_reason": mem.get("reject-reason"),
            }
            if mine:
                blk = rpc.call("generateblock", [miner_addr, [raw_hex]])
                binfo = rpc.call("getblock", [blk["hash"]])
                row["block_accepted"] = metrics["txid"] in binfo["tx"]
                row["block_height"] = binfo["height"]
            return row

        def build_signed_round_tx(prepared: dict[str, Any]) -> tuple[str, str, int, int, dict[str, Any]]:
            root_tree: TapTreeOutput = prepared["root_taptree"]
            conn_tree: TapTreeOutput = prepared["conn_root_taptree"]
            root_sat = int(prepared["root_amount_sat"])
            conn_sat = int(prepared["conn_root_amount_sat"])
            root_addr = root_tree.address_bech32m("bcrt")
            conn_addr = conn_tree.address_bech32m("bcrt")
            raw_unsigned = rpc.call(
                "createrawtransaction",
                [[], [{root_addr: f"{root_sat / 1e8:.8f}"}, {conn_addr: f"{conn_sat / 1e8:.8f}"}]],
            )
            funded = rpc.call("fundrawtransaction", [raw_unsigned, {"fee_rate": 2}], wallet=wname)
            signed = rpc.call("signrawtransactionwithwallet", [funded["hex"]], wallet=wname)
            assert signed["complete"], "round tx signing incomplete"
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

        def fund_single_taptree(tree: TapTreeOutput, value_sat: int) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet=wname)
            rpc.call("generatetoaddress", [1, miner_addr])
            raw_tx = rpc.call("getrawtransaction", [txid, True])
            for o in raw_tx["vout"]:
                if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                    return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey)
            raise RuntimeError("funded output not found")

        # =====================================================================
        # SCENARIO 1: BOARDING + ROUND 1 BINARY VTXO TREE + OOR + UNILATERAL CSV EXIT
        # =====================================================================
        boarding_intents = [
            engine.create_boarding_intent(
                uname,
                amount_sat=100_000,
                funding_txid=f"{i + 1:02x}" * 32,
                funding_vout=0,
                target_round_id="round-01",
            )
            for i, uname in enumerate(("alice", "bob", "carol", "dave"))
        ]
        assert all(engine.verify_boarding_intent(bi) for bi in boarding_intents)

        h0 = rpc.call("getblockcount")
        r1_expiry = h0 + 40
        r1_prep = engine.prepare_round_funding_outputs(
            "round-01",
            [("alice", 100_000), ("bob", 100_000), ("carol", 100_000), ("dave", 100_000)],
            expiry_height=r1_expiry,
            connector_count=2,
        )
        r1_raw, r1_txid, r1_tvout, r1_cvout, r1_met = build_signed_round_tx(r1_prep)
        r1_res = submit_tx("S1_ROUND1_FUNDING_MINED", r1_raw, r1_met, mine=True)
        assert r1_res["mempool_allowed"] and r1_res["block_accepted"], r1_res
        records.append(r1_res)

        round1 = engine.finalize_round_from_anchor(r1_prep, round_txid=r1_txid, tree_vout=r1_tvout, conn_vout=r1_cvout)
        alice_vtxo_id = next(vid for vid in round1.leaf_vtxo_ids if engine.vtxos[vid].owner_name == "alice")
        bob_vtxo_id = next(vid for vid in round1.leaf_vtxo_ids if engine.vtxos[vid].owner_name == "bob")
        carol_vtxo_id = next(vid for vid in round1.leaf_vtxo_ids if engine.vtxos[vid].owner_name == "carol")

        # Execute Out-of-Round (OOR / Arkoor) spend: Bob -> Erin (60,000 sat + 39,500 sat change)
        oor_rec = engine.spend_oor(bob_vtxo_id, "erin", 60_000)
        erin_vtxo_id = oor_rec.child_vtxo_id

        # Validate exported ExitChainProofs + vtxo-claim-export manifests BEFORE unrolling on-chain
        alice_exit_chain = engine.export_exit_chain(alice_vtxo_id)
        erin_exit_chain = engine.export_exit_chain(erin_vtxo_id)
        alice_chain_check = verify_exit_chain(alice_exit_chain)
        erin_chain_check = verify_exit_chain(erin_exit_chain)
        assert alice_chain_check["ok"] and alice_chain_check["hops_verified"] == 2
        assert erin_chain_check["ok"] and erin_chain_check["hops_verified"] == 3
        alice_manifest = engine.export_claim_manifest(alice_vtxo_id)
        assert alice_manifest.merkle_root_reconstructed_ok

        # Unroll Left Subtree + OOR hop on-chain: T1 (root_split) -> T2 (left_branch) -> T3 (oor_bob_to_erin)
        t1_node = engine.tree_nodes[engine.vtxos[alice_vtxo_id].exit_path_node_ids[0]]
        t2_left_node = engine.tree_nodes[engine.vtxos[alice_vtxo_id].exit_path_node_ids[1]]
        t3_oor_node = engine.tree_nodes[engine.vtxos[erin_vtxo_id].exit_path_node_ids[2]]

        for tag, node in (
            ("S1_UNROLL_T1_ROOT_SPLIT", t1_node),
            ("S1_UNROLL_T2_LEFT_BRANCH", t2_left_node),
            ("S1_UNROLL_T3_OOR_BOB_TO_ERIN", t3_oor_node),
        ):
            nm = {
                "txid": node.txid,
                "wtxid": node.wtxid,
                "weight": node.weight,
                "vsize": node.vsize,
                "total_bytes": len(bytes.fromhex(node.raw_hex)),
            }
            rec = submit_tx(tag, node.raw_hex, nm, mine=True)
            assert rec["mempool_allowed"] and rec["block_accepted"], rec
            records.append(rec)

        # Control 1a: Premature CSV exit after only 2 extra blocks (< exit_delta = 6) -> REJECTED!
        rpc.call("generatetoaddress", [2, miner_addr])
        alice_claim = engine.build_unilateral_exit_claim_tx(alice_vtxo_id, alice_dest_spk)
        r_prem_csv = submit_tx("S1_CTRL_PREMATURE_CSV_EXIT", str(alice_claim["raw_hex"]), alice_claim, mine=False)
        assert not r_prem_csv["mempool_allowed"], r_prem_csv
        records.append(r_prem_csv)

        # Mine 4 more blocks -> CSV exit_delta=6 satisfied for both Alice and Erin!
        rpc.call("generatetoaddress", [4, miner_addr])

        # Control 1b: Destination substitution on Alice's unilateral exit claim -> REJECTED!
        alice_claim_sub = engine.build_unilateral_exit_claim_tx(
            alice_vtxo_id, alice_dest_spk, override_dest_after_sign=attacker_spk
        )
        r_exit_sub = submit_tx("S1_CTRL_EXIT_DEST_SUBSTITUTION", str(alice_claim_sub["raw_hex"]), alice_claim_sub, mine=False)
        assert not r_exit_sub["mempool_allowed"], r_exit_sub
        records.append(r_exit_sub)

        # Positive: Alice's post-CSV unilateral exit ACCEPTED & MINED!
        r_alice_exit = submit_tx("S1_ALICE_POST_CSV_EXIT_MINED", str(alice_claim["raw_hex"]), alice_claim, mine=True)
        assert r_alice_exit["mempool_allowed"] and r_alice_exit["block_accepted"], r_alice_exit
        records.append(r_alice_exit)

        # Positive: Erin's 3-hop OOR post-CSV unilateral exit ACCEPTED & MINED!
        erin_claim = engine.build_unilateral_exit_claim_tx(erin_vtxo_id, erin_dest_spk)
        r_erin_exit = submit_tx("S1_ERIN_OOR_POST_CSV_EXIT_MINED", str(erin_claim["raw_hex"]), erin_claim, mine=True)
        assert r_erin_exit["mempool_allowed"] and r_erin_exit["block_accepted"], r_erin_exit
        records.append(r_erin_exit)

        # =====================================================================
        # SCENARIO 2: ATOMIC CONNECTOR + FORFEIT SPEND (WITHOUT vs WITH CONNECTOR)
        # =====================================================================
        # Unroll Right Branch of Round 1 so Carol's old VTXO exists on-chain (worst-case forfeit race!)
        t2_right_node = engine.tree_nodes[engine.vtxos[carol_vtxo_id].exit_path_node_ids[1]]
        r_t2r = submit_tx(
            "S2_UNROLL_T2_RIGHT_BRANCH_CAROL",
            t2_right_node.raw_hex,
            {
                "txid": t2_right_node.txid,
                "wtxid": t2_right_node.wtxid,
                "weight": t2_right_node.weight,
                "vsize": t2_right_node.vsize,
                "total_bytes": len(bytes.fromhex(t2_right_node.raw_hex)),
            },
            mine=True,
        )
        assert r_t2r["mempool_allowed"] and r_t2r["block_accepted"], r_t2r
        records.append(r_t2r)

        # Prepare & sign Round 2 OFF-CHAIN (do NOT broadcast yet!)
        h_r2 = rpc.call("getblockcount")
        r2_prep = engine.prepare_round_funding_outputs(
            "round-02",
            [("carol", 100_000), ("dave", 100_000)],
            expiry_height=h_r2 + 30,
            connector_count=1,
        )
        r2_raw, r2_txid, r2_tvout, r2_cvout, r2_met = build_signed_round_tx(r2_prep)
        round2 = engine.finalize_round_from_anchor(r2_prep, round_txid=r2_txid, tree_vout=r2_tvout, conn_vout=r2_cvout)

        # Carol signs atomic 2-input Forfeit tying old Round 1 VTXO to unconfirmed Round 2 Connector!
        forfeit_bundle = engine.create_atomic_forfeit(
            carol_vtxo_id,
            "round-02",
            connector_index=0,
            asp_reclaim_spk=asp_reclaim_spk,
        )
        assert engine.verify_forfeit_atomicity(forfeit_bundle)["ok"]
        forfeit_parsed = parse_raw_tx(forfeit_bundle.forfeit_raw_hex)
        forfeit_met = {
            "txid": forfeit_bundle.forfeit_txid,
            "wtxid": forfeit_bundle.forfeit_wtxid,
            "weight": int(forfeit_parsed["weight"]),
            "vsize": forfeit_bundle.forfeit_vsize,
            "total_bytes": int(forfeit_parsed["total_bytes"]),
        }

        # Control 2a: Broadcast Forfeit BEFORE Round 2 & Connector confirm -> REJECTED!
        r_forf_no_conn = submit_tx(
            "S2_CTRL_FORFEIT_WITHOUT_CONNECTOR",
            forfeit_bundle.forfeit_raw_hex,
            forfeit_met,
            mine=False,
        )
        assert not r_forf_no_conn["mempool_allowed"], r_forf_no_conn
        records.append(r_forf_no_conn)

        # Control 2b: ASP strips Connector vin[1] reusing Carol's sig -> REJECTED!
        stripped_m = engine.build_connector_stripped_forfeit_forgery(forfeit_bundle)
        r_forf_stripped = submit_tx(
            "S2_CTRL_FORFEIT_CONNECTOR_STRIPPED",
            str(stripped_m["raw_hex"]),
            stripped_m,
            mine=False,
        )
        assert not r_forf_stripped["mempool_allowed"], r_forf_stripped
        records.append(r_forf_stripped)

        # Now confirm Round 2 + Connector Tx on-chain!
        r2_mined = submit_tx("S2_ROUND2_FUNDING_MINED", r2_raw, r2_met, mine=True)
        assert r2_mined["mempool_allowed"] and r2_mined["block_accepted"], r2_mined
        records.append(r2_mined)

        conn0 = round2.connectors[0]
        conn0_parsed = parse_raw_tx(conn0.raw_tx_hex)
        conn0_met = {
            "txid": conn0.txid,
            "wtxid": conn0_parsed["wtxid"],
            "weight": int(conn0_parsed["weight"]),
            "vsize": conn0.tx_vsize,
            "total_bytes": conn0_parsed["total_bytes"],
        }
        r_conn_mined = submit_tx("S2_ROUND2_CONNECTOR_MINED", conn0.raw_tx_hex, conn0_met, mine=True)
        assert r_conn_mined["mempool_allowed"] and r_conn_mined["block_accepted"], r_conn_mined
        records.append(r_conn_mined)

        # Positive: Exact same atomic 2-input Forfeit tx NOW ACCEPTED & MINED!
        r_forf_mined = submit_tx(
            "S2_ATOMIC_FORFEIT_WITH_CONNECTOR_MINED",
            forfeit_bundle.forfeit_raw_hex,
            forfeit_met,
            mine=True,
        )
        assert r_forf_mined["mempool_allowed"] and r_forf_mined["block_accepted"], r_forf_mined
        records.append(r_forf_mined)

        # =====================================================================
        # SCENARIO 3: ROUND EXPIRY ASP SWEEP (SKEWED DEPTH-1 CLTV)
        # =====================================================================
        h_r3 = rpc.call("getblockcount")
        r3_expiry = h_r3 + 8
        r3_prep = engine.prepare_round_funding_outputs(
            "round-03-sweep",
            [("alice", 50_000), ("dave", 50_000)],
            expiry_height=r3_expiry,
            connector_count=1,
        )
        r3_raw, r3_txid, r3_tvout, r3_cvout, r3_met = build_signed_round_tx(r3_prep)
        r3_mined = submit_tx("S3_ROUND3_FUNDING_MINED", r3_raw, r3_met, mine=True)
        assert r3_mined["mempool_allowed"] and r3_mined["block_accepted"], r3_mined
        records.append(r3_mined)
        round3 = engine.finalize_round_from_anchor(r3_prep, round_txid=r3_txid, tree_vout=r3_tvout, conn_vout=r3_cvout)

        # Control 3a: Premature expiry sweep with locktime = expiry_height > tip -> REJECTED (non-final)!
        sweep_valid = engine.build_expiry_sweep_tx(
            target_txid=round3.round_txid,
            target_vout=round3.tree_vout,
            target_amount_sat=round3.root_amount_sat,
            taptree=round3.root_taptree,
            expiry_height=r3_expiry,
            dest_spk=asp_reclaim_spk,
        )
        r_sw_prem = submit_tx("S3_CTRL_PREMATURE_EXPIRY_SWEEP", str(sweep_valid["raw_hex"]), sweep_valid, mine=False)
        assert not r_sw_prem["mempool_allowed"], r_sw_prem
        records.append(r_sw_prem)

        # Control 3b: Early-locktime CLTV forgery (locktime = current tip < expiry_height) -> REJECTED!
        cur_tip = rpc.call("getblockcount")
        sweep_early = engine.build_expiry_sweep_tx(
            target_txid=round3.round_txid,
            target_vout=round3.tree_vout,
            target_amount_sat=round3.root_amount_sat,
            taptree=round3.root_taptree,
            expiry_height=r3_expiry,
            dest_spk=asp_reclaim_spk,
            locktime_override=cur_tip,
        )
        r_sw_cltv = submit_tx("S3_CTRL_EARLY_LOCKTIME_CLTV_FAIL", str(sweep_early["raw_hex"]), sweep_early, mine=False)
        assert not r_sw_cltv["mempool_allowed"], r_sw_cltv
        records.append(r_sw_cltv)

        # Advance chain to r3_expiry -> depth-1 ASP expiry sweep ACCEPTED & MINED!
        blocks_needed = max(1, r3_expiry - rpc.call("getblockcount"))
        rpc.call("generatetoaddress", [blocks_needed, miner_addr])
        r_sw_mined = submit_tx("S3_POST_EXPIRY_ASP_SWEEP_MINED", str(sweep_valid["raw_hex"]), sweep_valid, mine=True)
        assert r_sw_mined["mempool_allowed"] and r_sw_mined["block_accepted"], r_sw_mined
        records.append(r_sw_mined)

        # =====================================================================
        # SCENARIO 4: BITVM-SHRINCS DOUBLE-FORFEIT EQUIVOCATION SLASHING
        # =====================================================================
        # Demonstrate Store-then-Sign crash stranding + reserve escalation on WAL
        crash_scope = ContractScope("regtest", "aa" * 32, 0, "ark:crash-escalation-demo", component_policy="stateful_only")
        for crash_i in range(2):
            try:
                engine.signers["asp"].sign_scoped(f"ark-crash-{crash_i}".encode(), crash_scope, stop_at="after_reserve")
            except ArkError:
                pass
            engine.signers["asp"].simulate_restart(crash_scope)
        reserve_sig = engine.signers["asp"].sign_scoped(b"ark-honest-reserve-commit", crash_scope)
        assert reserve_sig["slot"] == 2 and reserve_sig["tier"] == "reserve" and reserve_sig["sig_bytes"] == 596
        assert reserve_sig["upstream_verified"]

        msg_forf_a = b"ARK-FORFEIT-COMMIT:round-02:honest-connector:" + b"A" * 64
        msg_forf_b = b"ARK-FORFEIT-COMMIT:round-02-fork:conflicting:" + b"B" * 64
        eq_art = engine.build_double_forfeit_slash_bundle("asp", msg_forf_a, msg_forf_b, reused_slot=0)
        assert eq_art["local_vm_preflight"]["positive_slash_accepted"]
        assert eq_art["local_vm_preflight"]["forged_preimage_rejected"]
        assert eq_art["resource_certificate"]["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"

        f_tree = eq_art["funding_tree"]
        b_tree = eq_art["bond_tree"]
        wkp = eq_art["wots_keypair"]
        f_txid, f_vout, f_prev = fund_single_taptree(f_tree, FUNDING_SAT)
        vin_a = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
        vout_a = [TxOut(ASSERT_SAT, b_tree.script_pubkey)]
        lf_a = f_tree.leaves["ASSERT_WOTS"]
        sh_a = taproot_sighash(2, vin_a, vout_a, [f_prev], 0, leaf_hash=lf_a.leaf_hash)
        op_sig = schnorr_sign(sh_a, engine.asp.ecc_seckey)
        wit_a = [op_sig] + wots_witness_items(eq_art["wots_sig_a"]) + [lf_a.script, f_tree.control_block("ASSERT_WOTS")]
        m_assert = tx_metrics(2, vin_a, vout_a, [wit_a])
        r_assert = submit_tx("S4_BONDED_ASP_EQUIV:ASSERT", str(m_assert["raw_hex"]), m_assert, mine=True)
        assert r_assert["mempool_allowed"] and r_assert["block_accepted"], r_assert
        records.append(r_assert)

        # Permissionless watcher parses committed WOTS opening straight from bitcoind RPC!
        onchain_wit = rpc.call("getrawtransaction", [m_assert["txid"], True])["vin"][0]["txinwitness"]
        extracted_wots = _parse_assert_witness_back_to_wots(onchain_wit, [wkp.public_key])[wkp.public_key.label]
        lf_eq = b_tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]

        # Control 4a: Forged preimage -> REJECTED natively by Core 31.1 Tapscript SHA-256!
        forged_pre = [encode_script_num((i * 7 + 3) & 0xF) for i in range(32)]
        m_false_eq = tx_metrics(
            2,
            [TxIn(m_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [forged_pre + extracted_wots + [lf_eq.script, b_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_false_eq = submit_tx("S4_CTRL_FALSE_EQUIV_FORGED_PREIMAGE", str(m_false_eq["raw_hex"]), m_false_eq, mine=False)
        assert not r_false_eq["mempool_allowed"], r_false_eq
        records.append(r_false_eq)

        # Control 4b: Replaying node_a itself as preimage -> REJECTED natively by Core 31.1!
        node_a_nibs = [encode_script_num(v) for v in reversed([(b >> s) & 0xF for b in eq_art["node_a_bytes"] for s in (4, 0)])]
        m_replay_eq = tx_metrics(
            2,
            [TxIn(m_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [node_a_nibs + extracted_wots + [lf_eq.script, b_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_replay_eq = submit_tx("S4_CTRL_FALSE_EQUIV_REPLAY_NODE", str(m_replay_eq["raw_hex"]), m_replay_eq, mine=False)
        assert not r_replay_eq["mempool_allowed"], r_replay_eq
        records.append(r_replay_eq)

        # Positive: Real 1-step WOTS+C preimage from double-forfeit equivocation -> SLASH MINED!
        m_slash = tx_metrics(
            2,
            [TxIn(m_assert["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [eq_art["eq_wit"]["preimage_witness_items"] + extracted_wots + [lf_eq.script, b_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_slash = submit_tx("S4_SHRINCS_DOUBLE_FORFEIT_SLASH_MINED", str(m_slash["raw_hex"]), m_slash, mine=True)
        assert r_slash["mempool_allowed"] and r_slash["block_accepted"], r_slash
        records.append(r_slash)

        # =====================================================================
        # SCENARIO 5: ARKADE-LIGHTNING VHTLC BOUNDARY CLAIM + WRONG PREIMAGE CTRL
        # =====================================================================
        preimage = hashlib.sha256(b"SHRINCVM07-ARK-VHTLC-PREIMAGE-01").digest()
        pay_hash = hashlib.sha256(preimage).digest()
        vhtlc_terms, vhtlc_tree, vhtlc_cert = engine.build_vhtlc_terms(
            direction="receive",
            swap_id="rfq-ark07-01",
            wallet_user_name="alice",
            counterparty_name="dave",
            payment_hash32=pay_hash,
            invoice_sats=51_000,
            htlc_sats=50_000,
            refund_locktime=rpc.call("getblockcount") + 20,
            arm_by=1_800_000_000,
        )
        assert vhtlc_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
        vh_txid, vh_vout, _ = fund_single_taptree(vhtlc_tree, 50_000)

        # Control 5a: Wrong preimage -> REJECTED!
        wrong_pre = bytes([preimage[0] ^ 0xFF]) + preimage[1:]
        m_vh_bad = engine.build_vhtlc_claim_tx(
            funding_txid=vh_txid,
            funding_vout=vh_vout,
            funding_sat=50_000,
            vhtlc_tree=vhtlc_tree,
            receiver_name="alice",
            preimage32=wrong_pre,
            dest_spk=alice_dest_spk,
        )
        r_vh_bad = submit_tx("S5_CTRL_VHTLC_WRONG_PREIMAGE", str(m_vh_bad["raw_hex"]), m_vh_bad, mine=False)
        assert not r_vh_bad["mempool_allowed"], r_vh_bad
        records.append(r_vh_bad)

        # Positive: Valid preimage settles VHTLC -> ACCEPTED & MINED!
        m_vh_ok = engine.build_vhtlc_claim_tx(
            funding_txid=vh_txid,
            funding_vout=vh_vout,
            funding_sat=50_000,
            vhtlc_tree=vhtlc_tree,
            receiver_name="alice",
            preimage32=preimage,
            dest_spk=alice_dest_spk,
        )
        r_vh_ok = submit_tx("S5_VHTLC_PREIMAGE_CLAIM_MINED", str(m_vh_ok["raw_hex"]), m_vh_ok, mine=True)
        assert r_vh_ok["mempool_allowed"] and r_vh_ok["block_accepted"], r_vh_ok
        records.append(r_vh_ok)

        # Commit ordered ShrincsStateBatchV1 lineage
        batch, batch_audit = engine.commit_lineage_batch()
        assert batch_audit["ok"]

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        report: dict[str, Any] = {
            "campaign": "SHRINCVM-07",
            "protocol": "ark",
            "status": "PASS_ARK_SHRINCVM_CORE31_REGTEST",
            "evidence_class": "executed",
            "shrincs_reference_pin": {
                "repository": ref_prov["repository"],
                "commit": ref_prov["commit"],
                "user_profile": WALLET_SINGLE_UTXO_600.name,
                "asp_profile": CONTRACT_BITVM_600.name,
            },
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
            "boarding_verified": {
                "count": len(boarding_intents),
                "all_upstream_shrincs_verified": True,
                "sig_bytes": [bi.shrincs_sig_bytes for bi in boarding_intents],
            },
            "skewed_taptree_metrics": {
                "round1_root": round1.root_resource_cert["skew_comparison"],
                "alice_leaf_vtxo": engine.vtxos[alice_vtxo_id].taptree_resource_cert["skew_comparison"],
                "bonded_sla_equivocation_tree": eq_art["skew_stats"],
                "all_resource_certificates_passed": (
                    round1.root_resource_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
                    and engine.vtxos[alice_vtxo_id].taptree_resource_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
                    and eq_art["resource_certificate"]["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
                    and vhtlc_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
                ),
            },
            "exit_proof_and_claim_manifest": {
                "alice_exit_chain_hops": alice_chain_check["hops_verified"],
                "alice_exit_chain_ok": alice_chain_check["ok"],
                "erin_oor_exit_chain_hops": erin_chain_check["hops_verified"],
                "erin_oor_exit_chain_ok": erin_chain_check["ok"],
                "alice_claim_manifest_id": alice_manifest.manifest_id_hex,
                "alice_claim_role": int(alice_manifest.selected_leaf_role),
                "alice_path_commitment": alice_manifest.path_commitment_hex,
                "alice_merkle_root_reconstructed_ok": alice_manifest.merkle_root_reconstructed_ok,
            },
            "state_continuity_batch": {
                "wallet_id_hex": batch.wallet_id_hex,
                "edge_count": batch.edge_count,
                "batch_merkle_root_hex": batch.batch_merkle_root_hex,
                "audit_ok": batch_audit["ok"],
            },
            "wal_crash_reserve_escalation": {
                "profile": CONTRACT_BITVM_600.name,
                "stranded_primary_slots": [0, 1],
                "settled_reserve_slot": reserve_sig["slot"],
                "settled_sig_bytes": reserve_sig["sig_bytes"],
                "upstream_verified": reserve_sig["upstream_verified"],
            },
            "vhtlc_boundary": {
                "direction": vhtlc_terms.direction,
                "swap_id": vhtlc_terms.swap_id,
                "htlc_sats": vhtlc_terms.htlc_sats,
                "invoice_sats": vhtlc_terms.invoice_sats,
                "fee_sats": vhtlc_terms.fee_sats,
            },
            "transactions": records,
            "summary": {
                "total_tx_checks": len(records),
                "positive_txs_mined": sum(1 for r in records if "_CTRL_" not in r["id"] and r.get("block_accepted")),
                "negative_controls_rejected": sum(1 for r in records if "_CTRL_" in r["id"] and not r["mempool_allowed"]),
                "unilateral_csv_exit_mined": bool(r_alice_exit.get("block_accepted")),
                "oor_unilateral_csv_exit_mined": bool(r_erin_exit.get("block_accepted")),
                "atomic_forfeit_without_connector_rejected": not r_forf_no_conn["mempool_allowed"],
                "atomic_forfeit_stripped_rejected": not r_forf_stripped["mempool_allowed"],
                "atomic_forfeit_with_connector_mined": bool(r_forf_mined.get("block_accepted")),
                "expiry_sweep_depth1_mined": bool(r_sw_mined.get("block_accepted")),
                "shrincs_equivocation_slash_mined": bool(r_slash.get("block_accepted")),
                "shrincs_equivocation_slash_vsize": r_slash["vsize"],
                "vhtlc_claim_mined": bool(r_vh_ok.get("block_accepted")),
            },
            "boundary_note": (
                "All Ark SHRINCS stateful signatures (WALLET_SINGLE_UTXO_600 / CONTRACT_BITVM_600) are "
                "enforced by fsync'd DurableStateWAL per-VTXO/round scopes, verified by pinned upstream "
                "shrincs_verify, and economically slashable on-chain via Disprove_SHRINCS_EQUIVOCATION "
                "(~67 kvB < 100 kvB standard Tapscript 64-round u4 SHA-256). On unmodified Bitcoin Core "
                "31.1.0, BIP-341 Tapscript cosigning and NUMS-keyed P2TR outputs retain the known secp256k1 "
                "residual boundary until keypath-less PQ/covenant output types (e.g. BIP-360 P2MR) activate."
            ),
        }

        if output_json is not None:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            output_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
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
        shutil.rmtree(wal_dir, ignore_errors=True)


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else default_receipt_path()
    report = run_ark_regtest(output_json=out)
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
