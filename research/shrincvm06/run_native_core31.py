#!/usr/bin/env python3
"""SHRINCVM-06 Native Bitcoin Core 31.1.0 Regtest Runner.

Exercises on isolated, unfunded, pinned Bitcoin Core 31.1.0 regtest (`-networkactive=0`, 0 peers):
1. Scenario 1 (`S1_ASYMMETRIC_RESERVE_SKEWED_TAKE`):
   - Real `CONTRACT_BITVM_600` asymmetric FXMSS keypair (2 primary 564B + 8 crash-reserve 596B leaves).
   - Simulates crash stranding primary leaf 0 -> escalates cleanly to reserve leaf 2 (596B < 600B!).
   - Commits on-chain Assert into a **267-leaf Skewed Shallow/Deep TapTree** (`TAKE_TIMELOCK` at depth 1 ->
     `65 B` control block vs `321 B` balanced depth 9!).
   - Verifies premature Take rejected (`non-BIP68-final`), false `Disprove_SHRINCS_EQUIVOCATION`
     (random preimage AND replay of `node_a`) rejected natively by Core 31.1 Tapscript SHA-256,
     destination substitution rejected, and Honest depth-1 Take ACCEPTED & MINED!
2. Scenario 2 (`S2_SHRINCS_EQUIVOCATION_SLASH`):
   - Bonded Operator signs TWO distinct transcripts `msg_A != msg_B` reusing `(sf_root, leaf_height=253, leaf_index=0)`!
   - Publishes `Assert` for `msg_A` on-chain; permissionless Watcher reads `Assert` witness directly
     from `bitcoind` (`getrawtransaction`), extracts the exact 1-step WOTS+C preimage using the
     constant-sum `240` theorem (`d_B[c*] < d_A[c*]`), and broadcasts `Disprove_SHRINCS_EQUIVOCATION`
     (`~67 kvB < 100 kvB` standard!) -> **ACCEPTED BY DEFAULT MEMPOOL POLICY AND MINED INTO BLOCK!!**
3. Scenario 3 (`S3_COMPACTED_240_WOTS_F_SLASH`):
   - Forged active slot `WOTS_ACTIVE_000` in the exact-240 compacted DAG -> slashed natively on Core 31.1!
4. Scenario 4 (`S4_CTRL_BIP341_KEYPATH_RESIDUAL`):
   - Explicit BIP-341 secp256k1 key-path boundary control (honest reporting per `AGENTS.md`).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import BitVMOperator, WotsKeypair, WotsPublicKey  # noqa: E402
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
    compile_disprove_shrincs_f,
    compile_take_timelock_script,
    encode_script_num,
    wots_witness_items,
)
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    build_asymmetric_taptree,
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    parse_stateful_signature_header,
)
from state.storage import ContractScope  # noqa: E402
from state.wallet import ShrincsWalletStateManager, WalletStateError  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_native_shrincvm06(bitcoind_path: Path, output_json: Path, reference_path: Path) -> dict[str, Any]:
    ref, _ = load_reference(reference_path)
    bin_sha = verify_core_binary_pin(bitcoind_path)
    datadir = Path(tempfile.mkdtemp(prefix="svm06-core31-"))
    port = _free_port()
    rpc_user = "svm06"
    rpc_pass = secrets.token_hex(16)
    flags = [
        "-regtest",
        f"-datadir={datadir}",
        "-server=1",
        f"-rpcport={port}",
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
    proc = subprocess.Popen([str(bitcoind_path), *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rpc = CoreRPC(port, rpc_user, rpc_pass)

    try:
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited early: {proc.returncode}")
            try:
                rpc.call("getblockchaininfo")
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("bitcoind RPC timeout")

        net_before = rpc.call("getnetworkinfo")
        assert net_before["version"] == CORE_31_1_PINS["version_int"]
        assert net_before["networkactive"] is False and net_before["connections"] == 0

        rpc.call("createwallet", ["svm06"])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm06")
        claimant_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm06")
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm06")
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm06")
        claimant_spk = bytes.fromhex(rpc.call("getaddressinfo", [claimant_addr], wallet="svm06")["scriptPubKey"])
        watcher_spk = bytes.fromhex(rpc.call("getaddressinfo", [watcher_addr], wallet="svm06")["scriptPubKey"])
        attacker_spk = bytes.fromhex(rpc.call("getaddressinfo", [attacker_addr], wallet="svm06")["scriptPubKey"])
        rpc.call("generatetoaddress", [105, miner_addr])

        # Synthetic keys (zero custody value!)
        op_sec = hashlib.sha256(b"SHRINCVM-06-SYNTH-OPERATOR-ECC").digest()
        op_xonly = xonly_pubkey(op_sec)
        comm_sec = hashlib.sha256(b"SHRINCVM-06-SYNTH-COMMITTEE-ECC").digest()
        comm_xonly = xonly_pubkey(comm_sec)
        crqc_sec = hashlib.sha256(b"SHRINCVM-06-SYNTH-CRQC-RESIDUAL").digest()
        crqc_xonly = xonly_pubkey(crqc_sec)

        ctx = b"SHRINCVM06:bitvm:v1"
        program = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))

        def fund_taptree(tree: TapTreeOutput, value_sat: int = FUNDING_SAT) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet="svm06")
            rpc.call("generatetoaddress", [1, miner_addr])
            raw_tx = rpc.call("getrawtransaction", [txid, True])
            for o in raw_tx["vout"]:
                if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                    return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey)
            raise RuntimeError("funded output not found")

        def submit_tx(label: str, raw_hex: str, metrics: dict[str, Any], *, mine: bool = True) -> dict[str, Any]:
            height_before = rpc.call("getblockcount")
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
                row["block_height"] = binfo["height"]
            return row

        records: list[dict[str, Any]] = []

        # =====================================================================
        # Real Asymmetric CONTRACT_BITVM_600 Keypair + Equivocation Pair Setup
        # =====================================================================
        kp_asym = fxmss_profile_keygen(bytes(range(48)), CONTRACT_BITVM_600, reference_module=ref, enable_stateless=False)
        pk_asym = kp_asym.public_key
        mid_asym = pk_seed_midstate(pk_asym[:16])

        # Honest wallet workflow: crash on slot 0 & slot 1 -> escalate cleanly to reserve slot 2 (596 B < 600 B!)
        with tempfile.TemporaryDirectory(prefix="svm06-regtest-wal-") as wdir:
            mgr = ShrincsWalletStateManager(bytes(range(32)), Path(wdir), network="regtest", default_profile=CONTRACT_BITVM_600)
            w_addr = mgr.derive_receive_address(enable_stateless=False)
            w_scope = ContractScope("regtest", "11" * 32, 0, "regtest-bitvm-01", component_policy="stateful_only")
            for crash_i in range(2):
                try:
                    mgr.sign_spend(w_addr.key_id, f"crashed-attempt-{crash_i}".encode(), ctx, w_scope, stop_at="after_reserve")
                except WalletStateError:
                    pass
                mgr.simulate_process_restart(w_addr.key_id)
            res_out = mgr.sign_spend(w_addr.key_id, b"honest-reserve-leaf-settlement", ctx, w_scope)
            assert res_out.slot == 2 and res_out.tier == "reserve" and res_out.signature_bytes == 596
            assert ref.shrincs_verify(b"honest-reserve-leaf-settlement", res_out.signature, ctx, w_addr.public_key)

        # Equivocation pair on primary slot 0 of kp_asym (leaf_height=253, leaf_index=0, 564 B!)
        msg_a = (b"SHRINCVM06-EQUIV-TRANSCRIPT-A___" * 9)[:264]
        msg_b = (b"SHRINCVM06-EQUIV-TRANSCRIPT-B___" * 9)[:264]
        sig_a = fxmss_profile_sign_stateful(kp_asym, 0, msg_a, ctx)
        sig_b = fxmss_profile_sign_stateful(kp_asym, 0, msg_b, ctx)
        assert ref.shrincs_verify(msg_a, sig_a, ctx, pk_asym) and ref.shrincs_verify(msg_b, sig_b, ctx, pk_asym)
        eq_wit = extract_equivocation_preimage_from_sigs(pk_asym, ctx, msg_a, sig_a, msg_b, sig_b)
        node_a_bytes = bytes.fromhex(eq_wit["node_a_hex"])

        def build_skewed_equiv_trees(
            wots_seed: bytes,
            *,
            internal_key_assert: bytes = BIP341_NUMS_X,
            num_filler_leaves: int = 265,
        ) -> tuple[TapTreeOutput, TapTreeOutput, WotsKeypair, dict[str, Any]]:
            kp_wots = WotsKeypair(wots_seed, "SHRINCS_EQ:node_a", 16)
            assert_compiled = compile_assert_wots_script([kp_wots.public_key], op_xonly)
            funding_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_compiled.script)])

            take_compiled = compile_take_timelock_script(comm_xonly, CSV_CHALLENGE_BLOCKS)
            eq_compiled = compile_disprove_shrincs_equivocation(
                mid_asym,
                eq_wit["leaf_height"],
                eq_wit["leaf_index"],
                eq_wit["chain_index"],
                eq_wit["step_prev"],
                kp_wots.public_key,
            )
            # Full 267-leaf skewed TapTree: TAKE_TIMELOCK at exact depth 1 (65 B control block)!
            weighted: list[tuple[TapLeaf, int]] = [
                (TapLeaf("TAKE_TIMELOCK", take_compiled.script), 10_000_000),
                (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", eq_compiled.script), 100_000),
            ]
            for i in range(num_filler_leaves):
                # Lightweight dummy disprove leaf hashes representing the other 265 compacted chunks
                weighted.append((TapLeaf(f"COMPACT_CHUNK_{i:03d}", bytes([0x02]) + struct.pack(">H", i) + bytes([0x75, 0x00])), 100))

            skewed_tree = build_asymmetric_taptree(internal_key_assert, weighted)
            balanced_ref = build_taptree(internal_key_assert, [lf for lf, _ in weighted])
            meta = {
                "total_leaves": len(weighted),
                "skewed_take_depth": len(skewed_tree.merkle_paths["TAKE_TIMELOCK"]),
                "skewed_take_cb_bytes": len(skewed_tree.control_block("TAKE_TIMELOCK")),
                "balanced_take_depth": len(balanced_ref.merkle_paths["TAKE_TIMELOCK"]),
                "balanced_take_cb_bytes": len(balanced_ref.control_block("TAKE_TIMELOCK")),
                "equiv_script_bytes": eq_compiled.size_bytes,
                "equiv_peak_stack": eq_compiled.peak_stack,
                "equiv_cb_bytes": len(skewed_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")),
            }
            return funding_tree, skewed_tree, kp_wots, meta

        def mine_assert_node_a(
            tag: str, f_tree: TapTreeOutput, a_tree: TapTreeOutput, kp_wots: WotsKeypair, committed_val: bytes
        ) -> tuple[dict[str, Any], list[bytes], PrevOut]:
            f_txid, f_vout, f_prev = fund_taptree(f_tree, FUNDING_SAT)
            vin = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
            vout = [TxOut(ASSERT_SAT, a_tree.script_pubkey)]
            lf = f_tree.leaves["ASSERT_WOTS"]
            sighash = taproot_sighash(2, vin, vout, [f_prev], 0, leaf_hash=lf.leaf_hash)
            op_sig = schnorr_sign(sighash, op_sec)
            w_sig = kp_wots.sign(committed_val)
            wit = [op_sig] + wots_witness_items(w_sig) + [lf.script, f_tree.control_block("ASSERT_WOTS")]
            m = tx_metrics(2, vin, vout, [wit])
            res = submit_tx(f"{tag}:ASSERT", str(m["raw_hex"]), m, mine=True)
            assert res["mempool_allowed"] and res["block_accepted"], res
            # Watcher extracts committed WOTS opening strictly from Bitcoin Core RPC!
            onchain_wit = rpc.call("getrawtransaction", [m["txid"], True])["vin"][0]["txinwitness"]
            extracted = _parse_assert_witness_back_to_wots(onchain_wit, [kp_wots.public_key])
            return res, extracted[kp_wots.public_key.label], PrevOut(ASSERT_SAT, a_tree.script_pubkey)

        # =====================================================================
        # SCENARIO 1: HONEST OPERATOR + SKEWED DEPTH-1 TAKE + NEGATIVE CONTROLS
        # =====================================================================
        f1, a1, wkp1, meta1 = build_skewed_equiv_trees(b"svm06-s1-honest-skewed")
        assert meta1["skewed_take_depth"] == 1 and meta1["skewed_take_cb_bytes"] == 65
        assert meta1["balanced_take_depth"] == 9 and meta1["balanced_take_cb_bytes"] == 321
        r_a1, w_node_a1, prev1 = mine_assert_node_a("S1_HONEST_SKEWED", f1, a1, wkp1, node_a_bytes)
        records.append(r_a1)

        # Control 1a: Premature Take (+5 blocks < 10 CSV) -> REJECTED!
        rpc.call("generatetoaddress", [5, miner_addr])
        lf_take = a1.leaves["TAKE_TIMELOCK"]
        vin_t1 = [TxIn(r_a1["txid"], 0, sequence=CSV_CHALLENGE_BLOCKS)]
        vout_t1 = [TxOut(TAKE_SAT, claimant_spk)]
        sh_t1 = taproot_sighash(2, vin_t1, vout_t1, [prev1], 0, leaf_hash=lf_take.leaf_hash)
        sig_t1 = schnorr_sign(sh_t1, comm_sec)
        m_t1 = tx_metrics(2, vin_t1, vout_t1, [[sig_t1, lf_take.script, a1.control_block("TAKE_TIMELOCK")]])
        r_prem = submit_tx("S1_CTRL_PREMATURE_TAKE", str(m_t1["raw_hex"]), m_t1, mine=False)
        assert not r_prem["mempool_allowed"], r_prem
        records.append(r_prem)

        # Control 1b: Malicious watcher tries FALSE Disprove_SHRINCS_EQUIVOCATION with forged preimage -> REJECTED!
        forged_pre = [encode_script_num((i * 7 + 3) & 0xF) for i in range(32)]
        lf_eq1 = a1.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
        m_false_eq = tx_metrics(
            2,
            [TxIn(r_a1["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [forged_pre + w_node_a1 + [lf_eq1.script, a1.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_false_eq = submit_tx("S1_CTRL_FALSE_SHRINCS_EQUIV_FORGED_PREIMAGE", str(m_false_eq["raw_hex"]), m_false_eq, mine=False)
        assert not r_false_eq["mempool_allowed"], r_false_eq
        records.append(r_false_eq)

        # Control 1c: Malicious watcher replays `node_a` itself as preimage -> REJECTED!
        node_a_nibs = [encode_script_num(v) for v in reversed([(b >> s) & 0xF for b in node_a_bytes for s in (4, 0)])]
        m_replay_eq = tx_metrics(
            2,
            [TxIn(r_a1["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [node_a_nibs + w_node_a1 + [lf_eq1.script, a1.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_replay_eq = submit_tx("S1_CTRL_FALSE_SHRINCS_EQUIV_REPLAY_NODE", str(m_replay_eq["raw_hex"]), m_replay_eq, mine=False)
        assert not r_replay_eq["mempool_allowed"], r_replay_eq
        records.append(r_replay_eq)

        # Mine 5 more blocks -> CSV satisfied!
        rpc.call("generatetoaddress", [5, miner_addr])

        # Control 1d: Destination substitution on skewed depth-1 Take -> REJECTED!
        m_sub = tx_metrics(2, vin_t1, [TxOut(TAKE_SAT, attacker_spk)], [[sig_t1, lf_take.script, a1.control_block("TAKE_TIMELOCK")]])
        r_sub = submit_tx("S1_CTRL_TAKE_DEST_SUBSTITUTION", str(m_sub["raw_hex"]), m_sub, mine=False)
        assert not r_sub["mempool_allowed"], r_sub
        records.append(r_sub)

        # Honest skewed depth-1 Take ACCEPTED & MINED!
        r_take1 = submit_tx("S1_HONEST_SKEWED_DEPTH1_TAKE_SETTLED", str(m_t1["raw_hex"]), m_t1, mine=True)
        assert r_take1["mempool_allowed"] and r_take1["block_accepted"], r_take1
        records.append(r_take1)

        # =====================================================================
        # SCENARIO 2: BONDED SHRINCS LEAF-REUSE EQUIVOCATION -> ON-CHAIN SLASH!
        # =====================================================================
        f2, a2, wkp2, _ = build_skewed_equiv_trees(b"svm06-s2-equivocation-slash")
        r_a2, w_node_a2, prev2 = mine_assert_node_a("S2_EQUIV_OPERATOR", f2, a2, wkp2, node_a_bytes)
        records.append(r_a2)
        lf_eq2 = a2.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
        # Watcher combines extracted on-chain WOTS(node_a) + extracted 1-step WOTS+C preimage from sig_b!
        m_slash_eq = tx_metrics(
            2,
            [TxIn(r_a2["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [eq_wit["preimage_witness_items"] + w_node_a2 + [lf_eq2.script, a2.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_slash_eq = submit_tx("S2_DISPROVE_SHRINCS_EQUIVOCATION_SLASH", str(m_slash_eq["raw_hex"]), m_slash_eq, mine=True)
        assert r_slash_eq["mempool_allowed"] and r_slash_eq["block_accepted"], r_slash_eq
        records.append(r_slash_eq)

        # =====================================================================
        # SCENARIO 3: COMPACTED 240-SLOT ACTIVE WOTS_F FRAUD -> ON-CHAIN SLASH!
        # =====================================================================
        sk_b2, pk_b2 = ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
        mid_b2 = pk_seed_midstate(pk_b2[:16])
        sig_b2 = ref.shrincs_sign(msg_a, ctx, sk_b2, 0, None)
        op3 = BitVMOperator(b"svm06-s3-active240-wots-f")
        b_hon = op3.build_assert(pk_b2, msg_a, ctx, sig_b2, program, 2, (2, 5, 10, 9, 45), 45)
        first_act = next(c for c in b_hon.chunks if c.kind == "WOTS_F" and c.inputs["active"])
        f_cid = first_act.chunk_id
        hon_out = first_act.claimed_output["node_out_hex"]
        bad_out = bytes([int(hon_out[:2], 16) ^ 0x01]) + bytes.fromhex(hon_out[2:])
        b_bad = op3.build_assert(
            pk_b2, msg_a, ctx, sig_b2, program, 2, (2, 5, 10, 9, 45), 45,
            corrupt_chunk_id=f_cid, corrupt_output_override={"node_out_hex": bad_out.hex()},
        )
        pk_in = b_bad.wots_pubkeys[f"{f_cid}:node_in"]
        pk_out = b_bad.wots_pubkeys[f"{f_cid}:node_out"]
        assert3_c = compile_assert_wots_script([pk_in, pk_out], op_xonly)
        f3_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert3_c.script)])
        f3_disp_c = compile_disprove_shrincs_f(
            mid_b2, first_act.inputs["leaf_index"], first_act.inputs["chain"], first_act.inputs["step"], pk_in, pk_out
        )
        a3_tree = build_asymmetric_taptree(
            BIP341_NUMS_X,
            [
                (TapLeaf("TAKE_TIMELOCK", compile_take_timelock_script(comm_xonly, CSV_CHALLENGE_BLOCKS).script), 10_000_000),
                (TapLeaf("DISPROVE_WOTS_ACTIVE_000", f3_disp_c.script), 100),
            ],
        )
        f3_txid, f3_vout, f3_prev = fund_taptree(f3_tree, FUNDING_SAT)
        vin3 = [TxIn(f3_txid, f3_vout, sequence=0xFFFFFFFD)]
        vout3 = [TxOut(ASSERT_SAT, a3_tree.script_pubkey)]
        sh3 = taproot_sighash(2, vin3, vout3, [f3_prev], 0, leaf_hash=f3_tree.leaves["ASSERT_WOTS"].leaf_hash)
        wit3 = [schnorr_sign(sh3, op_sec)] + wots_witness_items(b_bad.wots_openings[f"{f_cid}:node_out"]) + wots_witness_items(b_bad.wots_openings[f"{f_cid}:node_in"]) + [f3_tree.leaves["ASSERT_WOTS"].script, f3_tree.control_block("ASSERT_WOTS")]
        m_a3 = tx_metrics(2, vin3, vout3, [wit3])
        r_a3 = submit_tx("S3_COMPACTED_240:ASSERT", str(m_a3["raw_hex"]), m_a3, mine=True)
        assert r_a3["mempool_allowed"] and r_a3["block_accepted"], r_a3
        records.append(r_a3)

        onchain_wit3 = rpc.call("getrawtransaction", [m_a3["txid"], True])["vin"][0]["txinwitness"]
        ext3 = _parse_assert_witness_back_to_wots(onchain_wit3, [pk_in, pk_out])
        lf_f3 = a3_tree.leaves["DISPROVE_WOTS_ACTIVE_000"]
        m_disp3 = tx_metrics(
            2,
            [TxIn(m_a3["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [ext3[pk_in.label] + ext3[pk_out.label] + [lf_f3.script, a3_tree.control_block("DISPROVE_WOTS_ACTIVE_000")]],
        )
        r_slash3 = submit_tx("S3_DISPROVE_WOTS_ACTIVE_000_SLASH", str(m_disp3["raw_hex"]), m_disp3, mine=True)
        assert r_slash3["mempool_allowed"] and r_slash3["block_accepted"], r_slash3
        records.append(r_slash3)

        # =====================================================================
        # SCENARIO 4: EXPLICIT BIP-341 KEY-PATH RESIDUAL BOUNDARY CONTROL
        # =====================================================================
        f4, a4, wkp4, _ = build_skewed_equiv_trees(b"svm06-s4-bip341-residual", internal_key_assert=crqc_xonly)
        r_a4, _, prev4 = mine_assert_node_a("S4_BIP341_RESIDUAL", f4, a4, wkp4, node_a_bytes)
        records.append(r_a4)
        tw_sk = tweak_seckey(crqc_sec, a4.merkle_root)
        vin4 = [TxIn(r_a4["txid"], 0, sequence=0xFFFFFFFD)]
        vout4 = [TxOut(895_000, attacker_spk)]
        kp_sig = schnorr_sign(taproot_sighash(2, vin4, vout4, [prev4], 0, leaf_hash=None), tw_sk)
        m_kp = tx_metrics(2, vin4, vout4, [[kp_sig]])
        r_kp = submit_tx("S4_CTRL_BIP341_KEYPATH_BYPASS", str(m_kp["raw_hex"]), m_kp, mine=True)
        assert r_kp["mempool_allowed"] and r_kp["block_accepted"], r_kp
        records.append(r_kp)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        report = {
            "campaign": "SHRINCVM-06",
            "module": "NATIVE_CORE31_STATE_ENFORCEMENT",
            "status": "PASS_SHRINCVM06_NATIVE_CORE31_WITH_EXPLICIT_BIP341_BOUNDARY",
            "evidence_class": "executed",
            "core_pin": {
                "version": CORE_31_1_PINS["version"],
                "version_int": net_before["version"],
                "bitcoind_sha256": bin_sha,
                "networkactive_before": net_before["networkactive"],
                "connections_before": net_before["connections"],
                "networkactive_after": net_after["networkactive"],
                "connections_after": net_after["connections"],
            },
            "asymmetric_reserve_escalation_verified": {
                "profile": CONTRACT_BITVM_600.name,
                "crashed_primary_slots": [0, 1],
                "settled_reserve_slot": res_out.slot,
                "settled_signature_bytes": res_out.signature_bytes,
                "upstream_shrincs_verify_passed": True,
            },
            "skewed_taptree_267_leaves": meta1,
            "equivocation_witness_meta": {
                "leaf_height": eq_wit["leaf_height"],
                "leaf_index": eq_wit["leaf_index"],
                "chain_index": eq_wit["chain_index"],
                "digit_a": eq_wit["digit_a"],
                "digit_b": eq_wit["digit_b"],
                "step_prev": eq_wit["step_prev"],
            },
            "transactions": records,
            "summary": {
                "total_tx_checks": len(records),
                "asserts_mined": sum(1 for r in records if r["id"].endswith(":ASSERT") and r.get("block_accepted")),
                "honest_skewed_depth1_take_mined": bool(r_take1.get("block_accepted")),
                "honest_skewed_depth1_take_vsize": r_take1["vsize"],
                "shrincs_equivocation_slash_mined": bool(r_slash_eq.get("block_accepted")),
                "shrincs_equivocation_slash_vsize": r_slash_eq["vsize"],
                "compacted_active_240_slash_mined": bool(r_slash3.get("block_accepted")),
                "compacted_active_240_slash_vsize": r_slash3["vsize"],
                "negative_controls_rejected": sum(
                    1 for r in records if "_CTRL_" in r["id"] and "BYPASS" not in r["id"] and not r["mempool_allowed"]
                ),
                "bip341_ecc_keypath_residual_demonstrated": bool(r_kp.get("block_accepted")),
            },
            "boundary_note": (
                "Disprove_SHRINCS_EQUIVOCATION natively slashes bonded (sf_root, leaf_height, leaf_index) reuse "
                "in a single ~67 kvB stock Bitcoin Core 31.1 transaction while protecting honest operators via "
                "SHA-256 preimage soundness. Economic slashing is defense-in-depth: it does not replace durable "
                "Store-then-Sign storage against unbonded forgery before confirmation, and Scenario 4 explicitly "
                "records the BIP-341 secp256k1 key-path residual requiring keypath-less covenants (e.g. BIP-360 P2MR)."
            ),
        }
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


def main() -> int:
    bitcoind = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / ".deps/core31/bitcoin-31.1/bin/bitcoind.exe")
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else (ROOT / "research/shrincvm06/results/native_core31_shrincvm06.json")
    ref_path = Path(sys.argv[3]) if len(sys.argv) > 3 else (ROOT / ".deps/shrincs-bip")
    report = run_native_shrincvm06(bitcoind, out_path, ref_path)
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
