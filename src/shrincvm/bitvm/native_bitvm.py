"""C10: Native Bitcoin Core 31.1 regtest execution of the complete SHRINCVM-BitVM graph.

Executes real upstream SHRINCS signatures (shrincs-bip @ 9a04e765) through a complete
BitVM2-SHRINCS Taproot transaction graph on isolated, unfunded, pinned Bitcoin Core 31.1
regtest (`-networkactive=0`, 0 peers):

  Funding (P2TR) -> Assert (on-chain OP_SHA256 WOTS reveal) -> Take (10-block CSV)
                                                             -> Disprove_SHRINCS_F (64-rd SHA-256)
                                                             -> Disprove_SHRINCS_H (64-rd SHA-256)
                                                             -> Disprove_SHRINCS_GRIND_SUM (64-rd SHA-256 + sum!=240)
                                                             -> Disprove_SHRINCS_ROOT
                                                             -> Disprove_EXEC_STEP (ADD/MUL)
                                                             -> Disprove_EQUIVOCATION

Every scenario checks BOTH default Bitcoin Core 31.1 mempool policy (`testmempoolaccept`)
AND block consensus validation (`generateblock`), plus explicit negative controls including
premature timeout, false disprove against honest Assert, destination substitution, and
the BIP 341 ECC key-path residual boundary.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Sequence

from .bool_verifier import pk_seed_midstate
from .chunked_protocol import AssertBundle, BitVMOperator, BitVMWatcher, WotsPublicKey, WotsSignature
from .taproot import (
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
from .tapscript_compiler import (
    compile_assert_wots_script,
    compile_disprove_equivocation,
    compile_disprove_exec_step,
    compile_disprove_shrincs_f,
    compile_disprove_shrincs_grind_sum,
    compile_disprove_shrincs_h,
    compile_disprove_shrincs_root,
    compile_take_timelock_script,
    wots_witness_items,
)

CORE_31_1_PINS = {
    "version": "31.1",
    "version_int": 310100,
    "linux_x86_64_bitcoind_sha256": "986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08",
    "windows_x86_64_bitcoind_sha256": "f79eeb94e1379986df9f7be4c78c8fc8e18dc9be64a31cbaa8acad249d3db77a",
}

CSV_CHALLENGE_BLOCKS = 10
FUNDING_SAT = 1_000_000   # 0.01000000 synthetic regtest BTC
ASSERT_SAT = 900_000      # 100,000 sat fee on ~20 kvB Assert tx
TAKE_SAT = 895_000        # 5,000 sat fee on ~150 vB Take tx
DISPROVE_SAT = 700_000    # 200,000 sat fee on ~70 kvB SHA-256 Disprove tx (~2.8 sat/vB)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def verify_core_binary_pin(bitcoind_path: Path) -> str:
    if not bitcoind_path.is_file():
        raise FileNotFoundError(f"bitcoind not found: {bitcoind_path}")
    digest = _sha256_file(bitcoind_path)
    allowed = {
        CORE_31_1_PINS["linux_x86_64_bitcoind_sha256"],
        CORE_31_1_PINS["windows_x86_64_bitcoind_sha256"],
    }
    if digest not in allowed:
        raise ValueError(f"bitcoind SHA-256 mismatch: got {digest}, expected one of {sorted(allowed)}")
    return digest


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class CoreRPC:
    def __init__(self, port: int, user: str, password: str) -> None:
        self._url_base = f"http://127.0.0.1:{port}"
        token = base64.b64encode(f"{user}:{password}".encode("ascii")).decode("ascii")
        self._auth = f"Basic {token}"

    def call(self, method: str, params: Sequence[Any] = (), wallet: str | None = None) -> Any:
        url = self._url_base + (f"/wallet/{wallet}" if wallet else "")
        body = json.dumps({"jsonrpc": "1.0", "id": "svm05", "method": method, "params": list(params)}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "Authorization": self._auth},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                raise RuntimeError(f"RPC HTTP {err.code}: {raw}") from err
        if data.get("error"):
            raise RuntimeError(f"RPC {method} error: {data['error']}")
        return data["result"]


def _parse_assert_witness_back_to_wots(
    raw_witness_hex: Sequence[str],
    wots_pks: Sequence[WotsPublicKey],
) -> dict[str, list[bytes]]:
    """Watcher-side parser: extracts raw WOTS witness slices directly from Core's on-chain Assert witness!

    Assert witness stack (bottom -> top) is:
      [operator_sig, wots_witness(pk_{m-1}), ..., wots_witness(pk_0), assert_script, control_block]
    Proves the Watcher derives every Disprove witness strictly from public blockchain data!
    """
    # Strip trailing [assert_script, control_block] and leading [operator_sig]
    body = [bytes.fromhex(x) for x in raw_witness_hex[1:-2]]
    out: dict[str, list[bytes]] = {}
    cursor = len(body)
    # In Assert script, pk_0 is consumed FIRST (from top of stack), pk_{m-1} LAST (deepest).
    for pk in wots_pks:
        span = 2 * len(pk.pub_hashes)
        out[pk.label] = body[cursor - span : cursor]
        cursor -= span
    assert cursor == 0, f"unconsumed witness items: {cursor}"
    return out


def _build_contract_trees(
    pk_shrincs: bytes,
    bundle: AssertBundle,
    operator_xonly: bytes,
    committee_xonly: bytes,
    internal_key_assert: bytes = BIP341_NUMS_X,
) -> tuple[TapTreeOutput, TapTreeOutput, list[WotsPublicKey], dict[str, Any]]:
    """Construct the complete BitVM2-SHRINCS Funding & Assert Taproot trees."""
    pk_seed_mid = pk_seed_midstate(pk_shrincs[:16])
    by_id = {c.chunk_id: c for c in bundle.chunks}
    first_active = next(c for c in bundle.chunks if c.kind == "WOTS_F" and c.inputs["active"])
    f_cid = first_active.chunk_id

    # Ordered WOTS fields published in Assert witness
    ordered_labels = [
        "H_GRIND:msg_digest",
        "H_GRIND:counter",
        "H_GRIND:out16",
        f"{f_cid}:node_in",
        f"{f_cid}:node_out",
        "FXMSS_H_0:left",
        "FXMSS_H_0:right",
        "FXMSS_H_0:parent",
        "ROOT_EQ:computed_root",
        "TRACE:1",
        "TRACE:2",
    ]
    wots_pks = [bundle.wots_pubkeys[lbl] for lbl in ordered_labels]

    # 1. Funding TapTree: spends via ASSERT_WOTS (forces on-chain WOTS reveal!)
    assert_leaf_compiled = compile_assert_wots_script(wots_pks, operator_xonly)
    funding_tree = build_taptree(
        BIP341_NUMS_X,
        [TapLeaf("ASSERT_WOTS", assert_leaf_compiled.script)],
    )

    # 2. Assert TapTree: Take (10-block CSV) + 6 permissionless Disprove leaves!
    take_compiled = compile_take_timelock_script(committee_xonly, CSV_CHALLENGE_BLOCKS)
    f_compiled = compile_disprove_shrincs_f(
        pk_seed_mid,
        first_active.inputs["leaf_index"],
        first_active.inputs["chain"],
        first_active.inputs["step"],
        bundle.wots_pubkeys[f"{f_cid}:node_in"],
        bundle.wots_pubkeys[f"{f_cid}:node_out"],
    )
    h_compiled = compile_disprove_shrincs_h(
        pk_seed_mid,
        0,
        by_id["FXMSS_H_0"].inputs["leaf_index"],
        bundle.wots_pubkeys["FXMSS_H_0:left"],
        bundle.wots_pubkeys["FXMSS_H_0:right"],
        bundle.wots_pubkeys["FXMSS_H_0:parent"],
    )
    grind_compiled = compile_disprove_shrincs_grind_sum(
        pk_seed_mid,
        by_id["H_GRIND_AND_SUM"].inputs["leaf_index"],
        bundle.wots_pubkeys["H_GRIND:msg_digest"],
        bundle.wots_pubkeys["H_GRIND:counter"],
        bundle.wots_pubkeys["H_GRIND:out16"],
    )
    root_compiled = compile_disprove_shrincs_root(
        pk_shrincs[32:48],
        bundle.wots_pubkeys["ROOT_EQ:computed_root"],
    )
    exec_compiled = compile_disprove_exec_step(
        1,
        "MUL",
        2,
        bundle.wots_pubkeys["TRACE:1"],
        bundle.wots_pubkeys["TRACE:2"],
    )
    equiv_compiled = compile_disprove_equivocation(bundle.wots_pubkeys[f"{f_cid}:node_out"])

    compiled_leaves = [
        ("TAKE_TIMELOCK", take_compiled),
        ("DISPROVE_SHRINCS_F", f_compiled),
        ("DISPROVE_SHRINCS_H", h_compiled),
        ("DISPROVE_SHRINCS_GRIND_SUM", grind_compiled),
        ("DISPROVE_SHRINCS_ROOT", root_compiled),
        ("DISPROVE_EXEC_STEP_1", exec_compiled),
        ("DISPROVE_EQUIVOCATION", equiv_compiled),
    ]
    assert_tree = build_taptree(
        internal_key_assert,
        [TapLeaf(name, comp.script) for name, comp in compiled_leaves],
    )
    meta = {
        "f_chunk_id": f_cid,
        "ordered_wots_labels": ordered_labels,
        "funding_assert_script_bytes": assert_leaf_compiled.size_bytes,
        "funding_assert_peak_stack": assert_leaf_compiled.peak_stack,
        "assert_leaves": {
            name: {
                "script_bytes": comp.size_bytes,
                "peak_stack": comp.peak_stack,
                "control_block_bytes": len(assert_tree.control_block(name)),
                "leaf_hash": assert_tree.leaves[name].leaf_hash.hex(),
            }
            for name, comp in compiled_leaves
        },
        "funding_spk_hex": funding_tree.script_pubkey.hex(),
        "assert_spk_hex": assert_tree.script_pubkey.hex(),
    }
    return funding_tree, assert_tree, wots_pks, meta


def run_native_bitvm_suite(
    bitcoind_path: Path,
    reference_module: Any,
    output_json: Path | None = None,
) -> dict[str, Any]:
    """Run the full 7-scenario SHRINCVM-BitVM native suite on pinned Bitcoin Core 31.1."""
    bin_sha = verify_core_binary_pin(bitcoind_path)
    datadir = Path(tempfile.mkdtemp(prefix="svm05-core31-"))
    port = _free_port()
    rpc_user = "svm05"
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
    proc = subprocess.Popen(
        [str(bitcoind_path), *flags],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    rpc = CoreRPC(port, rpc_user, rpc_pass)

    try:
        # Wait for Core RPC startup
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited early with code {proc.returncode}")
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

        rpc.call("createwallet", ["svm05"])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm05")
        claimant_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm05")
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm05")
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm05")
        claimant_spk = bytes.fromhex(rpc.call("getaddressinfo", [claimant_addr], wallet="svm05")["scriptPubKey"])
        watcher_spk = bytes.fromhex(rpc.call("getaddressinfo", [watcher_addr], wallet="svm05")["scriptPubKey"])
        attacker_spk = bytes.fromhex(rpc.call("getaddressinfo", [attacker_addr], wallet="svm05")["scriptPubKey"])

        # Mine 105 blocks so coinbase matures
        rpc.call("generatetoaddress", [105, miner_addr])

        # Deterministic synthetic public keys (zero custody value!)
        sk_shrincs, pk_shrincs = reference_module.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
        ctx = b"SHRINCVM:claim:v2"
        program = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))
        honest_msg = (b"SHRINCVM-BITVM-HONEST-CLAIM-01" * 10)[:264]
        false_exec_msg = (b"SHRINCVM-BITVM-FALSE-EXEC-02__" * 10)[:264]
        sig_honest = reference_module.shrincs_sign(honest_msg, ctx, sk_shrincs, 0, None)
        sig_false_exec = reference_module.shrincs_sign(false_exec_msg, ctx, sk_shrincs, 1, None)
        assert reference_module.shrincs_verify(honest_msg, sig_honest, ctx, pk_shrincs)
        assert reference_module.shrincs_verify(false_exec_msg, sig_false_exec, ctx, pk_shrincs)

        op_sec = hashlib.sha256(b"SHRINCVM-05-SYNTH-OPERATOR-ECC").digest()
        op_xonly = xonly_pubkey(op_sec)
        comm_sec = hashlib.sha256(b"SHRINCVM-05-SYNTH-COMMITTEE-ECC").digest()
        comm_xonly = xonly_pubkey(comm_sec)
        crqc_sec = hashlib.sha256(b"SHRINCVM-05-SYNTH-CRQC-KEYPATH-DEMO").digest()
        crqc_xonly = xonly_pubkey(crqc_sec)

        def fund_taptree(tree: TapTreeOutput, value_sat: int = FUNDING_SAT) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            check = rpc.call("validateaddress", [addr])
            assert check["isvalid"] and check["scriptPubKey"] == tree.script_pubkey.hex()
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet="svm05")
            rpc.call("generatetoaddress", [1, miner_addr])
            raw_tx = rpc.call("getrawtransaction", [txid, True])
            for o in raw_tx["vout"]:
                if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                    return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey)
            raise RuntimeError("funded output not found")

        def submit_tx(
            label: str,
            raw_hex: str,
            metrics: dict[str, Any],
            *,
            mine: bool = True,
        ) -> dict[str, Any]:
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
                try:
                    blk = rpc.call("generateblock", [miner_addr, [raw_hex]])
                    binfo = rpc.call("getblock", [blk["hash"]])
                    row["block_accepted"] = metrics["txid"] in binfo["tx"]
                    row["block_height"] = binfo["height"]
                except Exception as exc:
                    row["block_accepted"] = False
                    row["block_error"] = str(exc)
            return row

        def build_and_mine_assert(
            scenario_tag: str,
            bundle: AssertBundle,
            funding_tree: TapTreeOutput,
            assert_tree: TapTreeOutput,
            wots_pks: Sequence[WotsPublicKey],
        ) -> tuple[dict[str, Any], dict[str, list[bytes]], PrevOut]:
            f_txid, f_vout, f_prev = fund_taptree(funding_tree, FUNDING_SAT)
            vin = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
            vout = [TxOut(ASSERT_SAT, assert_tree.script_pubkey)]
            lf = funding_tree.leaves["ASSERT_WOTS"]
            sighash = taproot_sighash(2, vin, vout, [f_prev], 0, leaf_hash=lf.leaf_hash)
            op_sig = schnorr_sign(sighash, op_sec)
            # Witness (bottom -> top): [op_sig, wots(pk_{m-1}), ..., wots(pk_0), script, control_block]
            wit_stack: list[bytes] = [op_sig]
            for pk in reversed(wots_pks):
                wit_stack.extend(wots_witness_items(bundle.wots_openings[pk.label]))
            wit_stack.append(lf.script)
            wit_stack.append(funding_tree.control_block("ASSERT_WOTS"))
            m = tx_metrics(2, vin, vout, [wit_stack])
            res = submit_tx(f"{scenario_tag}:ASSERT", str(m["raw_hex"]), m, mine=True)
            assert res["mempool_allowed"] and res["block_accepted"], f"Assert failed: {res}"

            # Watcher reads confirmed Assert transaction directly from Bitcoin Core RPC!
            onchain_tx = rpc.call("getrawtransaction", [m["txid"], True])
            onchain_wit = onchain_tx["vin"][0]["txinwitness"]
            watcher_extracted_wots = _parse_assert_witness_back_to_wots(onchain_wit, wots_pks)
            return res, watcher_extracted_wots, PrevOut(ASSERT_SAT, assert_tree.script_pubkey)

        def build_disprove_tx(
            assert_txid: str,
            assert_prev: PrevOut,
            assert_tree: TapTreeOutput,
            leaf_name: str,
            wots_witness_body: list[bytes],
            dest_spk: bytes = watcher_spk,
            payout_sat: int = DISPROVE_SAT,
        ) -> dict[str, Any]:
            vin = [TxIn(assert_txid, 0, sequence=0xFFFFFFFD)]
            vout = [TxOut(payout_sat, dest_spk)]
            lf = assert_tree.leaves[leaf_name]
            wit_stack = list(wots_witness_body) + [lf.script, assert_tree.control_block(leaf_name)]
            return tx_metrics(2, vin, vout, [wit_stack])

        def build_take_tx(
            assert_txid: str,
            assert_prev: PrevOut,
            assert_tree: TapTreeOutput,
            dest_spk: bytes,
            *,
            override_dest_after_sign: bytes | None = None,
            sequence: int = CSV_CHALLENGE_BLOCKS,
        ) -> dict[str, Any]:
            vin = [TxIn(assert_txid, 0, sequence=sequence)]
            vout_signed = [TxOut(TAKE_SAT, dest_spk)]
            lf = assert_tree.leaves["TAKE_TIMELOCK"]
            sighash = taproot_sighash(2, vin, vout_signed, [assert_prev], 0, leaf_hash=lf.leaf_hash)
            sig = schnorr_sign(sighash, comm_sec)
            vout_final = [TxOut(TAKE_SAT, override_dest_after_sign or dest_spk)]
            wit_stack = [sig, lf.script, assert_tree.control_block("TAKE_TIMELOCK")]
            return tx_metrics(2, vin, vout_final, [wit_stack])

        watcher = BitVMWatcher()
        records: list[dict[str, Any]] = []
        tree_metadata: dict[str, Any] = {}

        # =====================================================================
        # SCENARIO 1: HONEST SETTLEMENT + 5 NEGATIVE CONTROLS
        # =====================================================================
        op1 = BitVMOperator(b"svm05-scenario1-honest-wots")
        b1 = op1.build_assert(pk_shrincs, honest_msg, ctx, sig_honest, program, 2, (2, 5, 10, 9, 45), 45)
        assert watcher.audit(b1) is None
        f_tree1, a_tree1, pks1, meta1 = _build_contract_trees(pk_shrincs, b1, op_xonly, comm_xonly)
        tree_metadata = meta1
        f_cid = meta1["f_chunk_id"]
        r_assert1, w1, prev1 = build_and_mine_assert("S1_HONEST", b1, f_tree1, a_tree1, pks1)
        records.append(r_assert1)

        # Control 1a: Premature Take (mine only 5 blocks < 10 CSV) -> REJECTED!
        rpc.call("generatetoaddress", [5, miner_addr])
        take1 = build_take_tx(r_assert1["txid"], prev1, a_tree1, claimant_spk)
        r_premature = submit_tx("S1_CTRL_PREMATURE_TAKE", str(take1["raw_hex"]), take1, mine=False)
        assert not r_premature["mempool_allowed"], r_premature
        records.append(r_premature)

        # Control 1b: False Disprove_SHRINCS_F on Honest Assert -> REJECTED by Core 31.1 Tapscript SHA-256!
        disp_f_honest = build_disprove_tx(
            r_assert1["txid"], prev1, a_tree1, "DISPROVE_SHRINCS_F",
            w1[f"{f_cid}:node_in"] + w1[f"{f_cid}:node_out"],
        )
        r_false_f = submit_tx("S1_CTRL_FALSE_DISPROVE_SHRINCS_F", str(disp_f_honest["raw_hex"]), disp_f_honest, mine=False)
        assert not r_false_f["mempool_allowed"], r_false_f
        records.append(r_false_f)

        # Control 1c: False Disprove_SHRINCS_GRIND_SUM on Honest Assert -> REJECTED!
        disp_g_honest = build_disprove_tx(
            r_assert1["txid"], prev1, a_tree1, "DISPROVE_SHRINCS_GRIND_SUM",
            w1["H_GRIND:msg_digest"] + w1["H_GRIND:counter"] + w1["H_GRIND:out16"],
        )
        r_false_g = submit_tx("S1_CTRL_FALSE_DISPROVE_GRIND_SUM", str(disp_g_honest["raw_hex"]), disp_g_honest, mine=False)
        assert not r_false_g["mempool_allowed"], r_false_g
        records.append(r_false_g)

        # Control 1d: False Disprove_EXEC_STEP_1 on Honest Assert -> REJECTED!
        disp_e_honest = build_disprove_tx(
            r_assert1["txid"], prev1, a_tree1, "DISPROVE_EXEC_STEP_1",
            w1["TRACE:2"] + w1["TRACE:1"],
        )
        r_false_e = submit_tx("S1_CTRL_FALSE_DISPROVE_EXEC_STEP", str(disp_e_honest["raw_hex"]), disp_e_honest, mine=False)
        assert not r_false_e["mempool_allowed"], r_false_e
        records.append(r_false_e)

        # Control 1d2: False Disprove_SHRINCS_ROOT on Honest Assert -> REJECTED!
        disp_r_honest = build_disprove_tx(
            r_assert1["txid"], prev1, a_tree1, "DISPROVE_SHRINCS_ROOT",
            w1["ROOT_EQ:computed_root"],
            payout_sat=890_000,
        )
        r_false_r = submit_tx("S1_CTRL_FALSE_DISPROVE_SHRINCS_ROOT", str(disp_r_honest["raw_hex"]), disp_r_honest, mine=False)
        assert not r_false_r["mempool_allowed"], r_false_r
        records.append(r_false_r)

        # Mine 5 more blocks (total 10 blocks since Assert -> CSV satisfied!)
        rpc.call("generatetoaddress", [5, miner_addr])

        # Control 1e: Destination Substitution on Take (attacker swaps output scriptPubKey) -> REJECTED!
        take1_sub = build_take_tx(
            r_assert1["txid"], prev1, a_tree1, claimant_spk, override_dest_after_sign=attacker_spk
        )
        r_dest_sub = submit_tx("S1_CTRL_TAKE_DEST_SUBSTITUTION", str(take1_sub["raw_hex"]), take1_sub, mine=False)
        assert not r_dest_sub["mempool_allowed"], r_dest_sub
        records.append(r_dest_sub)

        # Honest Take settles to Claimant destination -> ACCEPTED & MINED!
        r_take1 = submit_tx("S1_HONEST_TAKE_SETTLED", str(take1["raw_hex"]), take1, mine=True)
        assert r_take1["mempool_allowed"] and r_take1["block_accepted"], r_take1
        records.append(r_take1)

        # =====================================================================
        # SCENARIO 2: FORGED SHRINCS WOTS+C F LINK -> NATIVE TAPSCRIPT SHA-256 SLASH!
        # =====================================================================
        op2 = BitVMOperator(b"svm05-scenario2-forged-f")
        honest_f_out = next(c for c in b1.chunks if c.chunk_id == f_cid).claimed_output["node_out_hex"]
        bad_f_bytes = bytes([int(honest_f_out[:2], 16) ^ 0x01]) + bytes.fromhex(honest_f_out[2:])
        b2 = op2.build_assert(
            pk_shrincs, honest_msg, ctx, sig_honest, program, 2, (2, 5, 10, 9, 45), 45,
            corrupt_chunk_id=f_cid, corrupt_output_override={"node_out_hex": bad_f_bytes.hex()},
        )
        w_audit2 = watcher.audit(b2)
        assert w_audit2 is not None and w_audit2.chunk_id == f_cid
        f_tree2, a_tree2, pks2, _ = _build_contract_trees(pk_shrincs, b2, op_xonly, comm_xonly)
        r_assert2, w2, prev2 = build_and_mine_assert("S2_FORGED_SHRINCS_F", b2, f_tree2, a_tree2, pks2)
        records.append(r_assert2)
        disp2 = build_disprove_tx(
            r_assert2["txid"], prev2, a_tree2, "DISPROVE_SHRINCS_F",
            w2[f"{f_cid}:node_in"] + w2[f"{f_cid}:node_out"],
        )
        r_slash2 = submit_tx("S2_DISPROVE_SHRINCS_F_SLASH", str(disp2["raw_hex"]), disp2, mine=True)
        assert r_slash2["mempool_allowed"] and r_slash2["block_accepted"], r_slash2
        records.append(r_slash2)

        # =====================================================================
        # SCENARIO 3: FORGED SHRINCS FXMSS MERKLE H NODE -> NATIVE TAPSCRIPT SHA-256 SLASH!
        # =====================================================================
        op3 = BitVMOperator(b"svm05-scenario3-forged-h")
        honest_h0_parent = next(c for c in b1.chunks if c.chunk_id == "FXMSS_H_0").claimed_output["parent_hex"]
        bad_h0_bytes = bytes([int(honest_h0_parent[:2], 16) ^ 0x80]) + bytes.fromhex(honest_h0_parent[2:])
        b3 = op3.build_assert(
            pk_shrincs, honest_msg, ctx, sig_honest, program, 2, (2, 5, 10, 9, 45), 45,
            corrupt_chunk_id="FXMSS_H_0", corrupt_output_override={"parent_hex": bad_h0_bytes.hex()},
        )
        w_audit3 = watcher.audit(b3)
        assert w_audit3 is not None and w_audit3.chunk_id == "FXMSS_H_0"
        f_tree3, a_tree3, pks3, _ = _build_contract_trees(pk_shrincs, b3, op_xonly, comm_xonly)
        r_assert3, w3, prev3 = build_and_mine_assert("S3_FORGED_SHRINCS_H", b3, f_tree3, a_tree3, pks3)
        records.append(r_assert3)
        disp3 = build_disprove_tx(
            r_assert3["txid"], prev3, a_tree3, "DISPROVE_SHRINCS_H",
            w3["FXMSS_H_0:left"] + w3["FXMSS_H_0:right"] + w3["FXMSS_H_0:parent"],
        )
        r_slash3 = submit_tx("S3_DISPROVE_SHRINCS_H_SLASH", str(disp3["raw_hex"]), disp3, mine=True)
        assert r_slash3["mempool_allowed"] and r_slash3["block_accepted"], r_slash3
        records.append(r_slash3)

        # =====================================================================
        # SCENARIO 4: BAD H_GRIND COUNTER (REAL SHA-256, SUM != 240) -> NATIVE TAPSCRIPT SLASH!
        # =====================================================================
        op4 = BitVMOperator(b"svm05-scenario4-bad-grind-sum")
        hg1 = next(c for c in b1.chunks if c.chunk_id == "H_GRIND_AND_SUM")
        msg_dig_bytes = bytes.fromhex(hg1.inputs["msg_digest_hex"])
        bad_ctr_int = (int.from_bytes(bytes.fromhex(hg1.inputs["counter_hex"]), "big") + 1) & 0xFFFF
        real_bad_grind = reference_module.H_grind(pk_shrincs[:16], reference_module.WotsCGrind(253, hg1.inputs["leaf_index"]), msg_dig_bytes, bad_ctr_int)
        while sum(((byte >> s) & 0xF) for byte in real_bad_grind for s in (4, 0)) == 240:
            bad_ctr_int = (bad_ctr_int + 1) & 0xFFFF
            real_bad_grind = reference_module.H_grind(pk_shrincs[:16], reference_module.WotsCGrind(253, hg1.inputs["leaf_index"]), msg_dig_bytes, bad_ctr_int)
        # Mutate the signature's 2-byte grinding counter to the bad counter so H_grind hash is REAL but sum != 240!
        sig_bad_grind = sig_honest[:18] + bad_ctr_int.to_bytes(2, "big") + sig_honest[20:]
        b4 = op4.build_assert(pk_shrincs, honest_msg, ctx, sig_bad_grind, program, 2, (2, 5, 10, 9, 45), 45)
        w_audit4 = watcher.audit(b4)
        assert w_audit4 is not None and w_audit4.chunk_id == "H_GRIND_AND_SUM"
        f_tree4, a_tree4, pks4, _ = _build_contract_trees(pk_shrincs, b4, op_xonly, comm_xonly)
        r_assert4, w4, prev4 = build_and_mine_assert("S4_BAD_GRIND_SUM", b4, f_tree4, a_tree4, pks4)
        records.append(r_assert4)
        disp4 = build_disprove_tx(
            r_assert4["txid"], prev4, a_tree4, "DISPROVE_SHRINCS_GRIND_SUM",
            w4["H_GRIND:msg_digest"] + w4["H_GRIND:counter"] + w4["H_GRIND:out16"],
        )
        r_slash4 = submit_tx("S4_DISPROVE_GRIND_SUM_SLASH", str(disp4["raw_hex"]), disp4, mine=True)
        assert r_slash4["mempool_allowed"] and r_slash4["block_accepted"], r_slash4
        records.append(r_slash4)

        # =====================================================================
        # SCENARIO 5: VALID REAL SHRINCS SIG (counter=1) ON FALSE EXECUTION (5*2=11) -> SLASH!
        # =====================================================================
        op5 = BitVMOperator(b"svm05-scenario5-valid-sig-false-exec")
        b5 = op5.build_assert(pk_shrincs, false_exec_msg, ctx, sig_false_exec, program, 2, (2, 5, 11, 10, 50), 50)
        w_audit5 = watcher.audit(b5)
        assert w_audit5 is not None and w_audit5.chunk_id == "EXEC_STEP_1"
        f_tree5, a_tree5, pks5, meta5 = _build_contract_trees(pk_shrincs, b5, op_xonly, comm_xonly)
        f_cid5 = meta5["f_chunk_id"]
        r_assert5, w5, prev5 = build_and_mine_assert("S5_VALID_SIG_FALSE_EXEC", b5, f_tree5, a_tree5, pks5)
        records.append(r_assert5)

        # Control 5a: Because the SHRINCS sig IS genuinely valid, DISPROVE_SHRINCS_F MUST REJECT!
        disp5_f_try = build_disprove_tx(
            r_assert5["txid"], prev5, a_tree5, "DISPROVE_SHRINCS_F",
            w5[f"{f_cid5}:node_in"] + w5[f"{f_cid5}:node_out"],
        )
        r_ctrl5_f = submit_tx("S5_CTRL_VALID_SHRINCS_F_REJECTS", str(disp5_f_try["raw_hex"]), disp5_f_try, mine=False)
        assert not r_ctrl5_f["mempool_allowed"], r_ctrl5_f
        records.append(r_ctrl5_f)

        # Disprove_EXEC_STEP_1 proves 5 * 2 != 11 -> ACCEPTED & MINED!
        disp5_exec = build_disprove_tx(
            r_assert5["txid"], prev5, a_tree5, "DISPROVE_EXEC_STEP_1",
            w5["TRACE:2"] + w5["TRACE:1"],
            payout_sat=890_000,
        )
        r_slash5 = submit_tx("S5_DISPROVE_EXEC_STEP_SLASH", str(disp5_exec["raw_hex"]), disp5_exec, mine=True)
        assert r_slash5["mempool_allowed"] and r_slash5["block_accepted"], r_slash5
        records.append(r_slash5)

        # =====================================================================
        # SCENARIO 6: WOTS EQUIVOCATION SLASHING
        # =====================================================================
        op6 = BitVMOperator(b"svm05-scenario6-equivocation")
        b6 = op6.build_assert(pk_shrincs, honest_msg, ctx, sig_honest, program, 2, (2, 5, 10, 9, 45), 45)
        f_tree6, a_tree6, pks6, meta6 = _build_contract_trees(pk_shrincs, b6, op_xonly, comm_xonly)
        f_cid6 = meta6["f_chunk_id"]
        r_assert6, w6, prev6 = build_and_mine_assert("S6_EQUIVOCATION", b6, f_tree6, a_tree6, pks6)
        records.append(r_assert6)
        # Operator leaks a second conflicting WOTS signature for the same key!
        orig_out6 = b6.wots_openings[f"{f_cid6}:node_out"].value
        conflicting_sig6 = op6.commit_value(f"{f_cid6}:node_out", bytes([orig_out6[0] ^ 0xFF]) + orig_out6[1:])
        disp6_eq = build_disprove_tx(
            r_assert6["txid"], prev6, a_tree6, "DISPROVE_EQUIVOCATION",
            wots_witness_items(conflicting_sig6) + w6[f"{f_cid6}:node_out"],
            payout_sat=885_000,
        )
        r_slash6 = submit_tx("S6_DISPROVE_EQUIVOCATION_SLASH", str(disp6_eq["raw_hex"]), disp6_eq, mine=True)
        assert r_slash6["mempool_allowed"] and r_slash6["block_accepted"], r_slash6
        records.append(r_slash6)

        # =====================================================================
        # SCENARIO 6b: FORGED SHRINCS ROOT MISMATCH -> DISPROVE_SHRINCS_ROOT SLASH!
        # =====================================================================
        op6b = BitVMOperator(b"svm05-scenario6b-forged-root")
        sig_bad_auth = sig_honest[:-1] + bytes([sig_honest[-1] ^ 0x01])
        b6b = op6b.build_assert(pk_shrincs, honest_msg, ctx, sig_bad_auth, program, 2, (2, 5, 10, 9, 45), 45)
        w_audit6b = watcher.audit(b6b)
        assert w_audit6b is not None and w_audit6b.chunk_id == "ROOT_EQ"
        f_tree6b, a_tree6b, pks6b, _ = _build_contract_trees(pk_shrincs, b6b, op_xonly, comm_xonly)
        r_assert6b, w6b, prev6b = build_and_mine_assert("S6B_FORGED_SHRINCS_ROOT", b6b, f_tree6b, a_tree6b, pks6b)
        records.append(r_assert6b)
        disp6b = build_disprove_tx(
            r_assert6b["txid"], prev6b, a_tree6b, "DISPROVE_SHRINCS_ROOT",
            w6b["ROOT_EQ:computed_root"],
            payout_sat=890_000,
        )
        r_slash6b = submit_tx("S6B_DISPROVE_SHRINCS_ROOT_SLASH", str(disp6b["raw_hex"]), disp6b, mine=True)
        assert r_slash6b["mempool_allowed"] and r_slash6b["block_accepted"], r_slash6b
        records.append(r_slash6b)

        # =====================================================================
        # SCENARIO 7: HONEST BIP 341 RESIDUAL BOUNDARY CONTROL (CRQC KEY-PATH BYPASS)
        # =====================================================================
        # Demonstrates explicitly per AGENTS.md / docs/SECURITY_ASSUMPTIONS.md that ANY
        # BIP 341 P2TR output retains a secp256k1 key-path predicate solvable by a CRQC
        # even when Tapscript leaves enforce full SHRINCS SHA-256 verification.
        op7 = BitVMOperator(b"svm05-scenario7-ecc-residual")
        b7 = op7.build_assert(pk_shrincs, honest_msg, ctx, sig_honest, program, 2, (2, 5, 10, 9, 45), 45)
        f_tree7, a_tree7, pks7, _ = _build_contract_trees(
            pk_shrincs, b7, op_xonly, comm_xonly, internal_key_assert=crqc_xonly
        )
        r_assert7, _, prev7 = build_and_mine_assert("S7_BIP341_RESIDUAL", b7, f_tree7, a_tree7, pks7)
        records.append(r_assert7)
        tweaked_crqc_sk = tweak_seckey(crqc_sec, a_tree7.merkle_root)
        vin7 = [TxIn(r_assert7["txid"], 0, sequence=0xFFFFFFFD)]
        vout7 = [TxOut(895_000, attacker_spk)]
        kp_sighash = taproot_sighash(2, vin7, vout7, [prev7], 0, leaf_hash=None)
        kp_sig = schnorr_sign(kp_sighash, tweaked_crqc_sk)
        kp_tx = tx_metrics(2, vin7, vout7, [[kp_sig]])
        r_crqc = submit_tx("S7_CTRL_BIP341_KEYPATH_BYPASS", str(kp_tx["raw_hex"]), kp_tx, mine=True)
        assert r_crqc["mempool_allowed"] and r_crqc["block_accepted"], r_crqc
        records.append(r_crqc)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        report = {
            "campaign": "SHRINCVM-05",
            "module": "C10_NATIVE_BITVM2_SHRINCS",
            "status": "PASS_NATIVE_BITVM2_SHRINCS_WITH_EXPLICIT_BIP341_BOUNDARY",
            "core_pin": {
                "version": CORE_31_1_PINS["version"],
                "version_int": net_before["version"],
                "bitcoind_sha256": bin_sha,
                "platform": sys.platform,
                "networkactive_before": net_before["networkactive"],
                "connections_before": net_before["connections"],
                "networkactive_after": net_after["networkactive"],
                "connections_after": net_after["connections"],
            },
            "shrincs_pubkey_hex": pk_shrincs.hex(),
            "csv_challenge_blocks": CSV_CHALLENGE_BLOCKS,
            "tree_metadata": tree_metadata,
            "transactions": records,
            "summary": {
                "total_tx_checks": len(records),
                "asserts_mined": sum(1 for r in records if r["id"].endswith(":ASSERT") and r.get("block_accepted")),
                "honest_take_mined": bool(r_take1.get("block_accepted")),
                "disproves_mined": sum(1 for r in records if "DISPROVE_" in r["id"] and r["id"].endswith("_SLASH") and r.get("block_accepted")),
                "negative_controls_rejected": sum(1 for r in records if "_CTRL_" in r["id"] and "BYPASS" not in r["id"] and not r["mempool_allowed"]),
                "bip341_ecc_keypath_residual_demonstrated": bool(r_crqc.get("block_accepted")),
                "all_disproves_standard_mempool_accepted": all(
                    r["mempool_allowed"] for r in records if "DISPROVE_" in r["id"] and r["id"].endswith("_SLASH")
                ),
            },
            "boundary_note": (
                "Unmodified Bitcoin Core 31.1 natively enforces every SHRINCS SHA-256 verification chunk "
                "(F, H, H_grind+sum240), OP_SHA256 WOTS commitments, computation transitions, equivocation "
                "slashing, CSV challenge windows, and presigned destination binding within default mempool "
                "standardness (< 100 kvB). Scenario 7 explicitly demonstrates the residual BIP 341 Taproot "
                "key-path / ECC presigning boundary: eliminating the last ECC dependency requires a "
                "keypath-less covenant output class (e.g. OP_CTV / OP_TEMPLATEHASH without ECC keypath)."
            ),
        }
        if output_json is not None:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            output_json.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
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
