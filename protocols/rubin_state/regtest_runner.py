"""Isolated Bitcoin Core 31.1.0 regtest runner for Rubin Taproot State Scripts on SHRINCVM.

Runs completely offline (`-listen=0 -networkactive=0 -maxconnections=0`) on dedicated RPC port
`19112` with a temporary datadir cleaned up in `finally:`. Verifies BOTH `testmempoolaccept`
and `generateblock` on pinned Bitcoin Core 31.1.0 across 7 scenarios (positive transitions,
slashing bonds, adversarial negative controls, and explicit BIP-341 ECC key-path residual).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "src"))

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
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
    encode_script_num,
    wots_witness_items,
)
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import extract_equivocation_preimage_from_sigs  # noqa: E402
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
)
from state.storage import ContractScope  # noqa: E402

from .lamport_state import (  # noqa: E402
    LamportStateKeypair,
    extract_lamport_equivocation,
    forge_reused_lamport_combination,
    lamport_script_metrics,
)
from .taproot_state_machine import (  # noqa: E402
    RubinShrincsStateController,
    WotsStateTransitionSigner,
    build_rubin_shrincs_state_taptree,
    make_genesis_state,
)

DEFAULT_RPC_PORT = 19112

RUBIN_PRIMARY_SOURCES: tuple[dict[str, str], ...] = (
    {
        "title": "CheckSigFromStack for 5 Byte Values",
        "date": "2021-07-02",
        "url": "https://rubin.io/blog/2021/07/02/signing-5-bytes/",
        "role": "Bitwise OP_SHA256 Lamport state script, OP_WITHIN bounds, CSV binding, and dual-preimage equivocation burn",
    },
    {
        "title": "Quantum Proofing Bitcoin with a CAT",
        "date": "2021-07-06",
        "url": "https://rubin.io/blog/2021/07/06/quantum-bitcoin/",
        "role": "Taproot script-tree nesting of 32-byte hash-based one-time state keys and explicit BIP-341 key-path quantum residual",
    },
    {
        "title": "CSFS Re-Keying and Laddering, Deterministic Update Rekeying, & Applications to LN-Symmetry",
        "date": "2024-12-02",
        "url": "https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/",
        "role": "Taproot monotonic state machine (update(n) -> update(m>n) vs settlement(n)), dual-commitment inequality (2DUP EQUAL NOT VERIFY), and key/signature laddering",
    },
    {
        "title": "Fun with CSFS I",
        "date": "2025-03-05",
        "url": "https://rubin.io/bitcoin/2025/03/05/csfs-fun/",
        "role": "NUMS-keypath Irreplaceable Irreusable Taproot Addresses and permissionless equivocation bonds",
    },
    {
        "title": "Templates, Eltoo, and Covenants, Oh My!",
        "date": "2021-07-02",
        "url": "https://rubin.io/blog/2021/07/02/covenants/",
        "role": "Comparative design of CTV, CSFS, CAT, and APO for stateful Bitcoin contracts in Taproot",
    },
    {
        "title": "SHRINCS, wallet behavior and block capacity",
        "date": "2026-12-18",
        "url": "https://rubin.io/bitcoin/2026/12/18/shrincs-wallet-behavior/",
        "role": "Stateful (SF) vs stateless (SL) SHRINCS channel/commitment behavior in Taproot",
    },
)


def run_rubin_state_regtest(
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    output_json: Path | None = None,
    *,
    rpc_port: int = DEFAULT_RPC_PORT,
) -> dict[str, Any]:
    """Execute the complete Rubin-SHRINCS Taproot State-Script suite on isolated Core 31.1.0 regtest."""
    bd_path = bitcoind_path or (_REPO_ROOT / ".deps/core31/bitcoin-31.1/bin/bitcoind.exe")
    ref_path = reference_path or (_REPO_ROOT / ".deps/shrincs-bip")
    ref, ref_meta = load_reference(ref_path)
    bin_sha = verify_core_binary_pin(bd_path)

    datadir = Path(tempfile.mkdtemp(prefix="svm07-rubin-core31-"))
    rpc_user = "svm07rubin"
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
            raise RuntimeError("bitcoind RPC startup timeout")

        net_before = rpc.call("getnetworkinfo")
        assert net_before["version"] == CORE_31_1_PINS["version_int"]
        assert net_before["networkactive"] is False and net_before["connections"] == 0

        rpc.call("createwallet", ["rubin_state"])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="rubin_state")
        next_state_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="rubin_state")
        settle_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="rubin_state")
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="rubin_state")
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="rubin_state")
        next_state_spk = bytes.fromhex(rpc.call("getaddressinfo", [next_state_addr], wallet="rubin_state")["scriptPubKey"])
        settle_spk = bytes.fromhex(rpc.call("getaddressinfo", [settle_addr], wallet="rubin_state")["scriptPubKey"])
        watcher_spk = bytes.fromhex(rpc.call("getaddressinfo", [watcher_addr], wallet="rubin_state")["scriptPubKey"])
        attacker_spk = bytes.fromhex(rpc.call("getaddressinfo", [attacker_addr], wallet="rubin_state")["scriptPubKey"])

        rpc.call("generatetoaddress", [105, miner_addr])

        # Public synthetic keys (zero real custody value)
        op_sec = hashlib.sha256(b"SHRINCVM07-RUBIN-SYNTH-OPERATOR-ECC").digest()
        op_xonly = xonly_pubkey(op_sec)
        settle_sec = hashlib.sha256(b"SHRINCVM07-RUBIN-SYNTH-SETTLE-ECC").digest()
        settle_xonly = xonly_pubkey(settle_sec)
        rogue_sec = hashlib.sha256(b"SHRINCVM07-RUBIN-SYNTH-ROGUE-ECC").digest()
        crqc_sec = hashlib.sha256(b"SHRINCVM07-RUBIN-SYNTH-CRQC-KEYPATH").digest()
        crqc_xonly = xonly_pubkey(crqc_sec)

        def fund_tree(tree: TapTreeOutput, value_sat: int = FUNDING_SAT) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet="rubin_state")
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
        ctx = b"SHRINCVM07:rubin-state:v1"
        capacity_sat = 1_000_000
        max_state = 1024

        # =====================================================================
        # SHRINCS Durable State Controller (CONTRACT_BITVM_600 + WALLET_SINGLE_UTXO_600)
        # =====================================================================
        genesis = make_genesis_state("rubin-channel-01", capacity_sat, 700_000, 300_000, state_num=1)
        with tempfile.TemporaryDirectory(prefix="svm07-rubin-wal-") as wal_tmp:
            scope_contract = ContractScope("regtest", "22" * 32, 0, "rubin-channel-01", component_policy="stateful_only")
            ctrl_contract = RubinShrincsStateController(
                bytes(range(48)),
                Path(wal_tmp) / "contract",
                scope_contract,
                genesis,
                profile=CONTRACT_BITVM_600,
                ctx=ctx,
                reference_module=ref,
            )
            # Simulate crashes stranding BOTH primary slots (0, 1) -> escalates cleanly to reserve slot 2 (596 B < 600 B)!
            crashed_slots = [
                ctrl_contract.simulate_crash_before_release(genesis.derive_next_state(2, 650_000, 350_000)),
                ctrl_contract.simulate_crash_before_release(genesis.derive_next_state(2, 650_000, 350_000)),
            ]
            auth_tr = ctrl_contract.advance_state(2, 600_000, 400_000)
            assert auth_tr.shrincs_slot == 2 and auth_tr.shrincs_tier == "reserve" and auth_tr.shrincs_signature_bytes == 596
            assert ref.shrincs_verify(auth_tr.transcript_bytes, auth_tr.shrincs_signature, ctx, ctrl_contract.keypair.public_key)

            # Also verify WALLET_SINGLE_UTXO_600 hot leaf (548 B!) authorizing Rubin Lamport transition
            scope_wallet = ContractScope("regtest", "33" * 32, 0, "rubin-lamport-01", component_policy="stateful_only")
            ctrl_wallet = RubinShrincsStateController(
                bytes((i + 17) & 0xFF for i in range(48)),
                Path(wal_tmp) / "wallet",
                scope_wallet,
                genesis,
                profile=WALLET_SINGLE_UTXO_600,
                ctx=ctx,
                reference_module=ref,
            )
            auth_lamport_tr = ctrl_wallet.advance_state(5, 550_000, 450_000)
            assert auth_lamport_tr.shrincs_slot == 0 and auth_lamport_tr.shrincs_signature_bytes == 548
            assert ref.shrincs_verify(
                auth_lamport_tr.transcript_bytes,
                auth_lamport_tr.shrincs_signature,
                ctx,
                ctrl_wallet.keypair.public_key,
            )

        # =====================================================================
        # SCENARIO 1: RUBIN 2021-07-02 BITWISE LAMPORT STATE TRANSITION + 3 CONTROLS
        # =====================================================================
        lam_kp1 = LamportStateKeypair(b"svm07-rubin-lamport-s1", "state_s1", n_bits=16)
        wots_s1 = WotsStateTransitionSigner(b"svm07-rubin-wots-s1", "wots_s1")
        bundle1 = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=max_state,
            lamport_pk=lam_kp1.public_key,
            wots_keys=wots_s1.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
            internal_key32=BIP341_NUMS_X,
        )
        assert bundle1.resource_certificate["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
        assert bundle1.depth_comparison["skewed_settle_depth"] == 1
        assert bundle1.depth_comparison["skewed_settle_cb_bytes"] == 65
        lam_metrics = lamport_script_metrics(lam_kp1.public_key, bundle1.compiled_leaves["UPDATE_RUBIN_LAMPORT_STATE"])

        f1_txid, f1_vout, f1_prev = fund_tree(bundle1.skewed_tree, FUNDING_SAT)
        lf_lam1 = bundle1.skewed_tree.leaves["UPDATE_RUBIN_LAMPORT_STATE"]
        cb_lam1 = bundle1.skewed_tree.control_block("UPDATE_RUBIN_LAMPORT_STATE")
        vin_s1 = [TxIn(f1_txid, f1_vout, sequence=0xFFFFFFFD)]
        vout_s1 = [TxOut(980_000, next_state_spk)]
        sh_lam1 = taproot_sighash(2, vin_s1, vout_s1, [f1_prev], 0, leaf_hash=lf_lam1.leaf_hash)
        op_sig_lam1 = schnorr_sign(sh_lam1, op_sec)

        # Control 1a: Rollback / stale state (state 1 <= current state 1) -> REJECTED!
        sig_stale_lam = lam_kp1.sign(1)
        m_lam_stale = tx_metrics(2, vin_s1, vout_s1, [sig_stale_lam.witness_items() + [op_sig_lam1, lf_lam1.script, cb_lam1]])
        r_lam_stale = submit_tx("S1_CTRL_LAMPORT_STALE_ROLLBACK", str(m_lam_stale["raw_hex"]), m_lam_stale, mine=False)
        assert not r_lam_stale["mempool_allowed"], r_lam_stale
        records.append(r_lam_stale)

        # Control 1b: Forged Lamport preimage (bit 0 corrupted) -> REJECTED!
        sig_valid_lam = lam_kp1.sign(5)
        bad_wit_lam = list(sig_valid_lam.witness_items())
        bad_wit_lam[-1] = bytes([bad_wit_lam[-1][0] ^ 0xFF]) + bad_wit_lam[-1][1:]
        m_lam_forged = tx_metrics(2, vin_s1, vout_s1, [bad_wit_lam + [op_sig_lam1, lf_lam1.script, cb_lam1]])
        r_lam_forged = submit_tx("S1_CTRL_LAMPORT_FORGED_PREIMAGE", str(m_lam_forged["raw_hex"]), m_lam_forged, mine=False)
        assert not r_lam_forged["mempool_allowed"], r_lam_forged
        records.append(r_lam_forged)

        # Control 1c: Unauthorized spend (rogue Schnorr key + attacker destination) -> REJECTED!
        vout_atk = [TxOut(980_000, attacker_spk)]
        sh_atk = taproot_sighash(2, vin_s1, vout_atk, [f1_prev], 0, leaf_hash=lf_lam1.leaf_hash)
        rogue_sig = schnorr_sign(sh_atk, rogue_sec)
        m_lam_unauth = tx_metrics(2, vin_s1, vout_atk, [sig_valid_lam.witness_items() + [rogue_sig, lf_lam1.script, cb_lam1]])
        r_lam_unauth = submit_tx("S1_CTRL_LAMPORT_UNAUTHORIZED_SPEND", str(m_lam_unauth["raw_hex"]), m_lam_unauth, mine=False)
        assert not r_lam_unauth["mempool_allowed"], r_lam_unauth
        records.append(r_lam_unauth)

        # Positive 1d: Valid Rubin Lamport state transition (1 -> 5) -> ACCEPTED & MINED!
        m_lam_ok = tx_metrics(2, vin_s1, vout_s1, [sig_valid_lam.witness_items() + [op_sig_lam1, lf_lam1.script, cb_lam1]])
        r_lam_ok = submit_tx("S1_RUBIN_LAMPORT_STATE_TRANSITION_MINED", str(m_lam_ok["raw_hex"]), m_lam_ok, mine=True)
        assert r_lam_ok["mempool_allowed"] and r_lam_ok["block_accepted"], r_lam_ok
        records.append(r_lam_ok)

        # =====================================================================
        # SCENARIO 2: RUBIN 2021-07-02 & 2025-03-05 LAMPORT EQUIVOCATION SLASH (4 & 2 -> FORGE 6!)
        # =====================================================================
        lam_kp2 = LamportStateKeypair(b"svm07-rubin-lamport-s2", "state_s2", n_bits=16)
        wots_s2 = WotsStateTransitionSigner(b"svm07-rubin-wots-s2", "wots_s2")
        bundle2 = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=max_state,
            lamport_pk=lam_kp2.public_key,
            wots_keys=wots_s2.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )
        # Reproduce Rubin's exact reuse hazard: signing 4 and 2 lets third party forge 6 AND slash bond!
        lam_sig_4 = lam_kp2.sign(4)
        lam_sig_2 = lam_kp2.sign(2)
        forged_6 = forge_reused_lamport_combination(lam_kp2.public_key, lam_sig_4, lam_sig_2, 6)
        assert forged_6.value == 6
        lam_eq = extract_lamport_equivocation(lam_kp2.public_key, lam_sig_4, lam_sig_2)
        assert lam_eq is not None and lam_eq.bit_index == 1

        f2_txid, f2_vout, _ = fund_tree(bundle2.skewed_tree, FUNDING_SAT)
        eq_leaf_name = f"SLASH_LAMPORT_BIT_{lam_eq.bit_index:02d}"
        lf_lam_eq = bundle2.skewed_tree.leaves[eq_leaf_name]
        cb_lam_eq = bundle2.skewed_tree.control_block(eq_leaf_name)
        vin_s2 = [TxIn(f2_txid, f2_vout, sequence=0xFFFFFFFD)]
        vout_s2 = [TxOut(985_000, watcher_spk)]

        # Control 2a: False Lamport equivocation slash (wrong preimage_1) -> REJECTED!
        bad_eq_wit = [bytes([lam_eq.preimage_1[0] ^ 0x55]) + lam_eq.preimage_1[1:], lam_eq.preimage_0]
        m_lam_eq_bad = tx_metrics(2, vin_s2, vout_s2, [bad_eq_wit + [lf_lam_eq.script, cb_lam_eq]])
        r_lam_eq_bad = submit_tx("S2_CTRL_FALSE_LAMPORT_SLASH", str(m_lam_eq_bad["raw_hex"]), m_lam_eq_bad, mine=False)
        assert not r_lam_eq_bad["mempool_allowed"], r_lam_eq_bad
        records.append(r_lam_eq_bad)

        # Positive 2b: Permissionless Lamport equivocation bond slash -> ACCEPTED & MINED!
        m_lam_eq_ok = tx_metrics(2, vin_s2, vout_s2, [lam_eq.witness_items() + [lf_lam_eq.script, cb_lam_eq]])
        r_lam_eq_ok = submit_tx("S2_RUBIN_LAMPORT_EQUIVOCATION_SLASH_MINED", str(m_lam_eq_ok["raw_hex"]), m_lam_eq_ok, mine=True)
        assert r_lam_eq_ok["mempool_allowed"] and r_lam_eq_ok["block_accepted"], r_lam_eq_ok
        records.append(r_lam_eq_ok)

        # =====================================================================
        # SCENARIO 3: RUBIN-SHRINCS WOTS LADDERED MONOTONIC STATE TRANSITION + 3 CONTROLS
        # =====================================================================
        lam_kp3 = LamportStateKeypair(b"svm07-rubin-lamport-s3", "state_s3", n_bits=16)
        wots_s3 = WotsStateTransitionSigner(b"svm07-rubin-wots-s3", "wots_s3")
        bundle3 = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=max_state,
            lamport_pk=lam_kp3.public_key,
            wots_keys=wots_s3.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )
        f3_txid, f3_vout, f3_prev = fund_tree(bundle3.skewed_tree, FUNDING_SAT)
        lf_wots3 = bundle3.skewed_tree.leaves["UPDATE_WOTS_MONOTONIC_STATE"]
        cb_wots3 = bundle3.skewed_tree.control_block("UPDATE_WOTS_MONOTONIC_STATE")
        vin_s3 = [TxIn(f3_txid, f3_vout, sequence=0xFFFFFFFD)]
        vout_s3 = [TxOut(950_000, next_state_spk)]
        sh_wots3 = taproot_sighash(2, vin_s3, vout_s3, [f3_prev], 0, leaf_hash=lf_wots3.leaf_hash)
        op_sig_wots3 = schnorr_sign(sh_wots3, op_sec)
        nxt_state = auth_tr.next_state

        # Control 3a: Rollback / stale state (next_state=1 <= prev_state=1) -> REJECTED!
        w_bad_rb = wots_s3.sign_transition(
            prev_state_num=1, next_state_num=1, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt_state.update_tag, settle_tag=nxt_state.settle_tag,
        )
        m_w_rb = tx_metrics(2, vin_s3, vout_s3, [[op_sig_wots3] + w_bad_rb.witness_items() + [lf_wots3.script, cb_wots3]])
        r_w_rb = submit_tx("S3_CTRL_WOTS_ROLLBACK_STATE", str(m_w_rb["raw_hex"]), m_w_rb, mine=False)
        assert not r_w_rb["mempool_allowed"], r_w_rb
        records.append(r_w_rb)

        # Control 3b: Balance inflation (650_000 + 400_000 != 1_000_000) -> REJECTED!
        w_bad_bal = wots_s3.sign_transition(
            prev_state_num=1, next_state_num=2, bal_a_sat=650_000, bal_b_sat=400_000,
            update_tag=nxt_state.update_tag, settle_tag=nxt_state.settle_tag,
        )
        m_w_bal = tx_metrics(2, vin_s3, vout_s3, [[op_sig_wots3] + w_bad_bal.witness_items() + [lf_wots3.script, cb_wots3]])
        r_w_bal = submit_tx("S3_CTRL_WOTS_BALANCE_INFLATION", str(m_w_bal["raw_hex"]), m_w_bal, mine=False)
        assert not r_w_bal["mempool_allowed"], r_w_bal
        records.append(r_w_bal)

        # Control 3c: Anti-replay tag collision (update_tag == settle_tag, Rubin 2024-12-02!) -> REJECTED!
        w_bad_tag = wots_s3.sign_transition(
            prev_state_num=1, next_state_num=2, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt_state.update_tag, settle_tag=nxt_state.update_tag,
        )
        m_w_tag = tx_metrics(2, vin_s3, vout_s3, [[op_sig_wots3] + w_bad_tag.witness_items() + [lf_wots3.script, cb_wots3]])
        r_w_tag = submit_tx("S3_CTRL_WOTS_ANTI_REPLAY_TAG_COLLISION", str(m_w_tag["raw_hex"]), m_w_tag, mine=False)
        assert not r_w_tag["mempool_allowed"], r_w_tag
        records.append(r_w_tag)

        # Positive 3d: Valid WOTS+SHRINCS state transition (state 1 -> state 2) -> ACCEPTED & MINED!
        w_ok = wots_s3.sign_transition(
            prev_state_num=1, next_state_num=2, bal_a_sat=600_000, bal_b_sat=400_000,
            update_tag=nxt_state.update_tag, settle_tag=nxt_state.settle_tag,
        )
        m_w_ok = tx_metrics(2, vin_s3, vout_s3, [[op_sig_wots3] + w_ok.witness_items() + [lf_wots3.script, cb_wots3]])
        r_w_ok = submit_tx("S3_SHRINCS_WOTS_STATE_TRANSITION_MINED", str(m_w_ok["raw_hex"]), m_w_ok, mine=True)
        assert r_w_ok["mempool_allowed"] and r_w_ok["block_accepted"], r_w_ok
        records.append(r_w_ok)

        # =====================================================================
        # SCENARIO 4: DEPTH-1 SKEWED SETTLE_STATE_CSV (PREMATURE REJECT + HONEST SETTLE)
        # =====================================================================
        lam_kp4 = LamportStateKeypair(b"svm07-rubin-lamport-s4", "state_s4", n_bits=16)
        wots_s4 = WotsStateTransitionSigner(b"svm07-rubin-wots-s4", "wots_s4")
        bundle4 = build_rubin_shrincs_state_taptree(
            current_state=nxt_state,
            max_state=max_state,
            lamport_pk=lam_kp4.public_key,
            wots_keys=wots_s4.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )
        f4_txid, f4_vout, f4_prev = fund_tree(bundle4.skewed_tree, FUNDING_SAT)
        lf_settle4 = bundle4.skewed_tree.leaves["SETTLE_STATE_CSV"]
        cb_settle4 = bundle4.skewed_tree.control_block("SETTLE_STATE_CSV")
        assert len(cb_settle4) == 65
        vin_s4 = [TxIn(f4_txid, f4_vout, sequence=CSV_CHALLENGE_BLOCKS)]
        vout_s4 = [TxOut(TAKE_SAT, settle_spk)]
        sh_s4 = taproot_sighash(2, vin_s4, vout_s4, [f4_prev], 0, leaf_hash=lf_settle4.leaf_hash)
        sig_s4 = schnorr_sign(sh_s4, settle_sec)
        m_settle4 = tx_metrics(2, vin_s4, vout_s4, [[sig_s4, lf_settle4.script, cb_settle4]])

        # Control 4a: Premature settlement (+5 blocks < 10 CSV) -> REJECTED!
        rpc.call("generatetoaddress", [5, miner_addr])
        r_prem4 = submit_tx("S4_CTRL_PREMATURE_SETTLE_CSV", str(m_settle4["raw_hex"]), m_settle4, mine=False)
        assert not r_prem4["mempool_allowed"], r_prem4
        records.append(r_prem4)

        # Positive 4b: Mine 5 more blocks -> CSV met -> depth-1 settlement ACCEPTED & MINED!
        rpc.call("generatetoaddress", [5, miner_addr])
        r_settle4 = submit_tx("S4_HONEST_DEPTH1_SETTLE_CSV_MINED", str(m_settle4["raw_hex"]), m_settle4, mine=True)
        assert r_settle4["mempool_allowed"] and r_settle4["block_accepted"], r_settle4
        records.append(r_settle4)

        # =====================================================================
        # SCENARIO 5: WOTS STATE EQUIVOCATION SLASH (CONFLICTING NEXT_STATE)
        # =====================================================================
        lam_kp5 = LamportStateKeypair(b"svm07-rubin-lamport-s5", "state_s5", n_bits=16)
        wots_s5 = WotsStateTransitionSigner(b"svm07-rubin-wots-s5", "wots_s5")
        bundle5 = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=max_state,
            lamport_pk=lam_kp5.public_key,
            wots_keys=wots_s5.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )
        f5_txid, f5_vout, _ = fund_tree(bundle5.skewed_tree, FUNDING_SAT)
        lf_weq5 = bundle5.skewed_tree.leaves["SLASH_WOTS_EQUIVOCATION"]
        cb_weq5 = bundle5.skewed_tree.control_block("SLASH_WOTS_EQUIVOCATION")
        sig_n2 = wots_s5.kp_next.sign(struct.pack(">H", 2))
        sig_n3 = wots_s5.kp_next.sign(struct.pack(">H", 3))
        m_weq5 = tx_metrics(
            2,
            [TxIn(f5_txid, f5_vout, sequence=0xFFFFFFFD)],
            [TxOut(970_000, watcher_spk)],
            [wots_witness_items(sig_n3) + wots_witness_items(sig_n2) + [lf_weq5.script, cb_weq5]],
        )
        r_weq5 = submit_tx("S5_WOTS_STATE_EQUIVOCATION_SLASH_MINED", str(m_weq5["raw_hex"]), m_weq5, mine=True)
        assert r_weq5["mempool_allowed"] and r_weq5["block_accepted"], r_weq5
        records.append(r_weq5)

        # =====================================================================
        # SCENARIO 6: BONDED SHRINCS LEAF-REUSE EQUIVOCATION SLASH (64-RD SHA-256 IN CORE 31.1!)
        # =====================================================================
        kp_eq = fxmss_profile_keygen(bytes((i * 3 + 7) & 0xFF for i in range(48)), CONTRACT_BITVM_600, enable_stateless=False)
        mid_eq = pk_seed_midstate(kp_eq.public_key[:16])
        msg_eq_a = (b"RUBIN-STATE-EQUIV-CLAIM-STATE-2A" * 9)[:264]
        msg_eq_b = (b"RUBIN-STATE-EQUIV-CLAIM-STATE-2B" * 9)[:264]
        shr_sig_a = fxmss_profile_sign_stateful(kp_eq, 0, msg_eq_a, ctx)
        shr_sig_b = fxmss_profile_sign_stateful(kp_eq, 0, msg_eq_b, ctx)
        assert ref.shrincs_verify(msg_eq_a, shr_sig_a, ctx, kp_eq.public_key)
        assert ref.shrincs_verify(msg_eq_b, shr_sig_b, ctx, kp_eq.public_key)
        shr_eq_wit = extract_equivocation_preimage_from_sigs(kp_eq.public_key, ctx, msg_eq_a, shr_sig_a, msg_eq_b, shr_sig_b)

        wots_node_a = WotsKeypair(b"svm07-rubin-shrincs-eq-node-a", "RUBIN_SHRINCS_EQ:node_a", 16)
        assert6_comp = compile_assert_wots_script([wots_node_a.public_key], op_xonly)
        f6_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert6_comp.script)])
        lam_kp6 = LamportStateKeypair(b"svm07-rubin-lamport-s6", "state_s6", n_bits=16)
        wots_s6 = WotsStateTransitionSigner(b"svm07-rubin-wots-s6", "wots_s6")
        bundle6 = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=max_state,
            lamport_pk=lam_kp6.public_key,
            wots_keys=wots_s6.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
            shrincs_equiv_spec={
                "pk_seed_mid": mid_eq,
                "leaf_height": shr_eq_wit["leaf_height"],
                "leaf_index": shr_eq_wit["leaf_index"],
                "chain_index": shr_eq_wit["chain_index"],
                "step_prev": shr_eq_wit["step_prev"],
                "wots_pk_node_a": wots_node_a.public_key,
            },
        )
        assert bundle6.resource_certificate["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
        f6_txid, f6_vout, f6_prev = fund_tree(f6_tree, FUNDING_SAT)
        vin_a6 = [TxIn(f6_txid, f6_vout, sequence=0xFFFFFFFD)]
        vout_a6 = [TxOut(ASSERT_SAT, bundle6.skewed_tree.script_pubkey)]
        lf_a6 = f6_tree.leaves["ASSERT_WOTS"]
        sh_a6 = taproot_sighash(2, vin_a6, vout_a6, [f6_prev], 0, leaf_hash=lf_a6.leaf_hash)
        wit_a6 = (
            [schnorr_sign(sh_a6, op_sec)]
            + wots_witness_items(wots_node_a.sign(bytes.fromhex(shr_eq_wit["node_a_hex"])))
            + [lf_a6.script, f6_tree.control_block("ASSERT_WOTS")]
        )
        m_a6 = tx_metrics(2, vin_a6, vout_a6, [wit_a6])
        r_a6 = submit_tx("S6_SHRINCS_BOND:ASSERT", str(m_a6["raw_hex"]), m_a6, mine=True)
        assert r_a6["mempool_allowed"] and r_a6["block_accepted"], r_a6
        records.append(r_a6)

        onchain_wit6 = rpc.call("getrawtransaction", [m_a6["txid"], True])["vin"][0]["txinwitness"]
        ext6 = _parse_assert_witness_back_to_wots(onchain_wit6, [wots_node_a.public_key])
        lf_seq6 = bundle6.skewed_tree.leaves["SLASH_SHRINCS_EQUIVOCATION"]
        cb_seq6 = bundle6.skewed_tree.control_block("SLASH_SHRINCS_EQUIVOCATION")

        # Control 6a: False SHRINCS equivocation slash with forged preimage -> REJECTED!
        forged_pre6 = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
        m_seq6_bad = tx_metrics(
            2,
            [TxIn(r_a6["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [forged_pre6 + ext6[wots_node_a.public_key.label] + [lf_seq6.script, cb_seq6]],
        )
        r_seq6_bad = submit_tx("S6_CTRL_FALSE_SHRINCS_EQUIV_SLASH", str(m_seq6_bad["raw_hex"]), m_seq6_bad, mine=False)
        assert not r_seq6_bad["mempool_allowed"], r_seq6_bad
        records.append(r_seq6_bad)

        # Positive 6b: Real SHRINCS WOTS+C 1-step preimage slash -> ACCEPTED & MINED!
        m_seq6_ok = tx_metrics(
            2,
            [TxIn(r_a6["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [shr_eq_wit["preimage_witness_items"] + ext6[wots_node_a.public_key.label] + [lf_seq6.script, cb_seq6]],
        )
        r_seq6_ok = submit_tx("S6_SHRINCS_EQUIVOCATION_SLASH_MINED", str(m_seq6_ok["raw_hex"]), m_seq6_ok, mine=True)
        assert r_seq6_ok["mempool_allowed"] and r_seq6_ok["block_accepted"], r_seq6_ok
        records.append(r_seq6_ok)

        # =====================================================================
        # SCENARIO 7: EXPLICIT BIP-341 ECC KEY-PATH RESIDUAL BOUNDARY CONTROL
        # =====================================================================
        lam_kp7 = LamportStateKeypair(b"svm07-rubin-lamport-s7", "state_s7", n_bits=16)
        wots_s7 = WotsStateTransitionSigner(b"svm07-rubin-wots-s7", "wots_s7")
        bundle7 = build_rubin_shrincs_state_taptree(
            current_state=genesis,
            max_state=max_state,
            lamport_pk=lam_kp7.public_key,
            wots_keys=wots_s7.public_keys,
            settle_xonly=settle_xonly,
            update_auth_xonly=op_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
            internal_key32=crqc_xonly,  # Models CRQC solving DLog on Q = pG + H(pG||m)G (Rubin 2021-07-06)
        )
        f7_txid, f7_vout, f7_prev = fund_tree(bundle7.skewed_tree, FUNDING_SAT)
        tw_sk7 = tweak_seckey(crqc_sec, bundle7.skewed_tree.merkle_root)
        vin_s7 = [TxIn(f7_txid, f7_vout, sequence=0xFFFFFFFD)]
        vout_s7 = [TxOut(985_000, attacker_spk)]
        kp_sig7 = schnorr_sign(taproot_sighash(2, vin_s7, vout_s7, [f7_prev], 0, leaf_hash=None), tw_sk7)
        m_kp7 = tx_metrics(2, vin_s7, vout_s7, [[kp_sig7]])
        r_kp7 = submit_tx("S7_CTRL_BIP341_KEYPATH_BYPASS", str(m_kp7["raw_hex"]), m_kp7, mine=True)
        assert r_kp7["mempool_allowed"] and r_kp7["block_accepted"], r_kp7
        records.append(r_kp7)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        report: dict[str, Any] = {
            "campaign": "SHRINCVM-07",
            "module": "RUBIN_TAPROOT_STATE_SCRIPTS_ON_SHRINCVM",
            "status": "PASS_RUBIN_STATE_SCRIPTS_CORE31_WITH_EXPLICIT_BIP341_BOUNDARY",
            "evidence_class": "executed",
            "primary_sources": list(RUBIN_PRIMARY_SOURCES),
            "shrincs_reference_pin": {
                "commit": ref_meta.get("commit", "9a04e765") if isinstance(ref_meta, dict) else "9a04e765",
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
            "shrincs_stateful_profiles_verified": {
                "contract_profile": CONTRACT_BITVM_600.name,
                "contract_crashed_primary_slots": crashed_slots,
                "contract_escalated_reserve_slot": auth_tr.shrincs_slot,
                "contract_signature_bytes": auth_tr.shrincs_signature_bytes,
                "wallet_profile": WALLET_SINGLE_UTXO_600.name,
                "wallet_hot_slot": auth_lamport_tr.shrincs_slot,
                "wallet_signature_bytes": auth_lamport_tr.shrincs_signature_bytes,
                "upstream_shrincs_verify_passed": True,
            },
            "lamport_state_script_metrics": lam_metrics,
            "taptree_depth_comparison": bundle1.depth_comparison,
            "taptree_resource_certificate_summary": {
                "status": bundle6.resource_certificate["status"],
                "total_leaves_certified": bundle6.resource_certificate["total_leaves_certified"],
                "global_max_push_bytes": bundle6.resource_certificate["global_max_push_bytes"],
                "global_max_peak_stack": bundle6.resource_certificate["global_max_peak_stack"],
                "global_max_worst_case_vsize": bundle6.resource_certificate["global_max_worst_case_vsize"],
            },
            "transactions": records,
            "summary": {
                "total_tx_checks": len(records),
                "positive_mined_txs": sum(
                    1 for r in records if "_CTRL_" not in r["id"] and r.get("block_accepted")
                ),
                "negative_controls_rejected": sum(
                    1 for r in records if "_CTRL_" in r["id"] and "BYPASS" not in r["id"] and not r["mempool_allowed"]
                ),
                "lamport_transition_vsize": r_lam_ok["vsize"],
                "lamport_equivocation_slash_vsize": r_lam_eq_ok["vsize"],
                "wots_laddered_transition_vsize": r_w_ok["vsize"],
                "depth1_settle_csv_vsize": r_settle4["vsize"],
                "wots_equivocation_slash_vsize": r_weq5["vsize"],
                "shrincs_equivocation_slash_vsize": r_seq6_ok["vsize"],
                "bip341_ecc_keypath_residual_demonstrated": bool(r_kp7.get("block_accepted")),
            },
            "boundary_note": (
                "Unmodified Bitcoin Core 31.1.0 natively enforces Rubin's bitwise OP_SHA256 Lamport state scripts, "
                "Lamport dual-preimage equivocation bonds, WOTS multi-variable monotonic + conservation + anti-replay "
                "state transitions, skewed depth-1 CSV settlement (65 B control block), WOTS equivocation slashing, "
                "and bonded SHRINCS WOTS+C 1-step preimage slashing (~67 kvB < 100 kvB). Scenario 7 explicitly records "
                "the BIP-341 secp256k1 key-path residual noted in Rubin (2021-07-06): eliminating the last ECC key-path "
                "assumption requires a keypath-less output class such as BIP-360 P2MR plus native covenant opcodes."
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
