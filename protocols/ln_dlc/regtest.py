"""Live isolated Bitcoin Core 31.1.0 regtest runner for SHRINCVM LN-DLC.

Executes 5 complete LN-DLC transaction lifecycles + adversarial negative controls LIVE on
pinned Bitcoin Core 31.1.0 regtest (`-listen=0 -networkactive=0`, unique RPC port `19132`,
cleaning up temp datadir in `finally:`):
  - Flow 1: Unilateral Force-Close -> Split/Buffer Tx -> 3-of-5 PQ Oracle Hash-Quorum CET
    Settlement (+ 4 negative controls: premature CET, wrong CET branch, 2-of-5 quorum,
    duplicate preimage replay).
  - Flow 2: Off-Chain Cooperative Rollover & Mutual 2-of-2 Channel Close at $150,000.
  - Flow 3: Cheater Broadcasts Revoked Commitment -> Immediate Revocation Penalty Sweep
    (+ 2 negative controls: premature cheater CSV claim, wrong revocation preimage).
  - Flow 4: Oracle SHRINCS Stateful Leaf-Reuse Equivocation -> BitVM2 On-Chain
    `DISPROVE_SHRINCS_EQUIVOCATION` Slash (`~67 kvB < 100 kvB` standard!)
    (+ 1 negative control: forged preimage rejected by Core 31.1 Tapscript SHA-256).
  - Flow 5: Unattested Oracle Timeout -> Pre-Signed CLTV Refund Recovery
    (+ 1 negative control: premature refund rejected before `refund_height`).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CORE_31_1_PINS,
    CSV_CHALLENGE_BLOCKS,
    CoreRPC,
    DISPROVE_SAT,
    FUNDING_SAT,
    _parse_assert_witness_back_to_wots,
    verify_core_binary_pin,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    PrevOut,
    TapTreeOutput,
    TxIn,
    TxOut,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import encode_script_num, wots_witness_items  # noqa: E402
from shrincvm.reference import load_reference  # noqa: E402

from .channel import LnDlcChannel, PeerChannelSigner  # noqa: E402
from .oracle import (  # noqa: E402
    PqOracleConfederation,
    PqOracleStatement,
    verify_oracle_equivocation,
)
from .payoff import (  # noqa: E402
    InverseContractSpec,
    apply_dust_and_fee_reserve,
    compress_cet_ranges,
)
from .scripts import (  # noqa: E402
    build_channel_funding_taptree,
    build_commitment_local_taptree,
    build_dlc_buffer_taptree,
    build_equivocation_bond_trees,
    sorted_party_keys,
)
from .simulation import run_ln_dlc_simulation  # noqa: E402

DEFAULT_REGTEST_RPC_PORT = 19132
DEFAULT_BITCOIND_REL = Path(".deps/core31/bitcoin-31.1/bin/bitcoind.exe")
DEFAULT_SHRINCS_REF_REL = Path(".deps/shrincs-bip")
DEFAULT_RECEIPT_REL = Path("research/shrincvm07/results/ln_dlc.json")


def _sign_2of2_ordered(
    sighash: bytes,
    long_sec: bytes,
    long_xonly: bytes,
    short_sec: bytes,
    short_xonly: bytes,
) -> tuple[bytes, bytes]:
    """Return `(sig_pk1, sig_pk0)` bottom-to-top for `<pk0> CHECKSIGVERIFY <pk1> CHECKSIG`."""
    pk0, _ = sorted_party_keys(long_xonly, short_xonly)
    if pk0 == long_xonly:
        return schnorr_sign(sighash, short_sec), schnorr_sign(sighash, long_sec)
    return schnorr_sign(sighash, long_sec), schnorr_sign(sighash, short_sec)


def run_ln_dlc_regtest(
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    *,
    rpc_port: int = DEFAULT_REGTEST_RPC_PORT,
) -> dict[str, Any]:
    """Run all 5 live LN-DLC flows on isolated Bitcoin Core 31.1.0 regtest (`rpcport=19132`)."""
    bitcoind = bitcoind_path or (ROOT / DEFAULT_BITCOIND_REL)
    ref_dir = reference_path or (ROOT / DEFAULT_SHRINCS_REF_REL)
    ref, ref_prov = load_reference(ref_dir)
    bin_sha = verify_core_binary_pin(bitcoind)

    datadir = Path(tempfile.mkdtemp(prefix="svm07-lndlc-core31-"))
    wal_dir = Path(tempfile.mkdtemp(prefix="svm07-lndlc-wal-"))
    rpc_user = "svm07lndlc"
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

        wallet_name = "svm07_lndlc"
        rpc.call("createwallet", [wallet_name])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)
        long_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)
        short_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet=wallet_name)

        long_spk = bytes.fromhex(rpc.call("getaddressinfo", [long_addr], wallet=wallet_name)["scriptPubKey"])
        short_spk = bytes.fromhex(rpc.call("getaddressinfo", [short_addr], wallet=wallet_name)["scriptPubKey"])
        watcher_spk = bytes.fromhex(rpc.call("getaddressinfo", [watcher_addr], wallet=wallet_name)["scriptPubKey"])
        rpc.call("generatetoaddress", [105, miner_addr])

        # Deterministic synthetic presigning/enforcement keys (zero custody value)
        long_sec = hashlib.sha256(b"SHRINCVM07-LNDLC-SYNTH-LONG-ECC").digest()
        short_sec = hashlib.sha256(b"SHRINCVM07-LNDLC-SYNTH-SHORT-ECC").digest()
        op_sec = hashlib.sha256(b"SHRINCVM07-LNDLC-SYNTH-ORACLE-OP-ECC").digest()
        comm_sec = hashlib.sha256(b"SHRINCVM07-LNDLC-SYNTH-COMMITTEE-ECC").digest()
        long_xonly = xonly_pubkey(long_sec)
        short_xonly = xonly_pubkey(short_sec)
        op_xonly = xonly_pubkey(op_sec)
        comm_xonly = xonly_pubkey(comm_sec)

        def fund_taptree(tree: TapTreeOutput, value_sat: int) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet=wallet_name)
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

        def mine_to(target_height: int) -> None:
            cur = rpc.call("getblockcount")
            if target_height > cur:
                rpc.call("generatetoaddress", [target_height - cur, miner_addr])

        records: list[dict[str, Any]] = []
        funding_tree = build_channel_funding_taptree(long_xonly, short_xonly)

        # Shared canonical covered synthetic-USD hedge spec:
        # $1,000 @ $100,000: 5x Long (200,000 sats) vs 1x covered Short (1,000,000 sats) = 1,200,000 sats.
        spec_cov = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
        cets = compress_cet_ranges(spec_cov, 20, 2_500)
        oracle = PqOracleConfederation.create_deterministic(
            b"SHRINCVM07-REGTEST-ORACLE", wal_dir / "oracle", reference_module=ref
        )

        # =====================================================================
        # FLOW 1: UNILATERAL FORCE-CLOSE -> SPLIT/BUFFER TX -> PQ 3-OF-5 CET
        # =====================================================================
        f1_txid, f1_vout, f1_prev = fund_taptree(funding_tree, 1_400_000)
        tip1 = rpc.call("getblockcount")
        maturity_h1 = tip1 + 4
        refund_h1 = maturity_h1 + 6
        ch1_id = hashlib.sha256(b"SHRINCVM07-REGTEST-FLOW1").digest()

        long_s1 = PeerChannelSigner.create("long", b"f1-long", wal_dir / "f1", f1_txid, f1_vout, "f1", reference_module=ref)
        short_s1 = PeerChannelSigner.create("short", b"f1-short", wal_dir / "f1", f1_txid, f1_vout, "f1", reference_module=ref)
        ch1 = LnDlcChannel(ch1_id, f1_txid, f1_vout, 1_400_000, 15_000, long_s1, short_s1, reference_module=ref)
        ch1.fund(385_000, 1_000_000)
        ann1 = oracle.announce_contract_event(
            "SHZ-REGTEST-FLOW1", spec_cov, cets,
            price_bits=20, maturity_height=maturity_h1, refund_height=refund_h1, contract_id=ch1_id,
        )
        st1_open, _ = ch1.open_embedded_dlc("dlc-regtest-1", spec_cov, ann1)

        buffer_tree1, buffer_compiled1 = build_dlc_buffer_taptree(
            maturity_h1,
            refund_h1,
            [ann1.digests_for_cet(i) for i in range(len(cets))],
            long_xonly,
            short_xonly,
            quorum=3,
        )
        local_tree1, _ = build_commitment_local_taptree(
            bytes.fromhex(st1_open.state.revocation_hash_long_hex),
            short_xonly,
            long_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )

        # Broadcast Force-Close Commitment / Split Tx:
        # 1,400,000 -> vout[0] Buffer (1,205,000 = 1,200,000 DLC + 5,000 CET fee) + vout[1] Delayed Local (185,000) + 10,000 split fee
        vin_split1 = [TxIn(f1_txid, f1_vout, sequence=0xFFFFFFFD)]
        vout_split1 = [TxOut(1_205_000, buffer_tree1.script_pubkey), TxOut(185_000, local_tree1.script_pubkey)]
        lf_fund = funding_tree.leaves["CHANNEL_2OF2"]
        sh_split1 = taproot_sighash(2, vin_split1, vout_split1, [f1_prev], 0, leaf_hash=lf_fund.leaf_hash)
        s_a1, s_b1 = _sign_2of2_ordered(sh_split1, long_sec, long_xonly, short_sec, short_xonly)
        m_split1 = tx_metrics(2, vin_split1, vout_split1, [[s_a1, s_b1, lf_fund.script, funding_tree.control_block("CHANNEL_2OF2")]])
        r_split1 = submit_tx("F1_FORCE_CLOSE_SPLIT_BUFFER_TX", str(m_split1["raw_hex"]), m_split1, mine=True)
        assert r_split1["mempool_allowed"] and r_split1["block_accepted"], r_split1
        records.append(r_split1)
        buf_prev1 = PrevOut(1_205_000, buffer_tree1.script_pubkey)

        # PQ 3-of-5 Oracle Attests $150,000 (+50% rally)!
        att1 = oracle.attest_price(ann1, 150_000, [0, 2, 4])
        fc1_summary = ch1.unilateral_force_close_and_settle_cet(att1, now_unix=1_800_000_100)
        win_idx = att1.cet_index
        win_leaf_name = f"CET_{win_idx:04d}"
        win_leaf = buffer_tree1.leaves[win_leaf_name]
        win_out = apply_dust_and_fee_reserve(
            cets[win_idx].payout, fee_reserve_sats=5_000, reserve_funded_separately=True
        )
        vin_cet = [TxIn(r_split1["txid"], 0, sequence=0xFFFFFFFE)]
        vout_cet = [TxOut(win_out.long_output_sats, long_spk), TxOut(win_out.short_output_sats, short_spk)]
        sh_cet = taproot_sighash(2, vin_cet, vout_cet, [buf_prev1], 0, locktime=maturity_h1, leaf_hash=win_leaf.leaf_hash)
        cet_sig1, cet_sig0 = _sign_2of2_ordered(sh_cet, long_sec, long_xonly, short_sec, short_xonly)
        openings_win = att1.openings_for_script(ann1.policy)
        m_cet_win = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[cet_sig1, cet_sig0] + openings_win + [win_leaf.script, buffer_tree1.control_block(win_leaf_name)]],
            locktime=maturity_h1,
        )

        # Control 1a: Premature CET before maturity_h1 -> REJECTED (non-final)!
        r_c1a = submit_tx("F1_CTRL_PREMATURE_CET", str(m_cet_win["raw_hex"]), m_cet_win, mine=False)
        assert not r_c1a["mempool_allowed"], r_c1a
        records.append(r_c1a)

        # Advance chain to maturity_h1!
        mine_to(maturity_h1)

        # Control 1b: Non-matching CET branch attempted with winning outcome's openings -> REJECTED!
        wrong_idx = 0 if win_idx != 0 else 1
        wrong_name = f"CET_{wrong_idx:04d}"
        wrong_leaf = buffer_tree1.leaves[wrong_name]
        sh_wrong = taproot_sighash(2, vin_cet, vout_cet, [buf_prev1], 0, locktime=maturity_h1, leaf_hash=wrong_leaf.leaf_hash)
        ws1, ws0 = _sign_2of2_ordered(sh_wrong, long_sec, long_xonly, short_sec, short_xonly)
        m_wrong_cet = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[ws1, ws0] + openings_win + [wrong_leaf.script, buffer_tree1.control_block(wrong_name)]],
            locktime=maturity_h1,
        )
        r_c1b = submit_tx("F1_CTRL_NON_MATCHING_CET_BRANCH", str(m_wrong_cet["raw_hex"]), m_wrong_cet, mine=False)
        assert not r_c1b["mempool_allowed"], r_c1b
        records.append(r_c1b)

        # Control 1c: Insufficient quorum (2-of-5 openings) -> REJECTED!
        open_2of5 = list(openings_win)
        for i in range(len(open_2of5)):
            if open_2of5[i]:
                open_2of5[i] = b""
                break
        m_2of5 = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[cet_sig1, cet_sig0] + open_2of5 + [win_leaf.script, buffer_tree1.control_block(win_leaf_name)]],
            locktime=maturity_h1,
        )
        r_c1c = submit_tx("F1_CTRL_2OF5_INSUFFICIENT_QUORUM", str(m_2of5["raw_hex"]), m_2of5, mine=False)
        assert not r_c1c["mempool_allowed"], r_c1c
        records.append(r_c1c)

        # Control 1d: Duplicate preimage replay (paste member 0's preimage into missing slot) -> REJECTED!
        open_dup = list(open_2of5)
        valid_pre = next(x for x in open_2of5 if x)
        for i in range(len(open_dup)):
            if not open_dup[i]:
                open_dup[i] = valid_pre
                break
        m_dup = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[cet_sig1, cet_sig0] + open_dup + [win_leaf.script, buffer_tree1.control_block(win_leaf_name)]],
            locktime=maturity_h1,
        )
        r_c1d = submit_tx("F1_CTRL_DUPLICATE_PREIMAGE_REPLAY", str(m_dup["raw_hex"]), m_dup, mine=False)
        assert not r_c1d["mempool_allowed"], r_c1d
        records.append(r_c1d)

        # Honest Winning PQ-Attested CET ACCEPTED & MINED!
        r_cet_win = submit_tx("F1_WINNING_PQ_ORACLE_CET_SETTLED", str(m_cet_win["raw_hex"]), m_cet_win, mine=True)
        assert r_cet_win["mempool_allowed"] and r_cet_win["block_accepted"], r_cet_win
        records.append(r_cet_win)
        cet_onchain = rpc.call("getrawtransaction", [r_cet_win["txid"], True])
        cet_vout_sats = [round(o["value"] * 1e8) for o in cet_onchain["vout"]]
        assert cet_vout_sats == [win_out.long_output_sats, win_out.short_output_sats]

        # =====================================================================
        # FLOW 2: COOPERATIVE ROLLOVER + MUTUAL SETTLEMENT CLOSE (0 CETs!)
        # =====================================================================
        f2_txid, f2_vout, f2_prev = fund_taptree(funding_tree, 1_210_000)
        coop_split = spec_cov.payout_at_price(150_000)
        assert coop_split.long_sats == 533_333 and coop_split.short_sats == 666_667
        vin_coop = [TxIn(f2_txid, f2_vout, sequence=0xFFFFFFFD)]
        vout_coop = [TxOut(coop_split.long_sats, long_spk), TxOut(coop_split.short_sats, short_spk)]
        sh_coop = taproot_sighash(2, vin_coop, vout_coop, [f2_prev], 0, leaf_hash=lf_fund.leaf_hash)
        cs1, cs0 = _sign_2of2_ordered(sh_coop, long_sec, long_xonly, short_sec, short_xonly)
        m_coop = tx_metrics(2, vin_coop, vout_coop, [[cs1, cs0, lf_fund.script, funding_tree.control_block("CHANNEL_2OF2")]])
        r_coop = submit_tx("F2_COOPERATIVE_MUTUAL_CLOSE_150K", str(m_coop["raw_hex"]), m_coop, mine=True)
        assert r_coop["mempool_allowed"] and r_coop["block_accepted"], r_coop
        records.append(r_coop)

        # =====================================================================
        # FLOW 3: REVOKED COMMITMENT BROADCAST -> IMMEDIATE PENALTY SWEEP
        # =====================================================================
        f3_txid, f3_vout, f3_prev = fund_taptree(funding_tree, 1_210_000)
        ch3_id = hashlib.sha256(b"SHRINCVM07-REGTEST-FLOW3").digest()
        long_s3 = PeerChannelSigner.create("long", b"f3-long", wal_dir / "f3", f3_txid, f3_vout, "f3", reference_module=ref)
        short_s3 = PeerChannelSigner.create("short", b"f3-short", wal_dir / "f3", f3_txid, f3_vout, "f3", reference_module=ref)
        ch3 = LnDlcChannel(ch3_id, f3_txid, f3_vout, 1_210_000, 10_000, long_s3, short_s3, reference_module=ref)
        ch3.fund(200_000, 1_000_000)
        ann3 = oracle.announce_contract_event(
            "SHZ-REGTEST-FLOW3", spec_cov, cets,
            price_bits=20, maturity_height=tip1 + 20, refund_height=tip1 + 30, contract_id=ch3_id,
        )
        st3_revoked, _ = ch3.open_embedded_dlc("dlc-f3", spec_cov, ann3)
        ch3.cooperative_close_off_chain(150_000)  # Revokes state 1!
        pen_verdict = ch3.catch_revoked_broadcast("long", 1)

        rev_tree3, _ = build_commitment_local_taptree(
            bytes.fromhex(pen_verdict.revocation_hash_hex),
            short_xonly,  # Honest Short sweeps cheater Long!
            long_xonly,   # Cheater Long delayed self-claim
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )
        # Cheater Long broadcasts revoked state 1 commitment!
        vin_rev_commit = [TxIn(f3_txid, f3_vout, sequence=0xFFFFFFFD)]
        vout_rev_commit = [TxOut(1_200_000, rev_tree3.script_pubkey)]
        sh_rev_c = taproot_sighash(2, vin_rev_commit, vout_rev_commit, [f3_prev], 0, leaf_hash=lf_fund.leaf_hash)
        rc1, rc0 = _sign_2of2_ordered(sh_rev_c, long_sec, long_xonly, short_sec, short_xonly)
        m_rev_commit = tx_metrics(
            2, vin_rev_commit, vout_rev_commit, [[rc1, rc0, lf_fund.script, funding_tree.control_block("CHANNEL_2OF2")]]
        )
        r_rev_commit = submit_tx("F3_CHEATER_REVOKED_COMMITMENT_BROADCAST", str(m_rev_commit["raw_hex"]), m_rev_commit, mine=True)
        assert r_rev_commit["mempool_allowed"] and r_rev_commit["block_accepted"], r_rev_commit
        records.append(r_rev_commit)
        rev_prev3 = PrevOut(1_200_000, rev_tree3.script_pubkey)

        # Mine only 2 blocks (< 10 CSV)
        rpc.call("generatetoaddress", [2, miner_addr])

        # Control 3a: Cheater attempts premature CSV self-claim -> REJECTED!
        lf_del = rev_tree3.leaves["DELAYED_TO_LOCAL"]
        vin_cheat_claim = [TxIn(r_rev_commit["txid"], 0, sequence=CSV_CHALLENGE_BLOCKS)]
        vout_cheat_claim = [TxOut(1_195_000, long_spk)]
        sh_cheat = taproot_sighash(2, vin_cheat_claim, vout_cheat_claim, [rev_prev3], 0, leaf_hash=lf_del.leaf_hash)
        m_cheat_early = tx_metrics(
            2, vin_cheat_claim, vout_cheat_claim, [[schnorr_sign(sh_cheat, long_sec), lf_del.script, rev_tree3.control_block("DELAYED_TO_LOCAL")]]
        )
        r_c3a = submit_tx("F3_CTRL_CHEATER_PREMATURE_CSV_CLAIM", str(m_cheat_early["raw_hex"]), m_cheat_early, mine=False)
        assert not r_c3a["mempool_allowed"], r_c3a
        records.append(r_c3a)

        # Control 3b: Wrong revocation preimage -> REJECTED!
        lf_pen = rev_tree3.leaves["REVOCATION_PENALTY"]
        vin_pen = [TxIn(r_rev_commit["txid"], 0, sequence=0xFFFFFFFD)]
        vout_pen = [TxOut(1_195_000, short_spk)]
        sh_pen = taproot_sighash(2, vin_pen, vout_pen, [rev_prev3], 0, leaf_hash=lf_pen.leaf_hash)
        honest_pen_sig = schnorr_sign(sh_pen, short_sec)
        m_pen_bad = tx_metrics(
            2, vin_pen, vout_pen, [[honest_pen_sig, bytes(32), lf_pen.script, rev_tree3.control_block("REVOCATION_PENALTY")]]
        )
        r_c3b = submit_tx("F3_CTRL_WRONG_REVOCATION_PREIMAGE", str(m_pen_bad["raw_hex"]), m_pen_bad, mine=False)
        assert not r_c3b["mempool_allowed"], r_c3b
        records.append(r_c3b)

        # Honest Short sweeps 100% of cheater's penalized funds immediately (0 CSV delay)!
        m_pen_ok = tx_metrics(
            2,
            vin_pen,
            vout_pen,
            [[honest_pen_sig, bytes.fromhex(pen_verdict.revocation_secret_hex), lf_pen.script, rev_tree3.control_block("REVOCATION_PENALTY")]],
        )
        r_pen_ok = submit_tx("F3_HONEST_REVOCATION_PENALTY_SWEEP", str(m_pen_ok["raw_hex"]), m_pen_ok, mine=True)
        assert r_pen_ok["mempool_allowed"] and r_pen_ok["block_accepted"], r_pen_ok
        records.append(r_pen_ok)

        # =====================================================================
        # FLOW 4: ORACLE SHRINCS LEAF-REUSE EQUIVOCATION -> BITVM2 ON-CHAIN SLASH
        # =====================================================================
        oracle_eq = PqOracleConfederation.create_deterministic(
            b"SHRINCVM07-REGTEST-FLOW4-EQ", wal_dir / "f4_oracle", reference_module=ref
        )
        rogue_node = oracle_eq.nodes[0]
        ev4 = hashlib.sha256(b"SHRINCVM07-REGTEST-FLOW4-EVENT").digest()
        stmt_a = PqOracleStatement.for_price(oracle_eq.policy, ev4, 150_000, 1_800_000_000, 1_800_003_600)
        stmt_b = PqOracleStatement.for_price(oracle_eq.policy, ev4, 65_000, 1_800_000_000, 1_800_003_600)
        v_a = rogue_node.sign_vote_honest(stmt_a)
        v_b = rogue_node.sign_vote_malicious_reuse_leaf(stmt_b, forced_slot=v_a.leaf_slot)
        eq_verdict = verify_oracle_equivocation(oracle_eq.policy, v_a, v_b, reference_module=ref)
        assert eq_verdict.bitvm_slash_witness is not None
        eq_wit = eq_verdict.bitvm_slash_witness

        f4_tree, a4_tree, wkp4, eq_meta = build_equivocation_bond_trees(
            rogue_node.public.shrincs_pubkey,
            eq_wit,
            b"svm07-f4-oracle-bond-wots",
            op_xonly,
            comm_xonly,
            csv_blocks=CSV_CHALLENGE_BLOCKS,
        )
        f4_txid, f4_vout, f4_prev = fund_taptree(f4_tree, FUNDING_SAT)
        vin_a4 = [TxIn(f4_txid, f4_vout, sequence=0xFFFFFFFD)]
        vout_a4 = [TxOut(ASSERT_SAT, a4_tree.script_pubkey)]
        lf_a4 = f4_tree.leaves["ASSERT_WOTS"]
        sh_a4 = taproot_sighash(2, vin_a4, vout_a4, [f4_prev], 0, leaf_hash=lf_a4.leaf_hash)
        w4_sig = wkp4.sign(bytes.fromhex(eq_wit["node_a_hex"]))
        m_a4 = tx_metrics(
            2,
            vin_a4,
            vout_a4,
            [[schnorr_sign(sh_a4, op_sec)] + wots_witness_items(w4_sig) + [lf_a4.script, f4_tree.control_block("ASSERT_WOTS")]],
        )
        r_a4 = submit_tx("F4_ORACLE_EQUIV_BOND:ASSERT", str(m_a4["raw_hex"]), m_a4, mine=True)
        assert r_a4["mempool_allowed"] and r_a4["block_accepted"], r_a4
        records.append(r_a4)

        # Watcher reads committed WOTS opening strictly from Bitcoin Core RPC!
        onchain_wit4 = rpc.call("getrawtransaction", [r_a4["txid"], True])["vin"][0]["txinwitness"]
        extracted4 = _parse_assert_witness_back_to_wots(onchain_wit4, [wkp4.public_key])
        w_node_a4 = extracted4[wkp4.public_key.label]
        lf_eq4 = a4_tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]

        # Control 4a: Forged preimage rejected natively by Core 31.1 Tapscript SHA-256!
        forged_pre4 = [encode_script_num((i * 5 + 3) & 0xF) for i in range(32)]
        m_eq_bad = tx_metrics(
            2,
            [TxIn(r_a4["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [forged_pre4 + w_node_a4 + [lf_eq4.script, a4_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_c4a = submit_tx("F4_CTRL_FORGED_EQUIVOCATION_PREIMAGE", str(m_eq_bad["raw_hex"]), m_eq_bad, mine=False)
        assert not r_c4a["mempool_allowed"], r_c4a
        records.append(r_c4a)

        # Real permissionless BitVM2 SHRINCS Equivocation Slash ACCEPTED & MINED (< 100 kvB standard!)
        m_eq_slash = tx_metrics(
            2,
            [TxIn(r_a4["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, watcher_spk)],
            [eq_wit["preimage_witness_items"] + w_node_a4 + [lf_eq4.script, a4_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_eq_slash = submit_tx("F4_ORACLE_SHRINCS_EQUIVOCATION_SLASH", str(m_eq_slash["raw_hex"]), m_eq_slash, mine=True)
        assert r_eq_slash["mempool_allowed"] and r_eq_slash["block_accepted"], r_eq_slash
        records.append(r_eq_slash)

        # =====================================================================
        # FLOW 5: UNATTESTED ORACLE TIMEOUT -> PRE-SIGNED CLTV REFUND RECOVERY
        # =====================================================================
        tip5 = rpc.call("getblockcount")
        mat5 = tip5 + 3
        ref5 = mat5 + 4
        ch5_id = hashlib.sha256(b"SHRINCVM07-REGTEST-FLOW5").digest()
        ann5 = oracle.announce_contract_event(
            "SHZ-REGTEST-FLOW5-UNATTESTED", spec_cov, cets,
            price_bits=20, maturity_height=mat5, refund_height=ref5, contract_id=ch5_id,
        )
        buffer_tree5, _ = build_dlc_buffer_taptree(
            mat5, ref5, [ann5.digests_for_cet(i) for i in range(len(cets))], long_xonly, short_xonly, quorum=3
        )
        f5_txid, f5_vout, f5_prev = fund_taptree(buffer_tree5, 1_205_000)

        lf_ref5 = buffer_tree5.leaves["REFUND_CLTV"]
        vin_ref5 = [TxIn(f5_txid, f5_vout, sequence=0xFFFFFFFE)]
        vout_ref5 = [TxOut(spec_cov.long_margin_sats, long_spk), TxOut(spec_cov.short_margin_sats, short_spk)]
        sh_ref5 = taproot_sighash(2, vin_ref5, vout_ref5, [f5_prev], 0, locktime=ref5, leaf_hash=lf_ref5.leaf_hash)
        rs1, rs0 = _sign_2of2_ordered(sh_ref5, long_sec, long_xonly, short_sec, short_xonly)
        m_ref5 = tx_metrics(
            2, vin_ref5, vout_ref5, [[rs1, rs0, lf_ref5.script, buffer_tree5.control_block("REFUND_CLTV")]], locktime=ref5
        )

        # Control 5a: Premature refund at ref5 - 1 -> REJECTED (non-final)!
        mine_to(ref5 - 1)
        r_c5a = submit_tx("F5_CTRL_PREMATURE_CLTV_REFUND", str(m_ref5["raw_hex"]), m_ref5, mine=False)
        assert not r_c5a["mempool_allowed"], r_c5a
        records.append(r_c5a)

        # At refund_height: CLTV Refund ACCEPTED & MINED returning exact initial margins!
        mine_to(ref5)
        r_ref5 = submit_tx("F5_UNATTESTED_CLTV_REFUND_SETTLED", str(m_ref5["raw_hex"]), m_ref5, mine=True)
        assert r_ref5["mempool_allowed"] and r_ref5["block_accepted"], r_ref5
        records.append(r_ref5)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        return {
            "evidence_class": "executed",
            "status": "PASS_SHRINCVM07_LN_DLC_NATIVE_CORE31",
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
            "upstream_shrincs_commit": ref_prov["commit"],
            "flow1_force_close_cet": {
                "compressed_cet_leaves": len(cets),
                "buffer_taptree_leaves": len(buffer_tree1.leaves),
                "winning_cet_index": win_idx,
                "winning_cet_leaf_bytes": buffer_compiled1[win_leaf_name].size_bytes,
                "winning_cet_control_block_bytes": len(buffer_tree1.control_block(win_leaf_name)),
                "winning_cet_vsize": r_cet_win["vsize"],
                "onchain_payout_sats": {
                    "long_sats": win_out.long_output_sats,
                    "short_sats": win_out.short_output_sats,
                    "fee_sats": win_out.miner_fee_sats,
                },
                "oracle_vote_sig_bytes": fc1_summary["oracle_verification"]["vote_sig_bytes"],
                "split_txid": r_split1["txid"],
                "cet_txid": r_cet_win["txid"],
            },
            "flow2_cooperative_close": {
                "mark_price_usd": 150_000,
                "long_sats": coop_split.long_sats,
                "short_sats": coop_split.short_sats,
                "vsize": r_coop["vsize"],
                "txid": r_coop["txid"],
            },
            "flow3_revocation_penalty": {
                "revoked_state_num": pen_verdict.revoked_state_num,
                "latest_state_num": pen_verdict.latest_state_num,
                "revoked_commit_txid": r_rev_commit["txid"],
                "penalty_sweep_txid": r_pen_ok["txid"],
                "penalty_sweep_vsize": r_pen_ok["vsize"],
                "swept_sats": 1_195_000,
            },
            "flow4_shrincs_equivocation_slash": {
                "reused_leaf_height": eq_wit["leaf_height"],
                "reused_leaf_index": eq_wit["leaf_index"],
                "conflict_chain": eq_wit["chain_index"],
                "digit_a": eq_wit["digit_a"],
                "digit_b": eq_wit["digit_b"],
                "bond_tree_meta": eq_meta,
                "assert_txid": r_a4["txid"],
                "slash_txid": r_eq_slash["txid"],
                "slash_vsize": r_eq_slash["vsize"],
            },
            "flow5_unattested_cltv_refund": {
                "refund_height": ref5,
                "refund_txid": r_ref5["txid"],
                "refund_vsize": r_ref5["vsize"],
                "returned_margins_sats": {
                    "long_sats": spec_cov.long_margin_sats,
                    "short_sats": spec_cov.short_margin_sats,
                },
            },
            "transactions": records,
            "summary": {
                "total_tx_checks": len(records),
                "positive_txs_mined": sum(1 for r in records if r.get("block_accepted")),
                "negative_controls_rejected": sum(1 for r in records if "_CTRL_" in r["id"] and not r["mempool_allowed"]),
                "all_positive_mempool_and_block_accepted": all(
                    r["mempool_allowed"] and r.get("block_accepted") for r in records if "_CTRL_" not in r["id"]
                ),
                "all_negative_controls_rejected": all(
                    not r["mempool_allowed"] for r in records if "_CTRL_" in r["id"]
                ),
            },
            "boundary_note": (
                "Unmodified Bitcoin Core 31.1.0 enforces the LN-DLC Split/Buffer Tx, 3-of-5 PQ OP_SHA256 "
                "hash-quorum CET unlocking, non-matching CET rejection, CLTV maturity/refund locks, CSV "
                "delayed force-close, 0-delay revocation penalty sweeps, and ~67 kvB BitVM2 "
                "Disprove_SHRINCS_EQUIVOCATION slashing natively within default mempool standardness "
                "(< 100 kvB). Per AGENTS.md, BIP-341 Taproot presigning/key-path outputs retain a residual "
                "secp256k1 ECC boundary until Bitcoin activates native PQ Tapscript verification / keypath-less "
                "covenants (e.g., BIP-360 P2MR + BIP-363 SHRINCS)."
            ),
        }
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


def run_full_ln_dlc_benchmark_and_write_receipt(
    output_path: Path | None = None,
    *,
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    rpc_port: int = DEFAULT_REGTEST_RPC_PORT,
) -> dict[str, Any]:
    """Run BOTH the 8-scenario simulation AND live Core 31.1 regtest, writing `ln_dlc.json`."""
    sim = run_ln_dlc_simulation(reference_path=reference_path)
    reg = run_ln_dlc_regtest(bitcoind_path=bitcoind_path, reference_path=reference_path, rpc_port=rpc_port)
    combined = {
        "campaign": "SHRINCVM-07",
        "protocol": "SatsHedgeZero_LN_DLC_on_SHRINCVM",
        "status": "PASS_SHRINCVM07_LN_DLC_SIMULATION_AND_NATIVE_CORE31",
        "evidence_class": "executed",
        "receipt_path": str(DEFAULT_RECEIPT_REL).replace("\\", "/"),
        "satshedgezero_modules_ported": [
            "shz-margin/src/lib.rs (InverseContractSpec, ZeroFeePolicy, CollateralAsset, round_half_even, dyadic CET compression)",
            "shz-margin/src/payoff.rs (exact breakpoint max-loss portfolio engine)",
            "shz-margin/src/liquidation_auction.rs (partial-liquidation Dutch auction tranche)",
            "shz-dlc/src/lib.rs (LnDlcSubchannel lifecycle, Buffer/Split tx, cooperative close & CET settlement)",
            "shz-hdc/src/lib.rs (3-of-5 HMAC-derived SHA-256 hash-quorum CET commitment matrix & CLTV refund)",
            "shz-pq/src/oracle.rs (3-of-5 enrolled PQ OraclePolicy, OracleStatement, equivocation verification)",
            "shz-pq-channel/src/lib.rs + signing_fence.rs (monotonic predecessor-chained channel states & durable signing fence)",
        ],
        "simulation": sim,
        "regtest_core31": reg,
    }
    out = output_path or (ROOT / DEFAULT_RECEIPT_REL)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(combined, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return combined


def main() -> int:
    report = run_full_ln_dlc_benchmark_and_write_receipt()
    print(
        json.dumps(
            {
                "status": report["status"],
                "simulation_summary": report["simulation"]["summary"],
                "regtest_summary": report["regtest_core31"]["summary"],
                "receipt_path": report["receipt_path"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
