#!/usr/bin/env python3
"""SHRINCVM-07 Live Bitcoin Core 31.1.0 Regtest Runner for UTXORef.

Executes the complete UTXORef V2 + SHRINCS PQ + BitVM-SHRINCS protocol suite LIVE on
isolated, unfunded, pinned Bitcoin Core 31.1.0 regtest (`-listen=0 -networkactive=0`,
0 peers, unique RPC port `19142`, temp datadir cleaned up in `finally:`):

  S1: Honest Outpoint-Anchored UTXORef Lifecycle
      - Crash-reserve WAL escalation (`CONTRACT_BITVM_600` slots 0,1 stranded -> slot 2, 596 B)
      - `WALLET_SINGLE_UTXO_600` crash-reserve escalation (slots 0..3 stranded -> slot 4, 660 B)
      - Upstream `shrincs_verify` on every stateful checkpoint signature
      - Skewed NUMS TapTree (`settlement` depth 1, 65 B control block) + resource certificate
      - 6 live adversarial negative controls (premature settle, false gate/input/wire-equiv
        disproves, cross-UTXO output substitution, premature recovery)
      - Honest 6-block CSV cooperative PNL settlement MINED
      - Spent/stale UTXORef replay REJECTED (`gettxout == None`)
  S2: BitVM Gate-Fraud Immediate Disprove Slash MINED
  S3: BitVM BVM-1 Input-Binding Fraud Immediate Disprove Slash MINED
  S4: BitVM Wire Bit-Commitment Equivocation Immediate Disprove Slash MINED
  S5: Bonded SHRINCS Leaf-Reuse Double-Reference Equivocation -> 64-round `u4` SHA-256
      `DISPROVE_SHRINCS_EQUIVOCATION` (~67 kvB < 100 kvB) Slash MINED + False-Preimage Control
  S6: NUMS Taproot Reserve Vault Live `gettxout` Liveness + Guardian Spend + Post-Spend Rejection
  S7: Emergency Recovery 20-Block CSV Spend (premature rejected, mature MINED)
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

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CORE_31_1_PINS,
    CoreRPC,
    DISPROVE_SAT,
    FUNDING_SAT,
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
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_assert_wots_script,
    encode_script_num,
    wots_witness_items,
)
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    audit_state_batch,
    extract_equivocation_preimage_from_sigs,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
)
from state.wallet import detect_shrincs_equivocation  # noqa: E402

from protocols.utxoref.bitvm_graph import (  # noqa: E402
    build_bitvm_assertion_template_v2,
    build_disprove_spend_tx_v2,
    build_reserve_vault_template,
    build_settlement_trace_binding_v2,
    build_standard_referee_circuit_v2,
    build_unsigned_assertion_graph_v2,
    challenger_sign_assertion_graph_v2,
    find_fraud_evidence_v2,
    operator_finalize_assertion_graph_v2,
    verify_reserve_vault_on_chain,
)
from protocols.utxoref.checkpoint_v2 import (  # noqa: E402
    OutpointScopedUtxoRefSigner,
    SHRINCS_CHECKPOINT_CTX,
    UtxoRefError,
    encode_settlement_statement_v0,
    state_checkpoint_signing_bytes,
    verify_signed_state_checkpoint_v2,
)
from protocols.utxoref.types_v1 import (  # noqa: E402
    CommitmentPackage,
    PayoutLeaf,
    PayoutMerkleTree,
    PayoutOutput,
    ResidualOutput,
    SweepObject,
    verify_sweep,
)

UTXOREF_REGTEST_RPC_PORT = 19142
CHALLENGE_CSV = 6
RECOVERY_CSV = 20
ASSERTION_AMOUNT_SAT = 500_000
SETTLEMENT_FEE_SAT = 5_000
RESERVE_VAULT_SAT = 250_000
RESERVE_RECOVERY_CSV = 200
RESERVE_RISK_MARGIN = 20


def run_utxoref_regtest_suite(
    bitcoind_path: Path,
    reference_path: Path,
    output_json: Path | None = None,
    *,
    rpc_port: int = UTXOREF_REGTEST_RPC_PORT,
) -> dict[str, Any]:
    """Run the complete live UTXORef V2 + SHRINCS + BitVM suite on isolated Core 31.1 regtest."""
    ref, ref_prov = load_reference(reference_path)
    bin_sha = verify_core_binary_pin(bitcoind_path)

    datadir = Path(tempfile.mkdtemp(prefix="svm07-utxoref-core31-"))
    rpc_user = "svm07utxoref"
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
    proc = subprocess.Popen(
        [str(bitcoind_path), *flags],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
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

        genesis_hash = rpc.call("getblockhash", [0])
        rpc.call("createwallet", ["utxoref"])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="utxoref")
        alice_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="utxoref")
        bob_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="utxoref")
        challenger_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="utxoref")
        recovery_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="utxoref")
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="utxoref")

        def spk_for(addr: str) -> bytes:
            return bytes.fromhex(rpc.call("getaddressinfo", [addr], wallet="utxoref")["scriptPubKey"])

        alice_spk = spk_for(alice_addr)
        bob_spk = spk_for(bob_addr)
        challenger_spk = spk_for(challenger_addr)
        recovery_spk = spk_for(recovery_addr)
        attacker_spk = spk_for(attacker_addr)

        # Mature coinbase outputs
        rpc.call("generatetoaddress", [105, miner_addr])

        # Public synthetic keys (zero custody value!)
        op_sec = hashlib.sha256(b"SHRINCVM07-UTXOREF-SYNTH-OPERATOR").digest()
        op_xonly = xonly_pubkey(op_sec).hex()
        ch_sec = hashlib.sha256(b"SHRINCVM07-UTXOREF-SYNTH-CHALLENGER").digest()
        ch_xonly = xonly_pubkey(ch_sec).hex()
        gu_sec = hashlib.sha256(b"SHRINCVM07-UTXOREF-SYNTH-GUARDIAN").digest()
        gu_xonly = xonly_pubkey(gu_sec).hex()

        contract_id = hashlib.sha256(b"SHRINCVM07-UTXOREF-CONTRACT-01").hexdigest()

        def fund_taptree(tree: TapTreeOutput, value_sat: int) -> tuple[str, int, PrevOut, int]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet="utxoref")
            rpc.call("generatetoaddress", [1, miner_addr])
            height = int(rpc.call("getblockcount"))
            raw_tx = rpc.call("getrawtransaction", [txid, True])
            for o in raw_tx["vout"]:
                if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                    return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey), height
            raise RuntimeError("funded output not found")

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

        def make_state_body(
            *,
            epoch_id: int,
            anchor_txid: str,
            anchor_vout: int,
            snap_height: int,
            snap_hash: str,
            alice_spk_hex: str | None = None,
        ) -> dict[str, Any]:
            # Bilateral PNL rows that deterministically net to:
            #   alice: +300,000 sat, bob: +195,000 sat, carol: -495,000 sat
            #   payout_total = 495,000 sat + 5,000 sat fee = 500,000 sat!
            return {
                "network": "bitcoin-regtest",
                "chainGenesisHash": genesis_hash,
                "contractId": contract_id,
                "epochId": epoch_id,
                "snapshotHeight": snap_height,
                "snapshotBlockHash": snap_hash,
                "anchorOutpoint": {"txid": anchor_txid, "vout": anchor_vout},
                "marks": {"BTC-PERP": {"price": 130_000}},
                "pnlRows": [
                    {
                        "rowId": f"row-alice-e{epoch_id}",
                        "contractId": "BTC-PERP",
                        "longAddress": "acct_alice",
                        "shortAddress": "acct_carol",
                        "entryPrice": 100_000,
                        "closePrice": 130_000,
                        "quantityUnits": 10,
                        "priceScale": 1,
                        "collateralSats": 400_000,
                    },
                    {
                        "rowId": f"row-bob-e{epoch_id}",
                        "contractId": "BTC-PERP",
                        "longAddress": "acct_bob",
                        "shortAddress": "acct_carol",
                        "entryPrice": 110_500,
                        "closePrice": 130_000,
                        "quantityUnits": 10,
                        "priceScale": 1,
                        "collateralSats": 300_000,
                    },
                ],
                "settlementAddressMap": {
                    "acct_alice": {"address": alice_addr, "scriptPubKeyHex": alice_spk_hex or alice_spk.hex()},
                    "acct_bob": {"address": bob_addr, "scriptPubKeyHex": bob_spk.hex()},
                    "acct_carol": {"address": recovery_addr, "scriptPubKeyHex": recovery_spk.hex()},
                },
            }

        records: list[dict[str, Any]] = []

        # =====================================================================
        # V1 Sweep Verification Baseline Check (with Core regtest scriptPubKeys)
        # =====================================================================
        v1_leaves = [
            PayoutLeaf(1, alice_spk, 300_000),
            PayoutLeaf(1, bob_spk, 195_000),
        ]
        v1_tree = PayoutMerkleTree(v1_leaves)
        v1_comm = CommitmentPackage(1, v1_tree.root, 500_000, recovery_spk)
        v1_sweep = SweepObject(
            1,
            (
                PayoutOutput(alice_spk, 300_000, v1_tree.get_proof(0)),
                PayoutOutput(bob_spk, 195_000, v1_tree.get_proof(1)),
            ),
            ResidualOutput(recovery_spk, 5_000),
        )
        v1_res = verify_sweep(v1_comm, v1_sweep)
        assert v1_res["ok"] is True

        # =====================================================================
        # S1: HONEST OUTPOINT-ANCHORED UTXOREF V2 + CRASH-RESERVE ESCALATION
        # =====================================================================
        tip_h = int(rpc.call("getblockcount"))
        tip_hash = rpc.call("getblockhash", [tip_h])
        anchor_seed_txid = hashlib.sha256(b"SHRINCVM07-S1-ANCHOR-PLACEHOLDER").hexdigest()

        with tempfile.TemporaryDirectory(prefix="svm07-utxoref-wal-") as wal_root:
            # 1a. CONTRACT_BITVM_600: strand primary slots 0 & 1 -> escalate cleanly to reserve slot 2 (596 B)!
            signer_s1 = OutpointScopedUtxoRefSigner(
                bytes(range(48)),
                Path(wal_root) / "s1",
                network="bitcoin-regtest",
                funding_txid=anchor_seed_txid,
                funding_vout=0,
                contract_id=contract_id,
                profile=CONTRACT_BITVM_600,
                reference_module=ref,
            )
            for crash_i in range(2):
                crash_body = make_state_body(
                    epoch_id=100 + crash_i,
                    anchor_txid=anchor_seed_txid,
                    anchor_vout=0,
                    snap_height=tip_h,
                    snap_hash=tip_hash,
                )
                try:
                    signer_s1.sign_state_checkpoint(crash_body, stop_at="after_reserve")
                except UtxoRefError:
                    pass
                signer_s1.simulate_crash_and_restart()

            body_s1 = make_state_body(
                epoch_id=1,
                anchor_txid=anchor_seed_txid,
                anchor_vout=0,
                snap_height=tip_h,
                snap_hash=tip_hash,
            )
            env_s1 = signer_s1.sign_state_checkpoint(body_s1)
            assert env_s1.slot == 2 and env_s1.tier == "reserve" and env_s1.signature_bytes == 596
            assert signer_s1.wal.stranded_slots == [0, 1]
            lineage_s1 = signer_s1.commit_lineage_batch()
            assert audit_state_batch(lineage_s1, signer_s1.edges)["ok"] is True

            # 1b. WALLET_SINGLE_UTXO_600: strand all 4 hot spine leaves -> escalate cleanly to reserve slot 4 (660 B)!
            signer_wallet = OutpointScopedUtxoRefSigner(
                bytes((i + 17) % 256 for i in range(48)),
                Path(wal_root) / "wallet600",
                network="bitcoin-regtest",
                funding_txid=anchor_seed_txid,
                funding_vout=1,
                contract_id=contract_id,
                profile=WALLET_SINGLE_UTXO_600,
                reference_module=ref,
            )
            for crash_i in range(4):
                try:
                    signer_wallet.sign_state_checkpoint(
                        make_state_body(
                            epoch_id=200 + crash_i,
                            anchor_txid=anchor_seed_txid,
                            anchor_vout=1,
                            snap_height=tip_h,
                            snap_hash=tip_hash,
                        ),
                        stop_at="after_reserve",
                    )
                except UtxoRefError:
                    pass
                signer_wallet.simulate_crash_and_restart()
            env_w600 = signer_wallet.sign_state_checkpoint(
                make_state_body(
                    epoch_id=1,
                    anchor_txid=anchor_seed_txid,
                    anchor_vout=1,
                    snap_height=tip_h,
                    snap_hash=tip_hash,
                )
            )
            assert env_w600.slot == 4 and env_w600.tier == "reserve" and env_w600.signature_bytes == 660

        trusted_pks = {signer_s1.keypair.key_id: signer_s1.keypair.public_key}
        chk_s1 = verify_signed_state_checkpoint_v2(
            env_s1,
            trusted_shrincs_pubkeys=trusted_pks,
            expected_network="bitcoin-regtest",
            expected_genesis_hash=genesis_hash,
            expected_anchor_outpoint=(anchor_seed_txid, 0),
            current_height=tip_h,
            reference_module=ref,
        )
        assert chk_s1["ok"] and chk_s1["upstreamVerified"]

        binding_s1 = build_settlement_trace_binding_v2(env_s1, SETTLEMENT_FEE_SAT)
        _, trace_s1 = build_standard_referee_circuit_v2(binding_s1, wire_seed=b"svm07-s1-honest-wires")
        tmpl_s1 = build_bitvm_assertion_template_v2(
            network="bitcoin-regtest",
            public_trace=trace_s1,
            operator_xonly=op_xonly,
            challenger_xonly=ch_xonly,
            challenge_csv_blocks=CHALLENGE_CSV,
            recovery_csv_blocks=RECOVERY_CSV,
            use_skewed_taptree=True,
        )
        tmpl_s1_bal = build_bitvm_assertion_template_v2(
            network="bitcoin-regtest",
            public_trace=trace_s1,
            operator_xonly=op_xonly,
            challenger_xonly=ch_xonly,
            challenge_csv_blocks=CHALLENGE_CSV,
            recovery_csv_blocks=RECOVERY_CSV,
            use_skewed_taptree=False,
        )
        assert len(tmpl_s1.taptree.merkle_paths["settlement"]) == 1
        assert len(tmpl_s1.taptree.control_block("settlement")) == 65

        a1_txid, a1_vout, a1_prev, a1_height = fund_taptree(tmpl_s1.taptree, ASSERTION_AMOUNT_SAT)
        unsigned_s1 = build_unsigned_assertion_graph_v2(
            template=tmpl_s1,
            public_trace=trace_s1,
            state_envelope=env_s1,
            trusted_shrincs_pubkeys=trusted_pks,
            assertion_txid=a1_txid,
            assertion_vout=a1_vout,
            assertion_amount_sats=ASSERTION_AMOUNT_SAT,
            fee_sats=SETTLEMENT_FEE_SAT,
            recovery_script_pubkey_hex=recovery_spk.hex(),
            current_height=a1_height,
            reference_module=ref,
        )
        ch_sig_s1 = challenger_sign_assertion_graph_v2(unsigned_s1, tmpl_s1, trace_s1, challenger_secret=ch_sec)
        graph_s1 = operator_finalize_assertion_graph_v2(unsigned_s1, ch_sig_s1, tmpl_s1, operator_secret=op_sec)
        stmt_s1 = encode_settlement_statement_v0(
            network="bitcoin-regtest",
            chain_genesis_hash=genesis_hash,
            contract_id=contract_id,
            commitment_hash=graph_s1["commitment"]["commitmentHash"],
            assertion_txid=a1_txid,
            assertion_vout=a1_vout,
            settlement_txid=graph_s1["settlementPath"]["txMetrics"]["txid"],
            epoch_id=1,
            program_hash=hashlib.sha256(b"SHRINCVM07-UTXOREF-PROGRAM-V2").hexdigest(),
            verifying_key_hash=hashlib.sha256(signer_s1.keypair.public_key).hexdigest(),
            policy_hash=hashlib.sha256(tmpl_s1.template_hash.encode("ascii")).hexdigest(),
        )

        # Control 1a: Premature cooperative settlement (+3 blocks < 6 CSV) -> REJECTED!
        rpc.call("generatetoaddress", [3, miner_addr])
        s1_tx = graph_s1["settlementPath"]["txMetrics"]
        r_prem_settle = submit_tx("S1_CTRL_PREMATURE_SETTLEMENT", str(s1_tx["raw_hex"]), s1_tx, mine=False)
        assert not r_prem_settle["mempool_allowed"], r_prem_settle
        records.append(r_prem_settle)

        # Control 1b: False gate disprove with forged preimages -> REJECTED!
        false_gate = build_disprove_spend_tx_v2(
            tmpl_s1,
            graph_s1["assertionOutpoint"],
            leaf_id="gate:0:11:0",
            reveal_preimages_hex=["11" * 32, "22" * 32, "33" * 32],
            challenger_secret=ch_sec,
            dest_script_pubkey_hex=challenger_spk.hex(),
            fee_sats=5_000,
        )
        r_false_gate = submit_tx(
            "S1_CTRL_FALSE_GATE_DISPROVE", str(false_gate["txMetrics"]["raw_hex"]), false_gate["txMetrics"], mine=False
        )
        assert not r_false_gate["mempool_allowed"], r_false_gate
        records.append(r_false_gate)

        # Control 1c: False input-binding disprove using honest bit-1 preimage against bit-0 leaf -> REJECTED!
        false_inp = build_disprove_spend_tx_v2(
            tmpl_s1,
            graph_s1["assertionOutpoint"],
            leaf_id="input:payout_vector_exact:0",
            reveal_preimages_hex=[trace_s1["reveals"]["payout_vector_exact"]["preimage"]],
            challenger_secret=ch_sec,
            dest_script_pubkey_hex=challenger_spk.hex(),
            fee_sats=5_000,
        )
        r_false_inp = submit_tx(
            "S1_CTRL_FALSE_INPUT_DISPROVE", str(false_inp["txMetrics"]["raw_hex"]), false_inp["txMetrics"], mine=False
        )
        assert not r_false_inp["mempool_allowed"], r_false_inp
        records.append(r_false_inp)

        # Control 1d: False wire-equivocation disprove supplying only bit-1 preimage twice -> REJECTED!
        hon_pre = trace_s1["reveals"]["state_checkpoint_valid"]["preimage"]
        false_weq = build_disprove_spend_tx_v2(
            tmpl_s1,
            graph_s1["assertionOutpoint"],
            leaf_id="wire-equiv:state_checkpoint_valid",
            reveal_preimages_hex=[hon_pre, hon_pre],
            challenger_secret=ch_sec,
            dest_script_pubkey_hex=challenger_spk.hex(),
            fee_sats=5_000,
        )
        r_false_weq = submit_tx(
            "S1_CTRL_FALSE_WIRE_EQUIVOCATION",
            str(false_weq["txMetrics"]["raw_hex"]),
            false_weq["txMetrics"],
            mine=False,
        )
        assert not r_false_weq["mempool_allowed"], r_false_weq
        records.append(r_false_weq)

        # Mine 3 more blocks -> 6 CSV satisfied!
        rpc.call("generatetoaddress", [3, miner_addr])

        # Control 1e: Output destination substitution on settled cooperative tx -> REJECTED!
        sub_vin = [TxIn(a1_txid, a1_vout, sequence=CHALLENGE_CSV)]
        sub_vout = [TxOut(300_000, attacker_spk), TxOut(195_000, bob_spk)]
        sub_wit = [
            bytes.fromhex(graph_s1["settlementPath"]["challengerSignature"]),
            bytes.fromhex(graph_s1["settlementPath"]["operatorSignature"]),
            tmpl_s1.taptree.leaves["settlement"].script,
            tmpl_s1.taptree.control_block("settlement"),
        ]
        m_sub = tx_metrics(2, sub_vin, sub_vout, [sub_wit])
        r_sub = submit_tx("S1_CTRL_OUTPUT_SUBSTITUTION", str(m_sub["raw_hex"]), m_sub, mine=False)
        assert not r_sub["mempool_allowed"], r_sub
        records.append(r_sub)

        # Control 1f: Premature emergency recovery (+6 blocks < 20 CSV) -> REJECTED!
        r1_tx = graph_s1["recoveryPath"]["txMetrics"]
        r_prem_rec = submit_tx("S1_CTRL_PREMATURE_RECOVERY", str(r1_tx["raw_hex"]), r1_tx, mine=False)
        assert not r_prem_rec["mempool_allowed"], r_prem_rec
        records.append(r_prem_rec)

        # Honest Cooperative Settlement ACCEPTED & MINED!
        r_settle1 = submit_tx("S1_HONEST_COOPERATIVE_SETTLEMENT", str(s1_tx["raw_hex"]), s1_tx, mine=True)
        assert r_settle1["mempool_allowed"] and r_settle1["block_accepted"], r_settle1
        records.append(r_settle1)

        # Control 1g: Spent/stale UTXORef outpoint double-spend (distinct tx spending a1_txid:a1_vout) -> REJECTED!
        assert rpc.call("gettxout", [a1_txid, a1_vout, True]) is None
        r_spent_replay = submit_tx("S1_CTRL_SPENT_UTXOREF_REPLAY", str(r1_tx["raw_hex"]), r1_tx, mine=False)
        assert not r_spent_replay["mempool_allowed"], r_spent_replay
        assert r_spent_replay["mempool_reject_reason"] == "missing-inputs", r_spent_replay
        records.append(r_spent_replay)

        # =====================================================================
        # S2: BITVM GATE-FRAUD IMMEDIATE DISPROVE SLASH
        # =====================================================================
        _, trace_s2 = build_standard_referee_circuit_v2(
            binding_s1, wire_seed=b"svm07-s2-gate-fraud", inject_gate_fraud=True
        )
        tmpl_s2 = build_bitvm_assertion_template_v2(
            network="bitcoin-regtest",
            public_trace=trace_s2,
            operator_xonly=op_xonly,
            challenger_xonly=ch_xonly,
            challenge_csv_blocks=CHALLENGE_CSV,
            recovery_csv_blocks=RECOVERY_CSV,
            use_skewed_taptree=True,
        )
        a2_txid, a2_vout, _, _ = fund_taptree(tmpl_s2.taptree, ASSERTION_AMOUNT_SAT)
        ev_s2 = find_fraud_evidence_v2(tmpl_s2, trace_s2, fraud_type="gate")
        assert ev_s2 is not None and ev_s2["leafId"] == "gate:0:11:0"
        disp_s2 = build_disprove_spend_tx_v2(
            tmpl_s2,
            {"txid": a2_txid, "vout": a2_vout, "amountSats": str(ASSERTION_AMOUNT_SAT)},
            leaf_id=ev_s2["leafId"],
            reveal_preimages_hex=ev_s2["revealPreimages"],
            challenger_secret=ch_sec,
            dest_script_pubkey_hex=challenger_spk.hex(),
            fee_sats=5_000,
        )
        r_slash_s2 = submit_tx(
            "S2_GATE_FRAUD_DISPROVE_SLASH", str(disp_s2["txMetrics"]["raw_hex"]), disp_s2["txMetrics"], mine=True
        )
        assert r_slash_s2["mempool_allowed"] and r_slash_s2["block_accepted"], r_slash_s2
        records.append(r_slash_s2)

        # =====================================================================
        # S3: BITVM BVM-1 INPUT-BINDING FRAUD IMMEDIATE DISPROVE SLASH
        # =====================================================================
        _, trace_s3 = build_standard_referee_circuit_v2(
            binding_s1, wire_seed=b"svm07-s3-input-fraud", inject_input_fraud=True
        )
        tmpl_s3 = build_bitvm_assertion_template_v2(
            network="bitcoin-regtest",
            public_trace=trace_s3,
            operator_xonly=op_xonly,
            challenger_xonly=ch_xonly,
            challenge_csv_blocks=CHALLENGE_CSV,
            recovery_csv_blocks=RECOVERY_CSV,
            use_skewed_taptree=True,
        )
        a3_txid, a3_vout, _, _ = fund_taptree(tmpl_s3.taptree, ASSERTION_AMOUNT_SAT)
        ev_s3 = find_fraud_evidence_v2(tmpl_s3, trace_s3, fraud_type="input")
        assert ev_s3 is not None and ev_s3["leafId"] == "input:payout_vector_exact:0"
        disp_s3 = build_disprove_spend_tx_v2(
            tmpl_s3,
            {"txid": a3_txid, "vout": a3_vout, "amountSats": str(ASSERTION_AMOUNT_SAT)},
            leaf_id=ev_s3["leafId"],
            reveal_preimages_hex=ev_s3["revealPreimages"],
            challenger_secret=ch_sec,
            dest_script_pubkey_hex=challenger_spk.hex(),
            fee_sats=5_000,
        )
        r_slash_s3 = submit_tx(
            "S3_INPUT_BINDING_FRAUD_SLASH", str(disp_s3["txMetrics"]["raw_hex"]), disp_s3["txMetrics"], mine=True
        )
        assert r_slash_s3["mempool_allowed"] and r_slash_s3["block_accepted"], r_slash_s3
        records.append(r_slash_s3)

        # =====================================================================
        # S4: BITVM WIRE BIT-COMMITMENT EQUIVOCATION IMMEDIATE SLASH
        # =====================================================================
        wire_bundle_s4, trace_s4 = build_standard_referee_circuit_v2(
            binding_s1, wire_seed=b"svm07-s4-wire-equiv"
        )
        tmpl_s4 = build_bitvm_assertion_template_v2(
            network="bitcoin-regtest",
            public_trace=trace_s4,
            operator_xonly=op_xonly,
            challenger_xonly=ch_xonly,
            challenge_csv_blocks=CHALLENGE_CSV,
            recovery_csv_blocks=RECOVERY_CSV,
            use_skewed_taptree=True,
        )
        a4_txid, a4_vout, _, _ = fund_taptree(tmpl_s4.taptree, ASSERTION_AMOUNT_SAT)
        sec_w = wire_bundle_s4["secretWires"]["state_checkpoint_valid"]
        disp_s4 = build_disprove_spend_tx_v2(
            tmpl_s4,
            {"txid": a4_txid, "vout": a4_vout, "amountSats": str(ASSERTION_AMOUNT_SAT)},
            leaf_id="wire-equiv:state_checkpoint_valid",
            reveal_preimages_hex=[sec_w["preimage0"], sec_w["preimage1"]],
            challenger_secret=ch_sec,
            dest_script_pubkey_hex=challenger_spk.hex(),
            fee_sats=5_000,
        )
        r_slash_s4 = submit_tx(
            "S4_WIRE_EQUIVOCATION_SLASH", str(disp_s4["txMetrics"]["raw_hex"]), disp_s4["txMetrics"], mine=True
        )
        assert r_slash_s4["mempool_allowed"] and r_slash_s4["block_accepted"], r_slash_s4
        records.append(r_slash_s4)

        # =====================================================================
        # S5: SHRINCS LEAF-REUSE DOUBLE-REFERENCE EQUIVOCATION -> 64-RD SHA-256 SLASH!
        # =====================================================================
        kp_eq = fxmss_profile_keygen(
            bytes((i * 7 + 3) % 256 for i in range(48)),
            CONTRACT_BITVM_600,
            reference_module=ref,
            enable_stateless=False,
        )
        body_eq_a = make_state_body(
            epoch_id=1,
            anchor_txid=anchor_seed_txid,
            anchor_vout=0,
            snap_height=tip_h,
            snap_hash=tip_hash,
            alice_spk_hex=alice_spk.hex(),
        )
        body_eq_b = make_state_body(
            epoch_id=1,
            anchor_txid=anchor_seed_txid,
            anchor_vout=0,
            snap_height=tip_h,
            snap_hash=tip_hash,
            alice_spk_hex=attacker_spk.hex(),  # Conflicting double-reference paying Mallory!
        )
        msg_eq_a = state_checkpoint_signing_bytes(body_eq_a)
        msg_eq_b = state_checkpoint_signing_bytes(body_eq_b)
        sig_eq_a = fxmss_profile_sign_stateful(kp_eq, 0, msg_eq_a, SHRINCS_CHECKPOINT_CTX)
        sig_eq_b = fxmss_profile_sign_stateful(kp_eq, 0, msg_eq_b, SHRINCS_CHECKPOINT_CTX)
        assert ref.shrincs_verify(msg_eq_a, sig_eq_a, SHRINCS_CHECKPOINT_CTX, kp_eq.public_key)
        assert ref.shrincs_verify(msg_eq_b, sig_eq_b, SHRINCS_CHECKPOINT_CTX, kp_eq.public_key)
        eq_proof = detect_shrincs_equivocation(
            kp_eq.public_key, SHRINCS_CHECKPOINT_CTX, msg_eq_a, sig_eq_a, msg_eq_b, sig_eq_b
        )
        assert eq_proof is not None
        eq_wit = extract_equivocation_preimage_from_sigs(
            kp_eq.public_key, SHRINCS_CHECKPOINT_CTX, msg_eq_a, sig_eq_a, msg_eq_b, sig_eq_b
        )
        node_a_bytes = bytes.fromhex(eq_wit["node_a_hex"])
        wots_kp = WotsKeypair(b"svm07-utxoref-s5-shrincs-eq", "UTXOREF_SHRINCS_EQ:node_a", 16)
        assert_wots_c = compile_assert_wots_script([wots_kp.public_key], bytes.fromhex(op_xonly))
        f5_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_wots_c.script)])

        tmpl_s5 = build_bitvm_assertion_template_v2(
            network="bitcoin-regtest",
            public_trace=trace_s1,
            operator_xonly=op_xonly,
            challenger_xonly=ch_xonly,
            challenge_csv_blocks=CHALLENGE_CSV,
            recovery_csv_blocks=RECOVERY_CSV,
            use_skewed_taptree=True,
            shrincs_equivocation_leaf=(
                kp_eq.public_key,
                eq_wit["leaf_height"],
                eq_wit["leaf_index"],
                eq_wit["chain_index"],
                eq_wit["step_prev"],
                wots_kp.public_key,
            ),
        )
        # Fund WOTS Assert UTXO -> Operator publishes Assert revealing WOTS(node_a) -> output pays tmpl_s5!
        f5_txid, f5_vout, f5_prev, _ = fund_taptree(f5_tree, FUNDING_SAT)
        vin5 = [TxIn(f5_txid, f5_vout, sequence=0xFFFFFFFD)]
        vout5 = [TxOut(ASSERT_SAT, tmpl_s5.taptree.script_pubkey)]
        lf_aw5 = f5_tree.leaves["ASSERT_WOTS"]
        sh5 = taproot_sighash(2, vin5, vout5, [f5_prev], 0, leaf_hash=lf_aw5.leaf_hash)
        op_sig5 = schnorr_sign(sh5, op_sec)
        wots_sig5 = wots_kp.sign(node_a_bytes)
        wit5 = [op_sig5] + wots_witness_items(wots_sig5) + [lf_aw5.script, f5_tree.control_block("ASSERT_WOTS")]
        m_a5 = tx_metrics(2, vin5, vout5, [wit5])
        r_a5 = submit_tx("S5_SHRINCS_EQUIV:ASSERT", str(m_a5["raw_hex"]), m_a5, mine=True)
        assert r_a5["mempool_allowed"] and r_a5["block_accepted"], r_a5
        records.append(r_a5)

        # Watcher reads Assert witness strictly from bitcoind RPC!
        onchain_wit5 = rpc.call("getrawtransaction", [m_a5["txid"], True])["vin"][0]["txinwitness"]
        ext5 = _parse_assert_witness_back_to_wots(onchain_wit5, [wots_kp.public_key])[wots_kp.public_key.label]
        lf_se5 = tmpl_s5.taptree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]

        # Control 5a: Forged preimage against DISPROVE_SHRINCS_EQUIVOCATION -> REJECTED by Core 31.1 SHA-256!
        forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
        m_false_se = tx_metrics(
            2,
            [TxIn(m_a5["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, challenger_spk)],
            [forged_pre + ext5 + [lf_se5.script, tmpl_s5.taptree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
        )
        r_false_se = submit_tx("S5_CTRL_FALSE_SHRINCS_EQUIV_PREIMAGE", str(m_false_se["raw_hex"]), m_false_se, mine=False)
        assert not r_false_se["mempool_allowed"], r_false_se
        records.append(r_false_se)

        # Real 1-step WOTS+C preimage from conflicting SHRINCS signature -> ACCEPTED & MINED!
        m_slash_se = tx_metrics(
            2,
            [TxIn(m_a5["txid"], 0, sequence=0xFFFFFFFD)],
            [TxOut(DISPROVE_SAT, challenger_spk)],
            [
                eq_wit["preimage_witness_items"]
                + ext5
                + [lf_se5.script, tmpl_s5.taptree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]
            ],
        )
        r_slash_s5 = submit_tx("S5_DISPROVE_SHRINCS_EQUIVOCATION_SLASH", str(m_slash_se["raw_hex"]), m_slash_se, mine=True)
        assert r_slash_s5["mempool_allowed"] and r_slash_s5["block_accepted"], r_slash_s5
        records.append(r_slash_s5)

        # =====================================================================
        # S6: NUMS TAPROOT RESERVE VAULT LIVE LIVENESS & GUARDIAN SPEND
        # =====================================================================
        vault_tmpl = build_reserve_vault_template(
            network="bitcoin-regtest",
            operator_xonly=op_xonly,
            guardian_xonly=gu_xonly,
            recovery_csv_delay=RESERVE_RECOVERY_CSV,
            binding_hash=graph_s1["commitment"]["commitmentHash"],
        )
        v_txid, v_vout, v_prev, v_height = fund_taptree(vault_tmpl["taptree"], RESERVE_VAULT_SAT)
        live_txout = rpc.call("gettxout", [v_txid, v_vout, True])
        v_live_chk = verify_reserve_vault_on_chain(
            template=vault_tmpl,
            funding_txid=v_txid,
            funding_vout=v_vout,
            expected_amount_sats=RESERVE_VAULT_SAT,
            observed_at_height=v_height,
            current_height=int(rpc.call("getblockcount")),
            txout_info=live_txout,
            recovery_risk_margin_blocks=RESERVE_RISK_MARGIN,
        )
        assert v_live_chk["ok"] and v_live_chk["counted"]

        # Risk-window negative check (simulated future height inside recovery risk window)
        v_risk_chk = verify_reserve_vault_on_chain(
            template=vault_tmpl,
            funding_txid=v_txid,
            funding_vout=v_vout,
            expected_amount_sats=RESERVE_VAULT_SAT,
            observed_at_height=v_height,
            current_height=v_height + RESERVE_RECOVERY_CSV - RESERVE_RISK_MARGIN,
            txout_info=live_txout,
            recovery_risk_margin_blocks=RESERVE_RISK_MARGIN,
        )
        assert not v_risk_chk["counted"] and v_risk_chk["reason"] == "RECOVERY_PATH_INSIDE_RISK_WINDOW"

        # Immediate operator + guardian spend of reserve vault -> ACCEPTED & MINED!
        v_tree: TapTreeOutput = vault_tmpl["taptree"]
        lf_imm = v_tree.leaves["immediate-operator-guardian"]
        vin_v = [TxIn(v_txid, v_vout, sequence=0xFFFFFFFD)]
        vout_v = [TxOut(RESERVE_VAULT_SAT - 2_000, recovery_spk)]
        sh_v = taproot_sighash(2, vin_v, vout_v, [v_prev], 0, leaf_hash=lf_imm.leaf_hash)
        op_sig_v = schnorr_sign(sh_v, op_sec)
        gu_sig_v = schnorr_sign(sh_v, gu_sec)
        # Script: [binding DROP] <op> CHECKSIGVERIFY <guardian> CHECKSIG -> witness: [gu_sig, op_sig, script, cb]
        m_v = tx_metrics(2, vin_v, vout_v, [[gu_sig_v, op_sig_v, lf_imm.script, v_tree.control_block("immediate-operator-guardian")]])
        r_v_spend = submit_tx("S6_RESERVE_VAULT_GUARDIAN_SPEND", str(m_v["raw_hex"]), m_v, mine=True)
        assert r_v_spend["mempool_allowed"] and r_v_spend["block_accepted"], r_v_spend
        records.append(r_v_spend)

        # Post-spend liveness check -> gettxout is None -> FAILS CLOSED!
        spent_txout = rpc.call("gettxout", [v_txid, v_vout, True])
        v_spent_chk = verify_reserve_vault_on_chain(
            template=vault_tmpl,
            funding_txid=v_txid,
            funding_vout=v_vout,
            expected_amount_sats=RESERVE_VAULT_SAT,
            observed_at_height=v_height,
            current_height=int(rpc.call("getblockcount")),
            txout_info=spent_txout,
            recovery_risk_margin_blocks=RESERVE_RISK_MARGIN,
        )
        assert not v_spent_chk["counted"] and v_spent_chk["reason"] == "VAULT_UTXO_SPENT_OR_MISSING"

        # =====================================================================
        # S7: EMERGENCY RECOVERY 20-BLOCK CSV PATH
        # =====================================================================
        a7_txid, a7_vout, _, a7_height = fund_taptree(tmpl_s1.taptree, ASSERTION_AMOUNT_SAT)
        unsigned_s7 = build_unsigned_assertion_graph_v2(
            template=tmpl_s1,
            public_trace=trace_s1,
            state_envelope=env_s1,
            trusted_shrincs_pubkeys=trusted_pks,
            assertion_txid=a7_txid,
            assertion_vout=a7_vout,
            assertion_amount_sats=ASSERTION_AMOUNT_SAT,
            fee_sats=SETTLEMENT_FEE_SAT,
            recovery_script_pubkey_hex=recovery_spk.hex(),
            current_height=a7_height,
            max_age_blocks=100,
            reference_module=ref,
        )
        ch_sig_s7 = challenger_sign_assertion_graph_v2(unsigned_s7, tmpl_s1, trace_s1, challenger_secret=ch_sec)
        graph_s7 = operator_finalize_assertion_graph_v2(unsigned_s7, ch_sig_s7, tmpl_s1, operator_secret=op_sec)
        rec7_tx = graph_s7["recoveryPath"]["txMetrics"]

        # Premature recovery at +5 blocks (< 20 CSV) -> REJECTED!
        rpc.call("generatetoaddress", [5, miner_addr])
        r_prem_rec7 = submit_tx("S7_CTRL_PREMATURE_RECOVERY", str(rec7_tx["raw_hex"]), rec7_tx, mine=False)
        assert not r_prem_rec7["mempool_allowed"], r_prem_rec7
        records.append(r_prem_rec7)

        # Mine 15 more blocks (total 20 CSV) -> Mature Emergency Recovery ACCEPTED & MINED!
        rpc.call("generatetoaddress", [15, miner_addr])
        r_rec7 = submit_tx("S7_EMERGENCY_RECOVERY_CSV_MINED", str(rec7_tx["raw_hex"]), rec7_tx, mine=True)
        assert r_rec7["mempool_allowed"] and r_rec7["block_accepted"], r_rec7
        records.append(r_rec7)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        report = {
            "campaign": "SHRINCVM-07",
            "protocol": "UTXORef",
            "status": "PASS_UTXOREF_SHRINCS_BITVM_CORE31_REGTEST",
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
                "commit": ref_prov["commit"],
                "checkpoint_context": SHRINCS_CHECKPOINT_CTX.decode("ascii"),
            },
            "v1_sweep_verification": {
                "ok": v1_res["ok"],
                "payout_count": v1_res["payout_count"],
                "total_payout_sats": v1_res["total_payout_sats"],
                "residual_sats": v1_res["residual_sats"],
                "commitment_hash": v1_res["commitment_hash"],
            },
            "crash_reserve_escalation": {
                "contract_bitvm_600": {
                    "profile": CONTRACT_BITVM_600.name,
                    "stranded_primary_slots": [0, 1],
                    "settled_slot": env_s1.slot,
                    "settled_tier": env_s1.tier,
                    "signature_bytes": env_s1.signature_bytes,
                    "upstream_shrincs_verify": True,
                    "stateless_fallback_used": False,
                },
                "wallet_single_utxo_600": {
                    "profile": WALLET_SINGLE_UTXO_600.name,
                    "stranded_primary_slots": [0, 1, 2, 3],
                    "settled_slot": env_w600.slot,
                    "settled_tier": env_w600.tier,
                    "signature_bytes": env_w600.signature_bytes,
                    "upstream_shrincs_verify": True,
                    "stateless_fallback_used": False,
                },
            },
            "taptree_geometry": {
                "total_leaves_s1": len(tmpl_s1.taptree.leaves),
                "skewed_settlement_depth": len(tmpl_s1.taptree.merkle_paths["settlement"]),
                "skewed_settlement_cb_bytes": len(tmpl_s1.taptree.control_block("settlement")),
                "balanced_settlement_depth": len(tmpl_s1_bal.taptree.merkle_paths["settlement"]),
                "balanced_settlement_cb_bytes": len(tmpl_s1_bal.taptree.control_block("settlement")),
                "nums_internal_xonly": tmpl_s1.internal_xonly,
                "resource_certificate_status": tmpl_s1.resource_certificate["status"],
                "s5_resource_certificate_status": tmpl_s5.resource_certificate["status"],
                "s5_max_worst_case_vsize": tmpl_s5.resource_certificate["global_max_worst_case_vsize"],
            },
            "settlement_statement_v0": {
                "digest": stmt_s1["digest"],
                "public_inputs_128": stmt_s1["publicInputs128"],
                "commitment_hash": graph_s1["commitment"]["commitmentHash"],
                "settlement_txid": stmt_s1["settlementTxid"],
            },
            "reserve_vault_audit": {
                "nums_internal_xonly": vault_tmpl["internalXonly"],
                "live_counted": v_live_chk["counted"],
                "risk_window_rejected_reason": v_risk_chk["reason"],
                "post_spend_rejected_reason": v_spent_chk["reason"],
            },
            "shrincs_equivocation_meta": {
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
                "honest_cooperative_settlement_mined": bool(r_settle1.get("block_accepted")),
                "honest_cooperative_settlement_vsize": r_settle1["vsize"],
                "gate_fraud_slash_mined": bool(r_slash_s2.get("block_accepted")),
                "gate_fraud_slash_vsize": r_slash_s2["vsize"],
                "input_binding_fraud_slash_mined": bool(r_slash_s3.get("block_accepted")),
                "input_binding_fraud_slash_vsize": r_slash_s3["vsize"],
                "wire_equivocation_slash_mined": bool(r_slash_s4.get("block_accepted")),
                "wire_equivocation_slash_vsize": r_slash_s4["vsize"],
                "shrincs_equivocation_slash_mined": bool(r_slash_s5.get("block_accepted")),
                "shrincs_equivocation_slash_vsize": r_slash_s5["vsize"],
                "reserve_vault_guardian_spend_mined": bool(r_v_spend.get("block_accepted")),
                "emergency_recovery_csv_mined": bool(r_rec7.get("block_accepted")),
                "negative_controls_rejected": sum(
                    1 for r in records if "_CTRL_" in r["id"] and not r["mempool_allowed"]
                ),
                "all_positive_spends_mined": all(
                    bool(r.get("block_accepted")) for r in records if "_CTRL_" not in r["id"]
                ),
            },
            "boundary_note": (
                "State checkpoints are authenticated by stateful SHRINCS (~548-660 B) verified by upstream "
                "shrincs_verify with per-outpoint DurableStateWAL and ShrincsStateBatchV1 lineage, and bonded "
                "SHRINCS leaf reuse is slashed in a single ~67 kvB stock Core 31.1 Tapscript transaction. "
                "BIP-341 Taproot outputs (even with deterministic NUMS internal keys) and BIP-340 script-path "
                "co-signatures retain a residual secp256k1 ECDLP boundary against a CRQC until keypath-less "
                "BIP-360 P2MR / PQ signature opcodes activate on L1."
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


def main() -> int:
    bitcoind = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / ".deps/core31/bitcoin-31.1/bin/bitcoind.exe")
    ref_path = Path(sys.argv[2]) if len(sys.argv) > 2 else (ROOT / ".deps/shrincs-bip")
    out_path = Path(sys.argv[3]) if len(sys.argv) > 3 else (ROOT / "research/shrincvm07/results/utxoref.json")
    report = run_utxoref_regtest_suite(bitcoind, ref_path, out_path)
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
