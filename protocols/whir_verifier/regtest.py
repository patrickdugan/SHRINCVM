"""Live isolated Bitcoin Core 31.1.0 regtest runner for SHRINCVM-07 WHIR-BitVM-SHRINCS.

Executes on isolated, unfunded, pinned Bitcoin Core 31.1.0 regtest (`-listen=0 -networkactive=0`,
0 peers, unique RPC port `19152`, temp datadir removed in `finally:`):
1. Differential verification of pinned `ethereum/spartan-whir@14d6da42` + `Plonky3@458ef546`
   control proof (`1,896 B`, 215 transcript events) + adversarial mutation matrix.
2. Self-contained multi-round + PoW-grinding WHIR IOPP prover & verifier + adversarial matrix.
3. BitVM3 zero-host-shortcut KoalaBear sumcheck Free-XOR Half-Gates garbled circuit demo.
4. Live Bitcoin Core 31.1.0 regtest scenarios:
   - Scenario 1 (`S1_HONEST_WHIR_SHRINCS_TAKE`): Real `CONTRACT_BITVM_600` SHRINCS stateful
     signature (`564 B < 600 B`, upstream `shrincs_verify`) + WOTS `Assert` into a 64-leaf
     skewed TapTree (`TAKE_TIMELOCK` at depth 1, `65 B` control block), 4 negative mempool
     controls rejected (premature Take, false `DISPROVE_WHIR_SUMCHECK_ADD`, false
     `DISPROVE_WHIR_MERKLE_SHA256`, destination substitution), and honest depth-1 Take mined!
   - Scenario 2 (`S2_FORGED_WHIR_SUMCHECK_SLASH`): Forged KoalaBear sumcheck claim slashed
     natively on Core 31.1 via `DISPROVE_WHIR_SUMCHECK_ADD`!
   - Scenario 3 (`S3_NONCANONICAL_KOALABEAR_SLASH`): Non-canonical field element (`h0 == P`)
     slashed natively on Core 31.1 via `DISPROVE_WHIR_SUMCHECK_ADD`!
   - Scenario 4 (`S4_FORGED_WHIR_MERKLE_SHA256_SLASH`): Forged SHA-256 WHIR Merkle node
     slashed natively on Core 31.1 via 64-round `u4` SHA-256 `DISPROVE_WHIR_MERKLE_SHA256`!
   - Scenario 5 (`S5_CTRL_BIP341_KEYPATH_RESIDUAL`): Explicit BIP-341 secp256k1 key-path
     residual boundary control (honest reporting per `AGENTS.md`).

Zero third-party dependencies (Python 3.11+ stdlib + `src/shrincvm` + `state` only).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from shrincvm.bitvm.chunked_protocol import WotsPublicKey  # noqa: E402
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
    wots_witness_items,
)
from shrincvm.reference import load_reference  # noqa: E402
from state.profiles import CONTRACT_BITVM_600  # noqa: E402

from .bitvm_bridge import (
    WHIR_SHRINCS_CTX,
    WhirBitVMAssertBundle,
    WhirBitVMOperator,
    WhirBitVMWatcher,
    build_whir_skewed_taptree,
    run_garbled_whir_sumcheck_demo,
)
from .field import KOALABEAR_P, Q_ONE, Quintic
from .vectors import (
    CONTROL_PROOF_SHA256,
    CONTROL_PUBLIC_INPUTS,
    CONTROL_STATEMENT_DIGEST,
    CONTROL_TRANSCRIPT_EVENTS_COUNT,
    CONTROL_TRANSCRIPT_SHA256,
    CONTROL_VK_ID_SHA256,
    PINNED_UPSTREAM_REVS,
    load_pinned_control_vector,
)
from .whir import (
    WhirIoppProofBundle,
    build_whir_iopp_spec,
    prove_whir_iopp,
    verify_spartan_whir_lvsw,
    verify_whir_iopp,
    whir_soundness_summary,
)

DEFAULT_REGTEST_RPC_PORT: int = 19152
ORDERED_WHIR_WOTS_LABELS: tuple[str, ...] = (
    "WHIR_SC:claimed",
    "WHIR_SC:h0",
    "WHIR_SC:h1",
    "WHIR_SHA:left16",
    "WHIR_SHA:right16",
    "WHIR_SHA:parent16",
)


def default_bitcoind_path() -> Path:
    exe = "bitcoind.exe" if sys.platform == "win32" else "bitcoind"
    return _REPO_ROOT / ".deps" / "core31" / "bitcoin-31.1" / "bin" / exe


def default_shrincs_ref_path() -> Path:
    return _REPO_ROOT / ".deps" / "shrincs-bip"


def default_receipt_path() -> Path:
    return _REPO_ROOT / "research" / "shrincvm07" / "results" / "whir_verifier.json"


def _run_multiround_adversarial_matrix(bundle: WhirIoppProofBundle) -> list[dict[str, Any]]:
    """Run adversarial negative controls across every cryptographic check of multi-round WHIR IOPP."""
    results: list[dict[str, Any]] = []
    op = bundle.opening

    def _check(name: str, mutated: WhirIoppProofBundle) -> None:
        r = verify_whir_iopp(mutated)
        assert not r.accepted, f"multi-round WHIR accepted mutation {name}!"
        results.append({"mutation": name, "rejected": True, "reason": r.reason})

    # 1. Forged claimed evaluation
    _check("bad_claimed_eval", dataclasses.replace(bundle, claimed_eval=bundle.claimed_eval + Q_ONE))

    # 2. Forged initial sumcheck polynomial
    sc0 = list(op.initial_sumcheck_polys)
    sc0[0] = (sc0[0][0] + Q_ONE, sc0[0][1])
    _check("bad_initial_sumcheck", dataclasses.replace(bundle, opening=dataclasses.replace(op, initial_sumcheck_polys=tuple(sc0))))

    # 3. Invalid initial folding PoW witness
    p0 = list(op.initial_sumcheck_pows)
    p0[0] = (p0[0] + 1) % KOALABEAR_P
    _check("bad_initial_pow_nonce", dataclasses.replace(bundle, opening=dataclasses.replace(op, initial_sumcheck_pows=tuple(p0))))

    # 4. Invalid initial OOD answer
    ood0 = list(op.initial_ood_answers)
    ood0[0] = ood0[0] + Q_ONE
    _check("bad_initial_ood_response", dataclasses.replace(bundle, opening=dataclasses.replace(op, initial_ood_answers=tuple(ood0))))

    # 5. Forged intermediate round Merkle sibling auth path
    r0 = op.rounds[0]
    sibs0 = list(r0.openings.sibling_hashes)
    d0 = list(sibs0[0])
    d0[0] = (d0[0] + 1) % KOALABEAR_P
    sibs0[0] = tuple(d0)  # type: ignore[assignment]
    r0_bad_m = dataclasses.replace(r0, openings=dataclasses.replace(r0.openings, sibling_hashes=tuple(sibs0)))
    _check("forged_round0_merkle_auth_path", dataclasses.replace(bundle, opening=dataclasses.replace(op, rounds=(r0_bad_m, *op.rounds[1:]))))

    # 6. Forged intermediate round query PoW nonce
    r0_bad_pow = dataclasses.replace(r0, pow_witness=(r0.pow_witness + 1) % KOALABEAR_P)
    _check("bad_round0_query_pow_nonce", dataclasses.replace(bundle, opening=dataclasses.replace(op, rounds=(r0_bad_pow, *op.rounds[1:]))))

    # 7. Forged intermediate round OOD response
    r0_ood = list(r0.ood_answers)
    r0_ood[0] = r0_ood[0] + Q_ONE
    r0_bad_ood = dataclasses.replace(r0, ood_answers=tuple(r0_ood))
    _check("bad_round0_ood_response", dataclasses.replace(bundle, opening=dataclasses.replace(op, rounds=(r0_bad_ood, *op.rounds[1:]))))

    # 8. Forged final polynomial evaluation
    fp = list(op.final_poly)
    fp[0] = fp[0] + Q_ONE
    _check("bad_final_poly_eval", dataclasses.replace(bundle, opening=dataclasses.replace(op, final_poly=tuple(fp))))

    # 9. Forged final query PoW nonce
    _check("bad_final_pow_nonce", dataclasses.replace(bundle, opening=dataclasses.replace(op, final_pow_witness=(op.final_pow_witness + 1) % KOALABEAR_P)))

    return results


def _run_control_mutation_matrix(spec: Any, words: list[int]) -> list[dict[str, Any]]:
    """Verify rejection across canonical `LVSW` v1 & cryptographic mutations of the pinned control proof."""
    results: list[dict[str, Any]] = []

    def _check(name: str, mut_words: list[int], pis: Sequence[int] = CONTROL_PUBLIC_INPUTS, dig: Any = CONTROL_STATEMENT_DIGEST) -> None:
        r = verify_spartan_whir_lvsw(spec, mut_words, pis, dig)
        assert not r.accepted, f"control verifier accepted mutation {name}!"
        results.append({"mutation": name, "rejected": True, "reason": r.reason})

    # Wrong version
    w = list(words)
    w[4] += 1
    _check("wrong_lvsw_version", w)

    # Trailing word
    _check("trailing_word", list(words) + [0])

    # Non-canonical word == P
    w = list(words)
    w[8] = KOALABEAR_P
    _check("non_canonical_word_eq_p", w)

    # Non-canonical bit31 set
    w = list(words)
    w[8] |= 1 << 31
    _check("non_canonical_word_bit31", w)

    # Changed public input in proof
    w = list(words)
    w[8] = (w[8] + 1) % KOALABEAR_P
    _check("changed_public_input_in_proof", w)

    # Changed independent statement
    _check("changed_independent_statement", words, ((CONTROL_PUBLIC_INPUTS[0] + 1) % KOALABEAR_P,))

    # Wrong statement digest
    bad_dig = list(CONTROL_STATEMENT_DIGEST)
    bad_dig[0] = (bad_dig[0] + 1) % KOALABEAR_P
    _check("wrong_statement_digest", words, CONTROL_PUBLIC_INPUTS, tuple(bad_dig))

    # Mutated witness commitment root
    w = list(words)
    w[10] = (w[10] + 1) % KOALABEAR_P
    _check("changed_witness_commitment", w)

    # Mutated outer sumcheck
    w = list(words)
    w[20] = (w[20] + 1) % KOALABEAR_P
    _check("changed_outer_sumcheck", w)

    # Mutated WHIR initial OOD answer (right after TAG_WHIR + init_ood_len)
    # Header(6) + Statement(12) + Spartan(1+1+15+15+1+30+5=68) + TAG_WHIR(1) + init_ood_len(1) = offset 88
    w = list(words)
    w[88] = (w[88] + 1) % KOALABEAR_P
    _check("changed_initial_ood_answer", w)

    # Mutated WHIR initial sumcheck
    w = list(words)
    w[94] = (w[94] + 1) % KOALABEAR_P
    _check("changed_whir_initial_sumcheck", w)

    # Mutated WHIR final poly (offset 108)
    w = list(words)
    w[108] = (w[108] + 1) % KOALABEAR_P
    _check("changed_whir_final_poly", w)

    # Mutated WHIR opened leaf row (offset 122)
    w = list(words)
    w[122] = (w[122] + 1) % KOALABEAR_P
    _check("changed_whir_opening_row", w)

    # Mutated WHIR Merkle sibling hash (offset 164)
    w = list(words)
    w[164] = (w[164] + 1) % KOALABEAR_P
    _check("changed_whir_merkle_sibling", w)

    return results


def run_whir_regtest_campaign(
    *,
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    output_json: Path | None = None,
    rpc_port: int = DEFAULT_REGTEST_RPC_PORT,
) -> dict[str, Any]:
    """Execute the full WHIR verifier + BitVM-SHRINCS campaign LIVE on pinned Bitcoin Core 31.1.0 regtest."""
    bd_path = bitcoind_path or default_bitcoind_path()
    ref_path = reference_path or default_shrincs_ref_path()
    ref, _ = load_reference(ref_path)
    bin_sha = verify_core_binary_pin(bd_path)

    # -------------------------------------------------------------------------
    # Phase A: Differential verification of pinned real spartan-whir@14d6da42 control proof
    # -------------------------------------------------------------------------
    t0 = time.perf_counter()
    ctrl_spec, ctrl_words, ctrl_raw = load_pinned_control_vector()
    ctrl_res = verify_spartan_whir_lvsw(
        ctrl_spec,
        ctrl_words,
        CONTROL_PUBLIC_INPUTS,
        CONTROL_STATEMENT_DIGEST,
        record_transcript=True,
    )
    ctrl_verify_ms = (time.perf_counter() - t0) * 1000.0
    assert ctrl_res.accepted, f"control proof failed: {ctrl_res.failures}"
    assert len(ctrl_res.transcript_events) == CONTROL_TRANSCRIPT_EVENTS_COUNT
    canon_tr = json.dumps(list(ctrl_res.transcript_events), sort_keys=True, separators=(",", ":")).encode("utf-8")
    tr_sha = hashlib.sha256(canon_tr).hexdigest()
    assert tr_sha == CONTROL_TRANSCRIPT_SHA256, f"transcript sha mismatch: {tr_sha}"
    ctrl_mutations = _run_control_mutation_matrix(ctrl_spec, ctrl_words)

    # -------------------------------------------------------------------------
    # Phase B: Deterministic Multi-Round + PoW-Grinding WHIR IOPP Prover & Verifier
    # -------------------------------------------------------------------------
    iopp_spec = build_whir_iopp_spec(
        num_variables=6,
        folding_schedule=(2, 2),
        starting_log_inv_rate=2,
        ood_samples=1,
        num_queries=6,
        pow_bits=8,
        folding_pow_bits=6,
    )
    poly = [(i * 1234567 + 891011) % KOALABEAR_P for i in range(1 << 6)]
    eval_pt = [
        Quintic(((k + 1) * 111, (k + 2) * 222, (k + 3) * 333, (k + 4) * 444, (k + 5) * 555))
        for k in range(6)
    ]
    tp0 = time.perf_counter()
    iopp_bundle = prove_whir_iopp(iopp_spec, poly, eval_pt)
    iopp_prove_ms = (time.perf_counter() - tp0) * 1000.0
    tv0 = time.perf_counter()
    iopp_res = verify_whir_iopp(iopp_bundle)
    iopp_verify_ms = (time.perf_counter() - tv0) * 1000.0
    assert iopp_res.accepted, f"multi-round WHIR IOPP failed: {iopp_res.failures}"
    iopp_mutations = _run_multiround_adversarial_matrix(iopp_bundle)

    # -------------------------------------------------------------------------
    # Phase C: BitVM3 Garbled KoalaBear Sumcheck Demo (wrap-around coordinate 1 of control proof)
    # -------------------------------------------------------------------------
    sc_wrap = ctrl_res.trace.sumcheck_rounds[4]  # whir_initial_sumcheck_r0
    garbled_demo = run_garbled_whir_sumcheck_demo(
        sc_wrap["claimed_sum"][1], sc_wrap["h0"][1], sc_wrap["h1"][1]
    )
    assert (
        garbled_demo["honest_valid_bit"] == 1
        and garbled_demo["forged_valid_bit"] == 0
        and garbled_demo["noncanonical_valid_bit"] == 0
        and garbled_demo["recovered_delta_matches"]
    )

    # -------------------------------------------------------------------------
    # Phase D: SHRINCS Forged Signature Negative Control on BitVM Watcher
    # -------------------------------------------------------------------------
    claim_msg = (
        b"SHRINCVM07:WHIR-CLAIM:v1|"
        + bytes.fromhex(CONTROL_PROOF_SHA256)
        + bytes.fromhex(iopp_bundle.digest_sha256())
    )
    op_ctrl = WhirBitVMOperator(bytes(range(48)), b"svm07-whir-forged-sig-ctrl", reference_module=ref)
    b_forged_sig = op_ctrl.build_assert(ctrl_res, claim_msg, shrincs_slot=0, corrupt_shrincs_sig=True)
    watcher = WhirBitVMWatcher()
    forged_sig_report = watcher.audit(b_forged_sig, reference_module=ref)
    assert forged_sig_report is not None and forged_sig_report.reason == "INVALID_SHRINCS_SIGNATURE"

    # -------------------------------------------------------------------------
    # Phase E: Live Isolated Pinned Bitcoin Core 31.1.0 Regtest on Port 19152
    # -------------------------------------------------------------------------
    datadir = Path(tempfile.mkdtemp(prefix="svm07-whir-core31-"))
    rpc_user = "svm07whir"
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
                raise RuntimeError(f"bitcoind exited early: {proc.returncode}")
            try:
                rpc.call("getblockchaininfo")
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError(f"bitcoind RPC timeout on port {rpc_port}")

        net_before = rpc.call("getnetworkinfo")
        assert net_before["version"] == CORE_31_1_PINS["version_int"]
        assert net_before["networkactive"] is False and net_before["connections"] == 0

        rpc.call("createwallet", ["svm07whir"])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm07whir")
        claimant_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm07whir")
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm07whir")
        attacker_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm07whir")
        claimant_spk = bytes.fromhex(rpc.call("getaddressinfo", [claimant_addr], wallet="svm07whir")["scriptPubKey"])
        watcher_spk = bytes.fromhex(rpc.call("getaddressinfo", [watcher_addr], wallet="svm07whir")["scriptPubKey"])
        attacker_spk = bytes.fromhex(rpc.call("getaddressinfo", [attacker_addr], wallet="svm07whir")["scriptPubKey"])
        rpc.call("generatetoaddress", [105, miner_addr])

        op_sec = hashlib.sha256(b"SHRINCVM-07-WHIR-SYNTH-OP-ECC").digest()
        op_xonly = xonly_pubkey(op_sec)
        comm_sec = hashlib.sha256(b"SHRINCVM-07-WHIR-SYNTH-COMM-ECC").digest()
        comm_xonly = xonly_pubkey(comm_sec)
        crqc_sec = hashlib.sha256(b"SHRINCVM-07-WHIR-SYNTH-CRQC-RESIDUAL").digest()
        crqc_xonly = xonly_pubkey(crqc_sec)

        def fund_tree(tree: TapTreeOutput, value_sat: int = FUNDING_SAT) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet="svm07whir")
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

        def build_and_mine_whir_assert(
            tag: str,
            bundle: WhirBitVMAssertBundle,
            *,
            internal_key_assert: bytes = BIP341_NUMS_X,
        ) -> tuple[dict[str, Any], TapTreeOutput, dict[str, list[bytes]], PrevOut, dict[str, Any]]:
            wots_pks: list[WotsPublicKey] = [bundle.wots_pubkeys[lbl] for lbl in ORDERED_WHIR_WOTS_LABELS]
            assert_c = compile_assert_wots_script(wots_pks, op_xonly)
            f_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_c.script)])
            a_tree, compiled, cert = build_whir_skewed_taptree(
                bundle.wots_pubkeys,
                comm_xonly,
                csv_blocks=CSV_CHALLENGE_BLOCKS,
                internal_key=internal_key_assert,
            )
            assert cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"

            f_txid, f_vout, f_prev = fund_tree(f_tree, FUNDING_SAT)
            vin = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
            vout = [TxOut(ASSERT_SAT, a_tree.script_pubkey)]
            lf = f_tree.leaves["ASSERT_WOTS"]
            sighash = taproot_sighash(2, vin, vout, [f_prev], 0, leaf_hash=lf.leaf_hash)
            op_sig = schnorr_sign(sighash, op_sec)
            wit_stack: list[bytes] = [op_sig]
            for pk in reversed(wots_pks):
                wit_stack.extend(wots_witness_items(bundle.wots_openings[pk.label]))
            wit_stack.append(lf.script)
            wit_stack.append(f_tree.control_block("ASSERT_WOTS"))
            m = tx_metrics(2, vin, vout, [wit_stack])
            res = submit_tx(f"{tag}:ASSERT", str(m["raw_hex"]), m, mine=True)
            assert res["mempool_allowed"] and res["block_accepted"], res

            # Watcher extracts committed WOTS openings strictly from Core RPC `getrawtransaction`!
            onchain_wit = rpc.call("getrawtransaction", [m["txid"], True])["vin"][0]["txinwitness"]
            extracted = _parse_assert_witness_back_to_wots(onchain_wit, wots_pks)
            meta = {
                "take_depth": len(a_tree.merkle_paths["TAKE_TIMELOCK"]),
                "take_control_block_bytes": len(a_tree.control_block("TAKE_TIMELOCK")),
                "total_leaves": len(a_tree.leaves),
                "sumcheck_script_bytes": compiled["DISPROVE_WHIR_SUMCHECK_ADD"].size_bytes,
                "sumcheck_peak_stack": compiled["DISPROVE_WHIR_SUMCHECK_ADD"].peak_stack,
                "merkle_sha256_script_bytes": compiled["DISPROVE_WHIR_MERKLE_SHA256"].size_bytes,
                "merkle_sha256_peak_stack": compiled["DISPROVE_WHIR_MERKLE_SHA256"].peak_stack,
                "resource_certificate_status": cert["status"],
                "global_max_worst_case_vsize": cert["global_max_worst_case_vsize"],
                "global_max_peak_stack": cert["global_max_peak_stack"],
            }
            return res, a_tree, extracted, PrevOut(ASSERT_SAT, a_tree.script_pubkey), meta

        def build_disprove(
            assert_txid: str,
            a_tree: TapTreeOutput,
            leaf_name: str,
            wit_body: list[bytes],
            payout_sat: int = DISPROVE_SAT,
        ) -> dict[str, Any]:
            lf = a_tree.leaves[leaf_name]
            return tx_metrics(
                2,
                [TxIn(assert_txid, 0, sequence=0xFFFFFFFD)],
                [TxOut(payout_sat, watcher_spk)],
                [list(wit_body) + [lf.script, a_tree.control_block(leaf_name)]],
            )

        records: list[dict[str, Any]] = []

        # =====================================================================
        # SCENARIO 1: HONEST WHIR + SHRINCS CONTRACT_BITVM_600 + SKEWED DEPTH-1 TAKE
        # =====================================================================
        op1 = WhirBitVMOperator(bytes(range(48)), b"svm07-whir-s1-honest", reference_module=ref)
        b1 = op1.build_assert(ctrl_res, claim_msg, shrincs_slot=0, target_coord=1)
        assert b1.shrincs_sig_bytes == 564 and b1.shrincs_sig_bytes < 600
        assert ref.shrincs_verify(claim_msg, bytes.fromhex(b1.shrincs_signature_hex), WHIR_SHRINCS_CTX, op1.shrincs_pubkey)
        assert watcher.audit(b1, reference_module=ref) is None
        r_a1, a_tree1, w1, prev1, tree_meta = build_and_mine_whir_assert("S1_HONEST_WHIR", b1)
        assert tree_meta["take_depth"] == 1 and tree_meta["take_control_block_bytes"] == 65
        records.append(r_a1)

        # Control 1a: Premature Take (+5 < 10 CSV) -> REJECTED!
        rpc.call("generatetoaddress", [5, miner_addr])
        lf_take1 = a_tree1.leaves["TAKE_TIMELOCK"]
        vin_t1 = [TxIn(r_a1["txid"], 0, sequence=CSV_CHALLENGE_BLOCKS)]
        vout_t1 = [TxOut(TAKE_SAT, claimant_spk)]
        sh_t1 = taproot_sighash(2, vin_t1, vout_t1, [prev1], 0, leaf_hash=lf_take1.leaf_hash)
        sig_t1 = schnorr_sign(sh_t1, comm_sec)
        m_t1 = tx_metrics(2, vin_t1, vout_t1, [[sig_t1, lf_take1.script, a_tree1.control_block("TAKE_TIMELOCK")]])
        r_prem = submit_tx("S1_CTRL_PREMATURE_TAKE", str(m_t1["raw_hex"]), m_t1, mine=False)
        assert not r_prem["mempool_allowed"], r_prem
        records.append(r_prem)

        # Control 1b: False DISPROVE_WHIR_SUMCHECK_ADD on honest wrap-around KoalaBear round -> REJECTED!
        m_fsc = build_disprove(
            r_a1["txid"],
            a_tree1,
            "DISPROVE_WHIR_SUMCHECK_ADD",
            w1["WHIR_SC:h1"] + w1["WHIR_SC:h0"] + w1["WHIR_SC:claimed"],
            payout_sat=890_000,
        )
        r_fsc = submit_tx("S1_CTRL_FALSE_DISPROVE_WHIR_SUMCHECK", str(m_fsc["raw_hex"]), m_fsc, mine=False)
        assert not r_fsc["mempool_allowed"], r_fsc
        records.append(r_fsc)

        # Control 1c: False DISPROVE_WHIR_MERKLE_SHA256 on honest SHA-256 commitment node -> REJECTED!
        m_fsha = build_disprove(
            r_a1["txid"],
            a_tree1,
            "DISPROVE_WHIR_MERKLE_SHA256",
            w1["WHIR_SHA:left16"] + w1["WHIR_SHA:right16"] + w1["WHIR_SHA:parent16"],
        )
        r_fsha = submit_tx("S1_CTRL_FALSE_DISPROVE_WHIR_MERKLE_SHA256", str(m_fsha["raw_hex"]), m_fsha, mine=False)
        assert not r_fsha["mempool_allowed"], r_fsha
        records.append(r_fsha)

        # Mine 5 more blocks -> 10-block CSV satisfied!
        rpc.call("generatetoaddress", [5, miner_addr])

        # Control 1d: Destination substitution on skewed depth-1 Take -> REJECTED!
        m_sub = tx_metrics(2, vin_t1, [TxOut(TAKE_SAT, attacker_spk)], [[sig_t1, lf_take1.script, a_tree1.control_block("TAKE_TIMELOCK")]])
        r_sub = submit_tx("S1_CTRL_TAKE_DEST_SUBSTITUTION", str(m_sub["raw_hex"]), m_sub, mine=False)
        assert not r_sub["mempool_allowed"], r_sub
        records.append(r_sub)

        # Honest skewed depth-1 Take -> ACCEPTED & MINED!
        r_take1 = submit_tx("S1_HONEST_SKEWED_DEPTH1_TAKE_SETTLED", str(m_t1["raw_hex"]), m_t1, mine=True)
        assert r_take1["mempool_allowed"] and r_take1["block_accepted"], r_take1
        records.append(r_take1)

        # =====================================================================
        # SCENARIO 2: FORGED WHIR SUMCHECK CLAIM -> DISPROVE_WHIR_SUMCHECK_ADD SLASH!
        # =====================================================================
        op2 = WhirBitVMOperator(bytes(range(48)), b"svm07-whir-s2-forged-sc", reference_module=ref)
        b2 = op2.build_assert(ctrl_res, claim_msg, shrincs_slot=1, target_coord=1, corrupt_sumcheck_delta=1)
        assert watcher.audit(b2, reference_module=ref) is not None
        r_a2, a_tree2, w2, _, _ = build_and_mine_whir_assert("S2_FORGED_WHIR_SC", b2)
        records.append(r_a2)
        m_s2 = build_disprove(
            r_a2["txid"],
            a_tree2,
            "DISPROVE_WHIR_SUMCHECK_ADD",
            w2["WHIR_SC:h1"] + w2["WHIR_SC:h0"] + w2["WHIR_SC:claimed"],
            payout_sat=890_000,
        )
        r_slash2 = submit_tx("S2_DISPROVE_WHIR_SUMCHECK_SLASH", str(m_s2["raw_hex"]), m_s2, mine=True)
        assert r_slash2["mempool_allowed"] and r_slash2["block_accepted"], r_slash2
        records.append(r_slash2)

        # =====================================================================
        # SCENARIO 3: NON-CANONICAL KOALABEAR FIELD ELEMENT (h0 == P) -> SLASH!
        # =====================================================================
        op3 = WhirBitVMOperator(bytes(range(48)), b"svm07-whir-s3-noncanon", reference_module=ref)
        b3 = op3.build_assert(ctrl_res, claim_msg, shrincs_slot=2, target_coord=1, corrupt_noncanonical_h0=KOALABEAR_P)
        assert b3.shrincs_sig_bytes == 596 and b3.shrincs_sig_bytes < 600  # reserve leaf < 600 B!
        assert watcher.audit(b3, reference_module=ref) is not None
        r_a3, a_tree3, w3, _, _ = build_and_mine_whir_assert("S3_NONCANON_KOALA", b3)
        records.append(r_a3)
        m_s3 = build_disprove(
            r_a3["txid"],
            a_tree3,
            "DISPROVE_WHIR_SUMCHECK_ADD",
            w3["WHIR_SC:h1"] + w3["WHIR_SC:h0"] + w3["WHIR_SC:claimed"],
            payout_sat=890_000,
        )
        r_slash3 = submit_tx("S3_DISPROVE_NONCANON_KOALABEAR_SLASH", str(m_s3["raw_hex"]), m_s3, mine=True)
        assert r_slash3["mempool_allowed"] and r_slash3["block_accepted"], r_slash3
        records.append(r_slash3)

        # =====================================================================
        # SCENARIO 4: FORGED WHIR MERKLE SHA-256 HASH -> 64-ROUND SHA-256 SLASH!
        # =====================================================================
        op4 = WhirBitVMOperator(bytes(range(48)), b"svm07-whir-s4-forged-sha", reference_module=ref)
        b4 = op4.build_assert(ctrl_res, claim_msg, shrincs_slot=3, target_coord=1, corrupt_sha_parent=True)
        assert watcher.audit(b4, reference_module=ref) is not None
        r_a4, a_tree4, w4, _, _ = build_and_mine_whir_assert("S4_FORGED_WHIR_MERKLE", b4)
        records.append(r_a4)
        m_s4 = build_disprove(
            r_a4["txid"],
            a_tree4,
            "DISPROVE_WHIR_MERKLE_SHA256",
            w4["WHIR_SHA:left16"] + w4["WHIR_SHA:right16"] + w4["WHIR_SHA:parent16"],
        )
        r_slash4 = submit_tx("S4_DISPROVE_WHIR_MERKLE_SHA256_SLASH", str(m_s4["raw_hex"]), m_s4, mine=True)
        assert r_slash4["mempool_allowed"] and r_slash4["block_accepted"], r_slash4
        records.append(r_slash4)

        # =====================================================================
        # SCENARIO 5: EXPLICIT BIP-341 KEY-PATH RESIDUAL BOUNDARY CONTROL
        # =====================================================================
        op5 = WhirBitVMOperator(bytes(range(48)), b"svm07-whir-s5-bip341", reference_module=ref)
        b5 = op5.build_assert(ctrl_res, claim_msg, shrincs_slot=4, target_coord=1)
        r_a5, a_tree5, _, prev5, _ = build_and_mine_whir_assert("S5_BIP341_RESIDUAL", b5, internal_key_assert=crqc_xonly)
        records.append(r_a5)
        tw_sk = tweak_seckey(crqc_sec, a_tree5.merkle_root)
        vin5 = [TxIn(r_a5["txid"], 0, sequence=0xFFFFFFFD)]
        vout5 = [TxOut(895_000, attacker_spk)]
        kp_sig = schnorr_sign(taproot_sighash(2, vin5, vout5, [prev5], 0, leaf_hash=None), tw_sk)
        m_kp = tx_metrics(2, vin5, vout5, [[kp_sig]])
        r_kp = submit_tx("S5_CTRL_BIP341_KEYPATH_BYPASS", str(m_kp["raw_hex"]), m_kp, mine=True)
        assert r_kp["mempool_allowed"] and r_kp["block_accepted"], r_kp
        records.append(r_kp)

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        report: dict[str, Any] = {
            "campaign": "SHRINCVM-07",
            "module": "PROTOCOLS_WHIR_VERIFIER",
            "status": "PASS_WHIR_VERIFIER_BITVM_SHRINCS_CORE31_WITH_EXPLICIT_BIP341_BOUNDARY",
            "evidence_class": "executed",
            "upstream_pins": PINNED_UPSTREAM_REVS,
            "whir_cryptographic_spec": {
                "base_field": "KoalaBear (P = 2^31 - 2^24 + 1 = 2,130,706,433, two_adicity = 24)",
                "extension_field": "QuinticTrinomial (F_p[X] / (X^5 + X^2 - 1))",
                "hash_and_sponge": "Poseidon2 widths 16 (DuplexChallenger + Merkle compress) and 24 (leaf sponge)",
                "bitvm_commitment_hash": "SHA-256 (64-round u4 Tapscript + 32B untweaked OP_SHA256 WOTS)",
                "shrincs_profile": CONTRACT_BITVM_600.name,
                "shrincs_primary_sig_bytes": 564,
                "shrincs_reserve_sig_bytes": 596,
            },
            "differential_pinned_control_proof": {
                "evidence_class": "executed",
                "vk_id_sha256": CONTROL_VK_ID_SHA256,
                "proof_sha256": CONTROL_PROOF_SHA256,
                "proof_bytes": len(ctrl_raw),
                "proof_words": len(ctrl_words),
                "accepted": ctrl_res.accepted,
                "checks_passed": ctrl_res.checks_passed,
                "verify_ms": round(ctrl_verify_ms, 3),
                "transcript_events": len(ctrl_res.transcript_events),
                "transcript_sha256": tr_sha,
                "sumcheck_rounds": len(ctrl_res.trace.sumcheck_rounds),
                "merkle_multiproofs": len(ctrl_res.trace.merkle_checks),
                "horner_checks": len(ctrl_res.trace.horner_checks),
                "mutations_rejected": len(ctrl_mutations),
                "mutations": ctrl_mutations,
            },
            "multiround_pow_whir_iopp": {
                "evidence_class": "executed",
                "soundness_model": whir_soundness_summary(iopp_spec, assumption="JohnsonBound"),
                "bundle_sha256": iopp_bundle.digest_sha256(),
                "prove_ms": round(iopp_prove_ms, 3),
                "verify_ms": round(iopp_verify_ms, 3),
                "accepted": iopp_res.accepted,
                "checks_passed": iopp_res.checks_passed,
                "sumcheck_rounds": len(iopp_res.trace.sumcheck_rounds),
                "pow_checks": len(iopp_res.trace.pow_checks),
                "merkle_multiproofs": len(iopp_res.trace.merkle_checks),
                "horner_checks": len(iopp_res.trace.horner_checks),
                "mutations_rejected": len(iopp_mutations),
                "mutations": iopp_mutations,
            },
            "bitvm_shrincs_integration": {
                "evidence_class": "executed",
                "shrincs_profile": b1.shrincs_profile,
                "shrincs_primary_sig_bytes": b1.shrincs_sig_bytes,
                "shrincs_reserve_sig_bytes": b3.shrincs_sig_bytes,
                "upstream_shrincs_verify_passed": True,
                "forged_shrincs_sig_rejected_by_watcher": True,
                "bitvm_chunk_count": len(b1.chunks),
                "wots_security_audit": b1.wots_safety_audit,
                "skewed_taptree": tree_meta,
                "bitvm3_garbled_koalabear_sumcheck": garbled_demo,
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
            "transactions": records,
            "summary": {
                "control_proof_accepted": ctrl_res.accepted,
                "control_mutations_rejected": len(ctrl_mutations),
                "multiround_whir_accepted": iopp_res.accepted,
                "multiround_mutations_rejected": len(iopp_mutations),
                "total_tx_checks": len(records),
                "asserts_mined": sum(1 for r in records if r["id"].endswith(":ASSERT") and r.get("block_accepted")),
                "honest_skewed_depth1_take_mined": bool(r_take1.get("block_accepted")),
                "honest_skewed_depth1_take_vsize": r_take1["vsize"],
                "whir_sumcheck_slash_mined": bool(r_slash2.get("block_accepted")),
                "whir_sumcheck_slash_vsize": r_slash2["vsize"],
                "noncanon_koalabear_slash_mined": bool(r_slash3.get("block_accepted")),
                "noncanon_koalabear_slash_vsize": r_slash3["vsize"],
                "whir_merkle_sha256_slash_mined": bool(r_slash4.get("block_accepted")),
                "whir_merkle_sha256_slash_vsize": r_slash4["vsize"],
                "negative_controls_rejected": sum(
                    1 for r in records if "_CTRL_" in r["id"] and "BYPASS" not in r["id"] and not r["mempool_allowed"]
                ),
                "bip341_ecc_keypath_residual_demonstrated": bool(r_kp.get("block_accepted")),
                "all_disproves_standard_mempool_accepted": all(
                    r["mempool_allowed"] for r in records if "_SLASH" in r["id"]
                ),
            },
            "boundary_note": (
                "Unmodified Bitcoin Core 31.1 natively enforces KoalaBear modular sumcheck arithmetic "
                "(including wrap-around and canonical < P checks), 64-round SHA-256 WHIR commitment "
                "Merkle verification, OP_SHA256 WOTS commitments, 10-block CSV challenge windows, "
                "and depth-1 skewed Take spends within default mempool standardness (< 100 kvB). "
                "Full Poseidon2/Quintic WHIR verification executes in pure Python with bit-for-bit "
                "differential parity against pinned ethereum/spartan-whir@14d6da42 + Plonky3@458ef546. "
                "Scenario 5 explicitly records the residual BIP-341 secp256k1 key-path boundary requiring "
                "keypath-less covenants (e.g. BIP-360 P2MR) to eliminate the final ECC assumption."
            ),
        }

        out = output_json or default_receipt_path()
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


def main() -> int:
    report = run_whir_regtest_campaign()
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
