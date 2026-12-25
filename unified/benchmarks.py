"""SHRINCVM-08 Proof Economics & Benchmark Frontier Harness.

Measures all 8 required economic dimensions comparing existing / classical /
unmigrated / uncompacted paths against migrated SHRINCS-unified / compacted
paths under identical deterministic workloads, strictly adhering to `AGENTS.md`
evidence separation:

1. Signing latency (`ms`, median & p95) + exact signature bytes across classical
   BIP-340 Schnorr, uncached vs cached asymmetric FXMSS (`WALLET_SINGLE_UTXO_600`,
   `CONTRACT_BITVM_600` primary/reserve, `WALLET_ACTIVE_600`), `BXMSS_4_PROFILE`
   `BdsTraversalState`, migrated `UnifiedAuthority.sign` (WAL + lock + 3-site
   quorum + Merkle anchor + fsync ledger), and emergency stateless SLH-DSA.
2. Verification latency (`ms`, median & p95) across classical BIP-340 Schnorr,
   local `fxmss_profile_verify_stateful`, pinned upstream `shrincs_verify`
   (stateful & stateless), and full `UnifiedAuthority.verify`.
3. Proof generation & verification latency + exact gate/table/chunk economics:
   WHIR pinned `spartan-whir@14d6da42` control proof, WHIR multi-round PoW IOPP
   (`num_vars=6`, `pow_bits=8`), BitVM2 DAG build + zero-secret watcher audit
   (unpruned 480-slot / 507 chunks vs compacted 240-slot / 268 chunks + discrete
   chained Assert frontier), and BitVM3 oblivious stateful verification
   (`11,434,868` AND / `348.96 MiB` vs `7,082,362` AND / `216.14 MiB`) +
   garbled `state_leaf_increment` (`45,918` AND / `1.40 MiB`) &
   `whir_koalabear_sumcheck_add` (`226` AND / `7,232 B`).
4. Batching economics across `N in {1, 4, 16, 64}` identical state transitions
   through `UnifiedAuthority`, `StateTransitionInvariantChecker`,
   `ShrincsStateBatchV1`, and height-27 `PackedSparseMerkleState`.
5. Exact consensus witness weight (`WU` / `vB`) & discrete 4,000,000-WU block
   capacity across Taproot spend geometry, BIP-360 P2MR wallet spends, all five
   SHRINCVM-07 protocols, 64-round `u4` SHA-256 disproves, and chained Assert.
6. Peak host RAM (`tracemalloc` peak KiB / MiB) across keygen, cached signing,
   64-tx `UnifiedAuthority` batch, WHIR proving/verifying, BitVM2 DAG audit,
   and BitVM3 240-step oblivious verification.
7. State-storage growth (`B`) at discrete scales `N in {1, 10, 100, 1000, 10000}`:
   raw counters, `SCZ1` compressed counters (sparse & dense), constant `32 B`
   height-27 hardware NV anchor, `FxmsTreeCache`, `BdsTraversalState`, and
   exact measured on-disk `DurableStateWAL` + `PersistentKeyStateLedger` bytes/tx.
8. End-to-end settlement latency & exact consensus weight/vSize live on isolated
   pinned Bitcoin Core 31.1.0 regtest (`rpcport=19222`, `-listen=0 -networkactive=0`)
   comparing classical P2TR key-path (`111 vB`), balanced depth-9 Take (`201 vB`),
   migrated skewed depth-1 Take (`137 vB`), migrated WHIR Sumcheck Disprove
   (`1,717 vB`), and migrated 64-round `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION`
   (`~65.4 kvB`).

Strict rules:
- Zero external pip dependencies (Python 3.11+ stdlib + first-party imports only).
- Cross-platform `bitcoind` resolution (`bitcoind` on POSIX and `bitcoind.exe` on Windows).
- Zero local filesystem paths, credentials, tokens, or external handles in emitted data.
- Zero linear shadow-price extrapolation; explicit separation of deterministic
  consensus/mathematical invariants from host-calibrated wall-clock timings.
"""

from __future__ import annotations

import gc
import hashlib
import json
import math
import platform
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.whir_verifier.bitvm_bridge import (  # noqa: E402
    WHIR_SHRINCS_CTX,
    WhirBitVMOperator,
    WhirBitVMWatcher,
    build_whir_skewed_taptree,
    build_whir_sumcheck_add_netlist,
)
from protocols.whir_verifier.field import KOALABEAR_P, Quintic  # noqa: E402
from protocols.whir_verifier.vectors import (  # noqa: E402
    CONTROL_PROOF_SHA256,
    CONTROL_PUBLIC_INPUTS,
    CONTROL_STATEMENT_DIGEST,
    CONTROL_TRANSCRIPT_EVENTS_COUNT,
    CONTROL_TRANSCRIPT_SHA256,
    load_pinned_control_vector,
)
from protocols.whir_verifier.whir import (  # noqa: E402
    WhirIoppProofBundle,
    build_whir_iopp_spec,
    prove_whir_iopp,
    verify_spartan_whir_lvsw,
    verify_whir_iopp,
    whir_soundness_summary,
)
from shrincvm.bitvm.bool_verifier import (  # noqa: E402
    bits_msb_to_bytes,
    bytes_to_bits_msb,
    int_to_bits_msb,
    pk_seed_midstate,
    sha256_compress_reference,
    stateless_fixed_envelope,
    verify_stateful_boolean,
)
from shrincvm.bitvm.chunked_protocol import (  # noqa: E402
    BitVMOperator,
    BitVMWatcher,
    WotsKeypair,
    WotsPublicKey,
    bytes_to_nibbles,
)
from shrincvm.bitvm.garble import Evaluator, Garbler  # noqa: E402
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
    schnorr_verify,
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
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    BooleanShrincs240Verifier,
    build_asymmetric_taptree,
    build_compacted_240_dag,
    build_state_leaf_increment_netlist,
    compile_disprove_shrincs_equivocation,
    discrete_parameter_frontier_audit,
    extract_equivocation_preimage_from_sigs,
    verify_active_240_schedule,
)
from state.caching import BdsTraversalState, FxmsTreeCache  # noqa: E402
from state.merkle_offload import (  # noqa: E402
    PackedSparseMerkleState,
    StreamingHardwareStateAnchor,
    compress_counters,
    decompress_counters,
    hash_state_leaf,
)
from state.profiles import (  # noqa: E402
    BXMSS_4_PROFILE,
    CONTRACT_BITVM_600,
    SHRINCS_SL_SIG_SIZE,
    WALLET_ACTIVE_600,
    WALLET_BIPOLAR_DEEP,
    WALLET_SINGLE_UTXO_600,
    WOTS_C_CHAIN_COUNT,
    WOTS_C_CONSTANT_SUM,
    WOTS_C_STEPS,
    _h_grind,
    _h_msg_sf,
    _hash_with_mid,
    _midstate_hasher,
    _nibbles,
    _pack_adrs,
    _prf_msg_sf,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_sign_stateless,
    fxmss_profile_verify_stateful,
    SF_WOTS_C_HASH,
    SF_WOTS_C_PRF,
)
from unified.domain import DomainTag, ProtocolId  # noqa: E402
from unified.lifecycle import (  # noqa: E402
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedSignRequest,
)

BENCHMARK_SCHEMA_VERSION = 1
DEFAULT_BENCH_RPC_PORT = 19222
BITCOIN_MAX_BLOCK_WEIGHT_WU = 4_000_000
BITCOIN_STANDARD_TX_MAX_VSIZE = 100_000

# Fixed deterministic seeds & payloads shared identically across baseline and migrated paths
BENCH_SEED48: bytes = bytes(range(48))
BENCH_MSG_264: bytes = (b"SHRINCVM08-ECON-TRANSCRIPT-264B_" * 9)[:264]
BENCH_MSG_32: bytes = hashlib.sha256(BENCH_MSG_264).digest()
BENCH_RAW_CTX: bytes = b"SHRINCVM06:bitvm:v1"
BENCH_SCHNORR_SEC: bytes = hashlib.sha256(b"SHRINCVM08-ECON-SYNTH-SCHNORR-SK").digest()
BENCH_BITVM_PROGRAM: tuple[tuple[str, int], ...] = (("ADD", 3), ("MUL", 2), ("ADD", -1), ("MUL", 5))
BENCH_BITVM_INPUT: int = 2
BENCH_BITVM_TRACE: tuple[int, ...] = (2, 5, 10, 9, 45)
BENCH_BITVM_OUTPUT: int = 45

ORDERED_WHIR_WOTS_LABELS: tuple[str, ...] = (
    "WHIR_SC:claimed",
    "WHIR_SC:h0",
    "WHIR_SC:h1",
    "WHIR_SHA:left16",
    "WHIR_SHA:right16",
    "WHIR_SHA:parent16",
)


# ---------------------------------------------------------------------------
# Cross-Platform Pin Lookup & Statistical Helpers
# ---------------------------------------------------------------------------


def resolve_bitcoind_path(repo_root: Path = _REPO_ROOT) -> Path:
    """Resolve pinned Bitcoin Core 31.1.0 binary on both POSIX (`bitcoind`) and Windows (`bitcoind.exe`)."""
    bin_dir = repo_root / ".deps" / "core31" / "bitcoin-31.1" / "bin"
    candidates = (
        (bin_dir / "bitcoind.exe", bin_dir / "bitcoind")
        if sys.platform == "win32"
        else (bin_dir / "bitcoind", bin_dir / "bitcoind.exe")
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0]


def resolve_reference_dir(repo_root: Path = _REPO_ROOT) -> Path:
    return repo_root / ".deps" / "shrincs-bip"


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _summarize_ms(samples_ms: Sequence[float]) -> dict[str, Any]:
    """Deterministic latency statistics (nearest-rank median & p95) over wall-clock samples."""
    if not samples_ms:
        raise ValueError("samples_ms must be non-empty")
    ordered = sorted(float(x) for x in samples_ms)
    n = len(ordered)
    mid = n // 2
    median = ordered[mid] if (n % 2 == 1) else 0.5 * (ordered[mid - 1] + ordered[mid])
    p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
    mean = sum(ordered) / n
    return {
        "samples": n,
        "min_ms": round(ordered[0], 4),
        "median_ms": round(median, 4),
        "p95_ms": round(ordered[p95_idx], 4),
        "max_ms": round(ordered[-1], 4),
        "mean_ms": round(mean, 4),
    }


def _time_callable(fn: Callable[[], Any], repeats: int, *, warmup: int = 1) -> tuple[Any, dict[str, Any]]:
    """Run `warmup` unmeasured calls followed by `repeats` timed calls using `perf_counter`."""
    last = None
    for _ in range(warmup):
        last = fn()
    samples: list[float] = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        last = fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return last, _summarize_ms(samples)


def _measure_peak_ram(fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
    """Measure Python heap peak allocation via `tracemalloc` cleanly isolated by GC."""
    gc.collect()
    was_tracing = tracemalloc.is_tracing()
    if was_tracing:
        tracemalloc.stop()
    tracemalloc.start()
    try:
        result = fn()
        current_b, peak_b = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, {
        "evidence_class": "executed",
        "host_dependent": True,
        "peak_bytes": int(peak_b),
        "peak_kib": round(peak_b / 1024.0, 2),
        "peak_mib": round(peak_b / (1024.0 * 1024.0), 4),
        "end_current_bytes": int(current_b),
    }


def _bds_sign_current_leaf(
    bds: BdsTraversalState,
    sk_prf: bytes,
    sl_root: bytes,
    message: bytes,
    ctx: bytes,
) -> bytes:
    """Sign `message` at `bds.current_index` using ONLY `bds.current_auth_path()` (O(h) memory)."""
    leaf_h = bds.leaf_height
    leaf_idx = bds.current_index
    leaf_depth = bds.depth
    mid = _midstate_hasher(bds.pk_seed)
    bound_msg = bytes([0, len(ctx)]) + ctx + sl_root + message
    R = _prf_msg_sf(sk_prf, bds.pk_seed, leaf_h, leaf_idx, bound_msg)
    msg_digest = _h_msg_sf(R, bds.pk_seed, bds.sf_root, leaf_h, leaf_idx, bound_msg)

    grind_ctr: int | None = None
    digits: list[int] = []
    for ctr in range(1 << 16):
        nibs = _nibbles(_h_grind(mid, leaf_h, leaf_idx, msg_digest, ctr))
        if sum(nibs) == WOTS_C_CONSTANT_SUM:
            grind_ctr = ctr
            digits = nibs
            break
    if grind_ctr is None:
        raise RuntimeError("WOTS_C_GRIND_EXHAUSTED")

    w1_prf = (1 << 24) | (leaf_depth << 16)  # FXMSS_SHAPE_BALANCED=1, param=depth
    chains: list[bytes] = []
    for c in range(WOTS_C_CHAIN_COUNT):
        node = _hash_with_mid(mid, _pack_adrs(leaf_h, leaf_idx, SF_WOTS_C_PRF, w1_prf, c, 0) + bds.sk_seed)
        for j in range(digits[c]):
            node = _hash_with_mid(mid, _pack_adrs(leaf_h, leaf_idx, SF_WOTS_C_HASH, 0, c, j) + node)
        chains.append(node)

    auth = b"".join(bds.current_auth_path())
    idx_bytes = leaf_idx.to_bytes((leaf_depth + 7) // 8, "big")
    return bytes([leaf_h]) + R + idx_bytes + struct.pack(">H", grind_ctr) + b"".join(chains) + auth


def _whir_iopp_proof_bytes(bundle: WhirIoppProofBundle) -> dict[str, int]:
    """Compute exact canonical 32-bit KoalaBear word & byte count of a `WhirIoppProofBundle`."""
    op = bundle.opening
    words = 0
    # Initial commitment (8 u32) + eval_point (5*num_vars) + claimed_eval (5)
    statement_words = 8 + 5 * len(bundle.eval_point) + 5
    # Initial OOD answers (5 each) + initial sumcheck polys (10 each) + initial pows (1 each)
    words += 5 * len(op.initial_ood_answers)
    words += 10 * len(op.initial_sumcheck_polys)
    words += len(op.initial_sumcheck_pows)
    # Intermediate rounds
    for r in op.rounds:
        words += 8  # commitment Digest8
        words += 5 * len(r.ood_answers)
        words += 1  # pow_witness
        if r.openings.is_base:
            words += sum(len(row) for row in r.openings.base_rows)
        else:
            words += sum(5 * len(row) for row in r.openings.ext_rows)
        words += 8 * len(r.openings.sibling_hashes)
        words += 10 * len(r.sumcheck_polys)
        words += len(r.sumcheck_pows)
    # Final round
    words += 5 * len(op.final_poly)
    words += 1  # final_pow_witness
    if op.final_openings.is_base:
        words += sum(len(row) for row in op.final_openings.base_rows)
    else:
        words += sum(5 * len(row) for row in op.final_openings.ext_rows)
    words += 8 * len(op.final_openings.sibling_hashes)
    words += 10 * len(op.final_sumcheck_polys)
    words += len(op.final_sumcheck_pows)
    return {
        "proof_only_words": words,
        "proof_only_bytes": words * 4,
        "statement_words": statement_words,
        "statement_bytes": statement_words * 4,
        "bundle_total_words": words + statement_words,
        "bundle_total_bytes": (words + statement_words) * 4,
    }


def _audit_compacted_240_chunks(chunks: Sequence[Any]) -> tuple[bool, int]:
    """Zero-secret watcher audit of every chunk in the migrated compacted-240 BitVM2 DAG."""
    checked = 0
    for ch in chunks:
        checked += 1
        if ch.kind == "SHA_COMPRESS":
            st = struct.unpack(">8I", bytes.fromhex(ch.inputs["state_hex"]))
            blk = bytes.fromhex(ch.inputs["block_hex"])
            exp = struct.pack(">8I", *sha256_compress_reference(st, blk)).hex()
            if ch.claimed_output["next_state_hex"] != exp:
                return False, checked
        elif ch.kind == "H_GRIND_SUM":
            mid = struct.unpack(">8I", bytes.fromhex(ch.inputs["midstate_hex"]))
            blk = bytes.fromhex(ch.inputs["block_hex"])
            exp_16 = struct.pack(">4I", *sha256_compress_reference(mid, blk)[:4])
            exp_digits = bytes_to_nibbles(exp_16)
            if (
                ch.claimed_output["grind_16_hex"] != exp_16.hex()
                or sum(exp_digits) != WOTS_C_CONSTANT_SUM
                or not ch.claimed_output["sum_is_240"]
            ):
                return False, checked
        elif ch.kind == "WOTS_F_ACTIVE":
            mid = struct.unpack(">8I", bytes.fromhex(ch.inputs["midstate_hex"]))
            blk = bytes.fromhex(ch.inputs["block_hex"])
            exp_out = struct.pack(">4I", *sha256_compress_reference(mid, blk)[:4]).hex()
            if ch.claimed_output["node_out_hex"] != exp_out:
                return False, checked
        elif ch.kind == "WOTS_SCHEDULE":
            if not verify_active_240_schedule(ch.inputs["digits"], ch.inputs["schedule"]):
                return False, checked
            if not ch.claimed_output["schedule_valid"]:
                return False, checked
        elif ch.kind == "FXMSS_H":
            mid = struct.unpack(">8I", bytes.fromhex(ch.inputs["midstate_hex"]))
            blk = bytes.fromhex(ch.inputs["block_hex"])
            exp_parent = struct.pack(">4I", *sha256_compress_reference(mid, blk)[:4]).hex()
            if ch.claimed_output["parent_hex"] != exp_parent:
                return False, checked
        elif ch.kind == "ROOT_EQ":
            ok = (
                ch.inputs["indicator"] == 253
                and 0 <= ch.inputs["leaf_index"] < 4
                and ch.inputs["computed_sf_root_hex"] == ch.inputs["expected_sf_root_hex"]
            )
            if not ok or not ch.claimed_output["accepted"]:
                return False, checked
        elif ch.kind == "EXEC_STEP":
            op = ch.inputs["op"]
            operand = ch.inputs["operand"]
            vin = ch.inputs["value_in"]
            exp_v = vin + operand if op == "ADD" else vin * operand
            if ch.claimed_output["value_out"] != exp_v:
                return False, checked
        elif ch.kind == "EXEC_BOUNDARY":
            if ch.claimed_output["trace_value"] != ch.inputs["expected_value"]:
                return False, checked
        else:
            return False, checked
    return True, checked


# ---------------------------------------------------------------------------
# Dimension 1 & 2: Signing & Verification Economics
# ---------------------------------------------------------------------------


def benchmark_signing_and_verification(
    ref_module: Any,
    *,
    fast_mode: bool = False,
    include_stateless_sign: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Measure Dimensions 1 (Signing) and 2 (Verification) under identical fixed payloads."""
    schnorr_repeats = 5 if fast_mode else 11
    uncached_repeats = 5 if fast_mode else 11
    cached_repeats = 11 if fast_mode else 25
    verify_repeats = 11 if fast_mode else 25
    unified_samples = 6 if fast_mode else 10

    pk_xonly = xonly_pubkey(BENCH_SCHNORR_SEC)

    # 1.1 Classical BIP-340 Schnorr
    sig_schnorr, schnorr_sign_ms = _time_callable(
        lambda: schnorr_sign(BENCH_MSG_32, BENCH_SCHNORR_SEC),
        schnorr_repeats,
        warmup=1,
    )
    assert len(sig_schnorr) == 64 and schnorr_verify(BENCH_MSG_32, pk_xonly, sig_schnorr)

    # 1.2 Uncached vs Cached WALLET_SINGLE_UTXO_600
    def _uncached_wallet_single() -> bytes:
        kp_tmp = fxmss_profile_keygen(BENCH_SEED48, WALLET_SINGLE_UTXO_600, enable_stateless=False)
        return fxmss_profile_sign_stateful(kp_tmp, 0, BENCH_MSG_32, b"")

    sig_w_uncached, w_uncached_ms = _time_callable(_uncached_wallet_single, uncached_repeats, warmup=1)
    assert len(sig_w_uncached) == 548

    kp_wallet_single = fxmss_profile_keygen(BENCH_SEED48, WALLET_SINGLE_UTXO_600, enable_stateless=False)
    cache_wallet_single = FxmsTreeCache(WALLET_SINGLE_UTXO_600, kp_wallet_single.pk_seed, kp_wallet_single.node_cache)
    assert cache_wallet_single.verify_cache_integrity()
    wm_wallet_single = cache_wallet_single.work_metrics_for_slot(0)
    sig_w_cached, w_cached_ms = _time_callable(
        lambda: fxmss_profile_sign_stateful(kp_wallet_single, 0, BENCH_MSG_32, b""),
        cached_repeats,
        warmup=2,
    )
    assert sig_w_cached == sig_w_uncached and len(sig_w_cached) == 548
    assert ref_module.shrincs_verify(BENCH_MSG_32, sig_w_cached, b"", kp_wallet_single.public_key)

    # 1.3 Cached CONTRACT_BITVM_600 primary (564 B) & reserve (596 B)
    kp_contract = fxmss_profile_keygen(BENCH_SEED48, CONTRACT_BITVM_600, enable_stateless=False)
    cache_contract = FxmsTreeCache(CONTRACT_BITVM_600, kp_contract.pk_seed, kp_contract.node_cache)
    wm_contract = cache_contract.work_metrics_for_slot(0)
    sig_c_prim, c_prim_ms = _time_callable(
        lambda: fxmss_profile_sign_stateful(kp_contract, 0, BENCH_MSG_32, b""),
        cached_repeats,
        warmup=2,
    )
    assert len(sig_c_prim) == 564
    assert ref_module.shrincs_verify(BENCH_MSG_32, sig_c_prim, b"", kp_contract.public_key)

    sig_c_res, c_res_ms = _time_callable(
        lambda: fxmss_profile_sign_stateful(kp_contract, 2, BENCH_MSG_32, b""),
        cached_repeats,
        warmup=2,
    )
    assert len(sig_c_res) == 596
    assert ref_module.shrincs_verify(BENCH_MSG_32, sig_c_res, b"", kp_contract.public_key)

    # 1.4 Cached WALLET_ACTIVE_600 (580 B)
    kp_active = fxmss_profile_keygen(BENCH_SEED48, WALLET_ACTIVE_600, enable_stateless=False)
    cache_active = FxmsTreeCache(WALLET_ACTIVE_600, kp_active.pk_seed, kp_active.node_cache)
    wm_active = cache_active.work_metrics_for_slot(0)
    sig_active, active_ms = _time_callable(
        lambda: fxmss_profile_sign_stateful(kp_active, 0, BENCH_MSG_32, b""),
        cached_repeats,
        warmup=2,
    )
    assert len(sig_active) == 580
    assert ref_module.shrincs_verify(BENCH_MSG_32, sig_active, b"", kp_active.public_key)

    # 1.5 BXMSS_4_PROFILE with O(h) BdsTraversalState (596 B)
    kp_bx4 = fxmss_profile_keygen(BENCH_SEED48, BXMSS_4_PROFILE, enable_stateless=False)
    bds = BdsTraversalState(BENCH_SEED48[:16], BENCH_SEED48[32:48], 4)
    assert bds.sf_root == kp_bx4.sf_root
    bds_initial_bytes = bds.state_bytes
    bds_peak_bytes = bds_initial_bytes
    bds_samples_ms: list[float] = []
    bds_sig_last = b""
    max_advance_leaves = 0
    for idx in range(16):
        t0 = time.perf_counter()
        bds_sig_last = _bds_sign_current_leaf(bds, BENCH_SEED48[16:32], bytes(16), BENCH_MSG_32, b"")
        if idx < 15:
            bds.advance()
            max_advance_leaves = max(max_advance_leaves, bds.leaf_computations_last_step)
        bds_samples_ms.append((time.perf_counter() - t0) * 1000.0)
        bds_peak_bytes = max(bds_peak_bytes, bds.state_bytes)
        assert len(bds_sig_last) == 596
        assert ref_module.shrincs_verify(BENCH_MSG_32, bds_sig_last, b"", kp_bx4.public_key)
    bds_final_bytes = bds.state_bytes
    bds_sign_ms = _summarize_ms(bds_samples_ms)

    # 1.6 Migrated UnifiedAuthority.sign (WAL + ExclusiveFileLock + 3-site quorum + height-27 Merkle + ledger fsync)
    ua_sign_samples_ms: list[float] = []
    ua_retry_samples_ms: list[float] = []
    ua_verify_samples_ms: list[float] = []
    ua_sig_bytes_observed: list[int] = []
    with tempfile.TemporaryDirectory(prefix="svm08-bench-ua-") as td:
        auth = UnifiedAuthority(
            Path(td),
            authority_id="shrincvm08-bench-auth",
            reference_module=ref_module,
            enable_merkle_offload=True,
            merkle_height=27,
            merkle_pack_size=32,
        )
        # Register enough CONTRACT_BITVM_600 contracts so every sample uses a fresh primary 564 B slot!
        num_contracts = math.ceil(unified_samples / 2)
        handles = []
        domains = []
        for c_idx in range(num_contracts):
            dom = DomainTag(ProtocolId.CORE_VM, "bench_operator", "regtest", f"econ-sign-{c_idx:02d}")
            txid = hashlib.sha256(f"SHRINCVM08-BENCH-TXID-{c_idx}".encode("ascii")).hexdigest()
            h = auth.register_contract(dom, txid, c_idx, profile=CONTRACT_BITVM_600, quorum_sites=3)
            handles.append(h)
            domains.append(dom)

        first_receipt = None
        first_domain = None
        first_payload = None
        for s_idx in range(unified_samples):
            c_idx = s_idx // 2
            h = handles[c_idx]
            dom = domains[c_idx]
            payload = BENCH_MSG_264[:-4] + struct.pack(">I", s_idx)
            req = UnifiedSignRequest(h.contract_key, dom, payload, fencing_epoch=h.fencing_epoch)
            t0 = time.perf_counter()
            rec = auth.sign(req)
            ua_sign_samples_ms.append((time.perf_counter() - t0) * 1000.0)
            ua_sig_bytes_observed.append(rec.signature_bytes)
            assert rec.component == "stateful" and rec.tier == "primary" and rec.signature_bytes == 564
            assert rec.upstream_verified is True
            if first_receipt is None:
                first_receipt = rec
                first_domain = dom
                first_payload = payload

        assert first_receipt is not None and first_domain is not None and first_payload is not None
        # Idempotent retry cache hit (zero extra leaf burned)
        retry_req = UnifiedSignRequest(
            first_receipt.contract_key,
            first_domain,
            first_payload,
            fencing_epoch=handles[0].fencing_epoch,
        )
        for _ in range(verify_repeats):
            t0 = time.perf_counter()
            r_hit = auth.sign(retry_req)
            ua_retry_samples_ms.append((time.perf_counter() - t0) * 1000.0)
            assert r_hit.reused_cache is True and r_hit.slot == first_receipt.slot

        # Full UnifiedAuthority.verify (domain + scoped digest + local FXMSS + upstream shrincs_verify)
        for _ in range(verify_repeats):
            t0 = time.perf_counter()
            ok = auth.verify(
                first_receipt,
                require_upstream=True,
                expected_domain=first_domain,
                expected_payload=first_payload,
            )
            ua_verify_samples_ms.append((time.perf_counter() - t0) * 1000.0)
            assert ok is True

        ledger_audit = auth.verify_ledger_integrity()
        assert ledger_audit["ok"] is True

    ua_sign_ms = _summarize_ms(ua_sign_samples_ms)
    ua_retry_ms = _summarize_ms(ua_retry_samples_ms)
    ua_verify_ms = _summarize_ms(ua_verify_samples_ms)

    # 1.7 Emergency Stateless SLH-DSA Fallback (5,777 B)
    stateless_sign_entry: dict[str, Any]
    stateless_verify_entry: dict[str, Any]
    if include_stateless_sign:
        kp_sl = fxmss_profile_keygen(BENCH_SEED48, CONTRACT_BITVM_600, reference_module=ref_module, enable_stateless=True)
        t0 = time.perf_counter()
        sig_sl = fxmss_profile_sign_stateless(kp_sl, BENCH_MSG_32, b"", ref_module)
        sl_sign_elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert len(sig_sl) == SHRINCS_SL_SIG_SIZE == 5777
        ok_sl, sl_ver_ms = _time_callable(
            lambda: bool(ref_module.shrincs_verify(BENCH_MSG_32, sig_sl, b"", kp_sl.public_key)),
            max(5, verify_repeats // 2),
            warmup=1,
        )
        assert ok_sl is True
        stateless_sign_entry = {
            "evidence_class": "executed",
            "signature_bytes": len(sig_sl),
            "size_ratio_vs_548b_hot": round(len(sig_sl) / 548.0, 2),
            "size_ratio_vs_564b_contract": round(len(sig_sl) / 564.0, 2),
            "upstream_verified": True,
            "host_calibration_ms": _summarize_ms([sl_sign_elapsed_ms]),
        }
        stateless_verify_entry = {
            "evidence_class": "executed",
            "signature_bytes": len(sig_sl),
            "accepted": True,
            "host_calibration_ms": sl_ver_ms,
        }
    else:
        stateless_sign_entry = {
            "evidence_class": "derived",
            "signature_bytes": SHRINCS_SL_SIG_SIZE,
            "size_ratio_vs_548b_hot": round(SHRINCS_SL_SIG_SIZE / 548.0, 2),
            "size_ratio_vs_564b_contract": round(SHRINCS_SL_SIG_SIZE / 564.0, 2),
            "note": "Stateless signing skipped in fast_mode; exact BIP-363 wire length 5,777 B.",
        }
        stateless_verify_entry = {
            "evidence_class": "derived",
            "signature_bytes": SHRINCS_SL_SIG_SIZE,
            "note": "Stateless verification skipped in fast_mode; exact BIP-363 wire length 5,777 B.",
        }

    # Dimension 2: Verification Latency
    ok_sch, schnorr_ver_ms = _time_callable(
        lambda: schnorr_verify(BENCH_MSG_32, pk_xonly, sig_schnorr),
        schnorr_repeats,
        warmup=1,
    )
    assert ok_sch is True

    ok_loc_548, local_ver_548_ms = _time_callable(
        lambda: fxmss_profile_verify_stateful(BENCH_MSG_32, sig_w_cached, b"", kp_wallet_single.public_key),
        verify_repeats,
        warmup=2,
    )
    assert ok_loc_548 is True

    ok_loc_564, local_ver_564_ms = _time_callable(
        lambda: fxmss_profile_verify_stateful(BENCH_MSG_32, sig_c_prim, b"", kp_contract.public_key),
        verify_repeats,
        warmup=2,
    )
    assert ok_loc_564 is True

    ok_up_548, upstream_ver_548_ms = _time_callable(
        lambda: bool(ref_module.shrincs_verify(BENCH_MSG_32, sig_w_cached, b"", kp_wallet_single.public_key)),
        verify_repeats,
        warmup=2,
    )
    assert ok_up_548 is True

    ok_up_564, upstream_ver_564_ms = _time_callable(
        lambda: bool(ref_module.shrincs_verify(BENCH_MSG_32, sig_c_prim, b"", kp_contract.public_key)),
        verify_repeats,
        warmup=2,
    )
    assert ok_up_564 is True

    # Quantify exact safety/persistence overhead of UnifiedAuthority.sign vs raw cached CONTRACT_BITVM_600
    ua_overhead_ms = round(ua_sign_ms["median_ms"] - c_prim_ms["median_ms"], 4)
    ua_overhead_x = round(ua_sign_ms["median_ms"] / max(c_prim_ms["median_ms"], 1e-6), 2)
    wall_cache_speedup_x = round(w_uncached_ms["median_ms"] / max(w_cached_ms["median_ms"], 1e-6), 2)

    dim1_signing = {
        "dimension": "1_signing_latency_and_sig_bytes",
        "evidence_class": "executed",
        "implementation_calibration_note": (
            "Classical BIP-340 Schnorr uses pure-Python secp256k1 point multiplication in "
            "src/shrincvm/bitvm/taproot.py (zero external pip deps), whereas FXMSS SHA-256 uses "
            "Python stdlib OpenSSL-backed hashlib.sha256. Treat wall-clock ms as host/implementation-calibrated; "
            "compare consensus byte counts and SHA-256 compression counts for architecture-invariant economics."
        ),
        "consensus_and_mathematical_invariants": {
            "classical_bip340_schnorr_sig_bytes": 64,
            "wallet_single_utxo_600_hot_sig_bytes": 548,
            "wallet_single_utxo_600_cache_bytes": cache_wallet_single.storage_bytes,
            "wallet_single_utxo_600_uncached_compressions_est": wm_wallet_single.uncached_compressions_est,
            "wallet_single_utxo_600_cached_compressions_est": wm_wallet_single.cached_compressions_est,
            "wallet_single_utxo_600_compression_speedup_x": wm_wallet_single.speedup_ratio,
            "contract_bitvm_600_primary_sig_bytes": 564,
            "contract_bitvm_600_reserve_sig_bytes": 596,
            "contract_bitvm_600_cache_bytes": cache_contract.storage_bytes,
            "contract_bitvm_600_compression_speedup_x": wm_contract.speedup_ratio,
            "wallet_active_600_primary_sig_bytes": 580,
            "wallet_active_600_cache_bytes": cache_active.storage_bytes,
            "wallet_active_600_compression_speedup_x": wm_active.speedup_ratio,
            "bxmss_4_sig_bytes": 596,
            "bxmss_4_bds_initial_state_bytes": bds_initial_bytes,
            "bxmss_4_bds_peak_state_bytes": bds_peak_bytes,
            "bxmss_4_bds_final_state_bytes": bds_final_bytes,
            "bxmss_4_full_cache_bytes": BXMSS_4_PROFILE.tree_cache_bytes,
            "bxmss_4_bds_max_leaf_computations_per_advance": max_advance_leaves,
            "unified_authority_contract_sig_bytes": 564,
            "emergency_stateless_slh_dsa_sig_bytes": SHRINCS_SL_SIG_SIZE,
            "stateless_to_hot_548b_ratio": round(SHRINCS_SL_SIG_SIZE / 548.0, 2),
            "stateless_to_contract_564b_ratio": round(SHRINCS_SL_SIG_SIZE / 564.0, 2),
        },
        "host_calibration_ms": {
            "host_dependent": True,
            "classical_bip340_schnorr_pure_py": schnorr_sign_ms,
            "uncached_wallet_single_utxo_600": w_uncached_ms,
            "cached_wallet_single_utxo_600": w_cached_ms,
            "cached_vs_uncached_wall_speedup_x": wall_cache_speedup_x,
            "cached_contract_bitvm_600_primary": c_prim_ms,
            "cached_contract_bitvm_600_reserve": c_res_ms,
            "cached_wallet_active_600": active_ms,
            "bxmss_4_bds_sign_and_advance": bds_sign_ms,
            "migrated_unified_authority_sign": ua_sign_ms,
            "migrated_unified_authority_idempotent_retry": ua_retry_ms,
            "unified_authority_safety_overhead_vs_raw_cached_ms": ua_overhead_ms,
            "unified_authority_safety_overhead_ratio_x": ua_overhead_x,
            "emergency_stateless_slh_dsa": stateless_sign_entry,
        },
    }

    dim2_verification = {
        "dimension": "2_verification_latency",
        "evidence_class": "executed",
        "consensus_and_mathematical_invariants": {
            "classical_bip340_schnorr_sig_bytes": 64,
            "wallet_single_utxo_600_sig_bytes": 548,
            "wallet_single_utxo_600_verify_compressions": WALLET_SINGLE_UTXO_600.leaves[0].verify_compressions,
            "contract_bitvm_600_primary_sig_bytes": 564,
            "contract_bitvm_600_primary_verify_compressions": CONTRACT_BITVM_600.leaves[0].verify_compressions,
            "stateless_slh_dsa_sig_bytes": SHRINCS_SL_SIG_SIZE,
            "all_positive_verifications_passed": True,
        },
        "host_calibration_ms": {
            "host_dependent": True,
            "classical_bip340_schnorr_verify_pure_py": schnorr_ver_ms,
            "local_fxmss_verify_548b": local_ver_548_ms,
            "local_fxmss_verify_564b": local_ver_564_ms,
            "upstream_shrincs_verify_548b": upstream_ver_548_ms,
            "upstream_shrincs_verify_564b": upstream_ver_564_ms,
            "upstream_shrincs_verify_stateless_5777b": stateless_verify_entry,
            "migrated_unified_authority_verify_564b": ua_verify_ms,
            "unified_verify_overhead_vs_upstream_ms": round(
                ua_verify_ms["median_ms"] - upstream_ver_564_ms["median_ms"], 4
            ),
        },
    }
    return dim1_signing, dim2_verification


# ---------------------------------------------------------------------------
# Dimension 3: Proof Generation & Verification + Gate/Table Economics
# ---------------------------------------------------------------------------


def benchmark_proof_and_circuit_economics(
    ref_module: Any,
    *,
    fast_mode: bool = False,
) -> dict[str, Any]:
    """Measure Dimension 3: WHIR control/multi-round, BitVM2 DAG compaction, and BitVM3 circuits."""
    whir_ver_repeats = 5 if fast_mode else 10
    whir_prove_repeats = 2 if fast_mode else 5
    dag_repeats = 3 if fast_mode else 5
    bool_repeats = 1 if fast_mode else 3
    garble_small_repeats = 5 if fast_mode else 10
    garble_state_repeats = 1 if fast_mode else 2

    # 3.1 WHIR pinned spartan-whir@14d6da42 control proof verification
    ctrl_spec, ctrl_words, ctrl_raw = load_pinned_control_vector()
    ctrl_res, ctrl_ver_ms = _time_callable(
        lambda: verify_spartan_whir_lvsw(
            ctrl_spec, ctrl_words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST, record_transcript=False
        ),
        whir_ver_repeats,
        warmup=1,
    )
    ctrl_res_tr = verify_spartan_whir_lvsw(
        ctrl_spec, ctrl_words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST, record_transcript=True
    )
    tr_sha = hashlib.sha256(
        json.dumps(list(ctrl_res_tr.transcript_events), sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert ctrl_res.accepted and ctrl_res.checks_passed == 24
    assert len(ctrl_raw) == 1896 and len(ctrl_res_tr.transcript_events) == CONTROL_TRANSCRIPT_EVENTS_COUNT
    assert tr_sha == CONTROL_TRANSCRIPT_SHA256

    # 3.2 WHIR multi-round PoW-grinding IOPP (num_vars=6, pow_bits=8, folding_pow_bits=6)
    iopp_spec = build_whir_iopp_spec(
        num_variables=6,
        folding_schedule=(2, 2),
        starting_log_inv_rate=2,
        ood_samples=1,
        num_queries=6,
        pow_bits=8,
        folding_pow_bits=6,
    )
    iopp_poly = [(i * 1234567 + 891011) % KOALABEAR_P for i in range(1 << 6)]
    iopp_pt = [
        Quintic(((k + 1) * 111, (k + 2) * 222, (k + 3) * 333, (k + 4) * 444, (k + 5) * 555))
        for k in range(6)
    ]
    iopp_bundle, iopp_prove_ms = _time_callable(
        lambda: prove_whir_iopp(iopp_spec, iopp_poly, iopp_pt),
        whir_prove_repeats,
        warmup=1,
    )
    iopp_ver_res, iopp_ver_ms = _time_callable(
        lambda: verify_whir_iopp(iopp_bundle),
        whir_ver_repeats,
        warmup=1,
    )
    assert iopp_ver_res.accepted is True
    iopp_size = _whir_iopp_proof_bytes(iopp_bundle)

    # 3.3 BitVM2 DAG build + zero-secret watcher audit (unpruned 480-slot vs compacted 240-slot)
    sk_b2, pk_b2 = ref_module.shrincs_keygen(BENCH_SEED48, bytes([1, 2]))
    sig_b2 = ref_module.shrincs_sign(BENCH_MSG_264, BENCH_RAW_CTX, sk_b2, 0, None)
    assert len(sig_b2) == 564 and ref_module.shrincs_verify(BENCH_MSG_264, sig_b2, BENCH_RAW_CTX, pk_b2)

    unpruned_bundle, unpruned_build_ms = _time_callable(
        lambda: BitVMOperator(b"svm08-bench-unpruned").build_assert(
            pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2, BENCH_BITVM_PROGRAM,
            BENCH_BITVM_INPUT, BENCH_BITVM_TRACE, BENCH_BITVM_OUTPUT,
        ),
        dag_repeats,
        warmup=1,
    )
    watcher = BitVMWatcher()
    unpruned_audit_res, unpruned_audit_ms = _time_callable(
        lambda: watcher.audit(unpruned_bundle),
        dag_repeats,
        warmup=1,
    )
    assert unpruned_audit_res is None and len(unpruned_bundle.chunks) == 507

    compacted_dag, compacted_build_ms = _time_callable(
        lambda: build_compacted_240_dag(
            pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2, BENCH_BITVM_PROGRAM,
            BENCH_BITVM_INPUT, BENCH_BITVM_TRACE, BENCH_BITVM_OUTPUT,
        ),
        dag_repeats,
        warmup=1,
    )
    assert compacted_dag["unpruned_total_chunks"] == 507 and compacted_dag["compacted_total_chunks"] == 268
    compacted_audit_res, compacted_audit_ms = _time_callable(
        lambda: _audit_compacted_240_chunks(compacted_dag["chunks"]),
        dag_repeats,
        warmup=1,
    )
    assert compacted_audit_res == (True, 268)

    frontier = discrete_parameter_frontier_audit()
    fp_by_id = {pt["config_id"]: pt for pt in frontier["frontier_points"]}
    fp_unpruned = fp_by_id["unpruned_480_w16_32B_checksum"]
    fp_compacted = fp_by_id["compacted_240_w16_32B_checksum"]
    fp_neg16 = fp_by_id["NEGATIVE_CTRL_compacted_240_w16_16B_untweaked"]
    assert fp_compacted["total_chained_assert_vsize"] < fp_unpruned["total_chained_assert_vsize"]
    assert fp_neg16["security_audit"]["safe"] is False

    # 3.4 BitVM3 oblivious full stateful verifier (501-block SHRINCVM-05 vs 260-block SHRINCVM-06/08)
    bool_old_res, bool_old_ms = _time_callable(
        lambda: verify_stateful_boolean(BENCH_MSG_264, sig_b2, BENCH_RAW_CTX, pk_b2),
        bool_repeats,
        warmup=0,
    )
    assert bool_old_res.accepted is True
    assert bool_old_res.gate_counts.and_gates == 11_434_868

    ver240 = BooleanShrincs240Verifier()
    (ok240, gc240), bool_240_ms = _time_callable(
        lambda: ver240.verify(pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2),
        bool_repeats,
        warmup=0,
    )
    assert ok240 is True and gc240.and_gates == 7_082_362
    and_reduction_pct = round(
        (1.0 - gc240.and_gates / bool_old_res.gate_counts.and_gates) * 100.0, 2
    )
    old_table_bytes = bool_old_res.gate_counts.and_gates * 32
    new_table_bytes = gc240.and_gates * 32
    old_mib = round(old_table_bytes / (1024.0 * 1024.0), 2)
    new_mib = round(new_table_bytes / (1024.0 * 1024.0), 2)
    sl_env = stateless_fixed_envelope(len(BENCH_MSG_264), len(BENCH_RAW_CTX))

    # 3.5 Garbled sub-circuits: state_leaf_increment_slot00 (45,918 AND) & whir_koalabear_sumcheck_add (226 AND)
    nl_inc = build_state_leaf_increment_netlist(0)
    inc_stats = nl_inc.stats()
    assert inc_stats["and_gates"] == 45_918 and inc_stats["half_gates_table_bytes"] == 1_469_376
    old_pkt = bytes([3]) + bytes(31)
    old_h = hash_state_leaf(old_pkt)
    new_pkt = bytes([4]) + bytes(31)
    new_h = hash_state_leaf(new_pkt)
    inc_in = bytes_to_bits_msb(old_pkt + old_h + new_h)

    def _garble_inc():
        g = Garbler(nl_inc, b"SHRINCVM08-BENCH-STATE-INC-SEED!")
        return g, g.garble()

    (g_inc, pkg_inc), inc_garble_ms = _time_callable(_garble_inc, garble_state_repeats, warmup=0)
    ev_inc = Evaluator(nl_inc, pkg_inc)
    inc_open = g_inc.open_inputs(inc_in)
    inc_eval_res, inc_eval_ms = _time_callable(
        lambda: ev_inc.evaluate(inc_in, inc_open),
        garble_state_repeats,
        warmup=0,
    )
    assert inc_eval_res.decoded_outputs[0] == 1 and bits_msb_to_bytes(inc_eval_res.decoded_outputs[1:]) == new_h

    nl_whir = build_whir_sumcheck_add_netlist()
    whir_sc_stats = nl_whir.stats()
    assert whir_sc_stats["and_gates"] == 226 and whir_sc_stats["half_gates_table_bytes"] == 7_232
    sc_wrap = ctrl_res.trace.sumcheck_rounds[4]
    w_in = (
        int_to_bits_msb(sc_wrap["claimed_sum"][1], 32)
        + int_to_bits_msb(sc_wrap["h0"][1], 32)
        + int_to_bits_msb(sc_wrap["h1"][1], 32)
    )

    def _garble_whir():
        g = Garbler(nl_whir, b"SHRINCVM08-BENCH-WHIR-SC-SEED-01")
        return g, g.garble()

    (g_whir, pkg_whir), whir_garble_ms = _time_callable(_garble_whir, garble_small_repeats, warmup=1)
    ev_whir = Evaluator(nl_whir, pkg_whir)
    whir_open = g_whir.open_inputs(w_in)
    whir_eval_res, whir_eval_ms = _time_callable(
        lambda: ev_whir.evaluate(w_in, whir_open),
        garble_small_repeats,
        warmup=1,
    )
    assert whir_eval_res.decoded_outputs[0] == 1

    return {
        "dimension": "3_proof_and_circuit_economics",
        "evidence_class": "executed",
        "consensus_and_mathematical_invariants": {
            "whir_pinned_control_spartan_14d6da42": {
                "evidence_class": "executed",
                "proof_bytes": len(ctrl_raw),
                "proof_words": len(ctrl_words),
                "checks_passed": ctrl_res.checks_passed,
                "transcript_events": len(ctrl_res_tr.transcript_events),
                "proof_sha256": CONTROL_PROOF_SHA256,
                "transcript_sha256": tr_sha,
            },
            "whir_multiround_pow_iopp": {
                "evidence_class": "executed",
                "num_variables": 6,
                "folding_schedule": [2, 2],
                "pow_bits": 8,
                "folding_pow_bits": 6,
                "checks_passed": iopp_ver_res.checks_passed,
                "sumcheck_rounds": len(iopp_ver_res.trace.sumcheck_rounds),
                "pow_checks": len(iopp_ver_res.trace.pow_checks),
                "merkle_multiproofs": len(iopp_ver_res.trace.merkle_checks),
                "horner_checks": len(iopp_ver_res.trace.horner_checks),
                "bundle_sha256": iopp_bundle.digest_sha256(),
                **iopp_size,
                "soundness_model": whir_soundness_summary(iopp_spec, assumption="JohnsonBound"),
            },
            "bitvm2_dag_compaction": {
                "evidence_class": "executed",
                "unpruned_wots_f_slots": 480,
                "unpruned_total_chunks": 507,
                "compacted_wots_f_slots": 240,
                "compacted_total_chunks": 268,
                "chunks_removed": 239,
                "chunk_reduction_pct": round((239 / 507.0) * 100.0, 2),
                "chained_assert_frontier_derived": {
                    "evidence_class": "derived",
                    "unpruned_480_tx_count": fp_unpruned["chained_assert_tx_count"],
                    "unpruned_480_total_vsize": fp_unpruned["total_chained_assert_vsize"],
                    "unpruned_480_peak_tx_vsize": fp_unpruned["peak_single_assert_vsize"],
                    "compacted_240_tx_count": fp_compacted["chained_assert_tx_count"],
                    "compacted_240_total_vsize": fp_compacted["total_chained_assert_vsize"],
                    "compacted_240_peak_tx_vsize": fp_compacted["peak_single_assert_vsize"],
                    "assert_vsize_saved": (
                        fp_unpruned["total_chained_assert_vsize"] - fp_compacted["total_chained_assert_vsize"]
                    ),
                    "assert_vsize_reduction_pct": round(
                        (1.0 - fp_compacted["total_chained_assert_vsize"] / fp_unpruned["total_chained_assert_vsize"])
                        * 100.0,
                        2,
                    ),
                    "compacted_240_effective_classical_bits": fp_compacted["security_audit"]["wots_security_model"][
                        "effective_classical_bits"
                    ],
                    "compacted_240_effective_grover_bits": fp_compacted["security_audit"]["wots_security_model"][
                        "effective_grover_bits"
                    ],
                    "negative_ctrl_16b_untweaked_rejected": not fp_neg16["security_audit"]["safe"],
                },
            },
            "bitvm3_oblivious_verifiers_and_garbled_circuits": {
                "evidence_class": "executed",
                "shrincvm05_baseline_501blk": {
                    "sha_blocks": bool_old_res.gate_counts.sha_blocks,
                    "and_gates": bool_old_res.gate_counts.and_gates,
                    "xor_gates": bool_old_res.gate_counts.xor_gates,
                    "inv_gates": bool_old_res.gate_counts.inv_gates,
                    "half_gates_table_bytes": old_table_bytes,
                    "half_gates_table_mib": old_mib,
                },
                "shrincvm08_migrated_240step": {
                    "sha_blocks": gc240.sha_blocks,
                    "and_gates": gc240.and_gates,
                    "xor_gates": gc240.xor_gates,
                    "inv_gates": gc240.inv_gates,
                    "half_gates_table_bytes": new_table_bytes,
                    "half_gates_table_mib": new_mib,
                    "and_gate_reduction_pct": and_reduction_pct,
                    "table_mib_saved": round(old_mib - new_mib, 2),
                },
                "stateless_slh_dsa_bitvm3_envelope_derived": {
                    "evidence_class": "derived",
                    "cached_sha_blocks": sl_env["cached_blocks"],
                    "cached_and_gates": sl_env["cached_and_gates"],
                    "cached_half_gates_table_mib": round(
                        sl_env["cached_half_gates_table_bytes"] / (1024.0 * 1024.0), 2
                    ),
                },
                "garbled_state_leaf_increment": {
                    "and_gates": inc_stats["and_gates"],
                    "xor_gates": inc_stats["xor_gates"],
                    "inv_gates": inc_stats["inv_gates"],
                    "half_gates_table_bytes": inc_stats["half_gates_table_bytes"],
                    "half_gates_table_mib": round(inc_stats["half_gates_table_bytes"] / (1024.0 * 1024.0), 2),
                    "digest_sha256": inc_stats["digest_sha256"],
                },
                "garbled_whir_koalabear_sumcheck_add": {
                    "and_gates": whir_sc_stats["and_gates"],
                    "xor_gates": whir_sc_stats["xor_gates"],
                    "inv_gates": whir_sc_stats["inv_gates"],
                    "half_gates_table_bytes": whir_sc_stats["half_gates_table_bytes"],
                    "digest_sha256": whir_sc_stats["digest_sha256"],
                },
            },
        },
        "host_calibration_ms": {
            "host_dependent": True,
            "whir_pinned_control_verify": ctrl_ver_ms,
            "whir_multiround_iopp_prove": iopp_prove_ms,
            "whir_multiround_iopp_verify": iopp_ver_ms,
            "bitvm2_unpruned_480_dag_build": unpruned_build_ms,
            "bitvm2_unpruned_480_watcher_audit": unpruned_audit_ms,
            "bitvm2_compacted_240_dag_build": compacted_build_ms,
            "bitvm2_compacted_240_watcher_audit": compacted_audit_ms,
            "bitvm3_baseline_501blk_verify": bool_old_ms,
            "bitvm3_migrated_240step_verify": bool_240_ms,
            "garbled_state_leaf_increment_garble": inc_garble_ms,
            "garbled_state_leaf_increment_eval": inc_eval_ms,
            "garbled_whir_sumcheck_add_garble": whir_garble_ms,
            "garbled_whir_sumcheck_add_eval": whir_eval_ms,
        },
    }


# ---------------------------------------------------------------------------
# Dimension 4: Batching Economics (N in {1, 4, 16, 64})
# ---------------------------------------------------------------------------


def benchmark_batching_economics(
    ref_module: Any,
    *,
    batch_sizes: Sequence[int] = (1, 4, 16, 64),
) -> dict[str, Any]:
    """Measure Dimension 4 across discrete batch sizes `N in {1, 4, 16, 64}` identical transitions."""
    protocols = (
        ProtocolId.RUBIN_STATE,
        ProtocolId.ARK,
        ProtocolId.LN_DLC,
        ProtocolId.UTXOREF,
        ProtocolId.WHIR,
    )
    consensus_rows: list[dict[str, Any]] = []
    timing_rows: list[dict[str, Any]] = []

    for n_tx in batch_sizes:
        with tempfile.TemporaryDirectory(prefix=f"svm08-batch-{n_tx}-") as td:
            base = Path(td)
            auth = UnifiedAuthority(
                base,
                authority_id=f"shrincvm08-batch-{n_tx}",
                reference_module=ref_module,
                enable_merkle_offload=True,
                merkle_height=27,
                merkle_pack_size=32,
            )
            # Each CONTRACT_BITVM_600 contract has 10 leaves (2 primary 564 B + 8 reserve 596 B), ALL < 600 B.
            n_contracts = max(1, math.ceil(n_tx / CONTRACT_BITVM_600.total_leaves))
            contracts: list[tuple[Any, DomainTag]] = []
            for c_idx in range(n_contracts):
                proto = protocols[c_idx % len(protocols)]
                dom = DomainTag(proto, "batch_operator", "regtest", f"batch-{n_tx:02d}-c{c_idx:02d}")
                txid = hashlib.sha256(f"SHRINCVM08-BATCH-{n_tx}-{c_idx}".encode("ascii")).hexdigest()
                h = auth.register_contract(dom, txid, c_idx, profile=CONTRACT_BITVM_600, quorum_sites=3)
                contracts.append((h, dom))

            checker = StateTransitionInvariantChecker(
                auth,
                chain_id=f"shrincvm08-batch-chain-{n_tx}",
                require_upstream=True,
                network="regtest",
            )

            # Separate standalone height-27 Merkle proof wire measurement mirroring exact same key indices
            merkle_host = PackedSparseMerkleState(height=27, pack_size=32)
            merkle_hw = StreamingHardwareStateAnchor(height=27, pack_size=32)

            total_sig_bytes = 0
            total_merkle_wire_bytes = 0
            sign_ms_acc = 0.0
            apply_ms_acc = 0.0

            t_batch_start = time.perf_counter()
            for tx_i in range(n_tx):
                c_idx = tx_i // CONTRACT_BITVM_600.total_leaves
                h, dom = contracts[c_idx]
                payload = BENCH_MSG_264[:-4] + struct.pack(">I", tx_i)

                ts0 = time.perf_counter()
                tr = checker.propose_transition(
                    h.contract_key,
                    dom,
                    payload,
                    inputs_sat=(100_000,),
                    outputs_sat=(99_000,),
                    fee_sat=1_000,
                    fencing_epoch=h.fencing_epoch,
                )
                ts1 = time.perf_counter()
                checker.apply_transition(tr)
                ts2 = time.perf_counter()
                sign_ms_acc += (ts1 - ts0) * 1000.0
                apply_ms_acc += (ts2 - ts1) * 1000.0
                total_sig_bytes += tr.receipt.signature_bytes
                assert tr.receipt.signature_bytes < 600

                proof = merkle_host.open_key(c_idx)
                mrec = merkle_hw.verify_and_advance_stream(
                    c_idx,
                    proof.packet_before,
                    proof.steps,
                    max_stateful_leaves=CONTRACT_BITVM_600.total_leaves,
                )
                merkle_host.set_counter(c_idx, mrec.new_counter)
                total_merkle_wire_bytes += mrec.proof_wire_bytes

            te0 = time.perf_counter()
            batch_receipt = checker.export_batch_receipt()
            te1 = time.perf_counter()
            total_elapsed_ms = (te1 - t_batch_start) * 1000.0
            export_ms = (te1 - te0) * 1000.0
            assert batch_receipt.audit_result["ok"] is True
            assert batch_receipt.transition_count == n_tx

            wal_bytes = sum(p.stat().st_size for p in (base / "contracts").rglob("*.wal.jsonl"))
            ledger_bytes = (base / "key_state_ledger.jsonl").stat().st_size

            consensus_rows.append(
                {
                    "batch_size_n": n_tx,
                    "contracts_used": n_contracts,
                    "all_sigs_under_600b": True,
                    "total_signature_bytes": total_sig_bytes,
                    "mean_signature_bytes_per_tx": round(total_sig_bytes / n_tx, 2),
                    "batch_root_commitment_bytes": 32,
                    "amortized_batch_root_bytes_per_tx": round(32.0 / n_tx, 4),
                    "height27_merkle_proof_wire_bytes_total": total_merkle_wire_bytes,
                    "height27_merkle_proof_wire_bytes_per_tx": round(total_merkle_wire_bytes / n_tx, 2),
                    "height27_device_nv_anchor_bytes": 32,
                    "wal_bytes_on_disk": wal_bytes,
                    "ledger_bytes_on_disk": ledger_bytes,
                    "durable_bytes_per_tx": round((wal_bytes + ledger_bytes) / n_tx, 2),
                    "batch_merkle_root_hex": batch_receipt.batch_merkle_root_hex,
                    "invariants_enforced_count": len(batch_receipt.invariants_enforced),
                }
            )
            timing_rows.append(
                {
                    "batch_size_n": n_tx,
                    "total_ms": round(total_elapsed_ms, 3),
                    "per_transition_ms": round(total_elapsed_ms / n_tx, 3),
                    "sign_phase_total_ms": round(sign_ms_acc, 3),
                    "sign_phase_per_tx_ms": round(sign_ms_acc / n_tx, 3),
                    "invariant_and_batch_check_total_ms": round(apply_ms_acc, 3),
                    "invariant_and_batch_check_per_tx_ms": round(apply_ms_acc / n_tx, 3),
                    "batch_export_audit_ms": round(export_ms, 3),
                }
            )

    return {
        "dimension": "4_batching_economics",
        "evidence_class": "executed",
        "consensus_and_mathematical_invariants": {
            "batch_scales": list(batch_sizes),
            "profile": CONTRACT_BITVM_600.name,
            "merkle_offload_height": 27,
            "merkle_pack_size": 32,
            "rows": consensus_rows,
        },
        "host_calibration_ms": {
            "host_dependent": True,
            "rows": timing_rows,
        },
    }


# ---------------------------------------------------------------------------
# Dimension 5: Exact Consensus Witness Weight (WU / vB) & Block Capacity
# ---------------------------------------------------------------------------


def _block_capacity_entry(
    scenario_id: str,
    category: str,
    path_class: str,
    weight_wu: int,
    vsize_vb: int,
    *,
    evidence_class: str,
    evidence_ref: str,
    tx_count: int = 1,
    notes: str = "",
) -> dict[str, Any]:
    return {
        "scenario_id": scenario_id,
        "category": category,
        "path_class": path_class,
        "tx_count": tx_count,
        "weight_wu": weight_wu,
        "vsize_vb": vsize_vb,
        "txs_per_4m_wu_block": BITCOIN_MAX_BLOCK_WEIGHT_WU // weight_wu if weight_wu > 0 else 0,
        "pct_of_4m_wu_block": round((weight_wu / BITCOIN_MAX_BLOCK_WEIGHT_WU) * 100.0, 4),
        "fits_core31_100kvb_standardness": (vsize_vb < BITCOIN_STANDARD_TX_MAX_VSIZE) if tx_count == 1 else True,
        "evidence_class": evidence_class,
        "evidence_ref": evidence_ref,
        "notes": notes,
    }


def benchmark_witness_weight_and_block_capacity(
    core31_settlement: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Dimension 5: Exact consensus WU / vB & discrete block-capacity comparisons (zero extrapolation)."""
    # Pull live executed Core 31.1 consensus weights if already computed in Dimension 8, else use verified exact values
    live_rows = (
        {r["scenario_id"]: r for r in core31_settlement["consensus_and_mathematical_invariants"]["scenarios"]}
        if core31_settlement is not None
        else {}
    )

    def _live_or(sid: str, default_wu: int, default_vb: int) -> tuple[int, int, str]:
        if sid in live_rows:
            r = live_rows[sid]
            return int(r["weight_wu"]), int(r["vsize_vb"]), "research/shrincvm08/results/proof_economics.json"
        return default_wu, default_vb, "research/shrincvm06/results/native_core31_shrincvm06.json"

    kp_wu, kp_vb, kp_ref = _live_or("classical_p2tr_keypath_spend", 444, 111)
    sk_wu, sk_vb, sk_ref = _live_or("migrated_skewed_depth1_take", 548, 137)
    bl_wu, bl_vb, bl_ref = _live_or("unmigrated_balanced_depth9_take", 804, 201)
    wsc_wu, wsc_vb, wsc_ref = _live_or("migrated_whir_sumcheck_disprove", 6868, 1717)
    eq_wu, eq_vb, eq_ref = _live_or("migrated_shrincs_equivocation_disprove", 261684, 65421)

    # Exact BIP-360 P2MR 1-in 1-out wallet spend formula W = 468 + S (Delving #3977 / state/profiles.py)
    w_single_min = WALLET_SINGLE_UTXO_600.leaves[0]
    w_single_max = WALLET_SINGLE_UTXO_600.leaves[-1]
    c_bitvm_min = CONTRACT_BITVM_600.leaves[0]
    c_bitvm_max = CONTRACT_BITVM_600.leaves[-1]
    w_active_min = WALLET_ACTIVE_600.leaves[0]
    w_active_max = WALLET_ACTIVE_600.leaves[-1]
    sl_p2mr_wu = 468 + SHRINCS_SL_SIG_SIZE
    sl_p2mr_vb = (sl_p2mr_wu + 3) // 4

    # Exact chained BitVM2 Assert discrete frontier
    frontier = discrete_parameter_frontier_audit()
    fp_by_id = {pt["config_id"]: pt for pt in frontier["frontier_points"]}
    fp_unpruned = fp_by_id["unpruned_480_w16_32B_checksum"]
    fp_compacted = fp_by_id["compacted_240_w16_32B_checksum"]

    scenarios: list[dict[str, Any]] = [
        # 5.1 Taproot Spend Geometry
        _block_capacity_entry(
            "taproot_p2tr_keypath_classical",
            "taproot_spend_geometry",
            "classical-required",
            kp_wu,
            kp_vb,
            evidence_class="executed",
            evidence_ref=kp_ref,
            notes="Baseline 1-in 1-out BIP-341 P2TR key-path spend (64 B Schnorr; CRQC-broken).",
        ),
        _block_capacity_entry(
            "taproot_skewed_depth1_take_migrated",
            "taproot_spend_geometry",
            "hybrid",
            sk_wu,
            sk_vb,
            evidence_class="executed",
            evidence_ref=sk_ref,
            notes=(
                f"267-leaf Huffman-skewed TapTree depth-1 Take (65 B control block; "
                f"-{bl_vb - sk_vb} vB / -{bl_wu - sk_wu} WU / "
                f"-{round((1.0 - sk_vb / bl_vb) * 100.0, 2)}% vs balanced depth-9, "
                f"including 2 WU CompactSize varint saving below 253 B)."
            ),
        ),
        _block_capacity_entry(
            "taproot_balanced_depth9_take_unmigrated",
            "taproot_spend_geometry",
            "hybrid",
            bl_wu,
            bl_vb,
            evidence_class="executed",
            evidence_ref=bl_ref,
            notes="267-leaf balanced TapTree depth-9 Take (321 B control block; baseline unskewed layout).",
        ),
        # 5.2 Direct L1 Wallet Spend (BIP-360 P2MR)
        _block_capacity_entry(
            "p2mr_wallet_single_utxo_600_hot",
            "l1_wallet_p2mr",
            "SHRINCS-native (BIP-360+363 target)",
            w_single_min.p2mr_spend_weight_wu,
            w_single_min.p2mr_spend_vsize,
            evidence_class="derived",
            evidence_ref="state/profiles.py",
            notes="WALLET_SINGLE_UTXO_600 slot 0 (548 B sig -> 254 vB; 6.15x smaller than stateless SLH-DSA).",
        ),
        _block_capacity_entry(
            "p2mr_wallet_single_utxo_600_reserve",
            "l1_wallet_p2mr",
            "SHRINCS-native (BIP-360+363 target)",
            w_single_max.p2mr_spend_weight_wu,
            w_single_max.p2mr_spend_vsize,
            evidence_class="derived",
            evidence_ref="state/profiles.py",
            notes="WALLET_SINGLE_UTXO_600 crash-reserve leaf (660 B sig -> 282 vB; 5.54x smaller than stateless).",
        ),
        _block_capacity_entry(
            "p2mr_contract_bitvm_600_primary",
            "l1_wallet_p2mr",
            "SHRINCS-native (BIP-360+363 target)",
            c_bitvm_min.p2mr_spend_weight_wu,
            c_bitvm_min.p2mr_spend_vsize,
            evidence_class="derived",
            evidence_ref="state/profiles.py",
            notes="CONTRACT_BITVM_600 primary leaf (564 B sig -> 258 vB).",
        ),
        _block_capacity_entry(
            "p2mr_contract_bitvm_600_reserve",
            "l1_wallet_p2mr",
            "SHRINCS-native (BIP-360+363 target)",
            c_bitvm_max.p2mr_spend_weight_wu,
            c_bitvm_max.p2mr_spend_vsize,
            evidence_class="derived",
            evidence_ref="state/profiles.py",
            notes="CONTRACT_BITVM_600 crash-reserve leaf (596 B sig -> 266 vB; all 10 leaves < 600 B).",
        ),
        _block_capacity_entry(
            "p2mr_wallet_active_600_primary",
            "l1_wallet_p2mr",
            "SHRINCS-native (BIP-360+363 target)",
            w_active_min.p2mr_spend_weight_wu,
            w_active_min.p2mr_spend_vsize,
            evidence_class="derived",
            evidence_ref="state/profiles.py",
            notes="WALLET_ACTIVE_600 primary leaf (580 B sig -> 262 vB; reserve 628 B -> 274 vB).",
        ),
        _block_capacity_entry(
            "p2mr_stateless_slh_dsa_fallback",
            "l1_wallet_p2mr",
            "SHRINCS-native (BIP-360+363 target)",
            sl_p2mr_wu,
            sl_p2mr_vb,
            evidence_class="derived",
            evidence_ref="state/profiles.py",
            notes="Emergency stateless SLH-DSA (5,777 B sig -> 1,562 vB; ~6.1x cliff avoided by crash-reserve leaves).",
        ),
        # 5.3 Protocol Settlement & Dispute Frontier
        _block_capacity_entry(
            "ark_unilateral_csv_exit",
            "protocol_settlement",
            "hybrid",
            580,
            145,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/ark.json",
            notes="Ark Alice/Erin post-CSV unilateral VTXO exit mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "ark_atomic_forfeit_with_connector",
            "protocol_settlement",
            "hybrid",
            943,
            236,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/ark.json",
            notes="Ark 2-input atomic connector-coupled forfeit tx mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "rubin_lamport_state_transition",
            "protocol_settlement",
            "hybrid",
            2398,
            600,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/rubin_state.json",
            notes="Rubin 16-bit OP_SHA256 Lamport state transition mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "rubin_wots_laddered_transition",
            "protocol_settlement",
            "hybrid",
            11352,
            2838,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/rubin_state.json",
            notes="Rubin 6-key OP_SHA256 WOTS monotonic+conservation transition mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "lndlc_cooperative_close",
            "protocol_settlement",
            "classical-required",
            784,
            196,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/ln_dlc.json",
            notes="SatsHedgeZero LN-DLC 2-of-2 cooperative close mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "lndlc_pq_3of5_oracle_cet",
            "protocol_settlement",
            "hybrid",
            1374,
            344,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/ln_dlc.json",
            notes="SatsHedgeZero LN-DLC 3-of-5 OP_SHA256 PQ oracle hash-quorum CET (326-leaf tree) mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "lndlc_zero_delay_penalty_sweep",
            "protocol_dispute",
            "hybrid",
            613,
            154,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/ln_dlc.json",
            notes="SatsHedgeZero LN-DLC 0-delay OP_SHA256 revocation penalty sweep mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "utxoref_cooperative_settlement",
            "protocol_settlement",
            "hybrid",
            819,
            205,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/utxoref.json",
            notes="UTXORef skewed depth-1 cooperative settlement mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "utxoref_gate_fraud_disprove",
            "protocol_dispute",
            "hybrid",
            975,
            244,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/utxoref.json",
            notes="UTXORef NAND gate fraud disprove slash mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "whir_sumcheck_add_disprove_slash",
            "protocol_dispute",
            "SHRINCS-native",
            wsc_wu,
            wsc_vb,
            evidence_class="executed",
            evidence_ref=wsc_ref,
            notes="Permissionless KoalaBear modular sumcheck disprove (zero OP_CHECKSIG) mined live on Core 31.1.",
        ),
        _block_capacity_entry(
            "shrincs_equivocation_u4_sha256_slash",
            "protocol_dispute",
            "SHRINCS-native",
            eq_wu,
            eq_vb,
            evidence_class="executed",
            evidence_ref=eq_ref,
            notes="Permissionless 64-round u4 SHA-256 WOTS+C 1-step preimage equivocation slash (< 100 kvB) mined live on Core 31.1.",
        ),
        _block_capacity_entry(
            "whir_merkle_u4_sha256_slash",
            "protocol_dispute",
            "SHRINCS-native",
            275760,
            68940,
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/whir_verifier.json",
            notes="Permissionless 64-round u4 SHA-256 WHIR commitment Merkle disprove (< 100 kvB) mined on Core 31.1.",
        ),
        _block_capacity_entry(
            "bitvm2_chained_assert_unpruned_480",
            "bitvm2_assert_graph",
            "hybrid",
            fp_unpruned["total_chained_assert_vsize"] * 4,
            fp_unpruned["total_chained_assert_vsize"],
            evidence_class="derived",
            evidence_ref="state/bitvm_bridge.py",
            tx_count=fp_unpruned["chained_assert_tx_count"],
            notes=f"Unpruned 480-slot BitVM2 Assert: 37 chained txs, peak {fp_unpruned['peak_single_assert_vsize']} vB/tx.",
        ),
        _block_capacity_entry(
            "bitvm2_chained_assert_compacted_240",
            "bitvm2_assert_graph",
            "hybrid",
            fp_compacted["total_chained_assert_vsize"] * 4,
            fp_compacted["total_chained_assert_vsize"],
            evidence_class="derived",
            evidence_ref="state/bitvm_bridge.py",
            tx_count=fp_compacted["chained_assert_tx_count"],
            notes=f"Migrated compacted 240-slot BitVM2 Assert: 23 chained txs (-39.24% vSize), peak {fp_compacted['peak_single_assert_vsize']} vB/tx.",
        ),
    ]

    return {
        "dimension": "5_consensus_witness_weight_and_block_capacity",
        "evidence_class": "executed",
        "consensus_and_mathematical_invariants": {
            "bitcoin_max_block_weight_wu": BITCOIN_MAX_BLOCK_WEIGHT_WU,
            "core31_standard_tx_max_vsize": BITCOIN_STANDARD_TX_MAX_VSIZE,
            "key_deltas": {
                "skewed_depth1_vs_balanced_depth9_vsize_saved": bl_vb - sk_vb,
                "skewed_depth1_vs_balanced_depth9_wu_saved": bl_wu - sk_wu,
                "skewed_depth1_vs_balanced_depth9_reduction_pct": round((1.0 - sk_vb / bl_vb) * 100.0, 2),
                "p2mr_stateless_vs_wallet_hot_vsize_ratio": round(sl_p2mr_vb / w_single_min.p2mr_spend_vsize, 2),
                "p2mr_stateless_vs_contract_primary_vsize_ratio": round(sl_p2mr_vb / c_bitvm_min.p2mr_spend_vsize, 2),
                "p2mr_wallet_hot_vs_classical_p2tr_vsize_ratio": round(w_single_min.p2mr_spend_vsize / kp_vb, 2),
                "bitvm2_compacted_240_vs_unpruned_480_vsize_saved": (
                    fp_unpruned["total_chained_assert_vsize"] - fp_compacted["total_chained_assert_vsize"]
                ),
                "bitvm2_compacted_240_vs_unpruned_480_tx_saved": (
                    fp_unpruned["chained_assert_tx_count"] - fp_compacted["chained_assert_tx_count"]
                ),
                "bitvm2_compacted_240_vs_unpruned_480_reduction_pct": round(
                    (1.0 - fp_compacted["total_chained_assert_vsize"] / fp_unpruned["total_chained_assert_vsize"])
                    * 100.0,
                    2,
                ),
            },
            "scenarios": scenarios,
        },
    }


# ---------------------------------------------------------------------------
# Dimension 6: Peak RAM (`tracemalloc`)
# ---------------------------------------------------------------------------


def benchmark_peak_ram(ref_module: Any) -> dict[str, Any]:
    """Dimension 6: Cleanly isolated `tracemalloc` peak host memory across core workloads."""
    # Pre-build shared immutable inputs outside individual measurements so each workload measures its own peak
    kp_contract = fxmss_profile_keygen(BENCH_SEED48, CONTRACT_BITVM_600, enable_stateless=False)
    sk_b2, pk_b2 = ref_module.shrincs_keygen(BENCH_SEED48, bytes([1, 2]))
    sig_b2 = ref_module.shrincs_sign(BENCH_MSG_264, BENCH_RAW_CTX, sk_b2, 0, None)
    iopp_spec = build_whir_iopp_spec(
        num_variables=6,
        folding_schedule=(2, 2),
        starting_log_inv_rate=2,
        ood_samples=1,
        num_queries=6,
        pow_bits=8,
        folding_pow_bits=6,
    )
    iopp_poly = [(i * 1234567 + 891011) % KOALABEAR_P for i in range(1 << 6)]
    iopp_pt = [
        Quintic(((k + 1) * 111, (k + 2) * 222, (k + 3) * 333, (k + 4) * 444, (k + 5) * 555))
        for k in range(6)
    ]

    # 6.1 FXMSS keygen (CONTRACT_BITVM_600 & WALLET_SINGLE_UTXO_600)
    _, ram_keygen_contract = _measure_peak_ram(
        lambda: fxmss_profile_keygen(BENCH_SEED48, CONTRACT_BITVM_600, enable_stateless=False)
    )
    _, ram_keygen_wallet = _measure_peak_ram(
        lambda: fxmss_profile_keygen(BENCH_SEED48, WALLET_SINGLE_UTXO_600, enable_stateless=False)
    )

    # 6.2 Cached signing
    _, ram_cached_sign = _measure_peak_ram(
        lambda: fxmss_profile_sign_stateful(kp_contract, 0, BENCH_MSG_32, b"")
    )

    # 6.3 UnifiedAuthority 64-tx batch
    def _run_ua_64() -> int:
        with tempfile.TemporaryDirectory(prefix="svm08-ram64-") as td:
            auth = UnifiedAuthority(
                Path(td),
                authority_id="shrincvm08-ram64",
                reference_module=ref_module,
                enable_merkle_offload=True,
                merkle_height=27,
                merkle_pack_size=32,
            )
            contracts = []
            for c_idx in range(7):
                dom = DomainTag(ProtocolId.CORE_VM, "ram_op", "regtest", f"ram64-c{c_idx:02d}")
                txid = hashlib.sha256(f"RAM64-{c_idx}".encode("ascii")).hexdigest()
                h = auth.register_contract(dom, txid, c_idx, profile=CONTRACT_BITVM_600, quorum_sites=3)
                contracts.append((h, dom))
            checker = StateTransitionInvariantChecker(auth, chain_id="ram64-chain", require_upstream=True)
            for tx_i in range(64):
                h, dom = contracts[tx_i // CONTRACT_BITVM_600.total_leaves]
                payload = BENCH_MSG_264[:-4] + struct.pack(">I", tx_i)
                tr = checker.propose_transition(
                    h.contract_key,
                    dom,
                    payload,
                    inputs_sat=(50_000,),
                    outputs_sat=(49_000,),
                    fee_sat=1_000,
                    fencing_epoch=h.fencing_epoch,
                )
                checker.apply_transition(tr)
            return checker.export_batch_receipt().transition_count

    cnt64, ram_ua_64 = _measure_peak_ram(_run_ua_64)
    assert cnt64 == 64

    # 6.4 WHIR multi-round proving & verifying + control verifying
    iopp_bundle, ram_whir_prove = _measure_peak_ram(lambda: prove_whir_iopp(iopp_spec, iopp_poly, iopp_pt))
    ver_iopp, ram_whir_verify = _measure_peak_ram(lambda: verify_whir_iopp(iopp_bundle))
    assert ver_iopp.accepted is True

    ctrl_spec, ctrl_words, _ = load_pinned_control_vector()
    ver_ctrl, ram_whir_ctrl = _measure_peak_ram(
        lambda: verify_spartan_whir_lvsw(ctrl_spec, ctrl_words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST)
    )
    assert ver_ctrl.accepted is True

    # 6.5 BitVM2 unpruned vs compacted DAG build + watcher audit (and isolated watcher-only audit!)
    pre_unpruned = BitVMOperator(b"ram-unpruned-pre").build_assert(
        pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2, BENCH_BITVM_PROGRAM,
        BENCH_BITVM_INPUT, BENCH_BITVM_TRACE, BENCH_BITVM_OUTPUT,
    )
    pre_compacted = build_compacted_240_dag(
        pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2, BENCH_BITVM_PROGRAM,
        BENCH_BITVM_INPUT, BENCH_BITVM_TRACE, BENCH_BITVM_OUTPUT,
    )

    def _run_bitvm2_unpruned() -> bool:
        b = BitVMOperator(b"ram-unpruned").build_assert(
            pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2, BENCH_BITVM_PROGRAM,
            BENCH_BITVM_INPUT, BENCH_BITVM_TRACE, BENCH_BITVM_OUTPUT,
        )
        return BitVMWatcher().audit(b) is None

    def _run_bitvm2_compacted() -> bool:
        comp = build_compacted_240_dag(
            pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2, BENCH_BITVM_PROGRAM,
            BENCH_BITVM_INPUT, BENCH_BITVM_TRACE, BENCH_BITVM_OUTPUT,
        )
        ok, cnt = _audit_compacted_240_chunks(comp["chunks"])
        return ok and cnt == 268

    ok_b2_unp, ram_b2_unpruned = _measure_peak_ram(_run_bitvm2_unpruned)
    ok_b2_cmp, ram_b2_compacted = _measure_peak_ram(_run_bitvm2_compacted)
    ok_w_unp, ram_b2_watcher_unpruned = _measure_peak_ram(lambda: BitVMWatcher().audit(pre_unpruned) is None)
    ok_w_cmp, ram_b2_watcher_compacted = _measure_peak_ram(
        lambda: _audit_compacted_240_chunks(pre_compacted["chunks"]) == (True, 268)
    )
    assert ok_b2_unp and ok_b2_cmp and ok_w_unp and ok_w_cmp

    # 6.6 BitVM3 240-step vs 501-block oblivious verification
    (ok240, _), ram_b3_240 = _measure_peak_ram(
        lambda: BooleanShrincs240Verifier().verify(pk_b2, BENCH_MSG_264, BENCH_RAW_CTX, sig_b2)
    )
    r501, ram_b3_501 = _measure_peak_ram(
        lambda: verify_stateful_boolean(BENCH_MSG_264, sig_b2, BENCH_RAW_CTX, pk_b2)
    )
    assert ok240 is True and r501.accepted is True

    return {
        "dimension": "6_peak_ram_tracemalloc",
        "evidence_class": "executed",
        "host_dependent": True,
        "measurement_method": "Python stdlib tracemalloc.get_traced_memory() after gc.collect()",
        "workloads": {
            "fxmss_keygen_contract_bitvm_600": ram_keygen_contract,
            "fxmss_keygen_wallet_single_utxo_600": ram_keygen_wallet,
            "cached_signing_contract_bitvm_600": ram_cached_sign,
            "unified_authority_64tx_batch": ram_ua_64,
            "whir_multiround_prove": ram_whir_prove,
            "whir_multiround_verify": ram_whir_verify,
            "whir_control_verify": ram_whir_ctrl,
            "bitvm2_unpruned_480_dag_build_and_audit": ram_b2_unpruned,
            "bitvm2_compacted_240_dag_build_and_audit": ram_b2_compacted,
            "bitvm2_unpruned_507_watcher_audit_only": ram_b2_watcher_unpruned,
            "bitvm2_compacted_268_watcher_audit_only": ram_b2_watcher_compacted,
            "bitvm3_baseline_501blk_oblivious_verify": ram_b3_501,
            "bitvm3_migrated_240step_oblivious_verify": ram_b3_240,
        },
    }


# ---------------------------------------------------------------------------
# Dimension 7: State-Storage Growth at Discrete Scales N in {1, 10, 100, 1000, 10000}
# ---------------------------------------------------------------------------


def _deterministic_counters(n: int, *, mode: str) -> bytes:
    """Deterministic wallet counter vector matching `SHRINCS/docs/state.md` distributions."""
    out = bytearray(n)
    if mode == "sparse_active_1pct":
        # 1% active keys (minimum 1 active key so N=1 has counter=1), rest 0
        stride = 100
        for i in range(0, n, stride):
            out[i] = 1 if ((i // stride) % 5 != 0) else 2
        if n > 0 and out[0] == 0:
            out[0] = 1
    elif mode == "dense_uxmss":
        # 80% ctr=1, 15% ctr=2, 5% ctr=0 (deterministic modular pattern)
        for i in range(n):
            r = (i * 7 + 3) % 20
            if r == 0:
                out[i] = 0
            elif r <= 3:
                out[i] = 2
            else:
                out[i] = 1
    else:
        raise ValueError(f"unknown counter mode: {mode}")
    return bytes(out)


def benchmark_state_storage_growth(
    ref_module: Any,
    *,
    key_scales: Sequence[int] = (1, 10, 100, 1000, 10000),
    wal_tx_scales: Sequence[int] = (1, 10, 100),
) -> dict[str, Any]:
    """Dimension 7: Exact state-storage growth across discrete scales + measured WAL/ledger B/tx slope."""
    # 7.1 Discrete key-scale table for raw counters, SCZ1 compression, height-27 32B NV anchor & wire proofs
    scale_rows: list[dict[str, Any]] = []
    for n_keys in key_scales:
        raw_sparse = _deterministic_counters(n_keys, mode="sparse_active_1pct")
        scz_sparse = compress_counters(raw_sparse)
        assert decompress_counters(scz_sparse) == raw_sparse

        raw_dense = _deterministic_counters(n_keys, mode="dense_uxmss")
        scz_dense = compress_counters(raw_dense)
        assert decompress_counters(scz_dense) == raw_dense

        # Live height-27 packed sparse Merkle tree + streaming hardware NV anchor (strictly 32 B!)
        host = PackedSparseMerkleState(height=27, pack_size=32)
        hw = StreamingHardwareStateAnchor(height=27, pack_size=32)
        # Populate the sparse active keys in host & verify O(1) 32B anchor transition on key 0
        for idx, val in enumerate(raw_sparse):
            if idx > 0 and val > 0:
                host.set_counter(idx, val)
        hw_synced = StreamingHardwareStateAnchor(height=27, pack_size=32, initial_root=host.root)
        proof0 = host.open_key(0)
        rec0 = hw_synced.verify_and_advance_stream(
            0, proof0.packet_before, proof0.steps, max_stateful_leaves=20
        )
        host.set_counter(0, rec0.new_counter)
        assert host.root == hw_synced.root and len(hw_synced.root) == 32
        proof_after = host.open_key(0)

        scale_rows.append(
            {
                "num_keys_n": n_keys,
                "raw_counters_bytes": n_keys,
                "scz1_sparse_1pct_bytes": len(scz_sparse),
                "scz1_sparse_compression_ratio": round(n_keys / len(scz_sparse), 2),
                "scz1_dense_uxmss_bytes": len(scz_dense),
                "scz1_dense_compression_ratio": round(n_keys / len(scz_dense), 2),
                "height27_hardware_nv_anchor_bytes": len(hw_synced.root),
                "height27_opening_proof_wire_bytes": len(proof_after.serialize_wire()),
                "height27_opening_zero_pointers": proof_after.zero_pointer_count,
                "height27_opening_literal_hashes": proof_after.literal_hash_count,
            }
        )

    # 7.2 Per-key FXMSS cache & BDS traversal footprints
    sk_s, pk_s = BENCH_SEED48[:16], BENCH_SEED48[32:48]
    bds = BdsTraversalState(sk_s, pk_s, 4)
    bds_init_b = bds.state_bytes
    bds_peak_b = bds_init_b
    for _ in range(15):
        bds.advance()
        bds_peak_b = max(bds_peak_b, bds.state_bytes)
    bds_final_b = bds.state_bytes

    cache_footprints = {
        "contract_bitvm_600_tree_cache_bytes": CONTRACT_BITVM_600.tree_cache_bytes,
        "wallet_single_utxo_600_tree_cache_bytes": WALLET_SINGLE_UTXO_600.tree_cache_bytes,
        "wallet_active_600_tree_cache_bytes": WALLET_ACTIVE_600.tree_cache_bytes,
        "bxmss_4_full_tree_cache_bytes": BXMSS_4_PROFILE.tree_cache_bytes,
        "bxmss_4_bds_initial_bytes": bds_init_b,
        "bxmss_4_bds_peak_bytes": bds_peak_b,
        "bxmss_4_bds_final_bytes": bds_final_b,
    }

    # 7.3 Exact on-disk DurableStateWAL & PersistentKeyStateLedger growth slope (bytes/tx)
    max_tx = max(wal_tx_scales)
    assert max_tx <= WALLET_BIPOLAR_DEEP.total_leaves  # 130 leaves available in WALLET_BIPOLAR_DEEP
    measured_tx_points: dict[int, dict[str, int]] = {}
    with tempfile.TemporaryDirectory(prefix="svm08-storage-wal-") as td:
        base = Path(td)
        auth = UnifiedAuthority(
            base,
            authority_id="shrincvm08-storage-bench",
            reference_module=ref_module,
            enable_merkle_offload=True,
            merkle_height=27,
            merkle_pack_size=32,
        )
        dom = DomainTag(ProtocolId.WALLET, "storage_bench", "regtest", "wal-growth-01")
        h = auth.register_contract(
            dom,
            "aa" * 32,
            0,
            profile=WALLET_BIPOLAR_DEEP,
            quorum_sites=3,
        )
        wal_path = auth.get_wal(h.contract_key).wal_path
        ledger_path = auth.ledger.ledger_path
        ledger_after_register_bytes = ledger_path.stat().st_size

        for tx_i in range(1, max_tx + 1):
            payload = BENCH_MSG_264[:-4] + struct.pack(">I", tx_i)
            rec = auth.sign(UnifiedSignRequest(h.contract_key, dom, payload, fencing_epoch=h.fencing_epoch))
            assert rec.component == "stateful" and rec.upstream_verified is True
            if tx_i in wal_tx_scales:
                w_b = wal_path.stat().st_size
                l_b = ledger_path.stat().st_size
                measured_tx_points[tx_i] = {
                    "signed_transitions": tx_i,
                    "wal_bytes": w_b,
                    "ledger_bytes": l_b,
                    "combined_durable_bytes": w_b + l_b,
                }

    # Compute exact steady-state byte slope between N=10 and N=100 (all reserve leaves 660 B; uniform record length!)
    p1 = measured_tx_points[1]
    p10 = measured_tx_points[10]
    p100 = measured_tx_points[100]
    wal_slope_b_per_tx = round((p100["wal_bytes"] - p10["wal_bytes"]) / 90.0, 2)
    ledger_slope_b_per_tx = round((p100["ledger_bytes"] - p10["ledger_bytes"]) / 90.0, 2)
    combined_slope_b_per_tx = round((p100["combined_durable_bytes"] - p10["combined_durable_bytes"]) / 90.0, 2)

    return {
        "dimension": "7_state_storage_growth",
        "evidence_class": "executed",
        "consensus_and_mathematical_invariants": {
            "key_scales": list(key_scales),
            "counter_and_anchor_scaling": scale_rows,
            "device_nv_anchor_is_constant_32b": all(
                r["height27_hardware_nv_anchor_bytes"] == 32 for r in scale_rows
            ),
            "cache_and_traversal_footprints": cache_footprints,
            "durable_wal_and_ledger_growth": {
                "evidence_class": "executed",
                "profile_measured": WALLET_BIPOLAR_DEEP.name,
                "ledger_register_overhead_bytes": ledger_after_register_bytes,
                "measured_points": [measured_tx_points[k] for k in sorted(measured_tx_points)],
                "measured_wal_slope_bytes_per_tx": wal_slope_b_per_tx,
                "measured_ledger_slope_bytes_per_tx": ledger_slope_b_per_tx,
                "measured_combined_slope_bytes_per_tx": combined_slope_b_per_tx,
                "note": (
                    "Each signed transition appends 2 fsync'd JSONL WAL lines (reserve + release including "
                    "idempotent cached signature hex) plus 1 fsync'd hash-chained ledger line. Measured "
                    "steady-state slope computed directly from N=10 to N=100 on-disk file sizes."
                ),
            },
        },
    }


# ---------------------------------------------------------------------------
# Dimension 8: Live Isolated Bitcoin Core 31.1.0 Regtest Settlement Benchmark
# ---------------------------------------------------------------------------


def benchmark_core31_settlement_latency(
    ref_module: Any,
    *,
    bitcoind_path: Path | None = None,
    rpc_port: int = DEFAULT_BENCH_RPC_PORT,
    trials_per_scenario: int = 3,
) -> dict[str, Any]:
    """Dimension 8: End-to-end settlement latency & exact consensus weight/vSize on Bitcoin Core 31.1.0 regtest.

    Compares under identical UTXO funding & mining harness (`-listen=0 -networkactive=0`):
      1. Classical P2TR key-path spend (`111 vB`)
      2. Unmigrated Balanced depth-9 Tapscript Take (`201 vB`, 267-leaf tree)
      3. Migrated Skewed depth-1 Tapscript Take (`137 vB`, 267-leaf tree)
      4. Migrated WHIR Sumcheck Disprove (`~1,717 vB`, 64-leaf skewed tree)
      5. Migrated 64-round `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION` (`~65,421 vB`, 267-leaf skewed tree)
    Plus 2 live negative controls (premature CSV Take & forged equivocation preimage rejected).
    """
    bd_path = bitcoind_path or resolve_bitcoind_path()
    bin_sha = verify_core_binary_pin(bd_path)

    # Precompute deterministic cryptographic fixtures before launching bitcoind
    ctrl_spec, ctrl_words, _ = load_pinned_control_vector()
    ctrl_res = verify_spartan_whir_lvsw(
        ctrl_spec, ctrl_words, CONTROL_PUBLIC_INPUTS, CONTROL_STATEMENT_DIGEST, record_transcript=False
    )
    assert ctrl_res.accepted

    op_sec = hashlib.sha256(b"SHRINCVM08-ECON-SYNTH-OP-ECC").digest()
    op_xonly = xonly_pubkey(op_sec)
    comm_sec = hashlib.sha256(b"SHRINCVM08-ECON-SYNTH-COMM-ECC").digest()
    comm_xonly = xonly_pubkey(comm_sec)
    kp_sec = hashlib.sha256(b"SHRINCVM08-ECON-SYNTH-KEYPATH-ECC").digest()
    kp_xonly = xonly_pubkey(kp_sec)

    # Build real SHRINCS equivocation pair via CONTRACT_BITVM_600 (leaf_height=253, leaf_index=0, 564 B)
    kp_asym = fxmss_profile_keygen(BENCH_SEED48, CONTRACT_BITVM_600, reference_module=ref_module, enable_stateless=False)
    pk_asym = kp_asym.public_key
    mid_asym = pk_seed_midstate(pk_asym[:16])
    msg_a = (b"SHRINCVM08-ECON-EQUIV-CLAIM-A___" * 9)[:264]
    msg_b = (b"SHRINCVM08-ECON-EQUIV-CLAIM-B___" * 9)[:264]
    sig_a = fxmss_profile_sign_stateful(kp_asym, 0, msg_a, BENCH_RAW_CTX)
    sig_b = fxmss_profile_sign_stateful(kp_asym, 0, msg_b, BENCH_RAW_CTX)
    assert ref_module.shrincs_verify(msg_a, sig_a, BENCH_RAW_CTX, pk_asym)
    assert ref_module.shrincs_verify(msg_b, sig_b, BENCH_RAW_CTX, pk_asym)
    eq_wit = extract_equivocation_preimage_from_sigs(pk_asym, BENCH_RAW_CTX, msg_a, sig_a, msg_b, sig_b)
    node_a_bytes = bytes.fromhex(eq_wit["node_a_hex"])

    datadir = Path(tempfile.mkdtemp(prefix="svm08-econ-core31-"))
    rpc_user = "svm08econ"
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

        rpc.call("createwallet", ["svm08econ"])
        miner_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm08econ")
        dest_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm08econ")
        watcher_addr = rpc.call("getnewaddress", ["", "bech32m"], wallet="svm08econ")
        dest_spk = bytes.fromhex(rpc.call("getaddressinfo", [dest_addr], wallet="svm08econ")["scriptPubKey"])
        watcher_spk = bytes.fromhex(rpc.call("getaddressinfo", [watcher_addr], wallet="svm08econ")["scriptPubKey"])
        rpc.call("generatetoaddress", [105, miner_addr])

        def fund_tree(tree: TapTreeOutput, value_sat: int = FUNDING_SAT) -> tuple[str, int, PrevOut]:
            addr = tree.address_bech32m("bcrt")
            txid = rpc.call("sendtoaddress", [addr, f"{value_sat / 1e8:.8f}"], wallet="svm08econ")
            rpc.call("generatetoaddress", [1, miner_addr])
            raw_tx = rpc.call("getrawtransaction", [txid, True])
            for o in raw_tx["vout"]:
                if o["scriptPubKey"]["hex"] == tree.script_pubkey.hex() and round(o["value"] * 1e8) == value_sat:
                    return txid, int(o["n"]), PrevOut(value_sat, tree.script_pubkey)
            raise RuntimeError("funded output not found")

        def measure_settlement(build_fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
            t0 = time.perf_counter()
            metrics = build_fn()
            t1 = time.perf_counter()
            raw_hex = str(metrics["raw_hex"])
            mem = rpc.call("testmempoolaccept", [[raw_hex]])[0]
            t2 = time.perf_counter()
            assert mem["allowed"] is True, f"mempool rejected: {mem}"
            blk = rpc.call("generateblock", [miner_addr, [raw_hex]])
            t3 = time.perf_counter()
            binfo = rpc.call("getblock", [blk["hash"]])
            assert metrics["txid"] in binfo["tx"], "mined block missing txid"
            # Verify Core's decoded vsize/weight matches our tx_metrics calculation identically!
            decoded = rpc.call("getrawtransaction", [metrics["txid"], True])
            assert int(decoded["vsize"]) == int(metrics["vsize"])
            assert int(decoded["weight"]) == int(metrics["weight"])
            return {
                "txid": metrics["txid"],
                "wtxid": metrics["wtxid"],
                "weight_wu": int(metrics["weight"]),
                "vsize_vb": int(metrics["vsize"]),
                "total_bytes": int(metrics["total_bytes"]),
                "block_height": int(binfo["height"]),
                "tx_build_ms": (t1 - t0) * 1000.0,
                "testmempoolaccept_ms": (t2 - t1) * 1000.0,
                "generateblock_ms": (t3 - t2) * 1000.0,
                "core31_node_validation_and_mine_ms": (t3 - t1) * 1000.0,
                "end_to_end_ms": (t3 - t0) * 1000.0,
            }

        # Build shared 267-leaf weighted TapTree spec (exact same leaves for balanced depth-9 vs skewed depth-1)
        take_compiled = compile_take_timelock_script(comm_xonly, CSV_CHALLENGE_BLOCKS)

        def _make_267_leaves(eq_script: bytes) -> list[tuple[TapLeaf, int]]:
            weighted: list[tuple[TapLeaf, int]] = [
                (TapLeaf("TAKE_TIMELOCK", take_compiled.script), 10_000_000),
                (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", eq_script), 100_000),
            ]
            for i in range(265):
                weighted.append(
                    (TapLeaf(f"COMPACT_CHUNK_{i:03d}", bytes([0x02]) + struct.pack(">H", i) + bytes([0x75, 0x00])), 100)
                )
            return weighted

        # Precompile one equivocation leaf for the Take tree geometry comparisons
        kp_wots_ref = WotsKeypair(b"svm08-econ-take-ref", "SHRINCS_EQ:node_a", 16)
        eq_compiled_ref = compile_disprove_shrincs_equivocation(
            mid_asym,
            eq_wit["leaf_height"],
            eq_wit["leaf_index"],
            eq_wit["chain_index"],
            eq_wit["step_prev"],
            kp_wots_ref.public_key,
        )
        leaves_267 = _make_267_leaves(eq_compiled_ref.script)
        balanced_267_tree = build_taptree(BIP341_NUMS_X, [lf for lf, _ in leaves_267])
        skewed_267_tree = build_asymmetric_taptree(BIP341_NUMS_X, leaves_267)
        assert len(balanced_267_tree.merkle_paths["TAKE_TIMELOCK"]) == 9
        assert len(balanced_267_tree.control_block("TAKE_TIMELOCK")) == 321
        assert len(skewed_267_tree.merkle_paths["TAKE_TIMELOCK"]) == 1
        assert len(skewed_267_tree.control_block("TAKE_TIMELOCK")) == 65

        scenario_trials: dict[str, list[dict[str, Any]]] = {
            "classical_p2tr_keypath_spend": [],
            "unmigrated_balanced_depth9_take": [],
            "migrated_skewed_depth1_take": [],
            "migrated_whir_sumcheck_disprove": [],
            "migrated_shrincs_equivocation_disprove": [],
        }
        negative_controls: list[dict[str, Any]] = []

        # -----------------------------------------------------------------
        # Scenario 1: Classical P2TR Key-Path Spend (111 vB)
        # -----------------------------------------------------------------
        kp_tree = build_taptree(kp_xonly, [])
        tw_sk = tweak_seckey(kp_sec, kp_tree.merkle_root)
        for _ in range(trials_per_scenario):
            f_txid, f_vout, f_prev = fund_tree(kp_tree, FUNDING_SAT)

            def _build_kp(txid=f_txid, vout=f_vout, prev=f_prev) -> dict[str, Any]:
                vin = [TxIn(txid, vout, sequence=0xFFFFFFFD)]
                vout_l = [TxOut(TAKE_SAT, dest_spk)]
                sig = schnorr_sign(taproot_sighash(2, vin, vout_l, [prev], 0, leaf_hash=None), tw_sk)
                return tx_metrics(2, vin, vout_l, [[sig]])

            scenario_trials["classical_p2tr_keypath_spend"].append(measure_settlement(_build_kp))

        # -----------------------------------------------------------------
        # Scenario 2 & 3: Balanced Depth-9 Take (201 vB) vs Skewed Depth-1 Take (137 vB)
        # -----------------------------------------------------------------
        for trial_i in range(trials_per_scenario):
            b_txid, b_vout, b_prev = fund_tree(balanced_267_tree, ASSERT_SAT)
            s_txid, s_vout, s_prev = fund_tree(skewed_267_tree, ASSERT_SAT)

            # Live negative control on trial 0: premature CSV Take rejected before 10 blocks!
            if trial_i == 0:
                rpc.call("generatetoaddress", [4, miner_addr])
                lf_prem = skewed_267_tree.leaves["TAKE_TIMELOCK"]
                vin_p = [TxIn(s_txid, s_vout, sequence=CSV_CHALLENGE_BLOCKS)]
                vout_p = [TxOut(TAKE_SAT - 10_000, dest_spk)]
                sig_p = schnorr_sign(taproot_sighash(2, vin_p, vout_p, [s_prev], 0, leaf_hash=lf_prem.leaf_hash), comm_sec)
                m_prem = tx_metrics(2, vin_p, vout_p, [[sig_p, lf_prem.script, skewed_267_tree.control_block("TAKE_TIMELOCK")]])
                mem_p = rpc.call("testmempoolaccept", [[str(m_prem["raw_hex"])]])[0]
                assert mem_p["allowed"] is False
                negative_controls.append(
                    {
                        "id": "CTRL_PREMATURE_CSV_TAKE",
                        "mempool_allowed": False,
                        "reject_reason": mem_p.get("reject-reason"),
                        "vsize_vb": int(m_prem["vsize"]),
                    }
                )
                rpc.call("generatetoaddress", [6, miner_addr])
            else:
                rpc.call("generatetoaddress", [CSV_CHALLENGE_BLOCKS, miner_addr])

            def _build_bal(txid=b_txid, vout=b_vout, prev=b_prev) -> dict[str, Any]:
                lf = balanced_267_tree.leaves["TAKE_TIMELOCK"]
                vin = [TxIn(txid, vout, sequence=CSV_CHALLENGE_BLOCKS)]
                vout_l = [TxOut(TAKE_SAT - 10_000, dest_spk)]
                sig = schnorr_sign(taproot_sighash(2, vin, vout_l, [prev], 0, leaf_hash=lf.leaf_hash), comm_sec)
                return tx_metrics(2, vin, vout_l, [[sig, lf.script, balanced_267_tree.control_block("TAKE_TIMELOCK")]])

            def _build_skew(txid=s_txid, vout=s_vout, prev=s_prev) -> dict[str, Any]:
                lf = skewed_267_tree.leaves["TAKE_TIMELOCK"]
                vin = [TxIn(txid, vout, sequence=CSV_CHALLENGE_BLOCKS)]
                vout_l = [TxOut(TAKE_SAT - 10_000, dest_spk)]
                sig = schnorr_sign(taproot_sighash(2, vin, vout_l, [prev], 0, leaf_hash=lf.leaf_hash), comm_sec)
                return tx_metrics(2, vin, vout_l, [[sig, lf.script, skewed_267_tree.control_block("TAKE_TIMELOCK")]])

            scenario_trials["unmigrated_balanced_depth9_take"].append(measure_settlement(_build_bal))
            scenario_trials["migrated_skewed_depth1_take"].append(measure_settlement(_build_skew))

        # -----------------------------------------------------------------
        # Scenario 4: Migrated WHIR Sumcheck Disprove (~1,717 vB, 64-leaf skewed tree)
        # -----------------------------------------------------------------
        whir_claim_msg = b"SHRINCVM08:WHIR-BENCH-CLAIM|" + bytes.fromhex(CONTROL_PROOF_SHA256)
        whir_watcher = WhirBitVMWatcher()
        for trial_i in range(trials_per_scenario):
            w_op = WhirBitVMOperator(BENCH_SEED48, f"svm08-econ-whir-{trial_i}".encode("ascii"), reference_module=ref_module)
            w_bundle = w_op.build_assert(ctrl_res, whir_claim_msg, shrincs_slot=0, target_coord=1, corrupt_sumcheck_delta=1)
            assert whir_watcher.audit(w_bundle, reference_module=ref_module) is not None
            wots_pks = [w_bundle.wots_pubkeys[lbl] for lbl in ORDERED_WHIR_WOTS_LABELS]
            assert_c = compile_assert_wots_script(wots_pks, op_xonly)
            f_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_c.script)])
            a_tree, _, cert = build_whir_skewed_taptree(
                w_bundle.wots_pubkeys, comm_xonly, csv_blocks=CSV_CHALLENGE_BLOCKS
            )
            assert cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"

            # Mine Assert tx first so Watcher extracts real WOTS openings from Core RPC
            f_txid, f_vout, f_prev = fund_tree(f_tree, FUNDING_SAT)
            vin_a = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
            vout_a = [TxOut(ASSERT_SAT, a_tree.script_pubkey)]
            lf_a = f_tree.leaves["ASSERT_WOTS"]
            sh_a = taproot_sighash(2, vin_a, vout_a, [f_prev], 0, leaf_hash=lf_a.leaf_hash)
            wit_a: list[bytes] = [schnorr_sign(sh_a, op_sec)]
            for pk in reversed(wots_pks):
                wit_a.extend(wots_witness_items(w_bundle.wots_openings[pk.label]))
            wit_a.extend([lf_a.script, f_tree.control_block("ASSERT_WOTS")])
            m_a = tx_metrics(2, vin_a, vout_a, [wit_a])
            blk_a = rpc.call("generateblock", [miner_addr, [str(m_a["raw_hex"])]])
            assert m_a["txid"] in rpc.call("getblock", [blk_a["hash"]])["tx"]
            onchain_wit = rpc.call("getrawtransaction", [m_a["txid"], True])["vin"][0]["txinwitness"]
            extracted = _parse_assert_witness_back_to_wots(onchain_wit, wots_pks)

            def _build_whir_disp(atxid=m_a["txid"], tree=a_tree, ext=extracted) -> dict[str, Any]:
                lf = tree.leaves["DISPROVE_WHIR_SUMCHECK_ADD"]
                wit = (
                    ext["WHIR_SC:h1"]
                    + ext["WHIR_SC:h0"]
                    + ext["WHIR_SC:claimed"]
                    + [lf.script, tree.control_block("DISPROVE_WHIR_SUMCHECK_ADD")]
                )
                return tx_metrics(2, [TxIn(atxid, 0, sequence=0xFFFFFFFD)], [TxOut(890_000, watcher_spk)], [wit])

            scenario_trials["migrated_whir_sumcheck_disprove"].append(measure_settlement(_build_whir_disp))

        # -----------------------------------------------------------------
        # Scenario 5: Migrated 64-Round u4 SHA-256 DISPROVE_SHRINCS_EQUIVOCATION (~65.4 kvB)
        # -----------------------------------------------------------------
        for trial_i in range(trials_per_scenario):
            wkp = WotsKeypair(f"svm08-econ-equiv-{trial_i}".encode("ascii"), "SHRINCS_EQ:node_a", 16)
            assert_c = compile_assert_wots_script([wkp.public_key], op_xonly)
            f_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_c.script)])
            eq_c = compile_disprove_shrincs_equivocation(
                mid_asym,
                eq_wit["leaf_height"],
                eq_wit["leaf_index"],
                eq_wit["chain_index"],
                eq_wit["step_prev"],
                wkp.public_key,
            )
            a_tree = build_asymmetric_taptree(BIP341_NUMS_X, _make_267_leaves(eq_c.script))

            f_txid, f_vout, f_prev = fund_tree(f_tree, FUNDING_SAT)
            vin_a = [TxIn(f_txid, f_vout, sequence=0xFFFFFFFD)]
            vout_a = [TxOut(ASSERT_SAT, a_tree.script_pubkey)]
            lf_a = f_tree.leaves["ASSERT_WOTS"]
            sh_a = taproot_sighash(2, vin_a, vout_a, [f_prev], 0, leaf_hash=lf_a.leaf_hash)
            wit_a = (
                [schnorr_sign(sh_a, op_sec)]
                + wots_witness_items(wkp.sign(node_a_bytes))
                + [lf_a.script, f_tree.control_block("ASSERT_WOTS")]
            )
            m_a = tx_metrics(2, vin_a, vout_a, [wit_a])
            blk_a = rpc.call("generateblock", [miner_addr, [str(m_a["raw_hex"])]])
            assert m_a["txid"] in rpc.call("getblock", [blk_a["hash"]])["tx"]
            onchain_wit = rpc.call("getrawtransaction", [m_a["txid"], True])["vin"][0]["txinwitness"]
            ext_a = _parse_assert_witness_back_to_wots(onchain_wit, [wkp.public_key])[wkp.public_key.label]

            # Live negative control on trial 0: forged preimage rejected by Core 31.1 64-round SHA-256 Tapscript!
            if trial_i == 0:
                lf_eq = a_tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
                forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
                m_bad = tx_metrics(
                    2,
                    [TxIn(m_a["txid"], 0, sequence=0xFFFFFFFD)],
                    [TxOut(DISPROVE_SAT, watcher_spk)],
                    [forged_pre + ext_a + [lf_eq.script, a_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]],
                )
                mem_bad = rpc.call("testmempoolaccept", [[str(m_bad["raw_hex"])]])[0]
                assert mem_bad["allowed"] is False
                negative_controls.append(
                    {
                        "id": "CTRL_FORGED_SHRINCS_EQUIV_PREIMAGE",
                        "mempool_allowed": False,
                        "reject_reason": mem_bad.get("reject-reason"),
                        "vsize_vb": int(m_bad["vsize"]),
                    }
                )

            def _build_eq_disp(atxid=m_a["txid"], tree=a_tree, ext_w=ext_a) -> dict[str, Any]:
                lf = tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
                wit = (
                    eq_wit["preimage_witness_items"]
                    + ext_w
                    + [lf.script, tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")]
                )
                return tx_metrics(2, [TxIn(atxid, 0, sequence=0xFFFFFFFD)], [TxOut(DISPROVE_SAT, watcher_spk)], [wit])

            scenario_trials["migrated_shrincs_equivocation_disprove"].append(measure_settlement(_build_eq_disp))

        net_after = rpc.call("getnetworkinfo")
        assert net_after["networkactive"] is False and net_after["connections"] == 0

        consensus_scenarios: list[dict[str, Any]] = []
        timing_scenarios: list[dict[str, Any]] = []
        for sid, rows in scenario_trials.items():
            # Consensus weights/vsizes across identical trials (take exact values; note WOTS witness can vary by +/-1 B on d_i=0)
            weights = [r["weight_wu"] for r in rows]
            vsizes = [r["vsize_vb"] for r in rows]
            consensus_scenarios.append(
                {
                    "scenario_id": sid,
                    "trials": len(rows),
                    "weight_wu": weights[0],
                    "weight_wu_min": min(weights),
                    "weight_wu_max": max(weights),
                    "vsize_vb": vsizes[0],
                    "vsize_vb_min": min(vsizes),
                    "vsize_vb_max": max(vsizes),
                    "total_bytes": rows[0]["total_bytes"],
                    "txs_per_4m_wu_block": BITCOIN_MAX_BLOCK_WEIGHT_WU // weights[0],
                    "all_mempool_allowed": True,
                    "all_block_accepted": True,
                    "fits_core31_100kvb_standardness": max(vsizes) < BITCOIN_STANDARD_TX_MAX_VSIZE,
                    "sample_txid": rows[0]["txid"],
                }
            )
            timing_scenarios.append(
                {
                    "scenario_id": sid,
                    "tx_build_ms": _summarize_ms([r["tx_build_ms"] for r in rows]),
                    "testmempoolaccept_ms": _summarize_ms([r["testmempoolaccept_ms"] for r in rows]),
                    "generateblock_ms": _summarize_ms([r["generateblock_ms"] for r in rows]),
                    "core31_node_validation_and_mine_ms": _summarize_ms(
                        [r["core31_node_validation_and_mine_ms"] for r in rows]
                    ),
                    "end_to_end_ms": _summarize_ms([r["end_to_end_ms"] for r in rows]),
                }
            )

        return {
            "dimension": "8_core31_regtest_end_to_end_settlement",
            "evidence_class": "executed",
            "core_pin": {
                "version": CORE_31_1_PINS["version"],
                "version_int": int(net_before["version"]),
                "bitcoind_sha256": bin_sha,
                "rpc_port": rpc_port,
                "networkactive_before": bool(net_before["networkactive"]),
                "connections_before": int(net_before["connections"]),
                "networkactive_after": bool(net_after["networkactive"]),
                "connections_after": int(net_after["connections"]),
            },
            "consensus_and_mathematical_invariants": {
                "trials_per_scenario": trials_per_scenario,
                "taptree_267_balanced_take_depth": 9,
                "taptree_267_balanced_take_cb_bytes": 321,
                "taptree_267_skewed_take_depth": 1,
                "taptree_267_skewed_take_cb_bytes": 65,
                "scenarios": consensus_scenarios,
                "negative_controls_rejected": negative_controls,
            },
            "host_calibration_ms": {
                "host_dependent": True,
                "scenarios": timing_scenarios,
            },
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


# ---------------------------------------------------------------------------
# Full Orchestrator & Deterministic Consensus Digest
# ---------------------------------------------------------------------------


def _extract_deterministic_consensus_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Extract strictly deterministic consensus/mathematical fields (excluding host wall-clock & RAM)."""
    dims = report["dimensions"]
    d8 = dims["8_core31_regtest_end_to_end_settlement"]["consensus_and_mathematical_invariants"]
    # Scrub regtest-wallet-dependent txids from the deterministic consensus digest so it's 100% invariant
    d8_clean = {
        "taptree_267_balanced_take_depth": d8["taptree_267_balanced_take_depth"],
        "taptree_267_balanced_take_cb_bytes": d8["taptree_267_balanced_take_cb_bytes"],
        "taptree_267_skewed_take_depth": d8["taptree_267_skewed_take_depth"],
        "taptree_267_skewed_take_cb_bytes": d8["taptree_267_skewed_take_cb_bytes"],
        "scenarios": [
            {k: v for k, v in sc.items() if k != "sample_txid"}
            for sc in d8["scenarios"]
        ],
    }
    return {
        "schema_version": report["schema_version"],
        "dim1": dims["1_signing_latency_and_sig_bytes"]["consensus_and_mathematical_invariants"],
        "dim2": dims["2_verification_latency"]["consensus_and_mathematical_invariants"],
        "dim3": dims["3_proof_and_circuit_economics"]["consensus_and_mathematical_invariants"],
        "dim4": dims["4_batching_economics"]["consensus_and_mathematical_invariants"],
        "dim5": dims["5_consensus_witness_weight_and_block_capacity"]["consensus_and_mathematical_invariants"],
        "dim7": dims["7_state_storage_growth"]["consensus_and_mathematical_invariants"],
        "dim8": d8_clean,
    }


def run_all_benchmarks(
    *,
    bitcoind_path: Path | None = None,
    reference_path: Path | None = None,
    rpc_port: int = DEFAULT_BENCH_RPC_PORT,
    fast_mode: bool = False,
    include_stateless_sign: bool = True,
    trials_per_core31_scenario: int = 3,
    output_json: Path | None = None,
) -> dict[str, Any]:
    """Execute all 8 SHRINCVM-08 proof economics dimensions and return a scrubbed structured receipt."""
    ref_dir = reference_path or resolve_reference_dir()
    ref_module, ref_prov = load_reference(ref_dir)

    dim1, dim2 = benchmark_signing_and_verification(
        ref_module,
        fast_mode=fast_mode,
        include_stateless_sign=include_stateless_sign,
    )
    dim3 = benchmark_proof_and_circuit_economics(ref_module, fast_mode=fast_mode)
    dim4 = benchmark_batching_economics(ref_module)
    dim8 = benchmark_core31_settlement_latency(
        ref_module,
        bitcoind_path=bitcoind_path,
        rpc_port=rpc_port,
        trials_per_scenario=trials_per_core31_scenario,
    )
    dim5 = benchmark_witness_weight_and_block_capacity(dim8)
    dim6 = benchmark_peak_ram(ref_module)
    dim7 = benchmark_state_storage_growth(ref_module)

    # Scrubbed host metadata (zero local paths, zero hostnames/usernames)
    host_env = {
        "python_version": platform.python_version(),
        "os_system": platform.system(),
        "architecture": platform.machine(),
        "evidence_note": (
            "All wall-clock timings (`host_calibration_ms`) and Python heap peaks (`6_peak_ram_tracemalloc`) "
            "are host/implementation-calibrated (`executed`, host-dependent). All byte lengths, consensus weights "
            "(WU/vB), SHA-256 compression counts, Boolean AND/XOR/INV gate counts, chunk counts, and discrete "
            "block capacities are deterministic architecture/consensus invariants."
        ),
    }

    report: dict[str, Any] = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "campaign": "SHRINCVM-08",
        "module": "PROOF_ECONOMICS_AND_BENCHMARK_FRONTIER",
        "status": "PASS_ALL_8_DIMENSIONS_EXECUTED_ON_PINNED_CORE31_AND_SHRINCS",
        "evidence_separation_policy": {
            "consensus_and_math_fields": "Deterministic bytes, WU, vB, gate counts, chunk counts, storage bytes (executed/derived).",
            "host_calibration_fields": "Host wall-clock ms and Python tracemalloc KiB/MiB (executed, host-dependent).",
            "linear_shadow_price_extrapolation": False,
        },
        "upstream_pins": {
            "shrincs_commit": ref_prov["commit"],
            "shrincs_impl_sha256": ref_prov["files"]["impl/shrincs.py"],
            "bitcoin_core_version": CORE_31_1_PINS["version"],
            "bitcoin_core_version_int": CORE_31_1_PINS["version_int"],
            "bitcoin_core_bitcoind_sha256": dim8["core_pin"]["bitcoind_sha256"],
            "spartan_whir_commit": "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
            "plonky3_commit": "458ef546a251ab4d9d73c453d24a414334786ca0",
        },
        "host_environment": host_env,
        "dimensions": {
            "1_signing_latency_and_sig_bytes": dim1,
            "2_verification_latency": dim2,
            "3_proof_and_circuit_economics": dim3,
            "4_batching_economics": dim4,
            "5_consensus_witness_weight_and_block_capacity": dim5,
            "6_peak_ram_tracemalloc": dim6,
            "7_state_storage_growth": dim7,
            "8_core31_regtest_end_to_end_settlement": dim8,
        },
    }
    report["deterministic_consensus_digest_sha256"] = hashlib.sha256(
        _canonical_json_bytes(_extract_deterministic_consensus_payload(report))
    ).hexdigest()

    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return report


__all__ = [
    "BENCHMARK_SCHEMA_VERSION",
    "BENCH_MSG_264",
    "BENCH_MSG_32",
    "BENCH_SEED48",
    "BITCOIN_MAX_BLOCK_WEIGHT_WU",
    "DEFAULT_BENCH_RPC_PORT",
    "benchmark_batching_economics",
    "benchmark_core31_settlement_latency",
    "benchmark_peak_ram",
    "benchmark_proof_and_circuit_economics",
    "benchmark_signing_and_verification",
    "benchmark_state_storage_growth",
    "benchmark_witness_weight_and_block_capacity",
    "resolve_bitcoind_path",
    "resolve_reference_dir",
    "run_all_benchmarks",
]
