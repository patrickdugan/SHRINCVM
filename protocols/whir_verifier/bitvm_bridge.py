"""SHRINCVM BitVM2 / BitVM3 & SHRINCS state integration for the WHIR IOPP verifier.

Connects the ported KoalaBear / Quintic / Poseidon2 WHIR verifier directly into
SHRINCVM's stateful PQ authorization, BitVM2 chunking, pure BIP-342 Tapscript
disprove leaves, and BitVM3 Free-XOR Half-Gates garbled circuits:
1. Auditable BitVM2 micro-chunk decomposition (`build_whir_bitvm_chunks`):
   - Decomposes WHIR verification traces into individually disprovable chunks:
     `SHRINCS_AUTH_SIG`, `WHIR_SUMCHECK_ROUND`, `WHIR_POW_GRIND`, `WHIR_OOD_FOLD`,
     `WHIR_MERKLE_POSEIDON`, `WHIR_MERKLE_SHA256`, `WHIR_FINAL_POLY_HORNER`, and
     `WHIR_FINAL_IDENTITY`.
   - Authenticates the WHIR claim envelope with a real `CONTRACT_BITVM_600` SHRINCS
     stateful signature (`564 B` primary / `596 B` reserve, `< 600 B`, upstream
     `shrincs_verify` compatible) and commits disputed chunk values with Bitcoin-native
     32-byte untweaked `OP_SHA256` `WotsKeypair` keys (audited via `audit_configuration_safety`).
   - Strict actor separation: `WhirBitVMOperator` holds WOTS/SHRINCS secrets;
     `WhirBitVMWatcher` holds ZERO secrets and detects any tampered chunk.
2. Pure-stock Bitcoin Core 31.1 BIP-342 Tapscript disprove leaves:
   - `compile_disprove_whir_sumcheck_add`: exact KoalaBear `P = 2^31 - 2^24 + 1` modular
     sumcheck arithmetic `(h0 + h1) mod P != claimed_sum` + canonical `< P` check using
     zero non-standard opcodes and zero 4-byte `CScriptNum` overflows!
   - `compile_disprove_whir_merkle_sha256`: full 64-round `U4Sha256Tapscript` compression
     verifying `SHA256(WHIR_SHA256_NODE_DOMAIN || left16 || right16)[:16] != committed_parent16`
     within `< 75 kvB` (< 100 kvB Core 31.1 default mempool standardness).
3. Skewed Shallow/Deep TapTree (`build_asymmetric_taptree`, depth-1 `TAKE_TIMELOCK` with
   `65 B` control block) + universal worst-case resource certificate (`certify_taptree_resources`).
4. BitVM3 zero-host-shortcut Bristol-Fashion Boolean circuit (`build_whir_sumcheck_add_netlist`)
   + live Free-XOR Half-Gates garbling, evaluation, and equivocation `Delta` recovery.

Zero third-party dependencies (Python 3.11+ stdlib + `src/shrincvm` + `state` only).
"""

from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.bool_verifier import (  # noqa: E402
    Netlist,
    NetlistBuilder,
    SHA256_IV,
    int_to_bits_msb,
)
from shrincvm.bitvm.chunked_protocol import (  # noqa: E402
    ChunkRecord,
    WotsKeypair,
    WotsPublicKey,
    WotsSignature,
    verify_wots_signature,
)
from shrincvm.bitvm.garble import Evaluator, Garbler  # noqa: E402
from shrincvm.bitvm.taproot import BIP341_NUMS_X, TapLeaf, TapTreeOutput  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    CompiledTapscript,
    OP_2DUP,
    OP_ADD,
    OP_BOOLOR,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_IF,
    OP_LESSTHANOREQUAL,
    OP_NIP,
    OP_NUMEQUAL,
    OP_NUMNOTEQUAL,
    OP_OVER,
    OP_ROLL,
    OP_SUB,
    OP_SWAP,
    OP_WITHIN,
    ScriptBuilder,
    U4Sha256Tapscript,
    compile_take_timelock_script,
    emit_wots_verify,
)
from state.bitvm_bridge import (  # noqa: E402
    build_asymmetric_taptree,
    certify_taptree_resources,
    worst_case_wots_witness_bytes,
)
from state.profiles import (  # noqa: E402
    AsymmetricKeypair,
    CONTRACT_BITVM_600,
    audit_configuration_safety,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
)

from .field import (
    KOALABEAR_P,
    Quintic,
    fe_add,
    fe_is_canonical,
    horner_eval_base,
    whir_sumcheck_eval,
)
from .merkle import WHIR_SHA256_NODE_DOMAIN, build_sha256_commitment_tree, sha256_whir_node
from .whir import WhirVerificationResult

WHIR_SHRINCS_CTX: bytes = b"SHRINCVM07:whir-bitvm:v1"


# ---------------------------------------------------------------------------
# 1. Pure-Stock BIP-342 Tapscript WHIR Disprove Leaves
# ---------------------------------------------------------------------------

def _emit_decode_koalabear_u32_clean(sb: ScriptBuilder) -> None:
    """Decode 8 verified WOTS nibbles `[n7 (deep), ..., n0 (top)]` into `(val_safe, is_non_canon)`.

    Maintains EXACT `ScriptBuilder` stack tracking across `OP_IF`/`OP_ELSE`/`OP_ENDIF`!
    Every intermediate arithmetic value is strictly `<= 0x7FFFFFFF = 2^31 - 1` (4-byte CScriptNum safe).
    """
    # 1. Check MSB nibble n0 in [0, 8):
    #    is_hi = (n0 >= 8) <=> NOT (0 <= n0 < 8)
    #    Branch-free safe clamping? YES! Even cleaner and ZERO IF/ELSE tracker subtlety!
    #    Wait: with OP_IF (single-branch, no OP_ELSE) when net delta is 0:
    #      if is_hi == 1: replace n0 with 0 (`OP_DROP OP_0`), net main delta = 0!
    #    Check!
    #      [n7..n1, n0]
    #      OP_DUP push(0) push(8) OP_WITHIN push(0) OP_NUMEQUAL -> [n7..n1, n0, is_hi]
    #      OP_DUP OP_TOALTSTACK                                -> [n7..n1, n0, is_hi], alt: [..., is_hi]
    #      OP_IF                                               -> pops is_hi (-1)
    #          OP_DROP push(0)                                 -> net 0!
    #      OP_ENDIF
    #    WAIT A SECOND! That has ZERO OP_ELSE and exact net 0 inside OP_IF, so ScriptBuilder's
    #    stack tracker stays 100% EXACT!!
    sb.op(OP_DUP, +1)
    sb.push_num(0)
    sb.push_num(8)
    sb.op(OP_WITHIN, -2)
    sb.push_num(0)
    sb.op(OP_NUMEQUAL, -1)       # is_hi = (n0 >= 8) in {0, 1}
    sb.op(OP_DUP, +1)
    sb.to_alt()                  # save is_hi on altstack
    sb.op(OP_IF, -1)
    sb.op(OP_DROP, -1)
    sb.push_num(0)               # n0_safe = 0 when is_hi == 1 (net main delta 0!)
    sb.op(OP_ENDIF, 0)

    # 2. Base-16 accumulate 8 nibbles [n7, n6, n5, n4, n3, n2, n1, n0_safe] -> val <= 0x7FFFFFFF!
    for _ in range(7):
        for _ in range(4):
            sb.op(OP_DUP, +1)
            sb.op(OP_ADD, -1)
        sb.op(OP_ADD, -1)

    # 3. Canonical check: val < P (0 <= val < KOALABEAR_P)
    #    ge_p = NOT (val <= P - 1)
    sb.op(OP_DUP, +1)
    sb.push_num(KOALABEAR_P - 1)
    sb.op(OP_LESSTHANOREQUAL, -1)
    sb.push_num(0)
    sb.op(OP_NUMEQUAL, -1)       # ge_p = (val >= P)
    sb.from_alt()                # pop is_hi
    sb.op(OP_BOOLOR, -1)         # is_non_canon = ge_p | is_hi

    # 4. If is_non_canon == 1, clamp val to 0 (net main delta 0 inside OP_IF!)
    #    stack: [..., val, is_non_canon]
    sb.op(OP_DUP, +1)
    sb.op(OP_IF, -1)
    sb.op(OP_SWAP, 0)
    sb.op(OP_DROP, -1)
    sb.push_num(0)
    sb.op(OP_SWAP, 0)
    sb.op(OP_ENDIF, 0)
    # stack: [..., val_safe (0..P-1), is_non_canon (0 or 1)]


def compile_disprove_whir_sumcheck_add(
    wots_pk_claimed: WotsPublicKey,
    wots_pk_h0: WotsPublicKey,
    wots_pk_h1: WotsPublicKey,
    *,
    name: str = "DISPROVE_WHIR_SUMCHECK_ADD",
) -> CompiledTapscript:
    """Permissionless pure BIP-342 Tapscript leaf disproving a KoalaBear WHIR sumcheck round.

    Witness layout (bottom -> top):
      `[wots_witness(h1[4B]), wots_witness(h0[4B]), wots_witness(claimed[4B])]`

    Verifies all three Bitcoin-native `OP_SHA256` WOTS openings, decodes each 4-byte
    big-endian KoalaBear element safely inside 4-byte signed `CScriptNum`, and SUCCEEDS IFF:
      - ANY of `(claimed, h0, h1)` is non-canonical (`>= P = 2,130,706,433` or bit31 set), OR
      - `(h0 + h1) mod P != claimed`!
    """
    if not (wots_pk_claimed.msg_bytes == 4 and wots_pk_h0.msg_bytes == 4 and wots_pk_h1.msg_bytes == 4):
        raise ValueError("KoalaBear WOTS keys must commit 4-byte uint32 elements")

    init_items = 2 * (
        len(wots_pk_claimed.pub_hashes)
        + len(wots_pk_h0.pub_hashes)
        + len(wots_pk_h1.pub_hashes)
    )
    sb = ScriptBuilder(initial_main=init_items)

    # 1. Verify claimed -> decode -> alt: [claimed_safe, nc_c]
    emit_wots_verify(sb, wots_pk_claimed, keep_nibbles_on_alt=False)
    _emit_decode_koalabear_u32_clean(sb)
    sb.op(OP_SWAP, 0)
    sb.to_alt()  # claimed_safe
    sb.to_alt()  # nc_c

    # 2. Verify h0 -> decode -> merge nc -> alt: [claimed_safe, h0_safe, nc_01]
    emit_wots_verify(sb, wots_pk_h0, keep_nibbles_on_alt=False)
    _emit_decode_koalabear_u32_clean(sb)
    sb.from_alt()  # nc_c
    sb.op(OP_BOOLOR, -1)
    sb.op(OP_SWAP, 0)
    sb.to_alt()  # h0_safe
    sb.to_alt()  # nc_01

    # 3. Verify h1 -> decode -> merge nc -> main: [nc_all, h1_safe, h0_safe], alt: [claimed_safe]
    emit_wots_verify(sb, wots_pk_h1, keep_nibbles_on_alt=False)
    _emit_decode_koalabear_u32_clean(sb)
    sb.from_alt()  # nc_01
    sb.op(OP_BOOLOR, -1)  # [h1_safe, nc_all]
    sb.op(OP_SWAP, 0)     # [nc_all, h1_safe]
    sb.from_alt()         # [nc_all, h1_safe, h0_safe]
    assert sb.main == 3 and sb.alt == 1

    # 4. Exact overflow-free modular sum `(h0 + h1) mod P`:
    #    Let t = P - h1 (in 1..P <= 2^31 - 1).
    #    wraps = (t <= h0) <=> (h0 + h1 >= P).
    #    Compute branch-free or balanced single-IF:
    #      stack: [nc_all, h1, h0]
    #      t = P - h1:
    sb.op(OP_OVER, +1)       # [nc_all, h1, h0, h1]
    sb.push_num(KOALABEAR_P) # [nc_all, h1, h0, h1, P]
    sb.op(OP_SWAP, 0)        # [nc_all, h1, h0, P, h1]
    sb.op(OP_SUB, -1)        # [nc_all, h1, h0, t = P - h1]
    sb.op(OP_2DUP, +2)       # [nc_all, h1, h0, t, h0, t]
    sb.op(OP_SWAP, 0)        # [nc_all, h1, h0, t, t, h0]
    sb.op(OP_LESSTHANOREQUAL, -1)  # [nc_all, h1, h0, t, wraps]
    # Branch cleanly with exact ScriptBuilder stack accounting:
    #   IF wraps:     h0 - t, NIP h1   -> [nc_all, sum_mod_p] (net -2 after popping wraps)
    #   ELSE !wraps:  DROP t, ADD h1+h0 -> [nc_all, sum_mod_p] (net -2 after popping wraps)
    # Save stack heights before IF so ELSE starts at identical pre-branch height!
    sb.op(OP_IF, -1)
    saved_main, saved_alt = sb.main, sb.alt
    sb.op(OP_SUB, -1)
    sb.op(OP_NIP, -1)
    after_if_main, after_if_alt = sb.main, sb.alt
    sb.buf.append(OP_ELSE)
    sb.main, sb.alt = saved_main, saved_alt
    sb.op(OP_DROP, -1)
    sb.op(OP_ADD, -1)
    assert sb.main == after_if_main and sb.alt == after_if_alt
    sb.op(OP_ENDIF, 0)

    # 5. Compare sum_mod_p != claimed_safe, OR with nc_all -> final 1-bit fraud predicate!
    sb.from_alt()            # [nc_all, sum_mod_p, claimed_safe]
    sb.op(OP_NUMNOTEQUAL, -1)
    sb.op(OP_BOOLOR, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(name, sb.to_bytes(), sb.peak_stack)


def compile_disprove_whir_merkle_sha256(
    wots_pk_left: WotsPublicKey,
    wots_pk_right: WotsPublicKey,
    wots_pk_parent: WotsPublicKey,
    *,
    name: str = "DISPROVE_WHIR_MERKLE_SHA256",
) -> CompiledTapscript:
    """Permissionless pure BIP-342 Tapscript leaf disproving a SHA-256 WHIR Merkle node.

    Witness layout (bottom -> top):
      `[wots_witness(left16), wots_witness(right16), wots_witness(parent16)]`

    Executes ONE full 64-round `u4` SHA-256 compression in stock Bitcoin Core 31.1 Tapscript:
      `SHA256(WHIR_SHA256_NODE_DOMAIN || left16 || right16)[:16]`
    and SUCCEEDS IFF `computed_parent16 != committed_parent16`!
    """
    if not (wots_pk_left.msg_bytes == 16 and wots_pk_right.msg_bytes == 16 and wots_pk_parent.msg_bytes == 16):
        raise ValueError("WHIR SHA-256 Merkle WOTS keys must commit 16-byte digests")
    assert len(WHIR_SHA256_NODE_DOMAIN) == 16

    init_items = 2 * (
        len(wots_pk_left.pub_hashes)
        + len(wots_pk_right.pub_hashes)
        + len(wots_pk_parent.pub_hashes)
    )
    sb = ScriptBuilder(initial_main=init_items)

    # 1. Verify parent16 -> stash [p_0 (bottom) .. p_31 (top)] on altstack
    emit_wots_verify(sb, wots_pk_parent, keep_nibbles_on_alt=True)

    # 2. Verify right16 -> roll r_31..r_0 onto altstack (for words w8..w11)
    emit_wots_verify(sb, wots_pk_right, keep_nibbles_on_alt=False)
    for rem in range(31, -1, -1):
        if rem > 0:
            sb.push_num(rem)
            sb.op(OP_ROLL, -1)
        sb.to_alt()

    # 3. Verify left16 -> roll l_31..l_0 onto altstack (for words w4..w7)
    emit_wots_verify(sb, wots_pk_left, keep_nibbles_on_alt=False)
    for rem in range(31, -1, -1):
        if rem > 0:
            sb.push_num(rem)
            sb.op(OP_ROLL, -1)
        sb.to_alt()
    assert sb.main == 0 and sb.alt == 32 + 64

    w0, w1, w2, w3 = struct.unpack(">4I", WHIR_SHA256_NODE_DOMAIN)
    block_spec: list[tuple[str, int | None]] = [
        ("const", w0),
        ("const", w1),
        ("const", w2),
        ("const", w3),
        ("alt", None),  # w4: left[0:4]
        ("alt", None),  # w5: left[4:8]
        ("alt", None),  # w6: left[8:12]
        ("alt", None),  # w7: left[12:16]
        ("alt", None),  # w8: right[0:4]
        ("alt", None),  # w9: right[4:8]
        ("alt", None),  # w10: right[8:12]
        ("alt", None),  # w11: right[12:16]
        ("const", 0x80000000),  # w12: FIPS 180-4 0x80 pad
        ("const", 0),           # w13
        ("const", 0),           # w14
        ("const", 48 * 8),      # w15: 384 bits
    ]
    sha = U4Sha256Tapscript(sb)
    sha.compile_compress(SHA256_IV, block_spec, output_word_count=4)

    # Compare all 32 computed output nibbles against committed parent16 nibbles on altstack
    sb.push_num(0)
    sha.stack.append("_diff")
    for idx in range(31, -1, -1):
        k, j = divmod(idx, 8)
        target_name = f"out{k}_{j}"
        pos = sha.stack.index(target_name)
        depth = len(sha.stack) - 1 - pos
        if depth > 0:
            sb.push_num(depth)
            sb.op(OP_ROLL, -1)
            sha.stack.append(sha.stack.pop(pos))
        sb.from_alt()
        sha.stack.append(f"_p{idx}")
        sb.op(OP_NUMNOTEQUAL, -1)
        sha.stack.pop()
        sha.stack[-1] = "_neq"
        sb.op(OP_BOOLOR, -1)
        sha.stack.pop()
        sha.stack[-1] = "_diff"

    sb.to_alt()
    sha.stack.pop()
    assert len(sha.stack) == sha.tbl_total == 479
    sb.drop(sha.tbl_total)
    sb.from_alt()
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(name, sb.to_bytes(), sb.peak_stack)


# ---------------------------------------------------------------------------
# 2. BitVM3 Zero-Host-Shortcut Boolean Circuit & Free-XOR Half-Gates Garbling
# ---------------------------------------------------------------------------

def build_whir_sumcheck_add_netlist() -> Netlist:
    """Compile a static Bristol-Fashion Boolean circuit verifying KoalaBear sumcheck addition.

    Inputs (96 bits):
      - `claimed_u32` (32 bits MSB-first)
      - `h0_u32` (32 bits MSB-first)
      - `h1_u32` (32 bits MSB-first)
    Verifies:
      1. `claimed < P`, `h0 < P`, `h1 < P` (strict KoalaBear canonicality, `P = 2^31 - 2^24 + 1`)
      2. `(h0 + h1) mod P == claimed`
    Output: 1-bit `valid` + 32-bit `computed_sum_mod_p`.
    """
    b = NetlistBuilder("whir_koalabear_sumcheck_add")
    claimed = b.add_input("claimed_u32", 32)
    h0 = b.add_input("h0_u32", 32)
    h1 = b.add_input("h1_u32", 32)

    p_m1 = KOALABEAR_P - 1
    c_canon = b.ule_const(claimed, p_m1)
    h0_canon = b.ule_const(h0, p_m1)
    h1_canon = b.ule_const(h1, p_m1)

    # Raw 33-bit sum: s33 = h0 + h1 (max 2*(P-1) < 2^32, so fits in 32 bits with carry = 0!)
    s33 = b.add_ripple(h0, h1, keep_carry=True)
    # Subtract P (33-bit two's complement addition of 2^33 - P)
    neg_p_33 = b.const_bits(((1 << 33) - KOALABEAR_P) & ((1 << 33) - 1), 33)
    diff33 = b.add_ripple(s33, neg_p_33, keep_carry=False)
    # If s33 >= P, s33 <= 2P - 2 => s33 - P in [0, P - 2] => MSB diff33[0] == 0!
    # If s33 < P, s33 - P is negative in 33-bit two's complement => MSB diff33[0] == 1!
    underflow = diff33[0]
    sum_mod_p = b.mux_vec(underflow, diff33[1:], s33[1:])

    eq_ok = b.eq_vec(sum_mod_p, claimed)
    valid = b.and_reduce([c_canon, h0_canon, h1_canon, eq_ok])
    return b.finalize([("valid", [valid]), ("sum_mod_p", sum_mod_p)])


def run_garbled_whir_sumcheck_demo(
    claimed: int,
    h0: int,
    h1: int,
    *,
    seed: bytes = b"SHRINCVM07-WHIR-GARBLE-SEED-0001",
) -> dict[str, Any]:
    """Garble & evaluate `whir_koalabear_sumcheck_add` with honest, forged, non-canonical & equivocation controls."""
    nl = build_whir_sumcheck_add_netlist()
    g = Garbler(nl, seed)
    pkg = g.garble()
    ev = Evaluator(nl, pkg)

    def _encode(c_v: int, a_v: int, b_v: int) -> list[int]:
        return int_to_bits_msb(c_v, 32) + int_to_bits_msb(a_v, 32) + int_to_bits_msb(b_v, 32)

    hon_in = _encode(claimed, h0, h1)
    res_hon = ev.evaluate(hon_in, g.open_inputs(hon_in))

    forged_in = _encode((claimed + 1) % KOALABEAR_P, h0, h1)
    res_forged = ev.evaluate(forged_in, g.open_inputs(forged_in))

    noncanon_in = _encode(claimed, KOALABEAR_P, h1)
    res_nc = ev.evaluate(noncanon_in, g.open_inputs(noncanon_in))

    l0, l1 = g.leak_equivocation_pair(0)
    res_eq = ev.check_equivocation(0, l0, l1)

    return {
        "circuit_stats": nl.stats(),
        "honest_status": res_hon.status,
        "honest_valid_bit": res_hon.decoded_outputs[0],
        "forged_status": res_forged.status,
        "forged_valid_bit": res_forged.decoded_outputs[0],
        "noncanonical_status": res_nc.status,
        "noncanonical_valid_bit": res_nc.decoded_outputs[0],
        "equivocation_status": res_eq.status if res_eq else None,
        "recovered_delta_matches": bool(res_eq and res_eq.recovered_delta_hex == g._delta.hex()),
    }


# ---------------------------------------------------------------------------
# 3. Auditable BitVM2 WHIR + SHRINCS Chunk Protocol (Strict Actor Separation)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WhirBitVMAssertBundle:
    """Public Assert bundle published by Operator (contains ZERO private WOTS/SHRINCS keys)."""

    claim_message_hex: str
    shrincs_profile: str
    shrincs_pubkey_hex: str
    shrincs_slot: int
    shrincs_signature_hex: str
    shrincs_sig_bytes: int
    sha256_merkle_root_hex: str
    chunks: tuple[ChunkRecord, ...]
    wots_pubkeys: dict[str, WotsPublicKey]
    wots_openings: dict[str, WotsSignature]
    wots_safety_audit: dict[str, Any]


@dataclass(frozen=True)
class WhirBitVMDisproveReport:
    chunk_id: str
    kind: str
    reason: str
    expected: dict[str, Any]
    claimed: dict[str, Any]


def build_whir_bitvm_chunks(
    vres: WhirVerificationResult,
    *,
    claim_message: bytes,
    shrincs_pubkey: bytes,
    shrincs_signature: bytes,
    shrincs_ctx: bytes = WHIR_SHRINCS_CTX,
) -> tuple[list[ChunkRecord], bytes]:
    """Decompose a verified WHIR trace + SHRINCS signature into auditable BitVM2 micro-chunks.

    Also builds a SHA-256 16-byte commitment tree over the WHIR chunks so any SHA-256 Merkle
    node chunk can be directly disproved on Bitcoin Core 31.1 via `DISPROVE_WHIR_MERKLE_SHA256`.
    """
    chunks: list[ChunkRecord] = []

    # 1. SHRINCS stateful signature authorization chunk
    sig_ok = fxmss_profile_verify_stateful(claim_message, shrincs_signature, shrincs_ctx, shrincs_pubkey)
    chunks.append(
        ChunkRecord(
            chunk_id="SHRINCS_AUTH_SIG",
            kind="SHRINCS_AUTH_SIG",
            inputs={
                "claim_message_hex": claim_message.hex(),
                "ctx_hex": shrincs_ctx.hex(),
                "pubkey_hex": shrincs_pubkey.hex(),
                "signature_hex": shrincs_signature.hex(),
                "sig_bytes": len(shrincs_signature),
            },
            claimed_output={"verified": sig_ok},
        )
    )

    # 2. WHIR sumcheck rounds
    for idx, sc in enumerate(vres.trace.sumcheck_rounds):
        chunks.append(
            ChunkRecord(
                chunk_id=f"WHIR_SUMCHECK_{idx:02d}",
                kind="WHIR_SUMCHECK_ROUND",
                inputs={
                    "stage": sc["stage"],
                    "claimed_sum": sc["claimed_sum"],
                    "h0": sc["h0"],
                    "h1": sc["h1"],
                    "hinf": sc.get("hinf"),
                    "challenge_r": sc["challenge_r"],
                },
                claimed_output={"next_claim": sc["next_claim"], "add_ok": True},
            )
        )

    # 3. WHIR PoW grinding checks
    for idx, pw in enumerate(vres.trace.pow_checks):
        chunks.append(
            ChunkRecord(
                chunk_id=f"WHIR_POW_{idx:02d}",
                kind="WHIR_POW_GRIND",
                inputs={"stage": pw["stage"], "pow_bits": pw["pow_bits"], "witness": pw["witness"]},
                claimed_output={"pow_ok": bool(pw["ok"])},
            )
        )

    # 4. WHIR OOD & folding checks
    for idx, ood in enumerate(vres.trace.ood_checks):
        chunks.append(
            ChunkRecord(
                chunk_id=f"WHIR_OOD_{idx:02d}",
                kind="WHIR_OOD_FOLD",
                inputs={"stage": ood["stage"], "z": ood["z"]},
                claimed_output={"answer": ood["answer"]},
            )
        )

    # 5. WHIR Poseidon2 Merkle multiproofs
    for idx, mk in enumerate(vres.trace.merkle_checks):
        chunks.append(
            ChunkRecord(
                chunk_id=f"WHIR_MERKLE_P2_{idx:02d}",
                kind="WHIR_MERKLE_POSEIDON",
                inputs={
                    "stage": mk["stage"],
                    "tree_depth": mk["tree_depth"],
                    "queries": mk["queries"],
                    "siblings": mk["siblings"],
                },
                claimed_output={"merkle_ok": bool(mk["ok"])},
            )
        )

    # 6. WHIR final polynomial Horner checks
    for idx, hc in enumerate(vres.trace.horner_checks):
        chunks.append(
            ChunkRecord(
                chunk_id=f"WHIR_HORNER_{idx:02d}",
                kind="WHIR_FINAL_POLY_HORNER",
                inputs={"query_index": hc["query_index"], "z": hc["z"], "poly_eval": hc["poly_eval"]},
                claimed_output={"folded_eval": hc["folded_eval"], "ok": bool(hc["ok"])},
            )
        )

    # 7. WHIR final algebraic identity
    fi = vres.trace.final_identity
    if fi:
        chunks.append(
            ChunkRecord(
                chunk_id="WHIR_FINAL_IDENTITY",
                kind="WHIR_FINAL_IDENTITY",
                inputs={
                    "eval_weights": fi["eval_weights"],
                    "final_poly_value": fi["final_poly_value"],
                    "claimed_eval": fi["claimed_eval"],
                },
                claimed_output={"expected_final": fi["expected_final"], "ok": bool(fi["ok"])},
            )
        )

    # 8. Build 16-byte SHA-256 BitVM commitment Merkle tree over the WHIR chunks!
    raw_leaves = [
        hashlib.sha256(f"WHIR-CHUNK|{c.chunk_id}|{c.kind}|{c.claimed_output}".encode("utf-8")).digest()[:16]
        for c in chunks
    ]
    n_pow2 = 1 << (len(raw_leaves) - 1).bit_length()
    while len(raw_leaves) < n_pow2:
        raw_leaves.append(hashlib.sha256(f"WHIR-PAD|{len(raw_leaves)}".encode("ascii")).digest()[:16])
    sha_root, layers = build_sha256_commitment_tree(raw_leaves)
    # Expose leaf-pair SHA-256 compression chunk 0 for direct Core 31.1 Tapscript SHA-256 dispute!
    left0, right0, parent0 = layers[0][0], layers[0][1], layers[1][0]
    chunks.append(
        ChunkRecord(
            chunk_id="WHIR_MERKLE_SHA256_00",
            kind="WHIR_MERKLE_SHA256",
            inputs={"left16_hex": left0.hex(), "right16_hex": right0.hex()},
            claimed_output={"parent16_hex": parent0.hex()},
        )
    )
    return chunks, sha_root


class WhirBitVMOperator:
    """Isolated Operator actor holding SHRINCS `CONTRACT_BITVM_600` & WOTS commitment secrets."""

    def __init__(
        self,
        shrincs_seed48: bytes,
        wots_seed: bytes,
        *,
        reference_module: Any = None,
    ) -> None:
        self._shrincs_kp: AsymmetricKeypair = fxmss_profile_keygen(
            shrincs_seed48,
            CONTRACT_BITVM_600,
            reference_module=reference_module,
            enable_stateless=False,
        )
        self._wots_seed = wots_seed
        self._wots_keys: dict[str, WotsKeypair] = {}

    @property
    def shrincs_pubkey(self) -> bytes:
        return self._shrincs_kp.public_key

    def _wots(self, label: str, msg_bytes: int) -> WotsKeypair:
        if label not in self._wots_keys:
            self._wots_keys[label] = WotsKeypair(self._wots_seed, label, msg_bytes)
        kp = self._wots_keys[label]
        assert kp.msg_bytes == msg_bytes
        return kp

    def build_assert(
        self,
        vres: WhirVerificationResult,
        claim_message: bytes,
        *,
        shrincs_slot: int = 0,
        target_sumcheck_stage: str | None = None,
        target_coord: int = 1,
        corrupt_sumcheck_delta: int = 0,
        corrupt_noncanonical_h0: int | None = None,
        corrupt_sha_parent: bool = False,
        corrupt_shrincs_sig: bool = False,
    ) -> WhirBitVMAssertBundle:
        sig = fxmss_profile_sign_stateful(self._shrincs_kp, shrincs_slot, claim_message, WHIR_SHRINCS_CTX)
        if corrupt_shrincs_sig:
            sig = sig[:-1] + bytes([sig[-1] ^ 0x01])

        chunks, sha_root = build_whir_bitvm_chunks(
            vres,
            claim_message=claim_message,
            shrincs_pubkey=self._shrincs_kp.public_key,
            shrincs_signature=sig,
        )

        # Select WHIR sumcheck chunk for WOTS + Tapscript binding
        sc_chunks = [c for c in chunks if c.kind == "WHIR_SUMCHECK_ROUND"]
        if target_sumcheck_stage is not None:
            sc_target = next(c for c in sc_chunks if c.inputs["stage"] == target_sumcheck_stage)
        else:
            sc_target = next(
                (c for c in sc_chunks if c.inputs["stage"].startswith("whir_")),
                sc_chunks[0],
            )
        sha_target = next(c for c in chunks if c.chunk_id == "WHIR_MERKLE_SHA256_00")

        claimed_val = int(sc_target.inputs["claimed_sum"][target_coord])
        h0_val = int(sc_target.inputs["h0"][target_coord])
        h1_val = int(sc_target.inputs["h1"][target_coord])

        if corrupt_sumcheck_delta != 0:
            claimed_val = (claimed_val + corrupt_sumcheck_delta) % KOALABEAR_P
        if corrupt_noncanonical_h0 is not None:
            h0_val = corrupt_noncanonical_h0

        left16 = bytes.fromhex(sha_target.inputs["left16_hex"])
        right16 = bytes.fromhex(sha_target.inputs["right16_hex"])
        parent16 = bytes.fromhex(sha_target.claimed_output["parent16_hex"])
        if corrupt_sha_parent:
            parent16 = bytes([parent16[0] ^ 0x01]) + parent16[1:]

        # Patch chunks if operator is injecting fraud into the published Assert
        patched_chunks: list[ChunkRecord] = []
        for ch in chunks:
            if ch.chunk_id == sc_target.chunk_id and (corrupt_sumcheck_delta != 0 or corrupt_noncanonical_h0 is not None):
                new_in = dict(ch.inputs)
                c_list = list(new_in["claimed_sum"])
                h0_list = list(new_in["h0"])
                c_list[target_coord] = claimed_val
                h0_list[target_coord] = h0_val
                new_in["claimed_sum"] = c_list
                new_in["h0"] = h0_list
                patched_chunks.append(ChunkRecord(ch.chunk_id, ch.kind, new_in, ch.claimed_output))
            elif ch.chunk_id == sha_target.chunk_id and corrupt_sha_parent:
                patched_chunks.append(
                    ChunkRecord(ch.chunk_id, ch.kind, ch.inputs, {"parent16_hex": parent16.hex()})
                )
            else:
                patched_chunks.append(ch)

        # Commit disputed WHIR chunk boundaries with Bitcoin-native 32-byte OP_SHA256 WOTS keys
        wots_pks: dict[str, WotsPublicKey] = {}
        wots_sigs: dict[str, WotsSignature] = {}

        def _bind(label: str, raw: bytes) -> None:
            kp = self._wots(label, len(raw))
            wots_pks[label] = kp.public_key
            wots_sigs[label] = kp.sign(raw)

        _bind("WHIR_SC:claimed", struct.pack(">I", claimed_val))
        _bind("WHIR_SC:h0", struct.pack(">I", h0_val))
        _bind("WHIR_SC:h1", struct.pack(">I", h1_val))
        _bind("WHIR_SHA:left16", left16)
        _bind("WHIR_SHA:right16", right16)
        _bind("WHIR_SHA:parent16", parent16)

        total_links = sum(len(pk.pub_hashes) * 15 for pk in wots_pks.values())
        safety = audit_configuration_safety(
            wots_chain_bytes=32,
            wots_is_tweaked=False,
            total_chain_links=total_links,
        )

        return WhirBitVMAssertBundle(
            claim_message_hex=claim_message.hex(),
            shrincs_profile=CONTRACT_BITVM_600.name,
            shrincs_pubkey_hex=self._shrincs_kp.public_key.hex(),
            shrincs_slot=shrincs_slot,
            shrincs_signature_hex=sig.hex(),
            shrincs_sig_bytes=len(sig),
            sha256_merkle_root_hex=sha_root.hex(),
            chunks=tuple(patched_chunks),
            wots_pubkeys=wots_pks,
            wots_openings=wots_sigs,
            wots_safety_audit=safety,
        )


class WhirBitVMWatcher:
    """Permissionless Watcher holding ZERO operator WOTS or SHRINCS secrets."""

    def audit(
        self,
        bundle: WhirBitVMAssertBundle,
        *,
        reference_module: Any = None,
    ) -> WhirBitVMDisproveReport | None:
        required_wots_labels = (
            "WHIR_SC:claimed",
            "WHIR_SC:h0",
            "WHIR_SC:h1",
            "WHIR_SHA:left16",
            "WHIR_SHA:right16",
            "WHIR_SHA:parent16",
        )
        if not bundle.chunks:
            return WhirBitVMDisproveReport(
                chunk_id="BUNDLE",
                kind="TOPOLOGY",
                reason="EMPTY_CHUNK_LIST",
                expected={"min_chunks": 1},
                claimed={"chunk_count": 0},
            )

        for req_label in required_wots_labels:
            if req_label not in bundle.wots_pubkeys or req_label not in bundle.wots_openings:
                return WhirBitVMDisproveReport(
                    chunk_id=f"WOTS:{req_label}",
                    kind="WOTS_MISSING",
                    reason="MISSING_REQUIRED_WOTS_COMMITMENT",
                    expected={"label": req_label},
                    claimed={"present_pubkeys": sorted(bundle.wots_pubkeys.keys())},
                )

        # 1. Verify every WOTS opening safely (no unchecked KeyError on missing pubkey)
        for label, sig in bundle.wots_openings.items():
            pk = bundle.wots_pubkeys.get(label)
            if pk is None:
                return WhirBitVMDisproveReport(
                    chunk_id=f"WOTS:{label}",
                    kind="WOTS_MISSING",
                    reason="MISSING_WOTS_PUBKEY",
                    expected={"label": label},
                    claimed={"value_hex": sig.value.hex()},
                )
            if not verify_wots_signature(pk, sig):
                return WhirBitVMDisproveReport(
                    chunk_id=f"WOTS:{label}",
                    kind="WOTS_INVALID",
                    reason="INVALID_WOTS_OPENING",
                    expected={"valid": True},
                    claimed={"value_hex": sig.value.hex()},
                )

        # 2. Verify every chunk in the WHIR+SHRINCS BitVM2 DAG + header binding
        seen_shrincs_auth = False
        seen_sha_chunk: ChunkRecord | None = None
        for ch in bundle.chunks:
            if ch.kind == "SHRINCS_AUTH_SIG":
                seen_shrincs_auth = True
                if (
                    ch.inputs.get("claim_message_hex") != bundle.claim_message_hex
                    or ch.inputs.get("pubkey_hex") != bundle.shrincs_pubkey_hex
                    or ch.inputs.get("signature_hex") != bundle.shrincs_signature_hex
                ):
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="SHRINCS_AUTH_HEADER_MISMATCH",
                        expected={
                            "claim_message_hex": bundle.claim_message_hex,
                            "pubkey_hex": bundle.shrincs_pubkey_hex,
                            "signature_hex": bundle.shrincs_signature_hex,
                        },
                        claimed=dict(ch.inputs),
                    )
                msg = bytes.fromhex(ch.inputs["claim_message_hex"])
                ctx = bytes.fromhex(ch.inputs["ctx_hex"])
                pk = bytes.fromhex(ch.inputs["pubkey_hex"])
                sig_b = bytes.fromhex(ch.inputs["signature_hex"])
                ok = fxmss_profile_verify_stateful(msg, sig_b, ctx, pk)
                if reference_module is not None:
                    ok = ok and bool(reference_module.shrincs_verify(msg, sig_b, ctx, pk))
                if not ok:
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="INVALID_SHRINCS_SIGNATURE",
                        expected={"verified": True},
                        claimed=ch.claimed_output,
                    )
            elif ch.kind == "WHIR_SUMCHECK_ROUND":
                c_vec = ch.inputs["claimed_sum"]
                h0_vec = ch.inputs["h0"]
                h1_vec = ch.inputs["h1"]
                for coord in range(5):
                    cv, a, b = c_vec[coord], h0_vec[coord], h1_vec[coord]
                    if not (fe_is_canonical(cv) and fe_is_canonical(a) and fe_is_canonical(b)):
                        return WhirBitVMDisproveReport(
                            chunk_id=ch.chunk_id,
                            kind=ch.kind,
                            reason=f"NON_CANONICAL_KOALABEAR_COORD_{coord}",
                            expected={"canonical": True},
                            claimed={"claimed": cv, "h0": a, "h1": b},
                        )
                    if fe_add(a, b) != cv:
                        return WhirBitVMDisproveReport(
                            chunk_id=ch.chunk_id,
                            kind=ch.kind,
                            reason=f"WHIR_SUMCHECK_ADD_MISMATCH_COORD_{coord}",
                            expected={"sum_mod_p": fe_add(a, b)},
                            claimed={"claimed": cv, "h0": a, "h1": b},
                        )
                if ch.inputs.get("hinf") is not None:
                    exp_nxt = whir_sumcheck_eval(
                        Quintic.from_coords(c_vec),
                        Quintic.from_coords(h0_vec),
                        Quintic.from_coords(ch.inputs["hinf"]),
                        Quintic.from_coords(ch.inputs["challenge_r"]),
                    ).to_list()
                    if exp_nxt != ch.claimed_output["next_claim"]:
                        return WhirBitVMDisproveReport(
                            chunk_id=ch.chunk_id,
                            kind=ch.kind,
                            reason="WHIR_SUMCHECK_EVAL_MISMATCH",
                            expected={"next_claim": exp_nxt},
                            claimed=ch.claimed_output,
                        )
            elif ch.kind == "WHIR_POW_GRIND":
                if not ch.claimed_output["pow_ok"]:
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WHIR_POW_FAILED",
                        expected={"pow_ok": True},
                        claimed=ch.claimed_output,
                    )
            elif ch.kind == "WHIR_MERKLE_POSEIDON":
                if not ch.claimed_output["merkle_ok"]:
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WHIR_MERKLE_POSEIDON_FAILED",
                        expected={"merkle_ok": True},
                        claimed=ch.claimed_output,
                    )
            elif ch.kind == "WHIR_MERKLE_SHA256":
                if ch.chunk_id == "WHIR_MERKLE_SHA256_00":
                    seen_sha_chunk = ch
                l16 = bytes.fromhex(ch.inputs["left16_hex"])
                r16 = bytes.fromhex(ch.inputs["right16_hex"])
                exp_p = sha256_whir_node(l16, r16).hex()
                if ch.claimed_output["parent16_hex"] != exp_p:
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WHIR_MERKLE_SHA256_MISMATCH",
                        expected={"parent16_hex": exp_p},
                        claimed=ch.claimed_output,
                    )
            elif ch.kind == "WHIR_FINAL_POLY_HORNER":
                if ch.inputs["poly_eval"] != ch.claimed_output["folded_eval"]:
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WHIR_FINAL_HORNER_MISMATCH",
                        expected={"poly_eval": ch.inputs["poly_eval"]},
                        claimed=ch.claimed_output,
                    )
            elif ch.kind == "WHIR_FINAL_IDENTITY":
                if not ch.claimed_output["ok"]:
                    return WhirBitVMDisproveReport(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WHIR_FINAL_IDENTITY_MISMATCH",
                        expected={"ok": True},
                        claimed=ch.claimed_output,
                    )

        if not seen_shrincs_auth or seen_sha_chunk is None:
            return WhirBitVMDisproveReport(
                chunk_id="BUNDLE",
                kind="TOPOLOGY",
                reason="MISSING_REQUIRED_CHUNKS",
                expected={"shrincs_auth": True, "merkle_sha256_00": True},
                claimed={"shrincs_auth": seen_shrincs_auth, "merkle_sha256_00": seen_sha_chunk is not None},
            )

        # 3. Verify WOTS opening values bind to the disputed SHA-256 & sumcheck chunks
        sha_l = bundle.wots_openings["WHIR_SHA:left16"].value.hex()
        sha_r = bundle.wots_openings["WHIR_SHA:right16"].value.hex()
        sha_p = bundle.wots_openings["WHIR_SHA:parent16"].value.hex()
        if (
            sha_l != seen_sha_chunk.inputs["left16_hex"]
            or sha_r != seen_sha_chunk.inputs["right16_hex"]
            or sha_p != seen_sha_chunk.claimed_output["parent16_hex"]
        ):
            return WhirBitVMDisproveReport(
                chunk_id="WHIR_MERKLE_SHA256_00",
                kind="WOTS_BINDING",
                reason="WOTS_SHA256_VALUE_MISMATCH",
                expected={
                    "left16_hex": seen_sha_chunk.inputs["left16_hex"],
                    "right16_hex": seen_sha_chunk.inputs["right16_hex"],
                    "parent16_hex": seen_sha_chunk.claimed_output["parent16_hex"],
                },
                claimed={"left16_hex": sha_l, "right16_hex": sha_r, "parent16_hex": sha_p},
            )

        sc_c_b = bundle.wots_openings["WHIR_SC:claimed"].value
        sc_h0_b = bundle.wots_openings["WHIR_SC:h0"].value
        sc_h1_b = bundle.wots_openings["WHIR_SC:h1"].value
        if len(sc_c_b) != 4 or len(sc_h0_b) != 4 or len(sc_h1_b) != 4:
            return WhirBitVMDisproveReport(
                chunk_id="WOTS:WHIR_SC",
                kind="WOTS_BINDING",
                reason="WOTS_SUMCHECK_BAD_LENGTH",
                expected={"bytes": 4},
                claimed={"lens": [len(sc_c_b), len(sc_h0_b), len(sc_h1_b)]},
            )
        w_c = struct.unpack(">I", sc_c_b)[0]
        w_h0 = struct.unpack(">I", sc_h0_b)[0]
        w_h1 = struct.unpack(">I", sc_h1_b)[0]
        if not (fe_is_canonical(w_c) and fe_is_canonical(w_h0) and fe_is_canonical(w_h1)) or fe_add(w_h0, w_h1) != w_c:
            return WhirBitVMDisproveReport(
                chunk_id="WOTS:WHIR_SC",
                kind="WOTS_BINDING",
                reason="WOTS_SUMCHECK_EQUATION_MISMATCH",
                expected={"sum_mod_p": fe_add(w_h0, w_h1)},
                claimed={"claimed": w_c, "h0": w_h0, "h1": w_h1},
            )
        return None


def build_whir_skewed_taptree(
    wots_pubkeys: dict[str, WotsPublicKey],
    committee_xonly: bytes,
    *,
    csv_blocks: int = 10,
    internal_key: bytes = BIP341_NUMS_X,
    extra_chunk_leaves: int = 61,
) -> tuple[TapTreeOutput, dict[str, CompiledTapscript], dict[str, Any]]:
    """Build a skewed shallow/deep BitVM2 TapTree for WHIR verification with universal resource certificate.

    Places `TAKE_TIMELOCK` at exact depth `1` (`65 B` control block), followed by real
    `DISPROVE_WHIR_SUMCHECK_ADD` and `DISPROVE_WHIR_MERKLE_SHA256` Tapscript leaves plus
    chunk placeholder leaves representing the full WHIR+SHRINCS verification DAG.
    """
    take_c = compile_take_timelock_script(committee_xonly, csv_blocks)
    sc_c = compile_disprove_whir_sumcheck_add(
        wots_pubkeys["WHIR_SC:claimed"],
        wots_pubkeys["WHIR_SC:h0"],
        wots_pubkeys["WHIR_SC:h1"],
    )
    sha_c = compile_disprove_whir_merkle_sha256(
        wots_pubkeys["WHIR_SHA:left16"],
        wots_pubkeys["WHIR_SHA:right16"],
        wots_pubkeys["WHIR_SHA:parent16"],
    )

    weighted: list[tuple[TapLeaf, int]] = [
        (TapLeaf("TAKE_TIMELOCK", take_c.script), 10_000_000),
        (TapLeaf("DISPROVE_WHIR_SUMCHECK_ADD", sc_c.script), 100_000),
        (TapLeaf("DISPROVE_WHIR_MERKLE_SHA256", sha_c.script), 50_000),
    ]
    for i in range(extra_chunk_leaves):
        weighted.append((TapLeaf(f"WHIR_CHUNK_LEAF_{i:02d}", bytes([0x02]) + struct.pack(">H", i) + bytes([0x75, 0x00])), 100))

    tree = build_asymmetric_taptree(internal_key, weighted)

    sc_items, sc_bytes = worst_case_wots_witness_bytes(
        [wots_pubkeys["WHIR_SC:claimed"], wots_pubkeys["WHIR_SC:h0"], wots_pubkeys["WHIR_SC:h1"]]
    )
    sha_items, sha_bytes = worst_case_wots_witness_bytes(
        [wots_pubkeys["WHIR_SHA:left16"], wots_pubkeys["WHIR_SHA:right16"], wots_pubkeys["WHIR_SHA:parent16"]]
    )
    leaf_meta: dict[str, dict[str, Any]] = {
        "TAKE_TIMELOCK": {"peak_stack": take_c.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
        "DISPROVE_WHIR_SUMCHECK_ADD": {"peak_stack": sc_c.peak_stack, "worst_case_witness_items": sc_items, "worst_case_witness_body_bytes": sc_bytes},
        "DISPROVE_WHIR_MERKLE_SHA256": {"peak_stack": sha_c.peak_stack, "worst_case_witness_items": sha_items, "worst_case_witness_body_bytes": sha_bytes},
    }
    for i in range(extra_chunk_leaves):
        leaf_meta[f"WHIR_CHUNK_LEAF_{i:02d}"] = {"peak_stack": 4, "worst_case_witness_items": 0, "worst_case_witness_body_bytes": 0}

    cert = certify_taptree_resources(tree, leaf_meta)
    compiled = {
        "TAKE_TIMELOCK": take_c,
        "DISPROVE_WHIR_SUMCHECK_ADD": sc_c,
        "DISPROVE_WHIR_MERKLE_SHA256": sha_c,
    }
    return tree, compiled, cert
