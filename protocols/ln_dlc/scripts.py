"""Pure-stock Bitcoin Core 31.1 BIP-341/342 Tapscript compilers for SHRINCVM LN-DLC.

Compiles all on-chain LN-DLC spending predicates to unmodified Bitcoin Core 31.1 Tapscript:
1. `compile_cet_hash_quorum_leaf`: `CLTV(maturity)` + `t-of-n` (3-of-5) `OP_SHA256` PQ oracle
   hash-quorum gate + 2-of-2 presigned CET authorization (`~265 B` per CET leaf).
2. `compile_cet_hash_quorum_pure`: pure hash-quorum predicate (no CLTV/CHECKSIG) for fast
   local BIP-342 `eval_tapscript` verification.
3. `compile_refund_cltv_leaf`: `CLTV(refund_height)` + 2-of-2 presigned refund fallback.
4. `compile_coop_2of2_leaf`: fast 2-of-2 mutual cooperative close / channel split leaf.
5. `compile_revocation_penalty_leaf`: immediate 0-delay penalty sweep (`OP_SHA256 <rev_hash>
   OP_EQUALVERIFY <honest_pk> OP_CHECKSIG`) punishing revoked Lightning commitment broadcast.
6. `compile_delayed_to_local_leaf`: `CSV(delay)` delayed self-claim for unilateral force-close.
7. `build_dlc_buffer_taptree`: BIP-341 TapTree over arbitrarily many compressed CET leaves +
   CLTV refund leaf (eliminating `shz-hdc`'s 4-CET P2WSH script capacity ceiling!).
8. `build_commitment_local_taptree`: skewed TapTree placing `REVOCATION_PENALTY` at depth 1.
9. `build_equivocation_bond_trees`: BitVM2-SHRINCS `ASSERT_WOTS` + skewed `TAKE_TIMELOCK` /
   `DISPROVE_SHRINCS_EQUIVOCATION` TapTrees slashing oracle or peer SHRINCS leaf reuse!
"""

from __future__ import annotations

import struct
from typing import Any, Sequence

from shrincvm.bitvm.bool_verifier import pk_seed_midstate
from shrincvm.bitvm.chunked_protocol import WotsKeypair
from shrincvm.bitvm.taproot import BIP341_NUMS_X, TapLeaf, TapTreeOutput, build_taptree
from shrincvm.bitvm.tapscript_compiler import (
    CompiledTapscript,
    OP_ADD,
    OP_CHECKSIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_DROP,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_SHA256,
    OP_VERIFY,
    OP_WITHIN,
    ScriptBuilder,
    compile_assert_wots_script,
    compile_take_timelock_script,
)
from state.bitvm_bridge import (
    build_asymmetric_taptree,
    compile_disprove_shrincs_equivocation,
    inspect_script_max_push,
)

OP_CHECKSIGVERIFY = 0xAD
OP_CHECKLOCKTIMEVERIFY = 0xB1


def sorted_party_keys(long_xonly: bytes, short_xonly: bytes) -> tuple[bytes, bytes]:
    if len(long_xonly) != 32 or len(short_xonly) != 32:
        raise ValueError("x-only pubkeys must be 32 bytes")
    if long_xonly == short_xonly:
        raise ValueError("long and short x-only pubkeys must be distinct")
    return (long_xonly, short_xonly) if long_xonly < short_xonly else (short_xonly, long_xonly)


def compile_cet_hash_quorum_pure(
    member_digests: Sequence[bytes],
    quorum: int = 3,
    *,
    name: str = "CET_HASH_QUORUM_PURE",
) -> CompiledTapscript:
    """Pure BIP-342 hash-quorum leaf (testable directly via `eval_tapscript`).

    Witness stack (bottom -> top): `[opening_{n-1}, ..., opening_0]`.
    Succeeds IFF at least `quorum` distinct member positions supply exact SHA-256 preimages.
    """
    n = len(member_digests)
    if n == 0 or not (1 <= quorum <= n):
        raise ValueError("invalid quorum or member_digests")
    sb = ScriptBuilder(initial_main=n)
    for d in member_digests:
        if len(d) != 32:
            raise ValueError("each hashlock digest must be 32 bytes")
        sb.op(OP_SHA256, 0)
        sb.push_data(d)
        sb.op(OP_EQUAL, -1)
        sb.to_alt()
    sb.from_alt()
    for _ in range(n - 1):
        sb.from_alt()
        sb.op(OP_ADD, -1)
    sb.push_num(quorum)
    sb.push_num(n + 1)
    sb.op(OP_WITHIN, -2)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(name, sb.to_bytes(), sb.peak_stack)


def compile_cet_hash_quorum_leaf(
    maturity_height: int,
    member_digests: Sequence[bytes],
    long_xonly: bytes,
    short_xonly: bytes,
    *,
    quorum: int = 3,
    cet_index: int = 0,
) -> CompiledTapscript:
    """Full Bitcoin Core 31.1 Tapscript CET branch: CLTV + t-of-n OP_SHA256 + 2-of-2 CHECKSIG.

    Witness stack (bottom -> top):
      `[sig_pk1, sig_pk0, opening_{n-1}, ..., opening_0]`
    where `(pk0, pk1) = sorted_party_keys(long_xonly, short_xonly)`.
    """
    if maturity_height <= 0 or maturity_height >= 500_000_000:
        raise ValueError("maturity_height must be a valid block height in 1..499,999,999")
    n = len(member_digests)
    if n == 0 or not (1 <= quorum <= n):
        raise ValueError("invalid quorum or member_digests")
    pk0, pk1 = sorted_party_keys(long_xonly, short_xonly)

    sb = ScriptBuilder(initial_main=2 + n)
    sb.push_num(maturity_height)
    sb.op(OP_CHECKLOCKTIMEVERIFY, 0)
    sb.op(OP_DROP, -1)

    for d in member_digests:
        if len(d) != 32:
            raise ValueError("each hashlock digest must be 32 bytes")
        sb.op(OP_SHA256, 0)
        sb.push_data(d)
        sb.op(OP_EQUAL, -1)
        sb.to_alt()

    sb.from_alt()
    for _ in range(n - 1):
        sb.from_alt()
        sb.op(OP_ADD, -1)
    sb.push_num(quorum)
    sb.push_num(n + 1)
    sb.op(OP_WITHIN, -2)
    sb.op(OP_VERIFY, -1)

    sb.push_data(pk0)
    sb.op(OP_CHECKSIGVERIFY, -2)
    sb.push_data(pk1)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(f"CET_{cet_index:04d}", sb.to_bytes(), sb.peak_stack)


def compile_refund_cltv_leaf(
    refund_height: int,
    long_xonly: bytes,
    short_xonly: bytes,
) -> CompiledTapscript:
    """Unattested oracle recovery branch: `<refund_height> CLTV DROP <pk0> CHECKSIGVERIFY <pk1> CHECKSIG`."""
    if refund_height <= 0 or refund_height >= 500_000_000:
        raise ValueError("refund_height must be a valid block height")
    pk0, pk1 = sorted_party_keys(long_xonly, short_xonly)
    sb = ScriptBuilder(initial_main=2)
    sb.push_num(refund_height)
    sb.op(OP_CHECKLOCKTIMEVERIFY, 0)
    sb.op(OP_DROP, -1)
    sb.push_data(pk0)
    sb.op(OP_CHECKSIGVERIFY, -2)
    sb.push_data(pk1)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("REFUND_CLTV", sb.to_bytes(), sb.peak_stack)


def compile_coop_2of2_leaf(long_xonly: bytes, short_xonly: bytes, *, name: str = "COOP_2OF2") -> CompiledTapscript:
    """Cooperative 2-of-2 Tapscript branch (funding / mutual close / force-close split)."""
    pk0, pk1 = sorted_party_keys(long_xonly, short_xonly)
    sb = ScriptBuilder(initial_main=2)
    sb.push_data(pk0)
    sb.op(OP_CHECKSIGVERIFY, -2)
    sb.push_data(pk1)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(name, sb.to_bytes(), sb.peak_stack)


def compile_revocation_penalty_leaf(
    revocation_hash32: bytes,
    honest_peer_xonly: bytes,
) -> CompiledTapscript:
    """Immediate 0-delay penalty sweep for revoked LN commitment state.

    Witness stack (bottom -> top): `[honest_sig, revocation_secret32]`.
    """
    if len(revocation_hash32) != 32 or len(honest_peer_xonly) != 32:
        raise ValueError("revocation_hash32 and honest_peer_xonly must be 32 bytes")
    sb = ScriptBuilder(initial_main=2)
    sb.op(OP_SHA256, 0)
    sb.push_data(revocation_hash32)
    sb.op(OP_EQUALVERIFY, -2)
    sb.push_data(honest_peer_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("REVOCATION_PENALTY", sb.to_bytes(), sb.peak_stack)


def compile_delayed_to_local_leaf(
    csv_blocks: int,
    broadcaster_xonly: bytes,
) -> CompiledTapscript:
    """Force-close broadcaster's CSV-delayed self-claim branch."""
    if csv_blocks < 1 or len(broadcaster_xonly) != 32:
        raise ValueError("csv_blocks >= 1 and 32B broadcaster_xonly required")
    sb = ScriptBuilder(initial_main=1)
    sb.push_num(csv_blocks)
    sb.op(OP_CHECKSEQUENCEVERIFY, 0)
    sb.op(OP_DROP, -1)
    sb.push_data(broadcaster_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("DELAYED_TO_LOCAL", sb.to_bytes(), sb.peak_stack)


def build_channel_funding_taptree(
    long_xonly: bytes,
    short_xonly: bytes,
    *,
    internal_key: bytes = BIP341_NUMS_X,
) -> TapTreeOutput:
    """2-of-2 LN-DLC channel funding output (NUMS internal key -> script-path only)."""
    coop = compile_coop_2of2_leaf(long_xonly, short_xonly, name="CHANNEL_2OF2")
    return build_taptree(internal_key, [TapLeaf("CHANNEL_2OF2", coop.script)])


def build_dlc_buffer_taptree(
    maturity_height: int,
    refund_height: int,
    digests_by_cet: Sequence[Sequence[bytes]],
    long_xonly: bytes,
    short_xonly: bytes,
    *,
    quorum: int = 3,
    internal_key: bytes = BIP341_NUMS_X,
) -> tuple[TapTreeOutput, dict[str, CompiledTapscript]]:
    """Build the LN-DLC Buffer TapTree with one TapLeaf per compressed CET + CLTV Refund leaf."""
    if not digests_by_cet:
        raise ValueError("digests_by_cet must be non-empty")
    compiled: dict[str, CompiledTapscript] = {}
    leaves: list[TapLeaf] = []
    for idx, digests in enumerate(digests_by_cet):
        c = compile_cet_hash_quorum_leaf(
            maturity_height,
            digests,
            long_xonly,
            short_xonly,
            quorum=quorum,
            cet_index=idx,
        )
        compiled[c.name] = c
        leaves.append(TapLeaf(c.name, c.script))
    ref = compile_refund_cltv_leaf(refund_height, long_xonly, short_xonly)
    compiled[ref.name] = ref
    leaves.append(TapLeaf(ref.name, ref.script))
    tree = build_taptree(internal_key, leaves)
    return tree, compiled


def build_commitment_local_taptree(
    revocation_hash32: bytes,
    honest_peer_xonly: bytes,
    broadcaster_xonly: bytes,
    csv_blocks: int = 10,
    *,
    internal_key: bytes = BIP341_NUMS_X,
) -> tuple[TapTreeOutput, dict[str, CompiledTapscript]]:
    """Skewed 2-leaf TapTree for force-close broadcaster's revocable commitment output."""
    rev = compile_revocation_penalty_leaf(revocation_hash32, honest_peer_xonly)
    delayed = compile_delayed_to_local_leaf(csv_blocks, broadcaster_xonly)
    tree = build_asymmetric_taptree(
        internal_key,
        [
            (TapLeaf(rev.name, rev.script), 10_000),
            (TapLeaf(delayed.name, delayed.script), 10_000),
        ],
    )
    return tree, {rev.name: rev, delayed.name: delayed}


def build_equivocation_bond_trees(
    shrincs_pubkey48: bytes,
    equivocation_witness: dict[str, Any],
    wots_seed: bytes,
    operator_xonly: bytes,
    committee_xonly: bytes,
    *,
    csv_blocks: int = 10,
    internal_key: bytes = BIP341_NUMS_X,
    num_filler_leaves: int = 15,
) -> tuple[TapTreeOutput, TapTreeOutput, WotsKeypair, dict[str, Any]]:
    """Build BitVM2-SHRINCS Funding & skewed Assert TapTrees slashing SHRINCS leaf reuse on-chain."""
    mid = pk_seed_midstate(shrincs_pubkey48[:16])
    wots_kp = WotsKeypair(wots_seed, "LN_DLC_EQ:node_a", 16)
    assert_comp = compile_assert_wots_script([wots_kp.public_key], operator_xonly)
    funding_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_comp.script)])

    take_comp = compile_take_timelock_script(committee_xonly, csv_blocks)
    eq_comp = compile_disprove_shrincs_equivocation(
        mid,
        int(equivocation_witness["leaf_height"]),
        int(equivocation_witness["leaf_index"]),
        int(equivocation_witness["chain_index"]),
        int(equivocation_witness["step_prev"]),
        wots_kp.public_key,
    )
    weighted: list[tuple[TapLeaf, int]] = [
        (TapLeaf("TAKE_TIMELOCK", take_comp.script), 10_000_000),
        (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", eq_comp.script), 100_000),
    ]
    for i in range(num_filler_leaves):
        weighted.append(
            (TapLeaf(f"DLC_GUARD_LEAF_{i:02d}", bytes([0x02]) + struct.pack(">H", i) + bytes([0x75, 0x00])), 100)
        )
    assert_tree = build_asymmetric_taptree(internal_key, weighted)
    meta = {
        "total_leaves": len(weighted),
        "take_depth": len(assert_tree.merkle_paths["TAKE_TIMELOCK"]),
        "take_control_block_bytes": len(assert_tree.control_block("TAKE_TIMELOCK")),
        "equiv_script_bytes": eq_comp.size_bytes,
        "equiv_peak_stack": eq_comp.peak_stack,
        "equiv_max_push_bytes": inspect_script_max_push(eq_comp.script),
        "equiv_control_block_bytes": len(assert_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")),
    }
    return funding_tree, assert_tree, wots_kp, meta
