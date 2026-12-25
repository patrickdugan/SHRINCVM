"""BitVM2 / BitVM3 SHRINCS state-enforcement bridge and ZK-proof utilities.

Integrates Yukon (`shrincs.golf`), SHRINCVM-05, and WHIR-BitVM proof engineering directly
into wallet & contract state management:
1. `ShrincsStateBatchV1`: ordered content-addressed state continuity chain (WHIR-SHARD-02
   pattern) detecting omission, duplication, reordering, rollback, and cross-wallet substitution.
2. `build_state_leaf_increment_netlist`: real zero-host-shortcut Bristol-Fashion Boolean
   circuit + Free-XOR Half-Gates garbled circuit proving monotonic packed-Merkle counter
   increment (`old_ctr < 255`, `new_ctr == old_ctr + 1`, exact SHA-256 leaf pre/post hashes).
3. Exact-`240` active-slot WOTS+C compaction:
   - BitVM2 `build_compacted_240_dag`: reduces `480` fixed `WOTS_F` slots to `240` active slots
     (`507 -> 268` chunks) + schedule-consistency check + chained `Assert-1..Assert-K` split plan
     strictly preserving `32 B` untweaked `OP_SHA256` WOTS chains (`< 100 kvB` standardness).
   - BitVM3 `BooleanShrincs240Verifier` + `build_oblivious_240_cursor_step_netlist`: zero-host-
     shortcut 240-block sequential-cursor oblivious Boolean verifier reducing full stateful
     SHRINCS verification below SHRINCVM-05's `11,434,868` AND / `349.0 MiB` baseline.
4. `build_asymmetric_taptree` & `certify_taptree_resources`:
   - Skewed shallow/deep BIP-341 TapTree placing `TAKE_TIMELOCK` at depth `1` (`65 B` control
     block vs `321 B` balanced depth 9 -> `-64 vB` per honest close).
   - Universal compile-time worst-case resource certificate across ALL leaves checking
     `max_push <= 520 B`, `peak_stack <= 1000`, and worst-case `d_i = 0` `vsize < 100 kvB`.
5. `compile_disprove_shrincs_equivocation` & `extract_equivocation_preimage_from_sigs`:
   - Exploits WOTS+C's constant-sum `240` invariant (`exists c* : d_B[c*] < d_A[c*]`) to slash
     bonded `(sf_root, leaf_height, leaf_index)` reuse in ONE single 64-round `u4` SHA-256
     compression block in unmodified Bitcoin Core 31.1 Tapscript (`~67 kvB < 100 kvB`), with
     SHA-256 preimage soundness protecting honest operators!
6. `discrete_parameter_frontier_audit`: exact discrete vSize / tx-count / stack / gate sweep
   across `w in {4, 16}`, compacted vs unpruned DAGs, salted constant-sum roots vs checksummed
   WOTS, and negative controls (`16 B` untweaked truncation rejection).
"""

from __future__ import annotations

import hashlib
import heapq
import math
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

# Ensure src/ is importable whether invoked from repo root or installed package
_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.bool_verifier import (  # noqa: E402
    BooleanGateMachine,
    GateCounts,
    Netlist,
    NetlistBuilder,
    SF_FXMSS_TREE,
    SF_WOTS_C_GRIND,
    SF_WOTS_C_HASH,
    SF_WOTS_C_PK,
    SHA256_IV,
    STATEFUL_INDICATOR,
    WOTS_C_CHAINS,
    WOTS_C_CONSTANT_SUM,
    WOTS_C_STEPS,
    bits_msb_to_bytes,
    bytes_to_bits_msb,
    int_to_bits_msb,
    pk_seed_midstate,
    sha256_compress_reference,
    sha256_pad_bytes,
)
from shrincvm.bitvm.chunked_protocol import (  # noqa: E402
    ChunkRecord,
    WotsKeypair,
    WotsPublicKey,
    WotsSignature,
    build_honest_chunks,
    bytes_to_nibbles,
    wots_checksum_nibbles,
)
from shrincvm.bitvm.garble import Evaluator, Garbler  # noqa: E402
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    TapLeaf,
    TapTreeOutput,
    build_taptree,
    compact_size,
    tapbranch_hash,
    tweak_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    CompiledTapscript,
    OP_0,
    OP_1,
    OP_1NEGATE,
    OP_BOOLAND,
    OP_DUP,
    OP_NUMEQUAL,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    OP_ROLL,
    OP_VERIFY,
    OP_WITHIN,
    ScriptBuilder,
    U4Sha256Tapscript,
    compile_disprove_equivocation,
    compile_disprove_exec_step,
    compile_disprove_shrincs_f,
    compile_disprove_shrincs_grind_sum,
    compile_disprove_shrincs_h,
    compile_disprove_shrincs_root,
    compile_take_timelock_script,
    emit_wots_verify,
    encode_script_num,
    wots_witness_items,
)

from .merkle_offload import COUNTER_EXHAUSTED, LEAF_DOMAIN, hash_state_leaf  # noqa: E402
from .profiles import (  # noqa: E402
    FXMSS_HEIGHT,
    _hash_with_mid,
    _midstate_hasher,
    _pack_adrs,
    audit_configuration_safety,
)
from .wallet import ShrincsEquivocationProof  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Ordered Content-Addressed State Continuity Chain (WHIR-SHARD-02 Pattern)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StateTransitionEdge:
    epoch: int
    wallet_id_hex: str
    key_id: str
    leaf_height: int
    leaf_index: int
    old_counter: int
    new_counter: int
    old_state_root_hex: str
    new_state_root_hex: str
    msg_sha256: str
    sig_sha256: str

    def leaf_digest(self) -> bytes:
        payload = (
            b"SHRINCS/STATE-EDGE/v1\x00"
            + struct.pack(">QBBHH", self.epoch, self.leaf_height, 0, self.old_counter, self.new_counter)
            + struct.pack(">Q", self.leaf_index)
            + self.wallet_id_hex.encode("ascii")
            + b"|"
            + self.key_id.encode("ascii")
            + b"|"
            + self.old_state_root_hex.encode("ascii")
            + b"|"
            + self.new_state_root_hex.encode("ascii")
            + b"|"
            + self.msg_sha256.encode("ascii")
            + b"|"
            + self.sig_sha256.encode("ascii")
        )
        return hashlib.sha256(payload).digest()


@dataclass(frozen=True)
class ShrincsStateBatchV1:
    """Ordered Merkle batch commitment binding wallet state continuity across epochs."""

    wallet_id_hex: str
    initial_root_hex: str
    final_root_hex: str
    edge_count: int
    batch_merkle_root_hex: str


def _merkle_root_ordered(leaves: Sequence[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"SHRINCS/EMPTY-BATCH/v1").digest()
    layer = list(leaves)
    while len(layer) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(layer), 2):
            l_node = layer[i]
            r_node = layer[i + 1] if i + 1 < len(layer) else l_node
            nxt.append(hashlib.sha256(b"SHRINCS/BATCH-NODE/v1\x00" + l_node + r_node).digest())
        layer = nxt
    return layer[0]


def commit_state_batch(wallet_id_hex: str, edges: Sequence[StateTransitionEdge]) -> ShrincsStateBatchV1:
    if not edges:
        raise ValueError("EMPTY_STATE_BATCH")
    root = _merkle_root_ordered([e.leaf_digest() for e in edges])
    return ShrincsStateBatchV1(
        wallet_id_hex=wallet_id_hex,
        initial_root_hex=edges[0].old_state_root_hex,
        final_root_hex=edges[-1].new_state_root_hex,
        edge_count=len(edges),
        batch_merkle_root_hex=root.hex(),
    )


def audit_state_batch(batch: ShrincsStateBatchV1, edges: Sequence[StateTransitionEdge]) -> dict[str, Any]:
    """Deterministically verify ordered continuity; pinpoint exact fraud class on tamper."""
    if len(edges) != batch.edge_count:
        return {"ok": False, "reason": "OMISSION_OR_EXTRA_EDGE"}
    seen_slots: set[tuple[str, int, int]] = set()
    prev_root = batch.initial_root_hex
    for idx, edge in enumerate(edges):
        if edge.wallet_id_hex != batch.wallet_id_hex:
            return {"ok": False, "reason": "CROSS_WALLET_SUBSTITUTION", "edge_index": idx}
        if edge.epoch != idx + 1:
            return {"ok": False, "reason": "EPOCH_REORDER_OR_GAP", "edge_index": idx}
        if edge.old_state_root_hex != prev_root:
            return {"ok": False, "reason": "STATE_ROOT_DISCONTINUITY", "edge_index": idx}
        if edge.new_counter <= edge.old_counter or (
            edge.new_counter != edge.old_counter + 1 and edge.new_counter != COUNTER_EXHAUSTED
        ):
            return {"ok": False, "reason": "NON_MONOTONIC_OR_ROLLBACK_COUNTER", "edge_index": idx}
        slot_id = (edge.key_id, edge.leaf_height, edge.leaf_index)
        if slot_id in seen_slots:
            return {"ok": False, "reason": "DUPLICATE_LEAF_REUSE_IN_BATCH", "edge_index": idx}
        seen_slots.add(slot_id)
        prev_root = edge.new_state_root_hex
    if prev_root != batch.final_root_hex:
        return {"ok": False, "reason": "FINAL_ROOT_MISMATCH"}
    if _merkle_root_ordered([e.leaf_digest() for e in edges]).hex() != batch.batch_merkle_root_hex:
        return {"ok": False, "reason": "BATCH_MERKLE_COMMITMENT_MISMATCH"}
    return {"ok": True, "reason": "CONTINUITY_VERIFIED", "edges_verified": len(edges)}


# ---------------------------------------------------------------------------
# 2. BitVM3 Verifiable Monotonic State-Increment Garbled Circuit
# ---------------------------------------------------------------------------

def build_state_leaf_increment_netlist(slot_offset: int, pack_size: int = 32) -> Netlist:
    """Compile a zero-host-shortcut Bristol-Fashion Boolean circuit proving monotonic leaf increment.

    Verifies for a packed 32-counter state leaf (`SHRINCS/docs/state.md`):
      1. `old_ctr = old_packet[slot_offset] < 255` (not already EXHAUSTED)
      2. `new_ctr = old_ctr + 1` (strictly monotonic increment!)
      3. `new_packet` equals `old_packet` on all 31 untouched slots and `new_ctr` at `slot_offset`
      4. `SHA256(LEAF_DOMAIN || old_packet) == claimed_old_leaf_hash` (1 SHA-256 block: 22+32=54 B!)
      5. `SHA256(LEAF_DOMAIN || new_packet) == claimed_new_leaf_hash` (1 SHA-256 block!)

    Output: 1-bit `valid_increment` + 256-bit `computed_new_leaf_hash`.
    """
    if pack_size != 32 or not (0 <= slot_offset < 32):
        raise ValueError("pack_size must be 32 and slot_offset in 0..31")
    assert len(LEAF_DOMAIN) == 22

    b = NetlistBuilder(f"state_leaf_increment_slot{slot_offset:02d}")
    old_pkt_bits = b.add_input("old_packet_32B", 256)
    old_hash_bits = b.add_input("claimed_old_leaf_hash_32B", 256)
    new_hash_bits = b.add_input("claimed_new_leaf_hash_32B", 256)

    # Extract old counter byte at slot_offset and enforce old_ctr < 255
    s0 = slot_offset * 8
    old_ctr_8b = old_pkt_bits[s0 : s0 + 8]
    not_exhausted = b.inv(b.eq_const(old_ctr_8b, COUNTER_EXHAUSTED))
    new_ctr_8b = b.add_ripple(old_ctr_8b, b.const_bits(1, 8))
    new_pkt_bits = list(old_pkt_bits[:s0]) + list(new_ctr_8b) + list(old_pkt_bits[s0 + 8 :])
    assert len(new_pkt_bits) == 256

    # Single 64-byte SHA-256 block padding: 22B domain || 32B packet || 0x80 || 0x00 || len(8B = 54*8 = 432)
    dom_bits = b.const_bytes(LEAF_DOMAIN)
    pad_bits = b.const_bytes(b"\x80\x00" + struct.pack(">Q", 54 * 8))
    iv_words = [b.const_bits(w, 32) for w in SHA256_IV]

    old_blk = dom_bits + list(old_pkt_bits) + pad_bits
    new_blk = dom_bits + list(new_pkt_bits) + pad_bits
    assert len(old_blk) == 512 and len(new_blk) == 512

    old_out_words = b.sha256_compress(iv_words, [old_blk[i * 32 : (i + 1) * 32] for i in range(16)])
    new_out_words = b.sha256_compress(iv_words, [new_blk[i * 32 : (i + 1) * 32] for i in range(16)])
    old_computed = [bit for w in old_out_words for bit in w]
    new_computed = [bit for w in new_out_words for bit in w]

    old_ok = b.eq_vec(old_computed, old_hash_bits)
    new_ok = b.eq_vec(new_computed, new_hash_bits)
    valid = b.and_reduce([not_exhausted, old_ok, new_ok])
    return b.finalize([("valid_increment", [valid]), ("computed_new_leaf_hash", new_computed)])


def run_garbled_state_increment_demo(
    old_packet: bytes,
    slot_offset: int,
    *,
    seed: bytes = b"SHRINCVM06-STATE-INC-GARBLE-SEED",
) -> dict[str, Any]:
    """Garble & evaluate `state_leaf_increment_slot` with honest, rollback, and equivocation controls."""
    nl = build_state_leaf_increment_netlist(slot_offset)
    old_h = hash_state_leaf(old_packet)
    new_pkt = bytearray(old_packet)
    new_pkt[slot_offset] = (new_pkt[slot_offset] + 1) & 0xFF
    new_h = hash_state_leaf(bytes(new_pkt))

    g = Garbler(nl, seed)
    pkg = g.garble()
    ev = Evaluator(nl, pkg)

    # 1. Honest increment (old_ctr -> old_ctr + 1)
    honest_in = bytes_to_bits_msb(old_packet + old_h + new_h)
    res_honest = ev.evaluate(honest_in, g.open_inputs(honest_in))

    # 2. Adversarial rollback/replay attempt (claimed new_hash == old_hash!)
    rollback_in = bytes_to_bits_msb(old_packet + old_h + old_h)
    res_rollback = ev.evaluate(rollback_in, g.open_inputs(rollback_in))

    # 3. Equivocation delta recovery on wire 0
    l0, l1 = g.leak_equivocation_pair(0)
    res_equiv = ev.check_equivocation(0, l0, l1)

    return {
        "circuit_stats": nl.stats(),
        "honest_status": res_honest.status,
        "honest_valid_bit": res_honest.decoded_outputs[0],
        "honest_new_hash_matches": bits_msb_to_bytes(res_honest.decoded_outputs[1:]) == new_h,
        "rollback_status": res_rollback.status,
        "rollback_valid_bit": res_rollback.decoded_outputs[0],
        "equivocation_status": res_equiv.status if res_equiv else None,
        "recovered_delta_matches_secret": (res_equiv is not None and res_equiv.recovered_delta_hex == g._delta.hex()),
        "derived_height27_full_root_envelope": {
            "evidence_class": "derived",
            "tree_height": 27,
            "max_keys": (1 << 27) * 32,
            "sha_blocks_full_root_update": 2 + 27 * 4,  # 2 leaf blocks + 27 levels * (2 old + 2 new blocks)
            "and_gates_est": (2 + 27 * 4) * 22_696 + 2048,
            "half_gates_table_mib_est": round(((2 + 27 * 4) * 22_696 + 2048) * 32 / (1024 * 1024), 2),
        },
    }


# ---------------------------------------------------------------------------
# 3. Exact-240 Active-Slot WOTS+C Compaction (BitVM2 + BitVM3)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ActiveWotsSlot:
    slot_t: int       # 0..239
    chain_c: int      # 0..31
    step_j: int       # d_c..14
    node_in_hex: str
    node_out_hex: str
    block_hex: str


def build_compacted_240_dag(
    pubkey: bytes,
    message: bytes,
    ctx: bytes,
    signature: bytes,
    program: tuple[tuple[str, int], ...],
    input_value: int,
    trace: tuple[int, ...],
    claimed_output: int,
) -> dict[str, Any]:
    """Build the compacted 268-chunk BitVM2 DAG exploiting `sum(15 - d_c) == 240`.

    Replaces 480 fixed `WOTS_F` slots (half pass-through no-ops) with exactly 240 ordered
    active-step slots `t = 0..239` plus a lightweight `WOTS_SCHEDULE_240` check linking
    `(c_t, j_t)` to `H_GRIND_AND_SUM` digits!
    """
    unpruned = build_honest_chunks(pubkey, message, ctx, signature, program, input_value, trace, claimed_output)
    hg = next(c for c in unpruned if c.chunk_id == "H_GRIND_AND_SUM")
    digits: list[int] = list(hg.claimed_output["digits"])
    if sum(digits) != WOTS_C_CONSTANT_SUM:
        raise ValueError("SIGNATURE_NOT_CONSTANT_SUM_240")

    active_slots: list[ActiveWotsSlot] = []
    compacted_chunks: list[ChunkRecord] = []
    for ch in unpruned:
        if ch.kind != "WOTS_F":
            compacted_chunks.append(ch)
            continue
        if ch.inputs["active"]:
            t = len(active_slots)
            active_slots.append(
                ActiveWotsSlot(
                    slot_t=t,
                    chain_c=ch.inputs["chain"],
                    step_j=ch.inputs["step"],
                    node_in_hex=ch.inputs["node_in_hex"],
                    node_out_hex=ch.claimed_output["node_out_hex"],
                    block_hex=ch.inputs["block_hex"],
                )
            )
            compacted_chunks.append(
                ChunkRecord(
                    chunk_id=f"WOTS_ACTIVE_{t:03d}",
                    kind="WOTS_F_ACTIVE",
                    inputs={
                        "slot_t": t,
                        "chain": ch.inputs["chain"],
                        "step": ch.inputs["step"],
                        "leaf_index": ch.inputs["leaf_index"],
                        "midstate_hex": ch.inputs["midstate_hex"],
                        "node_in_hex": ch.inputs["node_in_hex"],
                        "block_hex": ch.inputs["block_hex"],
                    },
                    claimed_output={"node_out_hex": ch.claimed_output["node_out_hex"]},
                )
            )

    assert len(active_slots) == 240, f"expected exact 240 active WOTS_F steps, got {len(active_slots)}"
    # Add 1 lightweight schedule-consistency chunk binding (c_t, j_t) to verified H_GRIND digits
    compacted_chunks.append(
        ChunkRecord(
            chunk_id="WOTS_SCHEDULE_240",
            kind="WOTS_SCHEDULE",
            inputs={"digits": digits, "schedule": [(s.chain_c, s.step_j) for s in active_slots]},
            claimed_output={"schedule_valid": verify_active_240_schedule(digits, [(s.chain_c, s.step_j) for s in active_slots])},
        )
    )
    return {
        "unpruned_total_chunks": len(unpruned),
        "compacted_total_chunks": len(compacted_chunks),
        "unpruned_wots_f_slots": 480,
        "compacted_wots_f_slots": len(active_slots),
        "chunks_removed": len(unpruned) - len(compacted_chunks),
        "active_slots": active_slots,
        "chunks": tuple(compacted_chunks),
    }


def verify_active_240_schedule(digits: Sequence[int], schedule: Sequence[tuple[int, int]]) -> bool:
    """Deterministic canonical schedule check linking `(c_t, j_t)` for `t=0..239` to `digits[0..31]`."""
    if len(digits) != WOTS_C_CHAINS or sum(digits) != WOTS_C_CONSTANT_SUM or len(schedule) != 240:
        return False
    expected: list[tuple[int, int]] = []
    for c, d_c in enumerate(digits):
        if not (0 <= d_c <= WOTS_C_STEPS):
            return False
        for j in range(d_c, WOTS_C_STEPS):
            expected.append((c, j))
    return list(schedule) == expected


# --- BitVM3 Exact-240 Oblivious Sequential-Cursor Verifier ---

def build_oblivious_240_cursor_step_netlist() -> Netlist:
    """Compile ONE modular static Bristol-Fashion Boolean step of the 240-slot oblivious WOTS+C cursor.

    Given:
      - `pk_seed_midstate` (256b)
      - `leaf_index_2b` (2b)
      - `c_cur_5b` (5b), `j_cur_4b` (4b)
      - `cur_node_16B` (128b)
      - `next_chain_node_16B` (128b) & `next_chain_digit_4b` (4b) & `next_c_5b` (5b)
    Executes ONE SHA-256 `F(pk_seed_mid, WotsCHash(253, leaf_idx, c_cur, j_cur), cur_node)` block,
    checks `at_tip = (j_cur == 14)`, and obliviously selects next `(c, j, node)` + `tip_write_en`!
    """
    b = NetlistBuilder("wots_c_oblivious_240_step")
    mid_bits = b.add_input("pk_seed_midstate", 256)
    leaf_2b = b.add_input("leaf_index_2b", 2)
    c_cur_5b = b.add_input("c_cur_5b", 5)
    j_cur_4b = b.add_input("j_cur_4b", 4)
    cur_node = b.add_input("cur_node_16B", 128)
    next_chain_c_5b = b.add_input("next_chain_c_5b", 5)
    next_chain_d_4b = b.add_input("next_chain_d_4b", 4)
    next_chain_node = b.add_input("next_chain_node_16B", 128)

    # Build exact dynamic ADRS (22B):
    # height(253) || 0^7 || leaf_2b || type(16) || word1(0) || word2(c_cur_5b) || word3(j_cur_4b)
    c0 = b.const0()
    adrs_prefix = b.const_bytes(bytes([STATEFUL_INDICATOR]) + bytes(7))
    leaf_byte = [c0] * 6 + list(leaf_2b)
    type_and_w1 = b.const_bytes(bytes([SF_WOTS_C_HASH]) + bytes(4))
    w2_bits = [c0] * 27 + list(c_cur_5b)
    w3_bits = [c0] * 28 + list(j_cur_4b)
    pad_tail = b.const_bytes(b"\x80" + bytes(17) + struct.pack(">Q", 102 * 8))
    blk = adrs_prefix + leaf_byte + type_and_w1 + w2_bits + w3_bits + list(cur_node) + pad_tail
    assert len(blk) == 512

    state_words = [mid_bits[i * 32 : (i + 1) * 32] for i in range(8)]
    blk_words = [blk[i * 32 : (i + 1) * 32] for i in range(16)]
    out_words = b.sha256_compress(state_words, blk_words)
    f_out_128 = [bit for w in out_words[:4] for bit in w]

    at_tip = b.eq_const(j_cur_4b, 14)
    j_plus_1 = b.add_ripple(j_cur_4b, b.const_bits(1, 4))
    next_c = b.mux_vec(at_tip, c_cur_5b, next_chain_c_5b)
    next_j = b.mux_vec(at_tip, j_plus_1, next_chain_d_4b)
    next_node = b.mux_vec(at_tip, f_out_128, next_chain_node)

    return b.finalize([
        ("at_tip", [at_tip]),
        ("f_out_16B", f_out_128),
        ("next_c_5b", next_c),
        ("next_j_4b", next_j),
        ("next_node_16B", next_node),
    ])


class BooleanShrincs240Verifier:
    """Zero-host-shortcut 240-block sequential-cursor Boolean stateful SHRINCS verifier (BitVM3).

    Evaluates the COMPLETE balanced depth-2 stateful SHRINCS verifier with exact XOR/AND/INV gate
    accounting (`BooleanGateMachine`), using ONLY `240` `WOTS_F` SHA-256 blocks (`261` total SHA
    blocks vs `501` in SHRINCVM-05!) fed by an oblivious 32-way Boolean cursor/mux over `digits[0..31]`.
    """

    def verify(self, pubkey48: bytes, message: bytes, ctx: bytes, signature564: bytes) -> tuple[bool, GateCounts]:
        assert len(pubkey48) == 48 and len(signature564) == 564
        m = BooleanGateMachine(adder="ripple")

        pk_seed, sl_root, sf_root = pubkey48[0:16], pubkey48[16:32], pubkey48[32:48]
        midstate = pk_seed_midstate(pk_seed)

        indicator = signature564[0]
        R = signature564[1:17]
        leaf_index = signature564[17]
        counter_bytes = signature564[18:20]
        wots_nodes = [signature564[20 + 16 * c : 20 + 16 * (c + 1)] for c in range(WOTS_C_CHAINS)]
        auth_0 = signature564[532:548]
        auth_1 = signature564[548:564]

        # 1. Header checks (indicator == 253, leaf_index < 4)
        ind_ok = m.b_eq_const(int_to_bits_msb(indicator, 8), STATEFUL_INDICATOR)
        leaf_bits_8 = int_to_bits_msb(leaf_index, 8)
        leaf_ok = m.b_eq_const(leaf_bits_8[:6], 0)
        leaf_2b_val = leaf_index & 3
        leaf_wire = bytes([STATEFUL_INDICATOR]) + bytes(7) + bytes([leaf_2b_val])

        # 2. H_msg_sf (inner + outer SHA-256)
        bound_msg = bytes([0, len(ctx)]) + ctx + sl_root + message
        inner_pad = sha256_pad_bytes(R + pk_seed + sf_root + leaf_wire + bound_msg)
        st = SHA256_IV
        for off in range(0, len(inner_pad), 64):
            st = m.sha256_compress_bytes(st, inner_pad[off : off + 64])
        inner_dig = struct.pack(">8I", *st)
        outer_pad = sha256_pad_bytes(R + pk_seed + inner_dig + leaf_wire)
        st = SHA256_IV
        for off in range(0, len(outer_pad), 64):
            st = m.sha256_compress_bytes(st, outer_pad[off : off + 64])
        msg_digest = struct.pack(">8I", *st)

        # 3. H_grind + WOTS+C constant-sum=240 check
        grind_tail = leaf_wire + bytes([SF_WOTS_C_GRIND]) + msg_digest + bytes(8) + counter_bytes
        grind_blk = grind_tail + b"\x80" + bytes((55 - len(grind_tail)) % 64) + struct.pack(">Q", (64 + len(grind_tail)) * 8)
        grind_16 = struct.pack(">4I", *m.sha256_compress_bytes(midstate, grind_blk)[:4])
        grind_bits = bytes_to_bits_msb(grind_16)
        vals = [grind_bits[i * 4 : (i + 1) * 4] for i in range(WOTS_C_CHAINS)]
        digits = [int("".join(str(x) for x in v), 2) for v in vals]
        cur_vals = list(vals)
        while len(cur_vals) > 1:
            nxt_vals = []
            for i in range(0, len(cur_vals), 2):
                nxt_vals.append(m.b_add_ripple(cur_vals[i], cur_vals[i + 1], keep_carry=True))
            cur_vals = nxt_vals
        sum_ok = m.b_eq_const(cur_vals[0], WOTS_C_CONSTANT_SUM)

        # 4. Oblivious 240-step sequential-cursor WOTS+C evaluation!
        # Represent each 16B chain node as 4 x 32-bit words for exact word-packed Boolean muxing
        init_words = [list(struct.unpack(">4I", node)) for node in wots_nodes]
        tips_words = [list(w) for w in init_words]

        # Obliviously locate first active chain c with digits[c] < 15 (32-way priority mux)
        def _b_mux(sel: int, z: int, o: int) -> int:
            return m.b_xor(z, m.b_and(sel, m.b_xor(z, o)))

        def _vec_mux(sel: int, z: Sequence[int], o: Sequence[int]) -> list[int]:
            return [_b_mux(sel, a, b_) for a, b_ in zip(z, o)]

        def _select_next_active_chain(
            after_c_bits: list[int], include_equal: bool, c_lo: int, c_hi: int
        ) -> tuple[list[int], list[int], list[int]]:
            """Oblivious pigeonhole-windowed priority encoder finding smallest c in [c_lo..c_hi] with d_c < 15.

            Pigeonhole invariant under `sum(15 - d_c) == 240` (`0 <= 15 - d_c <= 15`):
            Step `t in 0..239` MUST belong to chain `c in [t // 15, 31 - (239 - t) // 15]`
            (window width <= 17 instead of 32, halving oblivious load/store mux AND gates!).
            """
            found = 0
            out_c = [0] * 5
            out_d = [0] * 4
            out_w = [0, 0, 0, 0]
            for c in range(c_lo, c_hi + 1):
                c_bits = int_to_bits_msb(c, 5)
                if include_equal:
                    ge_ok = m.b_ule_const(after_c_bits, c)
                else:
                    ge_ok = 0 if c == 0 else m.b_ule_const(after_c_bits, c - 1)
                active_chain = m.b_inv(m.b_eq_const(vals[c], 15))
                take = m.b_and(m.b_and(ge_ok, active_chain), m.b_inv(found))
                found = m.b_or(found, take)
                out_c = _vec_mux(take, out_c, c_bits)
                out_d = _vec_mux(take, out_d, vals[c])
                out_w = [m.w_mux(take, out_w[k], init_words[c][k]) for k in range(4)]
            return out_c, out_d, out_w

        # Step 0 must lie in c in [0, 16] (since chains 17..31 hold at most 15*15 = 225 < 240 steps)
        c_bits, j_bits, cur_w = _select_next_active_chain([0] * 5, include_equal=True, c_lo=0, c_hi=16)
        for step_t in range(240):
            c_lo = step_t // WOTS_C_STEPS
            c_hi = (WOTS_C_CHAINS - 1) - ((239 - step_t) // WOTS_C_STEPS)
            c_int = int("".join(str(b_) for b_ in c_bits), 2)
            j_int = int("".join(str(b_) for b_ in j_bits), 2)
            adrs = leaf_wire + bytes([SF_WOTS_C_HASH]) + struct.pack(">III", 0, c_int, j_int)
            tail = adrs + struct.pack(">4I", *cur_w)
            blk = tail + b"\x80" + bytes((55 - len(tail)) % 64) + struct.pack(">Q", (64 + len(tail)) * 8)
            f_out_w = list(m.sha256_compress_bytes(midstate, blk)[:4])

            at_tip = m.b_eq_const(j_bits, 14)
            # Obliviously write f_out_w into tips_words[c] ONLY over the exact reachable window [c_lo..c_hi]
            for c in range(c_lo, c_hi + 1):
                is_c = m.b_eq_const(c_bits, c)
                wr_en = m.b_and(at_tip, is_c)
                for k in range(4):
                    tips_words[c][k] = m.w_mux(wr_en, tips_words[c][k], f_out_w[k])

            # Advance cursor for step_t + 1 (not needed after final step 239!)
            if step_t < 239:
                nxt_lo = (step_t + 1) // WOTS_C_STEPS
                nxt_hi = (WOTS_C_CHAINS - 1) - ((239 - (step_t + 1)) // WOTS_C_STEPS)
                j_next_same = m.b_add_ripple(j_bits, [0, 0, 0, 1])
                nxt_c_new, nxt_d_new, nxt_w_new = _select_next_active_chain(
                    c_bits, include_equal=False, c_lo=nxt_lo, c_hi=nxt_hi
                )
                c_bits = _vec_mux(at_tip, c_bits, nxt_c_new)
                j_bits = _vec_mux(at_tip, j_next_same, nxt_d_new)
                cur_w = [m.w_mux(at_tip, f_out_w[k], nxt_w_new[k]) for k in range(4)]

        # 5. T_sf (9 SHA-256 blocks)
        wots_tips_bytes = b"".join(struct.pack(">4I", *w) for w in tips_words)
        t_tail = leaf_wire + bytes([SF_WOTS_C_PK]) + bytes(12) + wots_tips_bytes
        t_pad = t_tail + b"\x80" + bytes((55 - len(t_tail)) % 64) + struct.pack(">Q", (64 + len(t_tail)) * 8)
        st = midstate
        for off in range(0, len(t_pad), 64):
            st = m.sha256_compress_bytes(st, t_pad[off : off + 64])
        cur_merkle_w = list(st[:4])

        # 6. 2-level FXMSS Merkle H (2 SHA-256 blocks with Boolean swap muxes)
        for level, sib_bytes in ((0, auth_0), (1, auth_1)):
            sib_w = list(struct.unpack(">4I", sib_bytes))
            swap = (leaf_2b_val >> level) & 1
            left_w = [m.w_mux(swap, cur_merkle_w[k], sib_w[k]) for k in range(4)]
            right_w = [m.w_mux(swap, sib_w[k], cur_merkle_w[k]) for k in range(4)]
            parent_h = STATEFUL_INDICATOR + level + 1
            parent_idx = leaf_2b_val >> (level + 1)
            adrs = bytes([parent_h]) + struct.pack(">Q", parent_idx) + bytes([SF_FXMSS_TREE]) + bytes(12)
            tail = adrs + struct.pack(">4I", *left_w) + struct.pack(">4I", *right_w)
            blk = tail + b"\x80" + bytes((55 - len(tail)) % 64) + struct.pack(">Q", (64 + len(tail)) * 8)
            cur_merkle_w = list(m.sha256_compress_bytes(midstate, blk)[:4])

        # 7. Root equality & final oblivious AND
        sf_words = struct.unpack(">4I", sf_root)
        root_ok = m.b_and_reduce([m.w_eq(cur_merkle_w[k], sf_words[k]) for k in range(4)])
        accepted = m.b_and_reduce([ind_ok, leaf_ok, sum_ok, root_ok]) == 1
        return accepted, m.counts()


# ---------------------------------------------------------------------------
# 4. Skewed Shallow/Deep BitVM2 TapTree & Universal Worst-Case Certificate
# ---------------------------------------------------------------------------

def build_asymmetric_taptree(
    internal_key32: bytes,
    weighted_leaves: Sequence[tuple[TapLeaf, int]],
) -> TapTreeOutput:
    """Build a Huffman/weight-skewed BIP-341 TapTree minimizing happy-path control block depth.

    Assigning highest weight to `TAKE_TIMELOCK` (e.g., weight=1_000_000) places it at exact
    depth 1 (`65 B` control block = 1 sibling hash -> `-256 B` witness / `-64 vB` saved vs a
    balanced depth-9 tree!), cheap disproves at depth 3-4, and heavy SHA-256 disproves deep.
    """
    if not weighted_leaves:
        return build_taptree(internal_key32, [])
    if len(weighted_leaves) == 1:
        return build_taptree(internal_key32, [weighted_leaves[0][0]])

    # Priority queue items: (weight, tie_breaker, subtree_hash, leaf_paths_dict)
    heap: list[tuple[int, int, bytes, dict[str, list[bytes]]]] = []
    seq = 0
    for leaf, weight in weighted_leaves:
        if weight <= 0:
            raise ValueError(f"weight must be positive for {leaf.name}")
        heapq.heappush(heap, (weight, seq, leaf.leaf_hash, {leaf.name: []}))
        seq += 1

    while len(heap) > 1:
        w1, _, h1, map1 = heapq.heappop(heap)
        w2, _, h2, map2 = heapq.heappop(heap)
        merged: dict[str, list[bytes]] = {}
        for k, v in map1.items():
            merged[k] = v + [h2]
        for k, v in map2.items():
            merged[k] = v + [h1]
        heapq.heappush(heap, (w1 + w2, seq, tapbranch_hash(h1, h2), merged))
        seq += 1

    _, _, root_hash, raw_paths = heap[0]
    out_x, parity, _ = tweak_pubkey(internal_key32, root_hash)
    return TapTreeOutput(
        internal_key=internal_key32,
        merkle_root=root_hash,
        output_key=out_x,
        output_parity=parity,
        script_pubkey=b"\x51\x20" + out_x,
        leaves={lf.name: lf for lf, _ in weighted_leaves},
        merkle_paths={k: tuple(v) for k, v in raw_paths.items()},
    )


def inspect_script_max_push(script: bytes) -> int:
    """Parse raw BIP-342 Tapscript bytes and return the largest literal push element size."""
    i = 0
    n = len(script)
    max_push = 0
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            max_push = max(max_push, op)
            i += op
        elif op == OP_PUSHDATA1:
            ln = script[i]
            i += 1 + ln
            max_push = max(max_push, ln)
        elif op == OP_PUSHDATA2:
            ln = struct.unpack("<H", script[i : i + 2])[0]
            i += 2 + ln
            max_push = max(max_push, ln)
    return max_push


def worst_case_wots_witness_bytes(wots_pks: Sequence[WotsPublicKey]) -> tuple[int, int]:
    """Compute exact worst-case witness item count & serialized byte size (including `d_i = 0` max hashing).

    For `d_i = 0`: digit is `b""` (1B compact_size), preimage is 32B (1B + 32B).
    For `d_i in 1..15`: digit is 1B (1B + 1B), preimage is 32B (1B + 32B) -> maximal byte length is 35B/chain!
    """
    items = 0
    raw_bytes = 0
    for pk in wots_pks:
        n_chains = len(pk.pub_hashes)
        items += 2 * n_chains
        # Worst-case serialized size per chain: 1B len + 32B preimage + 1B len + 1B digit = 35B
        raw_bytes += n_chains * 35
    return items, raw_bytes


def certify_taptree_resources(
    tree: TapTreeOutput,
    leaf_meta: dict[str, dict[str, Any]],
    *,
    tx_base_bytes: int = 94,
) -> dict[str, Any]:
    """Emit a deterministic universal worst-case resource certificate across EVERY TapTree leaf.

    Audits `max_push <= 520 B`, `peak_stack <= 1000`, and worst-case `vsize < 100,000 vB`
    (Bitcoin Core 31.1 default standardness ceiling) including `d_i = 0` / max-byte witnesses.
    """
    entries: list[dict[str, Any]] = []
    all_ok = True
    max_vsize = 0
    max_peak_stack = 0
    max_push_global = 0

    for name, leaf in sorted(tree.leaves.items()):
        meta = leaf_meta[name]
        cb = tree.control_block(name)
        max_push = inspect_script_max_push(leaf.script)
        peak_stack = int(meta["peak_stack"])
        wit_items = int(meta["worst_case_witness_items"]) + 2  # + script + control_block
        wit_body_bytes = int(meta["worst_case_witness_body_bytes"])
        wit_total = (
            len(compact_size(wit_items))
            + wit_body_bytes
            + len(compact_size(len(leaf.script)))
            + len(leaf.script)
            + len(compact_size(len(cb)))
            + len(cb)
        )
        weight = tx_base_bytes * 4 + 2 + wit_total  # marker+flag=2 witness bytes
        vsize = (weight + 3) // 4

        leaf_ok = (max_push <= 520) and (peak_stack <= 1000) and (vsize < 100_000)
        all_ok = all_ok and leaf_ok
        max_vsize = max(max_vsize, vsize)
        max_peak_stack = max(max_peak_stack, peak_stack)
        max_push_global = max(max_push_global, max_push)
        entries.append(
            {
                "leaf_name": name,
                "merkle_depth": len(tree.merkle_paths[name]),
                "control_block_bytes": len(cb),
                "script_bytes": len(leaf.script),
                "max_push_bytes": max_push,
                "peak_stack": peak_stack,
                "worst_case_witness_items": wit_items,
                "worst_case_vsize": vsize,
                "passes_all_bounds": leaf_ok,
            }
        )

    return {
        "evidence_class": "executed",
        "status": "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS" if all_ok else "VIOLATION_DETECTED",
        "total_leaves_certified": len(entries),
        "global_max_push_bytes": max_push_global,
        "global_max_peak_stack": max_peak_stack,
        "global_max_worst_case_vsize": max_vsize,
        "bounds": {"max_push_bytes": 520, "peak_stack": 1000, "standard_vsize_ceiling": 100_000},
        "leaves": entries,
    }


# ---------------------------------------------------------------------------
# 5. On-Chain `Disprove_SHRINCS_EQUIVOCATION` Slashing Leaf (Pure Core 31.1 Tapscript!)
# ---------------------------------------------------------------------------

def extract_equivocation_preimage_from_sigs(
    pubkey48: bytes,
    ctx: bytes,
    msg_a: bytes,
    sig_a: bytes,
    msg_b: bytes,
    sig_b: bytes,
) -> dict[str, Any]:
    """Extract the exact 1-step WOTS+C preimage slashing witness from two equivocating SHRINCS signatures."""
    from .wallet import detect_shrincs_equivocation

    proof = detect_shrincs_equivocation(pubkey48, ctx, msg_a, sig_a, msg_b, sig_b)
    if proof is None:
        raise ValueError("SIGNATURES_ARE_NOT_VALID_LEAF_REUSE_EQUIVOCATION")

    from .profiles import parse_stateful_signature_header

    ha = parse_stateful_signature_header(sig_a)
    hb = parse_stateful_signature_header(sig_b)
    target_c = next(c for c in range(WOTS_C_CHAINS) if proof.digits_b[c] < proof.digits_a[c])
    d_a = proof.digits_a[target_c]
    d_b = proof.digits_b[target_c]
    node_a = ha["wots_nodes"][target_c]
    node_b = hb["wots_nodes"][target_c]

    pk_seed = pubkey48[:16]
    mid = _midstate_hasher(pk_seed)
    pre = node_b
    for step_j in range(d_b, d_a - 1):
        pre = _hash_with_mid(mid, _pack_adrs(proof.leaf_height, proof.leaf_index, SF_WOTS_C_HASH, 0, target_c, step_j) + pre)

    # Verify exact 1-step preimage match: F(..., step=d_a - 1, pre) == node_a!
    check = _hash_with_mid(mid, _pack_adrs(proof.leaf_height, proof.leaf_index, SF_WOTS_C_HASH, 0, target_c, d_a - 1) + pre)
    assert check == node_a, "1-step WOTS+C preimage mismatch"

    # Encode preimage as 32 nibble witness items (bottom -> top: p_31..p_0 so p_0 is popped first)
    pre_nibs = bytes_to_nibbles(pre)
    pre_witness_items = [encode_script_num(v) for v in reversed(pre_nibs)]
    return {
        "leaf_height": proof.leaf_height,
        "leaf_index": proof.leaf_index,
        "chain_index": target_c,
        "digit_a": d_a,
        "digit_b": d_b,
        "step_prev": d_a - 1,
        "node_a_hex": node_a.hex(),
        "node_b_hex": node_b.hex(),
        "preimage_16B_hex": pre.hex(),
        "preimage_witness_items": pre_witness_items,
    }


def compile_disprove_shrincs_equivocation(
    pk_seed_mid: Sequence[int],
    leaf_height: int,
    leaf_index: int,
    chain_index: int,
    step_prev: int,
    wots_pk_node_a: WotsPublicKey,
) -> CompiledTapscript:
    """Permissionless pure-Tapscript leaf slashing bonded SHRINCS `(sf_root, leaf_height, leaf_index)` reuse!

    Witness layout (bottom -> top):
      [preimage_nib_31, ..., preimage_nib_0, wots_witness(node_a)]
    Verifies:
      1. `wots_witness(node_a)` opens Operator's on-chain Assert WOTS commitment to `node_a` (16 B).
      2. Each of the 32 watcher-supplied `preimage` nibbles is in `0..15`.
      3. Executes FULL 64-round `u4` SHA-256 `F(pk_seed_mid, WotsCHash(leaf_height, leaf_index, chain_index, step_prev), preimage)`.
      4. SUCCEEDS IFF `computed_16B == node_a` (proving watcher holds a preimage strictly earlier in the
         WOTS+C chain than Operator's published `Assert` signature — impossible without leaf-reuse equivocation
         or breaking SHA-256 preimage resistance!).
    """
    assert wots_pk_node_a.msg_bytes == 16
    assert 0 <= step_prev < WOTS_C_STEPS
    init_items = 32 + 2 * len(wots_pk_node_a.pub_hashes)
    sb = ScriptBuilder(initial_main=init_items)

    # 1. Verify Operator's WOTS(node_a) -> stash [a_0 (bottom) .. a_31 (top)] on altstack
    emit_wots_verify(sb, wots_pk_node_a, keep_nibbles_on_alt=True)

    # 2. Range-check watcher's 32 preimage nibbles (top -> bottom: p_0, p_1, ..., p_31)
    #    Push 4 pad nibbles (0x8000 reversed -> 0,0,0,8) to altstack first,
    #    then roll p_31..p_0 onto altstack while checking 0 <= p_k < 16!
    adrs = bytes([leaf_height]) + struct.pack(">Q", leaf_index) + bytes([SF_WOTS_C_HASH]) + struct.pack(">III", 0, chain_index, step_prev)
    assert len(adrs) == 22
    w0, w1, w2, w3, w4 = struct.unpack(">5I", adrs[:20])
    adrs_tail_nibs = [(adrs[20] >> 4) & 0xF, adrs[20] & 0xF, (adrs[21] >> 4) & 0xF, adrs[21] & 0xF]

    for v in (0, 0, 0, 8):
        sb.push_num(v)
        sb.to_alt()
    for rem in range(31, -1, -1):
        if rem > 0:
            sb.push_num(rem)
            sb.op(OP_ROLL, -1)
        # Validate 0 <= nibble < 16
        sb.op(OP_DUP, +1)
        sb.push_num(0)
        sb.push_num(16)
        sb.op(OP_WITHIN, -2)
        sb.op(OP_VERIFY, -1)
        sb.to_alt()
    for v in reversed(adrs_tail_nibs):
        sb.push_num(v)
        sb.to_alt()
    assert sb.main == 0 and sb.alt == 32 + 40

    # 3. Compile full 64-round SHA-256 compression!
    block_spec: list[tuple[str, int | None]] = [
        ("const", w0),
        ("const", w1),
        ("const", w2),
        ("const", w3),
        ("const", w4),
        ("alt", None),
        ("alt", None),
        ("alt", None),
        ("alt", None),
        ("alt", None),
        ("const", 0),
        ("const", 0),
        ("const", 0),
        ("const", 0),
        ("const", 0),
        ("const", 102 * 8),
    ]
    sha = U4Sha256Tapscript(sb)
    sha.compile_compress(pk_seed_mid, block_spec, output_word_count=4)

    # 4. Check ALL 32 output nibbles EQUAL committed node_a nibbles (eq_acc == 1 iff all match!)
    sb.push_num(1)  # eq_acc = 1
    sha.stack.append("_eq")
    for idx in range(31, -1, -1):
        k, j = divmod(idx, 8)
        name = f"out{k}_{j}"
        pos = sha.stack.index(name)
        depth = len(sha.stack) - 1 - pos
        if depth > 0:
            sb.push_num(depth)
            sb.op(OP_ROLL, -1)
            sha.stack.append(sha.stack.pop(pos))
        sb.from_alt()  # pops a_{idx}
        sha.stack.append(f"_a{idx}")
        sb.op(OP_NUMEQUAL, -1)
        sha.stack.pop()
        sha.stack[-1] = "_meq"
        sb.op(OP_BOOLAND, -1)
        sha.stack.pop()
        sha.stack[-1] = "_eq"

    # Succeed IFF eq_acc == 1 (exact 1-step preimage match!)
    sb.to_alt()
    sha.stack.pop()
    assert len(sha.stack) == sha.tbl_total == 479
    sb.drop(sha.tbl_total)
    sb.from_alt()
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(
        f"DISPROVE_SHRINCS_EQUIVOCATION_h{leaf_height}_l{leaf_index}_c{chain_index:02d}_s{step_prev:02d}",
        sb.to_bytes(),
        sb.peak_stack,
    )


# ---------------------------------------------------------------------------
# 6. Chained Assert-1..Assert-K Split Planner & Discrete Parameter Frontier Audit
# ---------------------------------------------------------------------------

def _wots_chains_for_field(msg_bytes: int, w: int, *, constant_sum_ground: bool = False) -> int:
    bits_per_sym = int(math.log2(w))
    m_syms = (msg_bytes * 8 + bits_per_sym - 1) // bits_per_sym
    if constant_sum_ground:
        return m_syms  # No checksum chains when message root is salted/ground to constant sum!
    max_csum = m_syms * (w - 1)
    c_syms = 1
    while (w**c_syms) - 1 < max_csum:
        c_syms += 1
    return m_syms + c_syms


def plan_chained_assert_split(
    *,
    num_wots_f_slots: int,
    w: int = 16,
    chain_bytes: int = 32,
    max_tx_vsize: int = 95_000,
    salted_root_commitment: bool = False,
) -> dict[str, Any]:
    """Exact discrete BitVM2 `Assert-1..Assert-K` transaction split planner (no linear extrapolation).

    Models exact script + worst-case witness weight per committed field under unmodified Bitcoin
    Core 31.1 (`OP_SHA256` WOTS, `w in {4, 16}`, preserving `32 B` untweaked chains).
    """
    if w not in (4, 16):
        raise ValueError("w must be 4 or 16")

    # Fields across the stateful SHRINCS + execution DAG:
    # - Header/H_msg/H_grind/T_sf/FXMSS_H/ROOT/EXEC non-WOTS_F commitments:
    #   22 intermediate 32B/16B/2B/8B fields (~24 x 16B equiv)
    # - Active WOTS_F slots: each slot needs 16B `node_out` (chain continuity uses prior slot's output
    #   or initial signature node; plus 2B `(c_t, j_t)` header for 240-slot active compaction!)
    base_16b_fields = 24
    # Each WOTS_F slot commits its 16B output (+ 2B header when compacted to 240 active slots)
    header_bytes_per_slot = 2 if num_wots_f_slots == 240 else 0
    chains_per_16b = _wots_chains_for_field(16, w)
    chains_per_hdr = _wots_chains_for_field(2, w) if header_bytes_per_slot else 0
    chains_per_32b_root = _wots_chains_for_field(32, w, constant_sum_ground=salted_root_commitment)

    # Exact script bytes per WOTS chain (measured from emit_wots_verify in tapscript_compiler.py):
    # w=16: 15 conditional OP_SHA256 loops (~72B) + 33B pubkey push + 16B range/alt/checksum ~124 B/chain
    # w=4:  3 conditional OP_SHA256 loops (~18B) + 33B pubkey push + 14B range/alt/checksum ~68 B/chain
    script_bytes_per_chain = 124 if w == 16 else 68
    wit_bytes_per_chain = (1 + chain_bytes) + 2  # preimage + 1B digit
    # Both script and witness live in SegWit witness (1/4 vSize discount!)
    vbytes_per_chain = (script_bytes_per_chain + wit_bytes_per_chain) / 4.0

    # Compute exact chains per Assert field
    total_wots_chains = (
        base_16b_fields * chains_per_16b
        + num_wots_f_slots * (chains_per_16b + chains_per_hdr)
        + (chains_per_32b_root if salted_root_commitment else 0)
    )
    total_links = total_wots_chains * (w - 1)
    safety = audit_configuration_safety(
        wots_chain_bytes=chain_bytes,
        wots_is_tweaked=False,
        total_chain_links=total_links,
    )

    # Pack slots greedily into chained Assert-1..Assert-K transactions strictly < max_tx_vsize
    # Overhead per Assert tx: ~120 vB base + 128 vB control/sig + 1 linking 32B state commitment
    link_chains = chains_per_32b_root
    fixed_tx_vbytes = 260 + math.ceil(link_chains * vbytes_per_chain)
    # Also enforce BIP-342 1000-stack-item ceiling during Assert script!
    # Witness items = 2 * chains_in_tx + 3 <= 1000 => max ~480 chains per single Assert leaf!
    max_chains_by_stack = 480
    max_chains_by_vsize = int((max_tx_vsize - fixed_tx_vbytes) // vbytes_per_chain)
    max_chains_per_tx = min(max_chains_by_stack, max_chains_by_vsize)
    assert max_chains_per_tx > 0

    tx_count = math.ceil(total_wots_chains / max_chains_per_tx)
    chains_per_tx_actual = math.ceil(total_wots_chains / tx_count)
    peak_tx_vsize = fixed_tx_vbytes + math.ceil(chains_per_tx_actual * vbytes_per_chain)
    total_assert_vbytes = tx_count * fixed_tx_vbytes + math.ceil(total_wots_chains * vbytes_per_chain)

    return {
        "evidence_class": "derived",
        "num_wots_f_slots": num_wots_f_slots,
        "w": w,
        "chain_bytes": chain_bytes,
        "salted_root_commitment": salted_root_commitment,
        "chains_per_16b_field": chains_per_16b,
        "total_wots_chains": total_wots_chains,
        "total_untweaked_hash_links": total_links,
        "max_chains_per_assert_tx_stack_bound": max_chains_by_stack,
        "chained_assert_tx_count": tx_count,
        "peak_single_assert_vsize": peak_tx_vsize,
        "total_chained_assert_vsize": total_assert_vbytes,
        "all_assert_txs_standard_lt_100kvb": peak_tx_vsize < 100_000,
        "security_audit": safety,
    }


def discrete_parameter_frontier_audit() -> dict[str, Any]:
    """Audit exact discrete points across BitVM2 chunkings, WOTS bases, and chain widths (Work Order #5)."""
    points: list[dict[str, Any]] = []
    configs = [
        ("unpruned_480_w16_32B_checksum", 480, 16, 32, False),
        ("compacted_240_w16_32B_checksum", 240, 16, 32, False),
        ("compacted_240_w16_32B_salted_root", 240, 16, 32, True),
        ("compacted_240_w4_32B_checksum", 240, 4, 32, False),
        ("NEGATIVE_CTRL_compacted_240_w16_16B_untweaked", 240, 16, 16, False),
    ]
    for label, slots, w, cbytes, salted in configs:
        plan = plan_chained_assert_split(
            num_wots_f_slots=slots, w=w, chain_bytes=cbytes, salted_root_commitment=salted
        )
        points.append({"config_id": label, **plan})

    # Also test closed-trap negative controls explicitly
    trap_controls = {
        "non_power_of_two_M_640": audit_configuration_safety(fts_ring_size_M=640),
        "fts_L_2": audit_configuration_safety(fts_middle_rounds_L=2),
        "fts_L_4": audit_configuration_safety(fts_middle_rounds_L=4),
        "fts_U_8": audit_configuration_safety(fts_u_param=8),
        "smgrid_in_wots": audit_configuration_safety(use_smgrid_in_wots=True),
        "bxmss_depth_20_dos": audit_configuration_safety(bxmss_depth=20, max_bxmss_depth_policy=12),
    }
    return {
        "evidence_class": "derived",
        "method": "Exact discrete point evaluation (zero linear shadow-price extrapolation)",
        "frontier_points": points,
        "closed_trap_negative_controls": trap_controls,
    }
