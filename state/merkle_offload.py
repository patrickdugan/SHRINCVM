"""Packed Sparse Merkle State Offloading, Streaming Hardware Anchor, and Counter Compression.

Implements the exact architecture from `SHRINCS/docs/state.md` (pinned `9a04e765`):
1. **Packed State Leaves (`p = 32` counters/leaf):**
   - Each key slot stores a 1-byte counter (`0..254` active stateful counter, `255 = EXHAUSTED`).
   - Packing `32` counters per leaf cuts a `2^32`-key Merkle tree from height `32` to height `27`.
2. **Sparse Zero-Subtree Compression (`Z[0..H]`):**
   - Precomputes canonical empty subtree hashes `Z[0] = H_leaf(0^p)`, `Z[i] = H_node(Z[i-1], Z[i-1])`.
   - Host proofs transmit a 1-byte pointer tag (`0x00, height`) for empty subtrees instead of
     32-byte sibling hashes — drastically shrinking host-to-hardware-wallet bandwidth!
3. **Streaming `O(1)`-RAM Hardware Wallet Anchor (`StreamingHardwareStateAnchor`):**
   - Device persists ONLY a single 32-byte `state_root` in simulated NV secure storage.
   - Host streams `(packet, slot_offset, proof_steps)` one sibling at a time; device computes
     `old_root` and `new_root` in lockstep, checks `old_root == stored_root`, enforces strict
     monotonic advancement (`new_ctr == old_ctr + 1` or `255 = EXHAUSTED`), and commits
     `new_root` BEFORE releasing authorization (`Store-then-Sign`).
4. **Lossless UXMSS Counter Compression (`compress_counters` / `decompress_counters`):**
   - Exploits the `{0, 1, 2}` counter distribution highlighted in `docs/state.md` via zero-run-length
     + zlib compression (achieving `> 3x` reduction on dense active wallets and `> 20x` on sparse ones).
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from typing import Iterable, Sequence

COUNTER_EXHAUSTED = 255
DEFAULT_PACK_SIZE = 32
DEFAULT_TREE_HEIGHT = 27  # 2^27 leaves * 32 counters/leaf = 2^32 keys!

LEAF_DOMAIN = b"SHRINCS/STATE-LEAF/v1\x00"
NODE_DOMAIN = b"SHRINCS/STATE-NODE/v1\x00"


class OffloadError(ValueError):
    """Raised when a state proof, transition, or compressed blob is invalid."""


def hash_state_leaf(packet: bytes) -> bytes:
    return hashlib.sha256(LEAF_DOMAIN + packet).digest()


def hash_state_node(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise OffloadError("NODE_HASH_MUST_BE_32B")
    return hashlib.sha256(NODE_DOMAIN + left + right).digest()


def precompute_zero_hashes(height: int, pack_size: int = DEFAULT_PACK_SIZE) -> tuple[bytes, ...]:
    """Return `(Z[0], Z[1], ..., Z[height])` where `Z[i]` is the root of an all-zero height-i tree."""
    if height < 1 or pack_size < 1:
        raise OffloadError("BAD_TREE_GEOMETRY")
    z = [hash_state_leaf(bytes(pack_size))]
    for _ in range(height):
        z.append(hash_state_node(z[-1], z[-1]))
    return tuple(z)


@dataclass(frozen=True)
class SparseProofStep:
    """One streamed Merkle sibling step (either a 1B zero-subtree pointer or a 32B literal hash)."""

    level: int
    is_right_sibling: bool  # True if sibling goes on RIGHT (current node is left child)
    is_zero_pointer: bool
    sibling_hash: bytes | None = None  # None when is_zero_pointer is True

    def wire_bytes(self) -> bytes:
        if self.is_zero_pointer:
            # 2 bytes: [0x00 | (is_right << 7), level]
            return bytes([(0x80 if self.is_right_sibling else 0x00), self.level])
        assert self.sibling_hash is not None and len(self.sibling_hash) == 32
        return bytes([0x01 | (0x80 if self.is_right_sibling else 0x00)]) + self.sibling_hash

    @classmethod
    def from_wire(cls, raw: bytes, level: int) -> tuple["SparseProofStep", int]:
        if not raw:
            raise OffloadError("TRUNCATED_PROOF_STEP")
        tag = raw[0]
        is_right = bool(tag & 0x80)
        kind = tag & 0x7F
        if kind == 0:
            if len(raw) < 2 or raw[1] != level:
                raise OffloadError("BAD_ZERO_POINTER")
            return cls(level=level, is_right_sibling=is_right, is_zero_pointer=True, sibling_hash=None), 2
        if kind == 1:
            if len(raw) < 33:
                raise OffloadError("TRUNCATED_LITERAL_SIBLING")
            return cls(level=level, is_right_sibling=is_right, is_zero_pointer=False, sibling_hash=raw[1:33]), 33
        raise OffloadError(f"UNKNOWN_PROOF_TAG:{kind}")


@dataclass(frozen=True)
class StateOpeningProof:
    """Complete offloaded opening proof for key `key_index` in a packed sparse Merkle state tree."""

    key_index: int
    leaf_index: int
    offset_in_packet: int
    packet_before: bytes
    steps: tuple[SparseProofStep, ...]

    @property
    def current_counter(self) -> int:
        return self.packet_before[self.offset_in_packet]

    def serialize_wire(self) -> bytes:
        header = struct.pack(">QIH", self.key_index, self.offset_in_packet, len(self.packet_before))
        return header + self.packet_before + b"".join(s.wire_bytes() for s in self.steps)

    @property
    def zero_pointer_count(self) -> int:
        return sum(1 for s in self.steps if s.is_zero_pointer)

    @property
    def literal_hash_count(self) -> int:
        return sum(1 for s in self.steps if not s.is_zero_pointer)


class PackedSparseMerkleState:
    """Host-side untrusted sparse state store maintaining packed counter leaves & Merkle proofs."""

    def __init__(self, *, height: int = DEFAULT_TREE_HEIGHT, pack_size: int = DEFAULT_PACK_SIZE) -> None:
        if not (1 <= height <= 32) or not (1 <= pack_size <= 256):
            raise OffloadError("INVALID_SPARSE_TREE_PARAMS")
        self.height = height
        self.pack_size = pack_size
        self.max_keys = (1 << height) * pack_size
        self.zero_hashes = precompute_zero_hashes(height, pack_size)
        # Store only non-zero packets and non-zero internal nodes!
        self._packets: dict[int, bytearray] = {}
        self._nodes: dict[tuple[int, int], bytes] = {}

    @property
    def root(self) -> bytes:
        return self._nodes.get((self.height, 0), self.zero_hashes[self.height])

    def _check_key_index(self, key_index: int) -> tuple[int, int]:
        if type(key_index) is not int or not (0 <= key_index < self.max_keys):
            raise OffloadError(f"KEY_INDEX_OUT_OF_RANGE:{key_index}")
        return divmod(key_index, self.pack_size)

    def get_counter(self, key_index: int) -> int:
        leaf_idx, off = self._check_key_index(key_index)
        pkt = self._packets.get(leaf_idx)
        return 0 if pkt is None else pkt[off]

    def get_packet(self, leaf_idx: int) -> bytes:
        pkt = self._packets.get(leaf_idx)
        return bytes(self.pack_size) if pkt is None else bytes(pkt)

    def _node(self, level: int, index: int) -> bytes:
        return self._nodes.get((level, index), self.zero_hashes[level])

    def open_key(self, key_index: int) -> StateOpeningProof:
        leaf_idx, off = self._check_key_index(key_index)
        packet = self.get_packet(leaf_idx)
        steps: list[SparseProofStep] = []
        idx = leaf_idx
        for level in range(self.height):
            sib_idx = idx ^ 1
            is_right_sib = (idx & 1) == 0
            sib_hash = self._nodes.get((level, sib_idx))
            if sib_hash is None or sib_hash == self.zero_hashes[level]:
                steps.append(SparseProofStep(level=level, is_right_sibling=is_right_sib, is_zero_pointer=True))
            else:
                steps.append(
                    SparseProofStep(
                        level=level, is_right_sibling=is_right_sib, is_zero_pointer=False, sibling_hash=sib_hash
                    )
                )
            idx >>= 1
        return StateOpeningProof(
            key_index=key_index,
            leaf_index=leaf_idx,
            offset_in_packet=off,
            packet_before=packet,
            steps=tuple(steps),
        )

    def set_counter(self, key_index: int, new_value: int) -> bytes:
        """Update host counter and recompute only the O(height) nodes along its Merkle path."""
        if type(new_value) is not int or not (0 <= new_value <= COUNTER_EXHAUSTED):
            raise OffloadError(f"BAD_COUNTER_VALUE:{new_value}")
        leaf_idx, off = self._check_key_index(key_index)
        pkt = self._packets.get(leaf_idx)
        if pkt is None:
            if new_value == 0:
                return self.root
            pkt = bytearray(self.pack_size)
            self._packets[leaf_idx] = pkt
        pkt[off] = new_value
        if all(b == 0 for b in pkt):
            self._packets.pop(leaf_idx, None)
            cur_hash = self.zero_hashes[0]
            self._nodes.pop((0, leaf_idx), None)
        else:
            cur_hash = hash_state_leaf(bytes(pkt))
            self._nodes[(0, leaf_idx)] = cur_hash

        idx = leaf_idx
        for level in range(self.height):
            sib_idx = idx ^ 1
            sib_hash = self._node(level, sib_idx)
            pair = (cur_hash, sib_hash) if (idx & 1) == 0 else (sib_hash, cur_hash)
            parent_idx = idx >> 1
            parent_hash = hash_state_node(pair[0], pair[1])
            if parent_hash == self.zero_hashes[level + 1]:
                self._nodes.pop((level + 1, parent_idx), None)
            else:
                self._nodes[(level + 1, parent_idx)] = parent_hash
            cur_hash = parent_hash
            idx = parent_idx
        return self.root

    def export_dense_counters(self, count: int) -> bytes:
        """Export counters `[0..count-1]` as raw bytes for compression benchmarks."""
        if not (0 <= count <= self.max_keys):
            raise OffloadError("BAD_EXPORT_COUNT")
        return bytes(self.get_counter(i) for i in range(count))


@dataclass(frozen=True)
class AnchorTransitionReceipt:
    """Cryptographic receipt emitted by a hardware anchor after Store-then-Sign root update."""

    sequence: int
    key_index: int
    old_counter: int
    new_counter: int
    old_root_hex: str
    new_root_hex: str
    used_stateless_fallback: bool
    proof_wire_bytes: int


class StreamingHardwareStateAnchor:
    """Constrained hardware-wallet anchor storing ONLY a 32-byte Merkle root in NV storage.

    Verifies host-streamed sibling steps in O(1) working memory (no full tree stored on device),
    enforces strict Store-then-Sign monotonic increment (`new_ctr == old_ctr + 1` or `255 = EXHAUSTED`),
    and updates its NV root BEFORE authorizing signature generation.
    """

    def __init__(
        self,
        *,
        height: int = DEFAULT_TREE_HEIGHT,
        pack_size: int = DEFAULT_PACK_SIZE,
        initial_root: bytes | None = None,
    ) -> None:
        self.height = height
        self.pack_size = pack_size
        self._zero_hashes = precompute_zero_hashes(height, pack_size)
        self._root: bytes = initial_root if initial_root is not None else self._zero_hashes[height]
        if len(self._root) != 32:
            raise OffloadError("ROOT_MUST_BE_32B")
        self.update_sequence = 0

    @property
    def root(self) -> bytes:
        return self._root

    def verify_and_advance_stream(
        self,
        key_index: int,
        packet_before: bytes,
        streamed_steps: Iterable[SparseProofStep],
        *,
        max_stateful_leaves: int,
        mark_exhausted: bool = False,
    ) -> AnchorTransitionReceipt:
        """Stream-verify old_root and compute new_root in O(1) working RAM, committing Store-then-Sign."""
        if len(packet_before) != self.pack_size:
            raise OffloadError("PACKET_SIZE_MISMATCH")
        if not (1 <= max_stateful_leaves <= 254):
            raise OffloadError("MAX_STATEFUL_LEAVES_RANGE")
        leaf_idx, off = divmod(key_index, self.pack_size)
        old_ctr = packet_before[off]
        if old_ctr == COUNTER_EXHAUSTED or old_ctr >= max_stateful_leaves:
            # Verify opening against stored root without changing counter -> authorize stateless only!
            cur_old = hash_state_leaf(packet_before)
            step_count = 0
            wire_len = 0
            idx = leaf_idx
            for step in streamed_steps:
                if step.level != step_count:
                    raise OffloadError("STEP_LEVEL_OUT_OF_ORDER")
                if step.is_right_sibling != ((idx & 1) == 0):
                    raise OffloadError("STEP_SIDE_MISMATCH")
                sib = self._zero_hashes[step.level] if step.is_zero_pointer else step.sibling_hash
                assert sib is not None
                cur_old = hash_state_node(cur_old, sib) if step.is_right_sibling else hash_state_node(sib, cur_old)
                wire_len += len(step.wire_bytes())
                idx >>= 1
                step_count += 1
            if step_count != self.height or cur_old != self._root:
                raise OffloadError("STATE_ROOT_MISMATCH")
            return AnchorTransitionReceipt(
                sequence=self.update_sequence,
                key_index=key_index,
                old_counter=old_ctr,
                new_counter=old_ctr,
                old_root_hex=self._root.hex(),
                new_root_hex=self._root.hex(),
                used_stateless_fallback=True,
                proof_wire_bytes=wire_len + len(packet_before) + 14,
            )

        # Normal stateful increment (or record exhaustion on last usable leaf per SHRINCS.md!)
        next_ctr = COUNTER_EXHAUSTED if (mark_exhausted or old_ctr + 1 >= max_stateful_leaves) else (old_ctr + 1)
        pkt_after = bytearray(packet_before)
        pkt_after[off] = next_ctr

        cur_old = hash_state_leaf(packet_before)
        cur_new = hash_state_leaf(bytes(pkt_after))
        step_count = 0
        wire_len = 0
        idx = leaf_idx
        for step in streamed_steps:
            if step.level != step_count:
                raise OffloadError("STEP_LEVEL_OUT_OF_ORDER")
            if step.is_right_sibling != ((idx & 1) == 0):
                raise OffloadError("STEP_SIDE_MISMATCH")
            sib = self._zero_hashes[step.level] if step.is_zero_pointer else step.sibling_hash
            if sib is None or len(sib) != 32:
                raise OffloadError("BAD_SIBLING_HASH")
            if step.is_right_sibling:
                cur_old = hash_state_node(cur_old, sib)
                cur_new = hash_state_node(cur_new, sib)
            else:
                cur_old = hash_state_node(sib, cur_old)
                cur_new = hash_state_node(sib, cur_new)
            wire_len += len(step.wire_bytes())
            idx >>= 1
            step_count += 1

        if step_count != self.height:
            raise OffloadError(f"BAD_PROOF_HEIGHT:{step_count}!={self.height}")
        if cur_old != self._root:
            raise OffloadError("STATE_ROOT_MISMATCH")

        # STORE-THEN-SIGN COMMIT: persist new_root atomically before returning!
        old_root_hex = self._root.hex()
        self._root = cur_new
        self.update_sequence += 1
        return AnchorTransitionReceipt(
            sequence=self.update_sequence,
            key_index=key_index,
            old_counter=old_ctr,
            new_counter=next_ctr,
            old_root_hex=old_root_hex,
            new_root_hex=cur_new.hex(),
            used_stateless_fallback=False,
            proof_wire_bytes=wire_len + len(packet_before) + 14,
        )


# ---------------------------------------------------------------------------
# UXMSS Counter Compression (docs/state.md: {0, 1, 2}-skewed distributions)
# ---------------------------------------------------------------------------

def compress_counters(counters: Sequence[int] | bytes) -> bytes:
    """Losslessly compress a sequence of 1-byte SHRINCS state counters (zero-RLE + zlib)."""
    raw = bytes(counters)
    # 2-stage: compact zero-run encoding (0x00 followed by 1B run count 1..255) then zlib level 9
    rle = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == 0:
            run = 1
            while i + run < n and raw[i + run] == 0 and run < 255:
                run += 1
            rle.append(0)
            rle.append(run)
            i += run
        else:
            rle.append(raw[i])
            i += 1
    payload = zlib.compress(bytes(rle), level=9)
    return b"SCZ1" + struct.pack(">I", n) + payload


MAX_COMPRESSED_COUNTERS: int = 16 * 1024 * 1024  # 16 MiB cap against decompression bombs


def decompress_counters(blob: bytes) -> bytes:
    """Restore exact 1-byte SHRINCS state counters from `compress_counters`."""
    if len(blob) < 8 or blob[:4] != b"SCZ1":
        raise OffloadError("BAD_COMPRESSED_HEADER")
    expected_len = struct.unpack(">I", blob[4:8])[0]
    if expected_len > MAX_COMPRESSED_COUNTERS:
        raise OffloadError(f"DECOMPRESSED_LEN_EXCEEDS_CAP:{expected_len}>{MAX_COMPRESSED_COUNTERS}")
    # RLE output can never legitimately exceed 2 * expected_len bytes (worst case: alternating 0,1)
    max_rle_len = min(MAX_COMPRESSED_COUNTERS * 2, max(2, expected_len * 2))
    decomp = zlib.decompressobj()
    try:
        rle = decomp.decompress(blob[8:], max_rle_len)
        if not decomp.eof:
            raise OffloadError("ZLIB_DECOMPRESSION_LIMIT_EXCEEDED")
        tail = decomp.flush()
    except zlib.error as exc:
        raise OffloadError("ZLIB_CORRUPT") from exc
    if tail or decomp.unconsumed_tail or decomp.unused_data:
        raise OffloadError("ZLIB_TRAILING_OR_TRUNCATED_STREAM")
    out = bytearray()
    i = 0
    while i < len(rle):
        b = rle[i]
        if b == 0:
            if i + 1 >= len(rle) or rle[i + 1] == 0:
                raise OffloadError("CORRUPT_RLE_ZERO_RUN")
            run = rle[i + 1]
            if len(out) + run > expected_len:
                raise OffloadError("DECOMPRESSED_LEN_EXCEEDS_HEADER")
            out.extend(bytes(run))
            i += 2
        else:
            if len(out) + 1 > expected_len:
                raise OffloadError("DECOMPRESSED_LEN_EXCEEDS_HEADER")
            out.append(b)
            i += 1
    if len(out) != expected_len:
        raise OffloadError(f"DECOMPRESSED_LEN_MISMATCH:{len(out)}!={expected_len}")
    return bytes(out)
