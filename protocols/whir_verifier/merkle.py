"""Binary Poseidon2 Pruned Merkle Multiproof (Plonky3 `MerkleTreeMmcs`) + SHA-256 BitVM helper.

Matches `p3_merkle_tree::pruning::walk_frontier` and `whir-bitvm/src/merkle_multi.rs`
bit-for-bit:
- Binary Poseidon2 Merkle tree (`cap_height = 0`, `height = 2^depth`)
- Leaf hash: `PaddingFreeSponge<Poseidon24, 24, 16, 8>`
- Node hash: `TruncatedPermutation<Poseidon16, 2, 8, 16>`
- Pruned multiproof frontier scan with exact sibling-count verification and canonical
  zero-padding enforcement.
- Also provides a SHA-256 16-byte Merkle commitment tree helper for BitVM2 pure-Tapscript
  SHA-256 verification leaves.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Sequence

from .poseidon2 import Digest8, ZERO_DIGEST, poseidon2_compress, poseidon2_leaf_hash


def max_pruned_siblings(depth: int, target: int) -> int:
    """Tight upper bound on pruned boundary siblings for `target` leaves in a depth-`depth` binary tree."""
    if target == 0 or depth == 0:
        return 0
    total = 0
    for level in range(depth):
        pairs = 1 << (depth - 1 - level)
        total += min(target, pairs)
    return total


@dataclass(frozen=True)
class PrunedMerkleMultiproof:
    sibling_hashes: tuple[Digest8, ...]


class PoseidonMerkleTree:
    """Plonky3-compatible binary Poseidon2 Merkle tree (`cap_height = 0`, power-of-two leaves)."""

    def __init__(self, rows: Sequence[Sequence[int]]) -> None:
        n = len(rows)
        if n == 0 or (n & (n - 1)) != 0:
            raise ValueError(f"row count must be a power of two, got {n}")
        self.depth = n.bit_length() - 1
        self.rows: list[list[int]] = [list(r) for r in rows]
        layer: list[Digest8] = [poseidon2_leaf_hash(r) for r in self.rows]
        self.layers: list[list[Digest8]] = [layer]
        while len(layer) > 1:
            nxt: list[Digest8] = []
            for i in range(0, len(layer), 2):
                nxt.append(poseidon2_compress(layer[i], layer[i + 1]))
            layer = nxt
            self.layers.append(layer)
        self.root: Digest8 = self.layers[-1][0]

    def open_multi_batch(self, sorted_indices: Sequence[int]) -> tuple[list[list[int]], PrunedMerkleMultiproof]:
        """Generate Plonky3 `PrunedMerklePaths` sibling tape in exact left-to-right frontier order."""
        if not sorted_indices:
            raise ValueError("must open at least one index")
        if list(sorted_indices) != sorted(set(sorted_indices)):
            raise ValueError("indices must be strictly ascending and distinct")
        n = len(self.rows)
        if sorted_indices[0] < 0 or sorted_indices[-1] >= n:
            raise ValueError("index out of range")

        opened_rows = [list(self.rows[idx]) for idx in sorted_indices]
        if self.depth == 0:
            return opened_rows, PrunedMerkleMultiproof(())

        siblings: list[Digest8] = []
        frontier = list(sorted_indices)
        for level in range(self.depth):
            nxt_frontier: list[int] = []
            i = 0
            m = len(frontier)
            while i < m:
                idx = frontier[i]
                sib_idx = idx ^ 1
                if i + 1 < m and frontier[i + 1] == sib_idx:
                    # Both children present in frontier -> no sibling needed!
                    nxt_frontier.append(idx >> 1)
                    i += 2
                else:
                    siblings.append(self.layers[level][sib_idx])
                    nxt_frontier.append(idx >> 1)
                    i += 1
            frontier = nxt_frontier
        return opened_rows, PrunedMerkleMultiproof(tuple(siblings))


def verify_pruned_merkle_multiproof(
    depth: int,
    leaf_digests: Sequence[Digest8],
    sorted_indices: Sequence[int],
    sibling_hashes: Sequence[Digest8],
    expected_root: Digest8,
    *,
    claimed_sibling_count: int | None = None,
    record_nodes: list[dict[str, object]] | None = None,
) -> tuple[bool, str]:
    """Verify Plonky3 `PrunedMerklePaths` multiproof matching `whir-bitvm/src/merkle_multi.rs` bit-for-bit.

    If `claimed_sibling_count` is provided (framed mode), also enforces canonical zero-padding on all
    trailing sibling slots `s >= claimed_sibling_count`.
    """
    target = len(leaf_digests)
    if target == 0 or len(sorted_indices) != target:
        return False, "EMPTY_OR_LENGTH_MISMATCH"
    if list(sorted_indices) != sorted(set(sorted_indices)):
        return False, "INDICES_NOT_STRICTLY_ASCENDING"
    if sorted_indices[0] < 0 or sorted_indices[-1] >= (1 << depth):
        return False, "INDEX_OUT_OF_RANGE"

    if depth == 0:
        if target != 1:
            return False, "DEPTH0_MULTIPLE_LEAVES"
        if leaf_digests[0] != expected_root:
            return False, "DEPTH0_ROOT_MISMATCH"
        if claimed_sibling_count is not None:
            if claimed_sibling_count != 0:
                return False, "DEPTH0_NONZERO_SIBLING_COUNT"
            if any(s != ZERO_DIGEST for s in sibling_hashes):
                return False, "DEPTH0_NONZERO_PADDED_SIBLING"
        elif len(sibling_hashes) != 0:
            return False, "DEPTH0_UNEXPECTED_SIBLINGS"
        return True, "OK"

    cursor = 0
    frontier: list[tuple[int, Digest8]] = list(zip(sorted_indices, leaf_digests))

    for level in range(depth):
        nxt: list[tuple[int, Digest8]] = []
        i = 0
        m = len(frontier)
        while i < m:
            idx, dig = frontier[i]
            sib_idx = idx ^ 1
            if i + 1 < m and frontier[i + 1][0] == sib_idx:
                left_d, right_d = dig, frontier[i + 1][1]
                parent = poseidon2_compress(left_d, right_d)
                if record_nodes is not None:
                    record_nodes.append({
                        "level": level,
                        "parent_index": idx >> 1,
                        "left": list(left_d),
                        "right": list(right_d),
                        "parent": list(parent),
                    })
                nxt.append((idx >> 1, parent))
                i += 2
            else:
                if cursor >= len(sibling_hashes):
                    return False, "SIBLING_TAPE_UNDERFLOW"
                sib_d = sibling_hashes[cursor]
                cursor += 1
                left_d, right_d = (sib_d, dig) if (idx & 1) else (dig, sib_d)
                parent = poseidon2_compress(left_d, right_d)
                if record_nodes is not None:
                    record_nodes.append({
                        "level": level,
                        "parent_index": idx >> 1,
                        "left": list(left_d),
                        "right": list(right_d),
                        "parent": list(parent),
                    })
                nxt.append((idx >> 1, parent))
                i += 1
        frontier = nxt

    if len(frontier) != 1 or frontier[0][1] != expected_root:
        return False, "MERKLE_ROOT_MISMATCH"

    if claimed_sibling_count is not None:
        if cursor != claimed_sibling_count:
            return False, f"SIBLING_COUNT_MISMATCH:{cursor}!={claimed_sibling_count}"
        for s in sibling_hashes[cursor:]:
            if s != ZERO_DIGEST:
                return False, "NONZERO_PADDED_SIBLING"
    else:
        if cursor != len(sibling_hashes):
            return False, f"TRAILING_SIBLINGS:{cursor}!={len(sibling_hashes)}"

    return True, "OK"


# ---------------------------------------------------------------------------
# SHA-256 16-Byte Merkle Commitment Tree (for BitVM2 pure-Tapscript verification)
# ---------------------------------------------------------------------------

WHIR_SHA256_NODE_DOMAIN: bytes = b"SHRINCVM-WHIR-ND"  # exact 16 bytes -> 16+16+16 = 48B -> single 64B SHA-256 block!


def sha256_whir_node(left16: bytes, right16: bytes) -> bytes:
    """Single-block SHA-256 compression node: `SHA256(WHIR_SHA256_NODE_DOMAIN || left16 || right16)[:16]`.

    Total preimage is `16 + 16 + 16 = 48 bytes`, so FIPS 180-4 padding (`+ 1B 0x80 + 7B 0x00 + 8B bitlen = 64B`)
    fits in ONE single 64-byte SHA-256 compression block for native Bitcoin Core 31.1 Tapscript verification!
    """
    if len(left16) != 16 or len(right16) != 16:
        raise ValueError("SHA-256 WHIR Merkle children must be 16 bytes each")
    return hashlib.sha256(WHIR_SHA256_NODE_DOMAIN + left16 + right16).digest()[:16]


def build_sha256_commitment_tree(leaves16: Sequence[bytes]) -> tuple[bytes, list[list[bytes]]]:
    """Build a binary 16-byte SHA-256 commitment tree over power-of-two 16B leaves."""
    if not leaves16 or (len(leaves16) & (len(leaves16) - 1)) != 0:
        raise ValueError("leaves16 must be non-empty power of two")
    layer = list(leaves16)
    layers = [layer]
    while len(layer) > 1:
        layer = [sha256_whir_node(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        layers.append(layer)
    return layers[-1][0], layers
