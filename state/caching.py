"""Merkle tree caching and compact O(h) BDS traversal for fast ~600 B SHRINCS signing.

Directly implements the hardware-wallet acceleration techniques published by Blockstream
Research ("Making hash-based signatures up to 361x faster on hardware wallets", Dec 11, 2026)
and Foundation Devices (Delving Bitcoin #3809, Dec 18, 2026 — 701x speedup, ~2.6 ms stateful):

1. `FxmsTreeCache`:
   - Caches SHA-256 `pk_seed` midstate (`M_seed`) plus all `2*N - 1` public 16-byte Merkle nodes
     for UXMSS or asymmetric shallow/deep FXMSS trees.
   - Tiny footprint: e.g., `WALLET_SINGLE_UTXO_600` (20 leaves) = **`624 B`**, `CONTRACT_BITVM_600`
     (10 leaves) = **`304 B`**, `UXMSS-31` (32 leaves) = **`1,008 B`**!
   - Cuts signing work from recomputing the entire FXMSS tree (`O(N)` WOTS+C keygens) down to
     `1` WOTS+C signature (`~250` compressions vs `~16,500–534,000` uncached!).
2. `BdsTraversalState` (Buchmann-Dahmen-Schneider O(h) auth-path traversal for BXMSS):
   - For deeper balanced BXMSS trees (e.g., `depth = 8..12`, `256..4,096` leaves), storing all
     nodes can take `8–131 KB`. BDS keeps only `auth[0..h-1]`, `keep`, `retain`, and incremental
     `TreeHash` stacks (`O(h)` memory — ~`749 B` at depth 10 on Jade Plus!), updating auth paths
     incrementally with `O(h)` leaf computations per signature instead of `O(2^h)`!
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from .profiles import (
    FXMSS_HEIGHT,
    FXMSS_SHAPE_BALANCED,
    FxmssProfile,
    LeafSpec,
    SF_FXMSS_TREE,
    WOTS_C_CHAIN_COUNT,
    WOTS_C_STEPS,
    _hash_with_mid,
    _midstate_hasher,
    _pack_adrs,
    build_fxmss_node_map,
    wots_c_leaf_pk,
)


@dataclass(frozen=True)
class SigningWorkMetrics:
    """Deterministic SHA-256 compression accounting for cached vs uncached FXMSS signing."""

    profile_name: str
    slot: int
    leaf_depth: int
    uncached_tree_leaves_computed: int
    cached_tree_leaves_computed: int
    uncached_compressions_est: int
    cached_compressions_est: int
    speedup_ratio: float
    cache_bytes: int


# Per-WOTS+C leaf keygen cost (cached pk_seed midstate):
# 32 PRF + 32*15 F + 9 T_sf = 521 SHA-256 compressions!
WOTS_C_LEAF_KEYGEN_COMPS = WOTS_C_CHAIN_COUNT + WOTS_C_CHAIN_COUNT * WOTS_C_STEPS + 9  # 521
# Per-WOTS+C signature cost (cached pk_seed midstate, average ~14 grind trials + 240 F + 32 PRF + 2 H_msg):
WOTS_C_SIGN_ONLY_COMPS = 2 + 14 + WOTS_C_CHAIN_COUNT + 240  # ~288


class FxmsTreeCache:
    """Full public Merkle node cache for UXMSS and asymmetric ~600 B FXMSS trees.

    Contains ONLY public 16-byte Merkle hashes (zero secret material!), so it can safely
    live in non-secret flash or host memory and be verified against `sf_root` at any time.
    """

    def __init__(
        self,
        profile: FxmssProfile,
        pk_seed: bytes,
        nodes: dict[tuple[int, int], bytes],
    ) -> None:
        self.profile = profile
        self.pk_seed = pk_seed
        self.nodes = dict(nodes)
        self.sf_root = self.nodes[(FXMSS_HEIGHT, 0)]

    @classmethod
    def build(cls, sk_seed: bytes, pk_seed: bytes, profile: FxmssProfile) -> "FxmsTreeCache":
        nodes = build_fxmss_node_map(sk_seed, pk_seed, profile)
        return cls(profile, pk_seed, nodes)

    @property
    def storage_bytes(self) -> int:
        return len(self.nodes) * 16

    def auth_path_for_slot(self, slot: int) -> list[bytes]:
        leaf = self.profile.leaves[slot]
        return [
            self.nodes[(leaf.leaf_height + lvl, (leaf.leaf_index >> lvl) ^ 1)]
            for lvl in range(leaf.depth)
        ]

    def verify_cache_integrity(self) -> bool:
        """Re-hash internal nodes bottom-up to confirm cache matches `sf_root` (zero secrets needed)."""
        mid = _midstate_hasher(self.pk_seed)
        min_h = min(lf.leaf_height for lf in self.profile.leaves)
        for h in range(min_h, FXMSS_HEIGHT):
            idxs = sorted(idx for (nh, idx) in self.nodes if nh == h)
            for i in range(0, len(idxs), 2):
                l_idx = idxs[i]
                parent = _hash_with_mid(
                    mid,
                    _pack_adrs(h + 1, l_idx >> 1, SF_FXMSS_TREE)
                    + self.nodes[(h, l_idx)]
                    + self.nodes[(h, l_idx + 1)],
                )
                if self.nodes.get((h + 1, l_idx >> 1)) != parent:
                    return False
        return True

    def work_metrics_for_slot(self, slot: int) -> SigningWorkMetrics:
        leaf = self.profile.leaves[slot]
        # Uncached signing must recompute every leaf outside the signing leaf itself (N - 1 leaves)
        uncached_leaves = self.profile.total_leaves - 1
        uncached_merkle_h = self.profile.total_leaves - 1
        uncached_comps = WOTS_C_SIGN_ONLY_COMPS + uncached_leaves * WOTS_C_LEAF_KEYGEN_COMPS + uncached_merkle_h
        cached_comps = WOTS_C_SIGN_ONLY_COMPS  # 0 extra leaves, 0 extra Merkle hashes!
        return SigningWorkMetrics(
            profile_name=self.profile.name,
            slot=slot,
            leaf_depth=leaf.depth,
            uncached_tree_leaves_computed=uncached_leaves,
            cached_tree_leaves_computed=0,
            uncached_compressions_est=uncached_comps,
            cached_compressions_est=cached_comps,
            speedup_ratio=round(uncached_comps / cached_comps, 2),
            cache_bytes=self.storage_bytes,
        )


# ---------------------------------------------------------------------------
# Compact O(h) BDS-Style Traversal for Balanced BXMSS Trees
# ---------------------------------------------------------------------------

class _TreeHashInstance:
    """Single BDS TreeHash generator targeting one right-sibling node at `target_height`."""

    def __init__(self, target_height: int) -> None:
        self.target_height = target_height
        self.next_idx: int = 0
        self.completed: bool = True
        self.node: bytes = b""
        self.stack: list[tuple[int, bytes]] = []  # (relative_height, hash16)

    def initialize(self, start_leaf_idx: int) -> None:
        self.next_idx = start_leaf_idx
        self.completed = False
        self.node = b""
        self.stack.clear()

    @property
    def lowest_tail_height(self) -> int:
        if self.completed:
            return 10**9
        if not self.stack:
            return self.target_height
        return min(h for h, _ in self.stack)


class BdsTraversalState:
    """Memory-bounded BDS authentication-path traversal for balanced BXMSS trees (depth `h`).

    Matches the Blockstream Jade Plus BDS design (`749 B` state at depth 10 for `135.5x` speedup):
    - Stores `auth[0..h-1]`, `keep[0..h-1]`, and `h` TreeHash instances (`O(h)` 16-byte nodes
      instead of `O(2^h)`!).
    - Each `advance()` step updates the authentication path from leaf `idx` to `idx + 1`
      using at most `h` WOTS+C leaf computations (`O(h)` instead of `O(2^h)`).
    """

    def __init__(self, sk_seed: bytes, pk_seed: bytes, depth: int) -> None:
        if not (1 <= depth <= 16):
            raise ValueError(f"BDS depth out of bounded range: {depth}")
        self.sk_seed = sk_seed
        self.pk_seed = pk_seed
        self.depth = depth
        self.leaf_height = FXMSS_HEIGHT - depth
        self.total_leaves = 1 << depth
        self._mid = _midstate_hasher(pk_seed)
        self.current_index: int = 0
        self.auth: list[bytes] = [b""] * depth
        self.keep: dict[int, bytes] = {}
        self.treehash: list[_TreeHashInstance] = [_TreeHashInstance(h) for h in range(depth)]
        self.leaf_computations_last_step: int = 0
        self.total_leaf_computations: int = 0
        self.sf_root = self._keygen_init()

    def _leaf_hash(self, leaf_idx: int) -> bytes:
        self.leaf_computations_last_step += 1
        self.total_leaf_computations += 1
        lf = LeafSpec(leaf_idx, self.leaf_height, leaf_idx, "primary")
        return wots_c_leaf_pk(self.sk_seed, self.pk_seed, lf, FXMSS_SHAPE_BALANCED, self.depth, self._mid)

    def _parent_hash(self, rel_height: int, parent_idx: int, left: bytes, right: bytes) -> bytes:
        abs_h = self.leaf_height + rel_height
        return _hash_with_mid(self._mid, _pack_adrs(abs_h, parent_idx, SF_FXMSS_TREE) + left + right)

    def _keygen_init(self) -> bytes:
        """Single streaming left-to-right pass computing sf_root, initial auth[0..h-1], and TreeHash seeds."""
        self.leaf_computations_last_step = 0
        stack: list[tuple[int, int, bytes]] = []  # (rel_h, idx, hash16)
        for leaf_idx in range(self.total_leaves):
            node = self._leaf_hash(leaf_idx)
            rel_h = 0
            idx = leaf_idx
            # Capture initial auth path (right siblings of leaf 0: idx == 1 at each height!)
            while True:
                if idx == 1 and rel_h < self.depth:
                    self.auth[rel_h] = node
                # Seed TreeHash[rel_h] with the next right sibling (idx == 3 at height rel_h)
                if idx == 3 and rel_h < self.depth:
                    th = self.treehash[rel_h]
                    th.completed = True
                    th.node = node
                    th.stack.clear()
                if stack and stack[-1][0] == rel_h:
                    _, l_idx, l_node = stack.pop()
                    parent_idx = l_idx >> 1
                    node = self._parent_hash(rel_h + 1, parent_idx, l_node, node)
                    rel_h += 1
                    idx = parent_idx
                else:
                    stack.append((rel_h, idx, node))
                    break
        assert len(stack) == 1 and stack[0][0] == self.depth
        return stack[0][2]

    def current_auth_path(self) -> list[bytes]:
        return list(self.auth)

    @property
    def state_bytes(self) -> int:
        """Exact serialized byte footprint of BDS state (auth + keep + active TreeHash stacks)."""
        th_nodes = sum(len(th.stack) + (1 if th.node else 0) for th in self.treehash)
        # 16B per node + 4B index + 2B metadata per TreeHash instance
        return (len(self.auth) + len(self.keep) + th_nodes) * 16 + 4 + self.depth * 6

    def _update_treehash_one_leaf(self, th: _TreeHashInstance) -> None:
        if th.completed:
            return
        leaf_idx = th.next_idx
        node = self._leaf_hash(leaf_idx)
        th.next_idx += 1
        rel_h = 0
        idx = leaf_idx
        while th.stack and th.stack[-1][0] == rel_h:
            _, l_node = th.stack.pop()
            idx >>= 1
            rel_h += 1
            node = self._parent_hash(rel_h, idx, l_node, node)
        if rel_h == th.target_height:
            th.node = node
            th.completed = True
        else:
            th.stack.append((rel_h, node))

    def advance(self) -> list[bytes]:
        """Advance BDS state from `current_index` to `current_index + 1` in O(h) leaf hashes."""
        idx = self.current_index
        if idx + 1 >= self.total_leaves:
            raise ValueError("BDS_TREE_EXHAUSTED")
        self.leaf_computations_last_step = 0

        # tau = index of lowest 0-bit in `idx` (first bit that flips 0 -> 1 in idx + 1)
        tau = 0
        while ((idx >> tau) & 1) == 1:
            tau += 1

        # Save auth[tau] into keep if next parent needs it
        if ((idx >> (tau + 1)) & 1) == 0 and tau < self.depth - 1:
            self.keep[tau] = self.auth[tau]

        if tau == 0:
            self.auth[0] = self._leaf_hash(idx)
        else:
            # Parent at height tau formed from auth[tau-1] and keep[tau-1]
            left = self.auth[tau - 1]
            right = self.keep.pop(tau - 1)
            parent_idx = (idx >> tau)  # even index (left sibling of idx+1's ancestor)
            self.auth[tau] = self._parent_hash(tau, parent_idx, left, right)
            for h in range(tau):
                th = self.treehash[h]
                assert th.completed and th.node, f"BDS TreeHash[{h}] not ready at idx={idx}"
                self.auth[h] = th.node
                # Schedule next right sibling at height h if within tree bounds
                next_start = idx + 1 + 3 * (1 << h)
                if next_start < self.total_leaves:
                    th.initialize(next_start)
                else:
                    th.completed = True
                    th.node = b""

        # Run up to `depth` incremental TreeHash updates (smallest tail height first)
        for _ in range(self.depth):
            incomplete = [th for th in self.treehash if not th.completed]
            if not incomplete:
                break
            chosen = min(incomplete, key=lambda t: (t.lowest_tail_height, t.target_height))
            self._update_treehash_one_leaf(chosen)

        self.current_index = idx + 1
        return list(self.auth)
