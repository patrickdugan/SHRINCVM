"""~600-byte SHRINCS FXMSS tree profiles, asymmetric shallow/deep trees, and safety audits.

Implements:
- Standard BIP-363 (SHRINCS v0.2.0, pinned 9a04e765) UXMSS and BXMSS profiles.
- Yukon-inspired (`shrincs.golf@c3d4f57b`) Asymmetric Shallow/Deep FXMSS binary trees
  combining ultra-compact hot leaves (548-596 B) with deeper crash-reserve/RBF subtrees
  (596-660 B) under the same `sf_root`, 100% wire-compatible with unmodified upstream
  `shrincs_verify` (via FXMSS's tree-shape-agnostic verifier).
- Exact Kraft-McMillan tree completeness and prefix-free validation.
- Waystone / BIP-360 P2MR spend weight & vSize pricing (Delving Bitcoin #3977).
- Closed-trap and untweaked BitVM WOTS `2/R` + multi-target security auditor.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import struct
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Sequence

# Frozen BIP-363 (SHRINCS v0.2.0 @ 9a04e765) constants
WOTS_C_CHAIN_BITS = 4
WOTS_C_CHAIN_COUNT = 32
WOTS_C_STEPS = 15
WOTS_C_CONSTANT_SUM = 240
WOTS_C_CHAINS_SIZE = 512
FXMSS_HEIGHT = 255
FXMSS_INDEX_BITS = 64
BXMSS_MAX_DEPTH = 64
SHRINCS_SF_SIG_MIN = 548
SHRINCS_SF_SIG_MAX = 4619
SHRINCS_SL_SIG_SIZE = 5777

FXMSS_SHAPE_UNBALANCED = 0
FXMSS_SHAPE_BALANCED = 1
FXMSS_SHAPE_ASYMMETRIC = 2  # Signer-side PRF domain tag; verifier is tree-shape-agnostic!

SF_WOTS_C_HASH = 16
SF_WOTS_C_PK = 17
SF_FXMSS_TREE = 18
SF_WOTS_C_PRF = 21
SF_WOTS_C_GRIND = 22


class ProfileError(ValueError):
    """Raised when an FXMSS profile or configuration violates structural or safety rules."""


@dataclass(frozen=True)
class LeafSpec:
    """Single WOTS+C leaf slot in an FXMSS binary Merkle tree."""

    slot: int
    leaf_height: int
    leaf_index: int
    tier: str  # "primary" or "reserve"

    @property
    def depth(self) -> int:
        return FXMSS_HEIGHT - self.leaf_height

    @property
    def leaf_index_bytes(self) -> int:
        return (min(self.depth, FXMSS_INDEX_BITS) + 7) // 8

    @property
    def signature_bytes(self) -> int:
        # 1B indicator + 16B R + leaf_index_bytes + 2B grind counter + 512B WOTS+C + 16*depth auth_path
        return 1 + 16 + self.leaf_index_bytes + 2 + WOTS_C_CHAINS_SIZE + 16 * self.depth

    @property
    def verify_compressions(self) -> int:
        # Cached pk_seed midstate exact count for 32B msg + empty ctx:
        # 2 (H_msg_sf inner+outer) + 1 (H_grind) + 240 (active WOTS_F) + 9 (T_sf) + depth (FXMSS_H)
        return 2 + 1 + 240 + 9 + self.depth

    @property
    def p2mr_spend_weight_wu(self) -> int:
        """1-in 1-out BIP-360 P2MR spend weight W = 468 + S (Delving #3977)."""
        return 468 + self.signature_bytes

    @property
    def p2mr_spend_vsize(self) -> int:
        return (self.p2mr_spend_weight_wu + 3) // 4


@dataclass(frozen=True)
class FxmssProfile:
    """Validated FXMSS tree specification (standard UXMSS/BXMSS or asymmetric shallow/deep)."""

    name: str
    profile_id: int  # Compact 1-byte registry ID (for derivation / pk_seed reverse lookup)
    shape_byte: int  # 0=UXMSS, 1=BXMSS, 2=ASYMMETRIC
    param_byte: int  # depth for UXMSS/BXMSS, or profile_id for ASYMMETRIC
    leaves: tuple[LeafSpec, ...]
    description: str

    def __post_init__(self) -> None:
        validate_fxmss_tree(self.leaves)

    @property
    def sf_structure(self) -> bytes:
        return bytes([self.shape_byte, self.param_byte])

    @property
    def total_leaves(self) -> int:
        return len(self.leaves)

    @property
    def primary_leaves(self) -> tuple[LeafSpec, ...]:
        return tuple(lf for lf in self.leaves if lf.tier == "primary")

    @property
    def reserve_leaves(self) -> tuple[LeafSpec, ...]:
        return tuple(lf for lf in self.leaves if lf.tier == "reserve")

    @property
    def min_signature_bytes(self) -> int:
        return min(lf.signature_bytes for lf in self.leaves)

    @property
    def max_signature_bytes(self) -> int:
        return max(lf.signature_bytes for lf in self.leaves)

    @property
    def max_depth(self) -> int:
        return max(lf.depth for lf in self.leaves)

    @property
    def tree_cache_bytes(self) -> int:
        """Exact byte size to cache all leaf and internal 16B Merkle nodes (2*N - 1 nodes)."""
        return (2 * len(self.leaves) - 1) * 16

    def leaf_for_slot(self, slot: int) -> LeafSpec | None:
        if 0 <= slot < len(self.leaves):
            return self.leaves[slot]
        return None

    def summary_dict(self) -> dict[str, Any]:
        primary = self.primary_leaves
        reserve = self.reserve_leaves
        return {
            "name": self.name,
            "profile_id": self.profile_id,
            "shape_byte": self.shape_byte,
            "param_byte": self.param_byte,
            "total_leaves": self.total_leaves,
            "primary_leaves": len(primary),
            "reserve_leaves": len(reserve),
            "primary_sig_bytes_range": [min(x.signature_bytes for x in primary), max(x.signature_bytes for x in primary)] if primary else [],
            "reserve_sig_bytes_range": [min(x.signature_bytes for x in reserve), max(x.signature_bytes for x in reserve)] if reserve else [],
            "min_sig_bytes": self.min_signature_bytes,
            "max_sig_bytes": self.max_signature_bytes,
            "min_p2mr_vsize": min(x.p2mr_spend_vsize for x in self.leaves),
            "max_p2mr_vsize": max(x.p2mr_spend_vsize for x in self.leaves),
            "tree_cache_bytes": self.tree_cache_bytes,
            "description": self.description,
        }


def validate_fxmss_tree(leaves: Sequence[LeafSpec]) -> None:
    """Prove leaves form a complete, prefix-free binary Merkle tree rooted at (255, 0)."""
    if not leaves:
        raise ProfileError("EMPTY_LEAF_LIST")
    kraft = Fraction(0, 1)
    seen_slots: set[int] = set()
    # Map each leaf to its binary path prefix (tuple of 0/1 from root)
    occupied_nodes: set[tuple[int, int]] = set()
    leaf_nodes: set[tuple[int, int]] = set()

    for expected_slot, lf in enumerate(leaves):
        if lf.slot != expected_slot or lf.slot in seen_slots:
            raise ProfileError(f"NON_CONTIGUOUS_SLOT:{lf.slot}")
        seen_slots.add(lf.slot)
        if not (0 <= lf.leaf_height < FXMSS_HEIGHT):
            raise ProfileError(f"INVALID_LEAF_HEIGHT:{lf.leaf_height}")
        d = lf.depth
        if d > FXMSS_INDEX_BITS and lf.leaf_index >= (1 << FXMSS_INDEX_BITS):
            raise ProfileError(f"LEAF_INDEX_OVERFLOW:{lf.leaf_index}")
        if d < FXMSS_INDEX_BITS and not (0 <= lf.leaf_index < (1 << d)):
            raise ProfileError(f"LEAF_INDEX_OUT_OF_RANGE:{lf.leaf_index}")
        if lf.tier not in ("primary", "reserve"):
            raise ProfileError(f"INVALID_TIER:{lf.tier}")
        node = (lf.leaf_height, lf.leaf_index)
        if node in leaf_nodes:
            raise ProfileError(f"DUPLICATE_LEAF_POSITION:{node}")
        leaf_nodes.add(node)
        kraft += Fraction(1, 1 << d)

    if kraft != Fraction(1, 1):
        raise ProfileError(f"KRAFT_SUM_NOT_ONE:{kraft}")

    # Verify prefix-freeness: no leaf can be an ancestor of another leaf
    for h, idx in leaf_nodes:
        cur_h, cur_idx = h, idx
        while cur_h < FXMSS_HEIGHT:
            cur_h += 1
            cur_idx >>= 1
            anc = (cur_h, cur_idx)
            if anc in leaf_nodes:
                raise ProfileError(f"PREFIX_COLLISION:{(h, idx)}_UNDER_{anc}")
            occupied_nodes.add(anc)


def build_uxmss_profile(depth: int, *, profile_id: int = 10, name: str | None = None) -> FxmssProfile:
    """Standard BIP-363 unbalanced XMSS tree of `depth` (depth + 1 leaves)."""
    if not (1 <= depth <= FXMSS_HEIGHT):
        raise ProfileError(f"BAD_UXMSS_DEPTH:{depth}")
    leaves: list[LeafSpec] = []
    for ctr in range(depth):
        tier = "primary" if ctr < min(4, depth) else "reserve"
        leaves.append(LeafSpec(ctr, FXMSS_HEIGHT - 1 - ctr, 1, tier))
    leaves.append(LeafSpec(depth, FXMSS_HEIGHT - depth, 0, "reserve" if depth >= 4 else "primary"))
    return FxmssProfile(
        name=name or f"uxmss-{depth}",
        profile_id=profile_id,
        shape_byte=FXMSS_SHAPE_UNBALANCED,
        param_byte=depth,
        leaves=tuple(leaves),
        description=f"Standard BIP-363 UXMSS depth {depth} ({depth + 1} leaves, 548..{leaves[-1].signature_bytes} B).",
    )


def build_bxmss_profile(depth: int, *, profile_id: int = 20, name: str | None = None, max_allowed_depth: int = 12) -> FxmssProfile:
    """Standard BIP-363 balanced XMSS tree of `depth` (2**depth leaves), guarded against DoS."""
    if not (1 <= depth <= max_allowed_depth):
        raise ProfileError(f"BXMSS_DEPTH_POLICY_VIOLATION:{depth}>max({max_allowed_depth})")
    n = 1 << depth
    h = FXMSS_HEIGHT - depth
    leaves = tuple(LeafSpec(i, h, i, "primary") for i in range(n))
    return FxmssProfile(
        name=name or f"bxmss-{depth}",
        profile_id=profile_id,
        shape_byte=FXMSS_SHAPE_BALANCED,
        param_byte=depth,
        leaves=leaves,
        description=f"Standard BIP-363 BXMSS depth {depth} ({n} constant-size {leaves[0].signature_bytes} B leaves).",
    )


def build_asymmetric_profile(
    name: str,
    profile_id: int,
    *,
    primary_mode: str,
    primary_count: int,
    reserve_subtree_depth: int,
    description: str,
) -> FxmssProfile:
    """Build a Yukon-inspired asymmetric shallow/deep FXMSS binary tree.

    Two modes:
    - `primary_mode == "uxmss_spine"`:
        `primary_count` shallow spine leaves at depths `1..primary_count` (548, 564, 580, 596 B...)
        on the right branches `(255 - k, 1)`, plus a balanced crash-reserve subtree of
        `2**reserve_subtree_depth` leaves rooted at `(255 - primary_count, 0)`.
    - `primary_mode == "balanced_split"`:
        Left half `(254, 0)` holds a balanced primary subtree of `primary_count = 2**p` leaves at
        depth `p + 1`; right half `(254, 1)` holds a balanced reserve subtree of
        `2**reserve_subtree_depth` leaves at depth `reserve_subtree_depth + 1`.
    """
    leaves: list[LeafSpec] = []
    if primary_mode == "uxmss_spine":
        if not (1 <= primary_count <= 16) or not (0 <= reserve_subtree_depth <= 10):
            raise ProfileError("BAD_ASYMMETRIC_SPINE_PARAMS")
        for k in range(primary_count):
            leaves.append(LeafSpec(len(leaves), FXMSS_HEIGHT - 1 - k, 1, "primary"))
        res_depth = primary_count + reserve_subtree_depth
        res_height = FXMSS_HEIGHT - res_depth
        res_count = 1 << reserve_subtree_depth
        for i in range(res_count):
            leaves.append(LeafSpec(len(leaves), res_height, i, "reserve"))
    elif primary_mode == "balanced_split":
        if primary_count < 1 or (primary_count & (primary_count - 1)) != 0:
            raise ProfileError("PRIMARY_COUNT_MUST_BE_POWER_OF_TWO")
        if not (0 <= reserve_subtree_depth <= 10):
            raise ProfileError("BAD_RESERVE_SUBTREE_DEPTH")
        p_bits = primary_count.bit_length() - 1
        p_depth = 1 + p_bits
        p_height = FXMSS_HEIGHT - p_depth
        for i in range(primary_count):
            leaves.append(LeafSpec(len(leaves), p_height, i, "primary"))
        r_depth = 1 + reserve_subtree_depth
        r_height = FXMSS_HEIGHT - r_depth
        r_count = 1 << reserve_subtree_depth
        # Right half of root has MSB=1 at depth r_depth -> base index = 1 << reserve_subtree_depth
        base_idx = 1 << reserve_subtree_depth
        for i in range(r_count):
            leaves.append(LeafSpec(len(leaves), r_height, base_idx + i, "reserve"))
    else:
        raise ProfileError(f"UNKNOWN_PRIMARY_MODE:{primary_mode}")

    return FxmssProfile(
        name=name,
        profile_id=profile_id,
        shape_byte=FXMSS_SHAPE_ASYMMETRIC,
        param_byte=profile_id,
        leaves=tuple(leaves),
        description=description,
    )


# Curated ~600-byte wallet and BitVM profiles
WALLET_SINGLE_UTXO_600 = build_asymmetric_profile(
    "wallet-single-utxo-600",
    1,
    primary_mode="uxmss_spine",
    primary_count=4,
    reserve_subtree_depth=4,
    description="Consumer fresh-address wallet: 4 hot leaves (548/564/580/596 B for spend + 3 RBFs) + 16 crash-reserve leaves (660 B).",
)

CONTRACT_BITVM_600 = build_asymmetric_profile(
    "contract-bitvm-600",
    2,
    primary_mode="balanced_split",
    primary_count=2,
    reserve_subtree_depth=3,
    description="Per-contract BitVM subtree: 2 primary leaves (564 B) + 8 crash-reserve leaves (596 B); all 10 leaves < 600 B.",
)

WALLET_ACTIVE_600 = build_asymmetric_profile(
    "wallet-active-600",
    3,
    primary_mode="balanced_split",
    primary_count=4,
    reserve_subtree_depth=5,
    description="Active multi-spend wallet address: 4 primary leaves (580 B) + 32 crash/RBF reserve leaves (628 B).",
)

WALLET_BIPOLAR_DEEP = build_asymmetric_profile(
    "wallet-bipolar-deep",
    4,
    primary_mode="balanced_split",
    primary_count=2,
    reserve_subtree_depth=7,
    description="Asymmetric hot/deep merchant or channel key: 2 hot leaves (564 B) + 128 deep reserve leaves (660 B).",
)

BXMSS_2_PROFILE = build_bxmss_profile(2, profile_id=12, name="bxmss-2")
BXMSS_4_PROFILE = build_bxmss_profile(4, profile_id=14, name="bxmss-4")
BXMSS_8_PROFILE = build_bxmss_profile(8, profile_id=18, name="bxmss-8")
UXMSS_16_PROFILE = build_uxmss_profile(16, profile_id=32, name="uxmss-16")
UXMSS_31_PROFILE = build_uxmss_profile(31, profile_id=33, name="uxmss-31")

PROFILE_REGISTRY: dict[str, FxmssProfile] = {
    p.name: p
    for p in (
        WALLET_SINGLE_UTXO_600,
        CONTRACT_BITVM_600,
        WALLET_ACTIVE_600,
        WALLET_BIPOLAR_DEEP,
        BXMSS_2_PROFILE,
        BXMSS_4_PROFILE,
        BXMSS_8_PROFILE,
        UXMSS_16_PROFILE,
        UXMSS_31_PROFILE,
    )
}

PROFILE_BY_ID: dict[int, FxmssProfile] = {p.profile_id: p for p in PROFILE_REGISTRY.values()}


# ---------------------------------------------------------------------------
# Pure-Python BIP-363-Compatible FXMSS Engine (Supports Arbitrary FxmssProfile)
# ---------------------------------------------------------------------------

def _pack_adrs(height: int, index: int, adrs_type: int, w1: int = 0, w2: int = 0, w3: int = 0) -> bytes:
    return struct.pack(">BQBIII", height, index, adrs_type, w1, w2, w3)


def _midstate_hasher(pk_seed: bytes):
    h = hashlib.sha256()
    h.update(pk_seed + bytes(48))
    return h


def _hash_with_mid(mid_hasher, tail: bytes) -> bytes:
    h = mid_hasher.copy()
    h.update(tail)
    return h.digest()[:16]


def wots_c_leaf_pk(
    sk_seed: bytes,
    pk_seed: bytes,
    leaf: LeafSpec,
    shape_byte: int,
    param_byte: int,
    mid_hasher=None,
) -> bytes:
    """Compute the 16-byte WOTS+C public key for any FXMSS leaf position."""
    mid = mid_hasher or _midstate_hasher(pk_seed)
    w1_prf = (shape_byte << 24) | (param_byte << 16)
    tips: list[bytes] = []
    for c in range(WOTS_C_CHAIN_COUNT):
        sk = _hash_with_mid(mid, _pack_adrs(leaf.leaf_height, leaf.leaf_index, SF_WOTS_C_PRF, w1_prf, c, 0) + sk_seed)
        node = sk
        for j in range(WOTS_C_STEPS):
            node = _hash_with_mid(mid, _pack_adrs(leaf.leaf_height, leaf.leaf_index, SF_WOTS_C_HASH, 0, c, j) + node)
        tips.append(node)
    return _hash_with_mid(mid, _pack_adrs(leaf.leaf_height, leaf.leaf_index, SF_WOTS_C_PK) + b"".join(tips))


def build_fxmss_node_map(
    sk_seed: bytes,
    pk_seed: bytes,
    profile: FxmssProfile,
) -> dict[tuple[int, int], bytes]:
    """Compute all leaf and internal 16-byte FXMSS Merkle nodes bottom-up up to root (255, 0)."""
    mid = _midstate_hasher(pk_seed)
    nodes: dict[tuple[int, int], bytes] = {}
    for lf in profile.leaves:
        nodes[(lf.leaf_height, lf.leaf_index)] = wots_c_leaf_pk(
            sk_seed, pk_seed, lf, profile.shape_byte, profile.param_byte, mid
        )

    # Bottom-up merge by ascending height up to FXMSS_HEIGHT (255)
    min_h = min(lf.leaf_height for lf in profile.leaves)
    for h in range(min_h, FXMSS_HEIGHT):
        # Find all present indices at height h
        idxs = sorted(idx for (nh, idx) in nodes if nh == h)
        i = 0
        while i < len(idxs):
            left_idx = idxs[i]
            if left_idx % 2 != 0 or i + 1 >= len(idxs) or idxs[i + 1] != left_idx + 1:
                raise ProfileError(f"UNPAIRED_NODE_AT_HEIGHT:{h}:{left_idx}")
            l_val = nodes[(h, left_idx)]
            r_val = nodes[(h, left_idx + 1)]
            p_h = h + 1
            p_idx = left_idx >> 1
            nodes[(p_h, p_idx)] = _hash_with_mid(mid, _pack_adrs(p_h, p_idx, SF_FXMSS_TREE) + l_val + r_val)
            i += 2

    if (FXMSS_HEIGHT, 0) not in nodes:
        raise ProfileError("ROOT_NOT_REACHED")
    return nodes


def _prf_msg_sf(sk_prf: bytes, pk_seed: bytes, leaf_height: int, leaf_index: int, bound_msg: bytes) -> bytes:
    leaf = struct.pack(">BQ", leaf_height, leaf_index)
    return hmac.new(sk_prf + bytes([0xFF] * 48), pk_seed + leaf + bound_msg, hashlib.sha256).digest()[:16]


def _h_msg_sf(R: bytes, pk_seed: bytes, sf_root: bytes, leaf_height: int, leaf_index: int, bound_msg: bytes) -> bytes:
    leaf = struct.pack(">BQ", leaf_height, leaf_index)
    inner = hashlib.sha256(R + pk_seed + sf_root + leaf + bound_msg).digest()
    return hashlib.sha256(R + pk_seed + inner + leaf).digest()


def _h_grind(mid_hasher, leaf_height: int, leaf_index: int, msg_digest: bytes, counter: int) -> bytes:
    adrs10 = struct.pack(">BQB", leaf_height, leaf_index, SF_WOTS_C_GRIND)
    return _hash_with_mid(mid_hasher, adrs10 + msg_digest + bytes(8) + struct.pack(">H", counter))


def _nibbles(data16: bytes) -> list[int]:
    out: list[int] = []
    for b in data16:
        out.append((b >> 4) & 0xF)
        out.append(b & 0xF)
    return out


@dataclass(frozen=True)
class AsymmetricKeypair:
    """SHRINCS keypair supporting arbitrary verified FXMSS profiles (100% shrincs_verify compatible)."""

    profile: FxmssProfile
    sk_seed: bytes  # 16B
    sk_prf: bytes   # 16B
    pk_seed: bytes  # 16B
    sl_root: bytes  # 16B (real SLH-DSA root if reference provided, else zeros(16) for stateful-only)
    sf_root: bytes  # 16B
    node_cache: dict[tuple[int, int], bytes]

    @property
    def public_key(self) -> bytes:
        return self.pk_seed + self.sl_root + self.sf_root

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()

    @property
    def stateless_enabled(self) -> bool:
        return self.sl_root != bytes(16)

    def auth_path(self, leaf: LeafSpec) -> bytes:
        path: list[bytes] = []
        for level in range(leaf.depth):
            sib_h = leaf.leaf_height + level
            sib_idx = (leaf.leaf_index >> level) ^ 1
            path.append(self.node_cache[(sib_h, sib_idx)])
        return b"".join(path)


def fxmss_profile_keygen(
    seed48: bytes,
    profile: FxmssProfile,
    *,
    reference_module: Any = None,
    enable_stateless: bool = True,
) -> AsymmetricKeypair:
    """Generate a SHRINCS keypair for any validated FXMSS profile.

    If `reference_module` (pinned upstream `shrincs.py`) is provided and `enable_stateless=True`,
    computes the real BIP-363 `sl_root` so BOTH stateful and stateless signatures verify under
    unmodified upstream `shrincs_verify`. Otherwise sets `sl_root = zeros(16)` (stateful-only mode
    per SHRINCS.md) for fast synthetic or hot-path BitVM testing.
    """
    if len(seed48) != 48:
        raise ProfileError("SEED_MUST_BE_48_BYTES")
    sk_seed, sk_prf, pk_seed = seed48[0:16], seed48[16:32], seed48[32:48]
    nodes = build_fxmss_node_map(sk_seed, pk_seed, profile)
    sf_root = nodes[(FXMSS_HEIGHT, 0)]
    if enable_stateless and reference_module is not None:
        sl_root = reference_module.xmss_node(
            sk_seed, 0, reference_module.SPHX_XMSS_HEIGHT, pk_seed, reference_module.SPHX_LAYER_COUNT - 1, 0
        )
    else:
        sl_root = bytes(16)
    return AsymmetricKeypair(
        profile=profile,
        sk_seed=sk_seed,
        sk_prf=sk_prf,
        pk_seed=pk_seed,
        sl_root=sl_root,
        sf_root=sf_root,
        node_cache=nodes,
    )


def fxmss_profile_sign_stateful(
    kp: AsymmetricKeypair,
    slot: int,
    message: bytes,
    ctx: bytes = b"",
) -> bytes:
    """Sign `(message, ctx)` using FXMSS leaf `slot`, producing a BIP-363-compatible stateful signature."""
    if len(ctx) > 255:
        raise ProfileError("CONTEXT_TOO_LONG")
    leaf = kp.profile.leaf_for_slot(slot)
    if leaf is None:
        raise ProfileError(f"SLOT_OUT_OF_RANGE:{slot}")

    mid = _midstate_hasher(kp.pk_seed)
    bound_msg = bytes([0, len(ctx)]) + ctx + kp.sl_root + message
    R = _prf_msg_sf(kp.sk_prf, kp.pk_seed, leaf.leaf_height, leaf.leaf_index, bound_msg)
    msg_digest = _h_msg_sf(R, kp.pk_seed, kp.sf_root, leaf.leaf_height, leaf.leaf_index, bound_msg)

    # Grind 16-bit counter until sum(32 nibbles) == 240
    grind_ctr: int | None = None
    digits: list[int] = []
    for ctr in range(1 << 16):
        h16 = _h_grind(mid, leaf.leaf_height, leaf.leaf_index, msg_digest, ctr)
        nibs = _nibbles(h16)
        if sum(nibs) == WOTS_C_CONSTANT_SUM:
            grind_ctr = ctr
            digits = nibs
            break
    if grind_ctr is None:
        raise ProfileError("WOTS_C_GRIND_EXHAUSTED")

    w1_prf = (kp.profile.shape_byte << 24) | (kp.profile.param_byte << 16)
    chains: list[bytes] = []
    for c in range(WOTS_C_CHAIN_COUNT):
        node = _hash_with_mid(mid, _pack_adrs(leaf.leaf_height, leaf.leaf_index, SF_WOTS_C_PRF, w1_prf, c, 0) + kp.sk_seed)
        for j in range(digits[c]):
            node = _hash_with_mid(mid, _pack_adrs(leaf.leaf_height, leaf.leaf_index, SF_WOTS_C_HASH, 0, c, j) + node)
        chains.append(node)

    auth = kp.auth_path(leaf)
    idx_bytes = leaf.leaf_index.to_bytes(leaf.leaf_index_bytes, "big")
    sig = bytes([leaf.leaf_height]) + R + idx_bytes + struct.pack(">H", grind_ctr) + b"".join(chains) + auth
    assert len(sig) == leaf.signature_bytes
    return sig


def fxmss_profile_sign_stateless(
    kp: AsymmetricKeypair,
    message: bytes,
    ctx: bytes,
    reference_module: Any,
    opt_rand: bytes | None = None,
) -> bytes:
    """Fallback stateless SLH-DSA signature (5,777 B) using pinned upstream reference module."""
    if not kp.stateless_enabled:
        raise ProfileError("STATELESS_PATH_DISABLED")
    if len(ctx) > 255:
        raise ProfileError("CONTEXT_TOO_LONG")
    return bytes([FXMSS_HEIGHT]) + reference_module.slh_dsa_sign(
        kp.sf_root + message, ctx, kp.sk_seed, kp.sk_prf, kp.pk_seed, kp.sl_root, opt_rand
    )


def fxmss_profile_verify_stateful(
    message: bytes,
    signature: bytes,
    ctx: bytes,
    pubkey48: bytes,
) -> bool:
    """Tree-shape-agnostic BIP-363 stateful verifier matching upstream `shrincs_verify` bit-for-bit."""
    if len(ctx) > 255 or len(pubkey48) != 48 or not signature:
        return False
    indicator = signature[0]
    if not (0 <= indicator < FXMSS_HEIGHT):
        return False
    if not (SHRINCS_SF_SIG_MIN <= len(signature) <= SHRINCS_SF_SIG_MAX):
        return False

    pk_seed, sl_root, sf_root = pubkey48[0:16], pubkey48[16:32], pubkey48[32:48]
    leaf_height = indicator
    leaf_depth = FXMSS_HEIGHT - leaf_height
    idx_size = (min(leaf_depth, FXMSS_INDEX_BITS) + 7) // 8
    R = signature[1:17]
    leaf_index = int.from_bytes(signature[17 : 17 + idx_size], "big")
    if leaf_depth < FXMSS_INDEX_BITS and leaf_index >= (1 << leaf_depth):
        return False
    fxmss_sig = signature[17 + idx_size :]
    if len(fxmss_sig) != 2 + WOTS_C_CHAINS_SIZE + 16 * leaf_depth:
        return False

    mid = _midstate_hasher(pk_seed)
    bound_msg = bytes([0, len(ctx)]) + ctx + sl_root + message
    msg_digest = _h_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound_msg)
    grind_ctr = struct.unpack(">H", fxmss_sig[0:2])[0]
    digits = _nibbles(_h_grind(mid, leaf_height, leaf_index, msg_digest, grind_ctr))
    if sum(digits) != WOTS_C_CONSTANT_SUM:
        return False

    tips: list[bytes] = []
    for c in range(WOTS_C_CHAIN_COUNT):
        node = fxmss_sig[2 + c * 16 : 2 + (c + 1) * 16]
        for j in range(digits[c], WOTS_C_STEPS):
            node = _hash_with_mid(mid, _pack_adrs(leaf_height, leaf_index, SF_WOTS_C_HASH, 0, c, j) + node)
        tips.append(node)
    cur = _hash_with_mid(mid, _pack_adrs(leaf_height, leaf_index, SF_WOTS_C_PK) + b"".join(tips))

    auth = fxmss_sig[2 + WOTS_C_CHAINS_SIZE :]
    for level in range(leaf_depth):
        sib = auth[level * 16 : (level + 1) * 16]
        p_h = leaf_height + level + 1
        p_idx = leaf_index >> (level + 1)
        pair = (sib + cur) if ((leaf_index >> level) & 1) else (cur + sib)
        cur = _hash_with_mid(mid, _pack_adrs(p_h, p_idx, SF_FXMSS_TREE) + pair)
    return cur == sf_root


def parse_stateful_signature_header(signature: bytes) -> dict[str, Any]:
    """Decode indicator, randomizer R, leaf position, grind counter, WOTS nodes, and auth path."""
    if not signature:
        raise ProfileError("EMPTY_SIGNATURE")
    indicator = signature[0]
    if indicator == FXMSS_HEIGHT:
        if len(signature) != SHRINCS_SL_SIG_SIZE:
            raise ProfileError("BAD_STATELESS_LENGTH")
        return {"component": "stateless", "indicator": indicator, "size_bytes": len(signature)}
    leaf_depth = FXMSS_HEIGHT - indicator
    idx_size = (min(leaf_depth, FXMSS_INDEX_BITS) + 7) // 8
    expected_len = 1 + 16 + idx_size + 2 + WOTS_C_CHAINS_SIZE + 16 * leaf_depth
    if len(signature) != expected_len:
        raise ProfileError(f"BAD_STATEFUL_LENGTH:{len(signature)}!={expected_len}")
    R = signature[1:17]
    leaf_index = int.from_bytes(signature[17 : 17 + idx_size], "big")
    off = 17 + idx_size
    grind_counter = struct.unpack(">H", signature[off : off + 2])[0]
    wots_nodes = [signature[off + 2 + 16 * c : off + 2 + 16 * (c + 1)] for c in range(WOTS_C_CHAIN_COUNT)]
    auth_off = off + 2 + WOTS_C_CHAINS_SIZE
    auth_path = [signature[auth_off + 16 * k : auth_off + 16 * (k + 1)] for k in range(leaf_depth)]
    return {
        "component": "stateful",
        "indicator": indicator,
        "leaf_height": indicator,
        "leaf_depth": leaf_depth,
        "leaf_index": leaf_index,
        "R": R,
        "grind_counter": grind_counter,
        "wots_nodes": wots_nodes,
        "auth_path": auth_path,
        "size_bytes": len(signature),
    }


# ---------------------------------------------------------------------------
# Yukon Closed-Trap & BitVM Untweaked WOTS Security Auditor
# ---------------------------------------------------------------------------

def audit_configuration_safety(
    *,
    wots_chain_bytes: int = 32,
    wots_is_tweaked: bool = False,
    total_chain_links: int = 142_800,
    fts_ring_size_M: int | None = None,
    fts_middle_rounds_L: int | None = None,
    fts_u_param: int | None = None,
    use_smgrid_in_wots: bool = False,
    pkchain_k: int = 0,
    bxmss_depth: int | None = None,
    max_bxmss_depth_policy: int = 12,
) -> dict[str, Any]:
    """Audit a SHRINCS / BitVM configuration against Yukon (`shrincs.golf`) proven floors & traps.

    Checks:
    1. Exact `2/R` ROM chain floor (`1` full security bit lost on 1-call WOTS chain links vs Merkle nodes).
    2. Untweaked multi-target loss (`log2(total_chain_links)` classical, `0.5 * log2` Grover) when `OP_CAT` is absent.
    3. Closed traps: `M != 2^B`, `L in {2, 4}`, `U < 16`, `SmGrid` in WOTS, `PkChain k > 5`, DoS `bxmss_depth`.
    """
    violations: list[str] = []
    warnings: list[str] = []

    raw_bits = wots_chain_bytes * 8
    rom_chain_loss = 1.0  # Exact 2/R vs 1/R ROM chain floor from shrincs.golf@c3d4f57b
    mt_loss_classical = 0.0 if wots_is_tweaked else math.log2(max(1, total_chain_links))
    eff_classical_bits = raw_bits - rom_chain_loss - mt_loss_classical
    eff_grover_bits = eff_classical_bits / 2.0

    if eff_classical_bits < 128.0 or eff_grover_bits < 64.0:
        violations.append(
            f"WOTS_CHAIN_TRUNCATION_UNSAFE:{wots_chain_bytes}B_untweaked_gives_"
            f"{eff_classical_bits:.1f}b_classical/{eff_grover_bits:.1f}b_grover(<128/64)"
        )
    if not wots_is_tweaked and wots_chain_bytes < 32:
        warnings.append("UNTWEAKED_WOTS_BELOW_32B:prefer_full_32B_OP_SHA256_without_OP_CAT")

    if fts_ring_size_M is not None and (fts_ring_size_M <= 0 or (fts_ring_size_M & (fts_ring_size_M - 1)) != 0):
        violations.append(f"CLOSED_TRAP_NON_POWER_OF_TWO_FTS_RING:M={fts_ring_size_M}")
    if fts_middle_rounds_L is not None and fts_middle_rounds_L in (2, 4):
        violations.append(f"CLOSED_TRAP_FTS_MIDDLE_ROUNDS:L={fts_middle_rounds_L}")
    if fts_u_param is not None and fts_u_param < 16:
        violations.append(f"CLOSED_TRAP_FTS_SMALL_U:U={fts_u_param}<16")
    if use_smgrid_in_wots:
        violations.append("CLOSED_TRAP_SMGRID_IN_WOTS_CHAINS")
    if pkchain_k > 5:
        warnings.append(f"DIMINISHING_RETURNS_PKCHAIN:k={pkchain_k}>5")
    if bxmss_depth is not None and bxmss_depth > max_bxmss_depth_policy:
        violations.append(f"KEYGEN_DOS_BXMSS_DEPTH:{bxmss_depth}>{max_bxmss_depth_policy}")

    return {
        "safe": len(violations) == 0,
        "violations": violations,
        "warnings": warnings,
        "wots_security_model": {
            "evidence_class": "derived",
            "chain_bytes": wots_chain_bytes,
            "tweaked": wots_is_tweaked,
            "total_chain_links": total_chain_links,
            "rom_2_over_r_loss_bits": rom_chain_loss,
            "multitarget_loss_classical_bits": round(mt_loss_classical, 3),
            "effective_classical_bits": round(eff_classical_bits, 3),
            "effective_grover_bits": round(eff_grover_bits, 3),
        },
    }
