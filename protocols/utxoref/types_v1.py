"""Exact UTXORef V1 data structures, Merkle tree, and sweep verification.

Faithful Python port of `UTXO-Ref/bitvm3/utxo_referee/{types.js,merkle.js,verify.js}`
(zero third-party dependencies, Python 3.11+ stdlib only):
- `CommitmentPackage`: deterministic binary encoding & SHA-256 anchoring hash.
- `PayoutLeaf`: domain-separated (`UTXO_REFEREE_V1`) withdrawal leaf.
- `PayoutMerkleTree`: binary Merkle tree with `ZERO_HASH = SHA256(0^32)` padding.
- `SweepObject` & `verify_sweep`: enforces epoch binding, Merkle membership with
  strict per-sweep Merkle-position uniqueness (anti-double-claim), cap bound,
  and exact residual amount + destination scriptPubKey.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from typing import Any, Sequence

LEAF_TAG = b"UTXO_REFEREE_V1"
U64_MAX = (1 << 64) - 1
MAX_SPK_BYTES = 520
ZERO_HASH = hashlib.sha256(bytes(32)).digest()


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_pair(left: bytes, right: bytes) -> bytes:
    return _sha256(left + right)


def _copy_bytes(value: bytes | bytearray | memoryview | str, name: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        text = value.lower()
        if len(text) % 2 == 0 and all(c in "0123456789abcdef" for c in text):
            return bytes.fromhex(text)
    raise ValueError(f"{name} must be bytes or lowercase hexadecimal")


def _to_u64(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= U64_MAX):
        raise ValueError(f"{name} must fit u64")
    return value


def serialize_script_pubkey(spk: bytes | str) -> bytes:
    raw = _copy_bytes(spk, "scriptPubKey")
    if len(raw) > MAX_SPK_BYTES:
        raise ValueError(f"scriptPubKey exceeds max length ({MAX_SPK_BYTES} bytes)")
    return struct.pack("<H", len(raw)) + raw


@dataclass(frozen=True)
class CommitmentPackage:
    """UTXORef V1 on-chain settlement commitment package."""

    epoch_id: int
    withdrawal_root: bytes
    cap_sats: int
    residual_dest: bytes

    def __post_init__(self) -> None:
        epoch = _to_u64(self.epoch_id, "epoch_id")
        root = _copy_bytes(self.withdrawal_root, "withdrawal_root")
        cap = _to_u64(self.cap_sats, "cap_sats")
        dest = _copy_bytes(self.residual_dest, "residual_dest")
        if len(root) != 32:
            raise ValueError("withdrawal_root must be 32 bytes")
        if len(dest) > MAX_SPK_BYTES:
            raise ValueError(f"residual_dest exceeds {MAX_SPK_BYTES} bytes")
        object.__setattr__(self, "epoch_id", epoch)
        object.__setattr__(self, "withdrawal_root", root)
        object.__setattr__(self, "cap_sats", cap)
        object.__setattr__(self, "residual_dest", dest)

    def serialize(self) -> bytes:
        return (
            struct.pack("<Q", self.epoch_id)
            + self.withdrawal_root
            + struct.pack("<Q", self.cap_sats)
            + serialize_script_pubkey(self.residual_dest)
        )

    def digest(self) -> bytes:
        return _sha256(self.serialize())

    @classmethod
    def deserialize(cls, raw: bytes) -> "CommitmentPackage":
        if len(raw) < 50:
            raise ValueError("truncated CommitmentPackage")
        epoch_id = struct.unpack("<Q", raw[0:8])[0]
        withdrawal_root = raw[8:40]
        cap_sats = struct.unpack("<Q", raw[40:48])[0]
        spk_len = struct.unpack("<H", raw[48:50])[0]
        if len(raw) != 50 + spk_len:
            raise ValueError("CommitmentPackage trailing or truncated bytes")
        residual_dest = raw[50 : 50 + spk_len]
        return cls(
            epoch_id=epoch_id,
            withdrawal_root=withdrawal_root,
            cap_sats=cap_sats,
            residual_dest=residual_dest,
        )


@dataclass(frozen=True)
class PayoutLeaf:
    """UTXORef V1 withdrawal leaf bound to epoch, recipient scriptPubKey, and satoshi amount."""

    epoch_id: int
    recipient_script_pubkey: bytes
    amount_sats: int

    def __post_init__(self) -> None:
        epoch = _to_u64(self.epoch_id, "epoch_id")
        spk = _copy_bytes(self.recipient_script_pubkey, "recipient_script_pubkey")
        amt = _to_u64(self.amount_sats, "amount_sats")
        if len(spk) > MAX_SPK_BYTES:
            raise ValueError(f"recipient_script_pubkey exceeds {MAX_SPK_BYTES} bytes")
        object.__setattr__(self, "epoch_id", epoch)
        object.__setattr__(self, "recipient_script_pubkey", spk)
        object.__setattr__(self, "amount_sats", amt)

    def serialize(self) -> bytes:
        return (
            struct.pack("<Q", self.epoch_id)
            + struct.pack("<Q", self.amount_sats)
            + serialize_script_pubkey(self.recipient_script_pubkey)
        )

    def digest(self) -> bytes:
        return _sha256(LEAF_TAG + self.serialize())


@dataclass(frozen=True)
class MerkleProofV1:
    """Inclusion proof for a `PayoutLeaf` in `PayoutMerkleTree`."""

    siblings: tuple[bytes, ...]
    index: int

    def __post_init__(self) -> None:
        sibs = tuple(_copy_bytes(s, "sibling") for s in self.siblings)
        if not (1 <= len(sibs) <= 64):
            raise ValueError("proof depth must be 1..64")
        if any(len(s) != 32 for s in sibs):
            raise ValueError("each Merkle sibling must be 32 bytes")
        if isinstance(self.index, bool) or not isinstance(self.index, int) or self.index < 0:
            raise ValueError("proof index must be non-negative integer")
        object.__setattr__(self, "siblings", sibs)


@dataclass(frozen=True)
class PayoutOutput:
    recipient_script_pubkey: bytes
    amount_sats: int
    merkle_proof: MerkleProofV1

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "recipient_script_pubkey",
            _copy_bytes(self.recipient_script_pubkey, "recipient_script_pubkey"),
        )
        object.__setattr__(self, "amount_sats", _to_u64(self.amount_sats, "amount_sats"))


@dataclass(frozen=True)
class ResidualOutput:
    recipient_script_pubkey: bytes
    amount_sats: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "recipient_script_pubkey",
            _copy_bytes(self.recipient_script_pubkey, "recipient_script_pubkey"),
        )
        object.__setattr__(self, "amount_sats", _to_u64(self.amount_sats, "amount_sats"))


@dataclass(frozen=True)
class SweepObject:
    epoch_id_committed: int
    payout_outputs: tuple[PayoutOutput, ...]
    residual_output: ResidualOutput

    def __post_init__(self) -> None:
        object.__setattr__(self, "epoch_id_committed", _to_u64(self.epoch_id_committed, "epoch_id_committed"))
        object.__setattr__(self, "payout_outputs", tuple(self.payout_outputs))

    def total_payout_sats(self) -> int:
        return sum(o.amount_sats for o in self.payout_outputs)


class PayoutMerkleTree:
    """Exact UTXORef V1 binary Merkle tree with `ZERO_HASH` power-of-2 padding."""

    def __init__(self, leaves: Sequence[PayoutLeaf]) -> None:
        self.leaves = tuple(leaves)
        self.leaf_count = len(self.leaves)
        self.depth = max(1, math.ceil(math.log2(self.leaf_count or 1)))
        tree_size = 1 << self.depth

        zeros = [ZERO_HASH]
        for _ in range(self.depth):
            zeros.append(_hash_pair(zeros[-1], zeros[-1]))
        self.zero_hashes = tuple(zeros)

        leaf_hashes = [lf.digest() for lf in self.leaves]
        while len(leaf_hashes) < tree_size:
            leaf_hashes.append(self.zero_hashes[0])

        levels: list[list[bytes]] = [leaf_hashes]
        for level in range(self.depth):
            cur = levels[level]
            nxt: list[bytes] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if i + 1 < len(cur) else self.zero_hashes[level]
                nxt.append(_hash_pair(left, right))
            levels.append(nxt)
        self.levels = tuple(tuple(lv) for lv in levels)

    @property
    def root(self) -> bytes:
        return self.levels[self.depth][0]

    def get_proof(self, leaf_index: int) -> MerkleProofV1:
        if not (0 <= leaf_index < self.leaf_count):
            raise ValueError(f"invalid leaf index: {leaf_index}")
        siblings: list[bytes] = []
        idx = leaf_index
        for level in range(self.depth):
            sib_idx = idx ^ 1
            siblings.append(self.levels[level][sib_idx])
            idx >>= 1
        return MerkleProofV1(siblings=tuple(siblings), index=leaf_index)

    @staticmethod
    def verify_proof(leaf_hash: bytes, proof: MerkleProofV1, expected_root: bytes) -> bool:
        if len(leaf_hash) != 32 or len(expected_root) != 32:
            return False
        if not (1 <= len(proof.siblings) <= 64):
            return False
        if proof.index < 0 or proof.index >= (1 << len(proof.siblings)):
            return False
        cur = leaf_hash
        idx = proof.index
        for sib in proof.siblings:
            if len(sib) != 32:
                return False
            cur = _hash_pair(sib, cur) if (idx & 1) else _hash_pair(cur, sib)
            idx >>= 1
        return cur == expected_root


def verify_sweep(commitment: CommitmentPackage, sweep: SweepObject) -> dict[str, Any]:
    """Verify a UTXORef V1 sweep against a `CommitmentPackage` (Rules 1-4)."""
    if sweep.epoch_id_committed != commitment.epoch_id:
        return {
            "ok": False,
            "reason": f"EPOCH_MISMATCH:{sweep.epoch_id_committed}!={commitment.epoch_id}",
        }

    consumed_positions: set[tuple[int, int]] = set()
    proof_depth: int | None = None
    total_payout = 0

    for idx, output in enumerate(sweep.payout_outputs):
        depth = len(output.merkle_proof.siblings)
        if proof_depth is None:
            proof_depth = depth
        elif depth != proof_depth:
            return {"ok": False, "reason": f"INCONSISTENT_PROOF_DEPTH:payout_{idx}"}

        pos = (depth, output.merkle_proof.index)
        if pos in consumed_positions:
            return {"ok": False, "reason": f"DUPLICATE_MERKLE_POSITION:payout_{idx}"}

        leaf = PayoutLeaf(
            epoch_id=commitment.epoch_id,
            recipient_script_pubkey=output.recipient_script_pubkey,
            amount_sats=output.amount_sats,
        )
        if not PayoutMerkleTree.verify_proof(leaf.digest(), output.merkle_proof, commitment.withdrawal_root):
            return {"ok": False, "reason": f"INVALID_MERKLE_PROOF:payout_{idx}"}

        consumed_positions.add(pos)
        total_payout += output.amount_sats
        if total_payout > commitment.cap_sats:
            return {"ok": False, "reason": f"CAP_EXCEEDED:{total_payout}>{commitment.cap_sats}"}

    expected_residual = commitment.cap_sats - total_payout
    if sweep.residual_output.amount_sats != expected_residual:
        return {
            "ok": False,
            "reason": f"RESIDUAL_AMOUNT_MISMATCH:{sweep.residual_output.amount_sats}!={expected_residual}",
        }
    if sweep.residual_output.recipient_script_pubkey != commitment.residual_dest:
        return {"ok": False, "reason": "RESIDUAL_DEST_MISMATCH"}

    return {
        "ok": True,
        "epoch_id": commitment.epoch_id,
        "payout_count": len(sweep.payout_outputs),
        "total_payout_sats": total_payout,
        "residual_sats": expected_residual,
        "commitment_hash": commitment.digest().hex(),
    }
