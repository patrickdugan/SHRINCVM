"""Deterministic SHRINCS seed derivation, recovery subaccounts, and self-explaining pk_seed.

Synthesizes three Delving Bitcoin wallet standards into a single safe API:
1. Delving #3583 ("Deriving SHRINCS keys from a BIP39 seed phrase"):
   - Binds `sf_structure` / `profile_id` and `subaccount_id` into key material derivation
     so changing tree shape NEVER reuses WOTS+C secret preimages.
   - Restoring a seed restores key material, NEVER state counters.
2. Delving #3666 ("SHRINCS: subaccounts for stateful signatures after a seed restore"):
   - Genesis device uses `GENESIS_SUBACCOUNT_ID = bytes(32)` (0'/0' equivalent).
   - Restored devices draw a fresh **256-bit signer-generated random `subaccount_id`**
     (upgraded from 62-bit per #3666 birthday-collision review, plus deterministic 62-bit
     `(g1', g2')` projection for BIP-32/HWI display paths `m/360'/coin'/acct'/g1'/g2'`).
   - Encodes/decodes seed-masked AND HMAC-authenticated `OP_RETURN` subaccount
     announcements so restoring wallets discover prior subaccounts without linking them
     to chain observers, enforcing a 6-confirmation readiness gate before vending fresh
     stateful (~600 B) receive addresses.
3. Delving #3810 ("SHRINCS/SLH-DSA: How to 'Splain your RandGen"):
   - Embeds an invertible 128-bit keyed permutation (6-round SHA-256 Feistel PRP, zero
     third-party dependencies) directly in `pk_seed` (16 B) encoding
     `(account[16b] || change[1b] || child[31b] || shape[8b] || param[8b] || zeros[64b])`
     for O(1) reverse key-origin lookup at ZERO extra witness bytes, gated by strict
     policy validation BEFORE key generation to prevent adversarial BXMSS depth DoS.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from typing import Any

from .profiles import (
    FXMSS_SHAPE_ASYMMETRIC,
    FXMSS_SHAPE_BALANCED,
    FXMSS_SHAPE_UNBALANCED,
    FxmssProfile,
    PROFILE_BY_ID,
    ProfileError,
    build_bxmss_profile,
    build_uxmss_profile,
)

GENESIS_SUBACCOUNT_ID = bytes(32)
ANNOUNCEMENT_MAGIC = b"SHRS"  # 4-byte unmasked magic inside seed-masked OP_RETURN payload
DEFAULT_CONFIRMATION_THRESHOLD = 6
DEFAULT_MAX_BXMSS_DEPTH = 12


class DerivationError(ValueError):
    """Raised on invalid derivation parameters, policy violations, or malformed announcements."""


def _hkdf_like(key: bytes, domain: bytes, data: bytes) -> bytes:
    return hmac.new(key, domain + b"\x00" + data, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Invertible 128-bit Keyed Block Permutation (6-round SHA-256 Feistel PRP)
# Zero third-party deps; semantically identical role to AES-256 single-block
# in Delving #3810 (`pk_seed` reverse lookup).
# ---------------------------------------------------------------------------

def _feistel_encrypt_16(key32: bytes, block16: bytes) -> bytes:
    if len(key32) != 32 or len(block16) != 16:
        raise DerivationError("BAD_BLOCK_OR_KEY_LEN")
    left, right = block16[:8], block16[8:]
    for r in range(6):
        f = hmac.new(key32, b"SHRINCS/PKSEED-PRP/v1\x00" + bytes([r]) + right, hashlib.sha256).digest()[:8]
        nxt = bytes(a ^ b for a, b in zip(left, f))
        left, right = right, nxt
    return left + right


def _feistel_decrypt_16(key32: bytes, block16: bytes) -> bytes:
    if len(key32) != 32 or len(block16) != 16:
        raise DerivationError("BAD_BLOCK_OR_KEY_LEN")
    left, right = block16[:8], block16[8:]
    for r in range(5, -1, -1):
        f = hmac.new(key32, b"SHRINCS/PKSEED-PRP/v1\x00" + bytes([r]) + left, hashlib.sha256).digest()[:8]
        prev = bytes(a ^ b for a, b in zip(right, f))
        left, right = prev, left
    return left + right


@dataclass(frozen=True)
class KeyOrigin:
    """Complete deterministic origin of a derived SHRINCS keypair."""

    network: str
    subaccount_id: bytes  # 32B (GENESIS_SUBACCOUNT_ID or 256-bit random signer ID)
    account: int          # 0..65535
    change: int           # 0 (receive) or 1 (change)
    child_index: int      # 0..2^31 - 1
    shape_byte: int
    param_byte: int

    def __post_init__(self) -> None:
        if self.network not in ("mainnet", "testnet", "signet", "regtest"):
            raise DerivationError(f"BAD_NETWORK:{self.network}")
        if len(self.subaccount_id) != 32:
            raise DerivationError("SUBACCOUNT_ID_MUST_BE_32B")
        if not (0 <= self.account < (1 << 16)):
            raise DerivationError("ACCOUNT_RANGE")
        if self.change not in (0, 1):
            raise DerivationError("CHANGE_BIT")
        if not (0 <= self.child_index < (1 << 31)):
            raise DerivationError("CHILD_INDEX_RANGE")
        if not (0 <= self.shape_byte <= 255 and 0 <= self.param_byte <= 255):
            raise DerivationError("STRUCTURE_BYTE_RANGE")

    @property
    def g1_g2_hardened(self) -> tuple[int, int]:
        """62-bit hardened (g1, g2) projection compatible with Delving #3666 m/360'/.../g1'/g2'."""
        if self.subaccount_id == GENESIS_SUBACCOUNT_ID:
            return (0, 0)
        v = int.from_bytes(self.subaccount_id[:8], "big")
        return ((v >> 31) & 0x7FFFFFFF, v & 0x7FFFFFFF)

    @property
    def display_path(self) -> str:
        coin_type = 0 if self.network == "mainnet" else 1
        g1, g2 = self.g1_g2_hardened
        return f"m/360'/{coin_type}'/{self.account}'/{g1}'/{g2}'/{self.change}'/{self.child_index}'"

    def pack_8bytes(self) -> bytes:
        """Pack (account[16b] || change[1b] || child[31b] || shape[8b] || param[8b]) big-endian."""
        ch_child = (self.change << 31) | self.child_index
        return struct.pack(">HIBB", self.account, ch_child, self.shape_byte, self.param_byte)

    @classmethod
    def unpack_8bytes(cls, data8: bytes, *, network: str, subaccount_id: bytes) -> "KeyOrigin":
        if len(data8) != 8:
            raise DerivationError("ORIGIN_MUST_BE_8B")
        account, ch_child, shape_byte, param_byte = struct.unpack(">HIBB", data8)
        change = (ch_child >> 31) & 1
        child_index = ch_child & 0x7FFFFFFF
        return cls(
            network=network,
            subaccount_id=subaccount_id,
            account=account,
            change=change,
            child_index=child_index,
            shape_byte=shape_byte,
            param_byte=param_byte,
        )


def resolve_profile_from_structure(
    shape_byte: int,
    param_byte: int,
    *,
    max_bxmss_depth: int = DEFAULT_MAX_BXMSS_DEPTH,
    max_uxmss_depth: int = 255,
) -> FxmssProfile:
    """Validate (shape_byte, param_byte) against strict DoS policy BEFORE keygen (Delving #3810)."""
    if shape_byte == FXMSS_SHAPE_UNBALANCED:
        if not (1 <= param_byte <= max_uxmss_depth):
            raise DerivationError(f"POLICY_REJECT_UXMSS_DEPTH:{param_byte}")
        return build_uxmss_profile(param_byte)
    if shape_byte == FXMSS_SHAPE_BALANCED:
        if not (1 <= param_byte <= max_bxmss_depth):
            raise DerivationError(f"POLICY_REJECT_BXMSS_DEPTH:{param_byte}>max({max_bxmss_depth})")
        return build_bxmss_profile(param_byte, max_allowed_depth=max_bxmss_depth)
    if shape_byte == FXMSS_SHAPE_ASYMMETRIC:
        prof = PROFILE_BY_ID.get(param_byte)
        if prof is None:
            raise DerivationError(f"UNKNOWN_ASYMMETRIC_PROFILE_ID:{param_byte}")
        return prof
    raise DerivationError(f"UNKNOWN_FXMSS_SHAPE:{shape_byte}")


class DeterministicKeyDeriver:
    """Wallet root key deriver supporting recovery subaccounts & zero-overhead pk_seed lookup."""

    def __init__(
        self,
        master_seed: bytes,
        *,
        network: str = "regtest",
        wallet_policy_tag: bytes = b"SHRINCS-WALLET-V1",
        max_bxmss_depth: int = DEFAULT_MAX_BXMSS_DEPTH,
    ) -> None:
        if len(master_seed) < 32:
            raise DerivationError("MASTER_SEED_TOO_SHORT")
        if network not in ("mainnet", "testnet", "signet", "regtest"):
            raise DerivationError(f"BAD_NETWORK:{network}")
        self._master_seed = master_seed
        self.network = network
        self.wallet_policy_tag = wallet_policy_tag
        self.max_bxmss_depth = max_bxmss_depth
        scope = network.encode("ascii") + b"\x00" + wallet_policy_tag
        self._k_announce = _hkdf_like(master_seed, b"SHRINCS/SUBACCOUNT-ANNOUNCE/v1", scope)

    def _subaccount_keys(self, subaccount_id: bytes) -> tuple[bytes, bytes]:
        if len(subaccount_id) != 32:
            raise DerivationError("SUBACCOUNT_ID_MUST_BE_32B")
        scope = self.network.encode("ascii") + b"\x00" + self.wallet_policy_tag + b"\x00" + subaccount_id
        k_loc = _hkdf_like(self._master_seed, b"SHRINCS/K-LOC/v1", scope)
        k_sign = _hkdf_like(self._master_seed, b"SHRINCS/K-SIGN/v1", scope)
        return k_loc, k_sign

    def derive_seed48(self, origin: KeyOrigin) -> bytes:
        """Derive 48-byte `(sk_seed || sk_prf || pk_seed)` with self-explaining `pk_seed`."""
        if origin.network != self.network:
            raise DerivationError("NETWORK_MISMATCH")
        # Enforce policy BEFORE deriving key material
        resolve_profile_from_structure(
            origin.shape_byte, origin.param_byte, max_bxmss_depth=self.max_bxmss_depth
        )
        k_loc, k_sign = self._subaccount_keys(origin.subaccount_id)
        d8 = origin.pack_8bytes()
        # Self-explaining pk_seed: PRP(K_loc, d8 || zeros(8)) -> 64-bit zero check!
        pk_seed = _feistel_encrypt_16(k_loc, d8 + bytes(8))
        # Secret material bound to d8 (which includes shape_byte & param_byte) and subaccount_id
        sk_material = hmac.new(k_sign, b"SHRINCS/SK-MATERIAL/v1\x00" + d8, hashlib.sha256).digest()
        return sk_material + pk_seed

    def reverse_lookup_pk_seed(
        self,
        pk_seed: bytes,
        candidate_subaccounts: list[bytes] | tuple[bytes, ...],
    ) -> tuple[KeyOrigin, FxmssProfile] | None:
        """O(1) per subaccount reverse lookup of derivation path and tree profile from `pk_seed`.

        Validates the 64-bit zero check AND enforces local BXMSS depth DoS policy BEFORE
        returning a profile so adversarial keys cannot trigger unbounded keygen.
        """
        if len(pk_seed) != 16:
            return None
        for sub_id in candidate_subaccounts:
            k_loc, _ = self._subaccount_keys(sub_id)
            pt = _feistel_decrypt_16(k_loc, pk_seed)
            if pt[8:] != bytes(8):
                continue
            try:
                origin = KeyOrigin.unpack_8bytes(pt[:8], network=self.network, subaccount_id=sub_id)
                profile = resolve_profile_from_structure(
                    origin.shape_byte, origin.param_byte, max_bxmss_depth=self.max_bxmss_depth
                )
                return origin, profile
            except (DerivationError, ProfileError):
                continue
        return None

    # -----------------------------------------------------------------------
    # Delving #3666: Masked + Authenticated On-Chain Subaccount Announcements
    # -----------------------------------------------------------------------

    def encode_subaccount_announcement(
        self,
        subaccount_id: bytes,
        anchor_outpoint: tuple[str, int],
        *,
        compact_12b: bool = False,
    ) -> bytes:
        """Create a seed-masked, HMAC-authenticated OP_RETURN announcement payload.

        - Full mode (44 bytes, default): `masked(MAGIC[4] || subaccount_id[32] || mac8[8])`
          giving full 256-bit collision resistance AND 64-bit authentication against spoofed IDs!
        - Compact 12-byte mode (Delving #3666 wire demo): `masked(g1[4] || g2[4] || mac4[4])`.
        Masked with `H(K_announce || txid_bytes || vout_le4)` so chain observers cannot correlate
        announcements across transactions while any restoring wallet scanning its spends detects it.
        """
        if len(subaccount_id) != 32 or subaccount_id == GENESIS_SUBACCOUNT_ID:
            raise DerivationError("ANNOUNCE_REQUIRES_NON_GENESIS_32B_SUBACCOUNT")
        txid_hex, vout = anchor_outpoint
        txid_bytes = bytes.fromhex(txid_hex)
        if len(txid_bytes) != 32 or not (0 <= vout < (1 << 32)):
            raise DerivationError("BAD_ANCHOR_OUTPOINT")
        outpoint_bytes = txid_bytes + struct.pack("<I", vout)

        if compact_12b:
            v = int.from_bytes(subaccount_id[:8], "big")
            g1, g2 = (v >> 31) & 0x7FFFFFFF, v & 0x7FFFFFFF
            body = struct.pack(">II", g1, g2)
            mac4 = hmac.new(self._k_announce, b"MAC12\x00" + outpoint_bytes + body, hashlib.sha256).digest()[:4]
            plain = body + mac4
            mask = hmac.new(self._k_announce, b"MASK12\x00" + outpoint_bytes, hashlib.sha256).digest()[:12]
        else:
            mac8 = hmac.new(self._k_announce, b"MAC44\x00" + outpoint_bytes + subaccount_id, hashlib.sha256).digest()[:8]
            plain = ANNOUNCEMENT_MAGIC + subaccount_id + mac8
            m1 = hmac.new(self._k_announce, b"MASK44-A\x00" + outpoint_bytes, hashlib.sha256).digest()
            m2 = hmac.new(self._k_announce, b"MASK44-B\x00" + outpoint_bytes, hashlib.sha256).digest()[:12]
            mask = m1 + m2

        return bytes(a ^ b for a, b in zip(plain, mask))

    def decode_subaccount_announcement(
        self,
        op_return_payload: bytes,
        anchor_outpoint: tuple[str, int],
    ) -> dict[str, Any] | None:
        """Unmask and authenticate an on-chain OP_RETURN announcement. Returns None if not ours or forged."""
        txid_hex, vout = anchor_outpoint
        txid_bytes = bytes.fromhex(txid_hex)
        if len(txid_bytes) != 32 or not (0 <= vout < (1 << 32)):
            return None
        outpoint_bytes = txid_bytes + struct.pack("<I", vout)

        if len(op_return_payload) == 44:
            m1 = hmac.new(self._k_announce, b"MASK44-A\x00" + outpoint_bytes, hashlib.sha256).digest()
            m2 = hmac.new(self._k_announce, b"MASK44-B\x00" + outpoint_bytes, hashlib.sha256).digest()[:12]
            plain = bytes(a ^ b for a, b in zip(op_return_payload, m1 + m2))
            if plain[:4] != ANNOUNCEMENT_MAGIC:
                return None
            sub_id = plain[4:36]
            mac8 = plain[36:44]
            exp_mac8 = hmac.new(self._k_announce, b"MAC44\x00" + outpoint_bytes + sub_id, hashlib.sha256).digest()[:8]
            if not hmac.compare_digest(mac8, exp_mac8):
                return None
            return {"mode": "full_256bit", "subaccount_id": sub_id, "authenticated": True}

        if len(op_return_payload) == 12:
            mask = hmac.new(self._k_announce, b"MASK12\x00" + outpoint_bytes, hashlib.sha256).digest()[:12]
            plain = bytes(a ^ b for a, b in zip(op_return_payload, mask))
            body, mac4 = plain[:8], plain[8:12]
            exp_mac4 = hmac.new(self._k_announce, b"MAC12\x00" + outpoint_bytes + body, hashlib.sha256).digest()[:4]
            if not hmac.compare_digest(mac4, exp_mac4):
                return None
            g1, g2 = struct.unpack(">II", body)
            return {"mode": "compact_62bit", "g1": g1, "g2": g2, "authenticated": True}

        return None


@dataclass
class SubaccountPolicyState:
    """Tracks local device subaccount ownership & 6-confirmation readiness (Delving #3666)."""

    own_subaccount_id: bytes
    is_restored_device: bool
    known_foreign_subaccounts: set[bytes]
    announcement_confirmations: int = 0
    required_confirmations: int = DEFAULT_CONFIRMATION_THRESHOLD

    @classmethod
    def new_genesis(cls) -> "SubaccountPolicyState":
        return cls(
            own_subaccount_id=GENESIS_SUBACCOUNT_ID,
            is_restored_device=False,
            known_foreign_subaccounts=set(),
            announcement_confirmations=DEFAULT_CONFIRMATION_THRESHOLD,
        )

    @classmethod
    def new_restored(
        cls,
        *,
        discovered_prior_subaccounts: list[bytes] | tuple[bytes, ...] = (),
        entropy32: bytes | None = None,
        required_confirmations: int = DEFAULT_CONFIRMATION_THRESHOLD,
    ) -> "SubaccountPolicyState":
        """Create a restored device state with a fresh signer-generated 256-bit subaccount ID.

        Never accepts an external third-party subaccount ID in production; `entropy32` is solely
        for deterministic test fixtures.
        """
        prior = set(discovered_prior_subaccounts) | {GENESIS_SUBACCOUNT_ID}
        sub_id = entropy32 if entropy32 is not None else secrets.token_bytes(32)
        if len(sub_id) != 32 or sub_id in prior:
            raise DerivationError("SUBACCOUNT_ID_COLLISION_OR_INVALID")
        return cls(
            own_subaccount_id=sub_id,
            is_restored_device=True,
            known_foreign_subaccounts=prior,
            announcement_confirmations=0,
            required_confirmations=required_confirmations,
        )

    def can_vend_stateful_receive_address(self) -> bool:
        """Restored devices MUST wait >= 6 confirmations on their announcement before vending receive addresses."""
        if not self.is_restored_device:
            return True
        return self.announcement_confirmations >= self.required_confirmations

    def signing_mode_for_subaccount(self, coin_subaccount_id: bytes) -> str:
        """Return 'stateful' ONLY for coins owned by this device's own subaccount; else 'stateless_fallback'."""
        if coin_subaccount_id == self.own_subaccount_id:
            return "stateful"
        return "stateless_fallback"

    def record_announcement_confirmations(self, confirmations: int) -> None:
        if confirmations < 0:
            raise DerivationError("NEGATIVE_CONFIRMATIONS")
        self.announcement_confirmations = confirmations
