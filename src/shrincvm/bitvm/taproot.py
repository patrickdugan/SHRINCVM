"""Pure-Python Bitcoin BIP 340 Schnorr, BIP 341 Taproot, and BIP 342 Tapscript primitives.

Zero third-party dependencies (Python stdlib only). Intended strictly for
deterministic, unfunded regtest research fixtures with public synthetic keys.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Optional, Sequence

# secp256k1 domain parameters
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_G = (SECP_GX, SECP_GY)

# BIP 341 standard provably-unspendable NUMS internal key (lift_x(SHA256(uncompressed G)))
BIP341_NUMS_X = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

TAPSCRIPT_LEAF_VERSION = 0xC0

Point = Optional[tuple[int, int]]


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + msg).digest()


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def _point_mul(p: Point, n: int) -> Point:
    r: Point = None
    cur = p
    k = n % SECP_N
    while k > 0:
        if k & 1:
            r = _point_add(r, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return r


def lift_x(x_bytes: bytes) -> tuple[int, int]:
    if len(x_bytes) != 32:
        raise ValueError("x-only pubkey must be 32 bytes")
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP_P:
        raise ValueError("x >= p")
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        raise ValueError("x not on secp256k1")
    return (x, y if (y % 2 == 0) else SECP_P - y)


def xonly_pubkey(seckey: bytes) -> bytes:
    if not isinstance(seckey, bytes) or len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if not (1 <= d < SECP_N):
        raise ValueError("invalid seckey scalar")
    pt = _point_mul(SECP_G, d)
    if pt is None:
        raise ValueError("invalid public point")
    return pt[0].to_bytes(32, "big")


def schnorr_sign(msg32: bytes, seckey: bytes, aux_rand: bytes = bytes(32)) -> bytes:
    """Deterministic BIP 340 Schnorr signature (64 bytes)."""
    if not isinstance(msg32, bytes) or len(msg32) != 32:
        raise ValueError("msg32 must be 32 bytes")
    if not isinstance(seckey, bytes) or len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    if not isinstance(aux_rand, bytes) or len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < SECP_N):
        raise ValueError("invalid seckey scalar")
    P = _point_mul(SECP_G, d0)
    if P is None:
        raise ValueError("invalid public point")
    d = d0 if (P[1] % 2 == 0) else SECP_N - d0
    t = d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_rand), "big")
    px = P[0].to_bytes(32, "big")
    rand = tagged_hash("BIP0340/nonce", t.to_bytes(32, "big") + px + msg32)
    k0 = int.from_bytes(rand, "big") % SECP_N
    if k0 == 0:
        raise ValueError("degenerate nonce scalar")
    R = _point_mul(SECP_G, k0)
    if R is None:
        raise ValueError("invalid nonce point")
    k = k0 if (R[1] % 2 == 0) else SECP_N - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % SECP_N
    sig_s = (k + e * d) % SECP_N
    return rx + sig_s.to_bytes(32, "big")


def schnorr_verify(msg32: bytes, pubkey32: bytes, sig64: bytes) -> bool:
    if len(msg32) != 32 or len(pubkey32) != 32 or len(sig64) != 64:
        return False
    try:
        P = lift_x(pubkey32)
    except ValueError:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= SECP_P or s >= SECP_N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg32), "big") % SECP_N
    R = _point_add(_point_mul(SECP_G, s), _point_mul((P[0], SECP_P - P[1]), e))
    return R is not None and (R[1] % 2 == 0) and R[0] == r


def compact_size(n: int) -> bytes:
    if type(n) is not int or n < 0 or n > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"compact_size out of range: {n}")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def tapleaf_hash(script: bytes, leaf_version: int = TAPSCRIPT_LEAF_VERSION) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def tapbranch_hash(h1: bytes, h2: bytes) -> bytes:
    return tagged_hash("TapBranch", (h1 + h2) if h1 < h2 else (h2 + h1))


@dataclass(frozen=True)
class TapLeaf:
    name: str
    script: bytes
    leaf_version: int = TAPSCRIPT_LEAF_VERSION

    @property
    def leaf_hash(self) -> bytes:
        return tapleaf_hash(self.script, self.leaf_version)


@dataclass(frozen=True)
class TapTreeOutput:
    internal_key: bytes  # 32B x-only
    merkle_root: Optional[bytes]  # 32B or None for key-path only
    output_key: bytes  # 32B x-only tweaked Q
    output_parity: int  # 0 or 1
    script_pubkey: bytes  # OP_1 <32B Q>
    leaves: dict[str, TapLeaf]
    merkle_paths: dict[str, tuple[bytes, ...]]  # leaf_name -> sibling hashes bottom-up

    def control_block(self, leaf_name: str) -> bytes:
        leaf = self.leaves[leaf_name]
        header = (leaf.leaf_version & 0xFE) | (self.output_parity & 1)
        return bytes([header]) + self.internal_key + b"".join(self.merkle_paths[leaf_name])

    def address_bech32m(self, hrp: str = "bcrt") -> str:
        return encode_segwit_address(hrp, 1, self.output_key)


def tweak_pubkey(internal_key32: bytes, merkle_root: Optional[bytes]) -> tuple[bytes, int, int]:
    """Compute BIP 341 tweaked output key (output_x, parity, tweak_scalar)."""
    if merkle_root is not None and (not isinstance(merkle_root, bytes) or len(merkle_root) != 32):
        raise ValueError("merkle_root must be 32 bytes or None")
    P = lift_x(internal_key32)
    t_bytes = tagged_hash("TapTweak", internal_key32 + (merkle_root or b""))
    t = int.from_bytes(t_bytes, "big")
    if t >= SECP_N:
        raise ValueError("TapTweak scalar >= SECP_N")
    Q = _point_add(P, _point_mul(SECP_G, t))
    if Q is None:
        raise ValueError("tweaked pubkey is point at infinity")
    return Q[0].to_bytes(32, "big"), Q[1] & 1, t


def tweak_seckey(seckey32: bytes, merkle_root: Optional[bytes]) -> bytes:
    """Compute tweaked secret key for BIP 341 key-path spending (used for ECC residual negative control)."""
    if not isinstance(seckey32, bytes) or len(seckey32) != 32:
        raise ValueError("seckey32 must be 32 bytes")
    if merkle_root is not None and (not isinstance(merkle_root, bytes) or len(merkle_root) != 32):
        raise ValueError("merkle_root must be 32 bytes or None")
    d0 = int.from_bytes(seckey32, "big")
    if not (1 <= d0 < SECP_N):
        raise ValueError("invalid seckey scalar")
    P = _point_mul(SECP_G, d0)
    if P is None:
        raise ValueError("invalid public point")
    d = d0 if (P[1] % 2 == 0) else SECP_N - d0
    px = P[0].to_bytes(32, "big")
    t = int.from_bytes(tagged_hash("TapTweak", px + (merkle_root or b"")), "big")
    if t >= SECP_N:
        raise ValueError("TapTweak scalar >= SECP_N")
    tweaked = (d + t) % SECP_N
    if tweaked == 0:
        raise ValueError("tweaked seckey scalar is zero")
    return tweaked.to_bytes(32, "big")


def build_taptree(internal_key32: bytes, leaves: Sequence[TapLeaf]) -> TapTreeOutput:
    """Build balanced BIP 341 TapTree for arbitrary non-empty leaf list."""
    if not leaves:
        out_x, parity, _ = tweak_pubkey(internal_key32, None)
        return TapTreeOutput(
            internal_key=internal_key32,
            merkle_root=None,
            output_key=out_x,
            output_parity=parity,
            script_pubkey=b"\x51\x20" + out_x,
            leaves={},
            merkle_paths={},
        )

    seen_names: set[str] = set()
    for lf in leaves:
        if lf.name in seen_names:
            raise ValueError(f"duplicate TapLeaf name: {lf.name}")
        if type(lf.leaf_version) is not int or not (0 <= lf.leaf_version <= 0xFF) or (lf.leaf_version & 1) != 0:
            raise ValueError(f"invalid TapLeaf version: {lf.leaf_version}")
        seen_names.add(lf.name)

    # Represent each subtree as (hash, dict[leaf_name, list[sibling_hashes]])
    nodes: list[tuple[bytes, dict[str, list[bytes]]]] = [
        (lf.leaf_hash, {lf.name: []}) for lf in leaves
    ]
    while len(nodes) > 1:
        nxt: list[tuple[bytes, dict[str, list[bytes]]]] = []
        for i in range(0, len(nodes), 2):
            if i + 1 < len(nodes):
                h_l, map_l = nodes[i]
                h_r, map_r = nodes[i + 1]
                merged: dict[str, list[bytes]] = {}
                for k, v in map_l.items():
                    merged[k] = v + [h_r]
                for k, v in map_r.items():
                    merged[k] = v + [h_l]
                nxt.append((tapbranch_hash(h_l, h_r), merged))
            else:
                nxt.append(nodes[i])
        nodes = nxt

    root_hash, raw_paths = nodes[0]
    out_x, parity, _ = tweak_pubkey(internal_key32, root_hash)
    return TapTreeOutput(
        internal_key=internal_key32,
        merkle_root=root_hash,
        output_key=out_x,
        output_parity=parity,
        script_pubkey=b"\x51\x20" + out_x,
        leaves={lf.name: lf for lf in leaves},
        merkle_paths={k: tuple(v) for k, v in raw_paths.items()},
    )


# ---------------------------------------------------------------------------
# Bech32 / Bech32m encoding (BIP 173 / BIP 350)
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_segwit_address(hrp: str, witver: int, program: bytes) -> str:
    data = [witver] + _convertbits(program, 8, 5, True)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    const = _BECH32_CONST if witver == 0 else _BECH32M_CONST
    polymod = _bech32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


# ---------------------------------------------------------------------------
# SegWit v1 Transaction & BIP 341 Taproot Sighash
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TxIn:
    txid_hex: str  # display order (reversed on wire)
    vout: int
    sequence: int = 0xFFFFFFFD
    script_sig: bytes = b""


@dataclass(frozen=True)
class TxOut:
    value_sat: int
    script_pubkey: bytes


@dataclass(frozen=True)
class PrevOut:
    value_sat: int
    script_pubkey: bytes


def _txid_wire(txid_hex: str) -> bytes:
    raw = bytes.fromhex(txid_hex)
    if len(raw) != 32:
        raise ValueError(f"txid_hex must decode to 32 bytes, got {len(raw)}")
    return raw[::-1]


def serialize_tx_legacy(version: int, inputs: Sequence[TxIn], outputs: Sequence[TxOut], locktime: int = 0) -> bytes:
    parts = [struct.pack("<I", version), compact_size(len(inputs))]
    for inp in inputs:
        parts.append(_txid_wire(inp.txid_hex))
        parts.append(struct.pack("<I", inp.vout))
        parts.append(compact_size(len(inp.script_sig)) + inp.script_sig)
        parts.append(struct.pack("<I", inp.sequence))
    parts.append(compact_size(len(outputs)))
    for out in outputs:
        parts.append(struct.pack("<Q", out.value_sat))
        parts.append(compact_size(len(out.script_pubkey)) + out.script_pubkey)
    parts.append(struct.pack("<I", locktime))
    return b"".join(parts)


def serialize_tx_segwit(
    version: int,
    inputs: Sequence[TxIn],
    outputs: Sequence[TxOut],
    witnesses: Sequence[Sequence[bytes]],
    locktime: int = 0,
) -> bytes:
    if len(witnesses) != len(inputs):
        raise ValueError("witnesses length must equal inputs length")
    parts = [struct.pack("<I", version), b"\x00\x01", compact_size(len(inputs))]
    for inp in inputs:
        parts.append(_txid_wire(inp.txid_hex))
        parts.append(struct.pack("<I", inp.vout))
        parts.append(compact_size(len(inp.script_sig)) + inp.script_sig)
        parts.append(struct.pack("<I", inp.sequence))
    parts.append(compact_size(len(outputs)))
    for out in outputs:
        parts.append(struct.pack("<Q", out.value_sat))
        parts.append(compact_size(len(out.script_pubkey)) + out.script_pubkey)
    for wstack in witnesses:
        parts.append(compact_size(len(wstack)))
        for item in wstack:
            parts.append(compact_size(len(item)) + item)
    parts.append(struct.pack("<I", locktime))
    return b"".join(parts)


def tx_metrics(
    version: int,
    inputs: Sequence[TxIn],
    outputs: Sequence[TxOut],
    witnesses: Sequence[Sequence[bytes]],
    locktime: int = 0,
) -> dict[str, object]:
    base = serialize_tx_legacy(version, inputs, outputs, locktime)
    full = serialize_tx_segwit(version, inputs, outputs, witnesses, locktime)
    txid = hashlib.sha256(hashlib.sha256(base).digest()).digest()[::-1].hex()
    wtxid = hashlib.sha256(hashlib.sha256(full).digest()).digest()[::-1].hex()
    weight = len(base) * 3 + len(full)
    vsize = (weight + 3) // 4
    return {
        "txid": txid,
        "wtxid": wtxid,
        "base_bytes": len(base),
        "total_bytes": len(full),
        "weight": weight,
        "vsize": vsize,
        "raw_hex": full.hex(),
    }


def taproot_sighash(
    version: int,
    inputs: Sequence[TxIn],
    outputs: Sequence[TxOut],
    prevouts: Sequence[PrevOut],
    input_index: int,
    *,
    locktime: int = 0,
    hash_type: int = 0x00,
    leaf_hash: Optional[bytes] = None,
) -> bytes:
    """BIP 341 Taproot / Tapscript sighash (SIGHASH_DEFAULT=0x00 or SIGHASH_ALL=0x01)."""
    if hash_type not in (0x00, 0x01):
        raise ValueError(f"unsupported taproot hash_type: {hash_type}")
    if len(inputs) != len(prevouts):
        raise ValueError("inputs and prevouts length mismatch")
    if type(input_index) is not int or not (0 <= input_index < len(inputs)):
        raise ValueError(f"input_index out of range: {input_index}")
    if leaf_hash is not None and (not isinstance(leaf_hash, bytes) or len(leaf_hash) != 32):
        raise ValueError("leaf_hash must be 32 bytes")
    sha_prevouts = hashlib.sha256(
        b"".join(_txid_wire(i.txid_hex) + struct.pack("<I", i.vout) for i in inputs)
    ).digest()
    sha_amounts = hashlib.sha256(b"".join(struct.pack("<Q", p.value_sat) for p in prevouts)).digest()
    sha_scriptpubkeys = hashlib.sha256(
        b"".join(compact_size(len(p.script_pubkey)) + p.script_pubkey for p in prevouts)
    ).digest()
    sha_sequences = hashlib.sha256(b"".join(struct.pack("<I", i.sequence) for i in inputs)).digest()
    sha_outputs = hashlib.sha256(
        b"".join(
            struct.pack("<Q", o.value_sat) + compact_size(len(o.script_pubkey)) + o.script_pubkey
            for o in outputs
        )
    ).digest()

    ext_flag = 1 if leaf_hash is not None else 0
    spend_type = (ext_flag << 1) | 0  # no annex

    msg = bytearray()
    msg.append(0x00)  # epoch
    msg.append(hash_type)
    msg.extend(struct.pack("<I", version))
    msg.extend(struct.pack("<I", locktime))
    msg.extend(sha_prevouts)
    msg.extend(sha_amounts)
    msg.extend(sha_scriptpubkeys)
    msg.extend(sha_sequences)
    msg.extend(sha_outputs)
    msg.append(spend_type)
    msg.extend(struct.pack("<I", input_index))
    if leaf_hash is not None:
        msg.extend(leaf_hash)
        msg.append(0x00)  # key_version
        msg.extend(struct.pack("<I", 0xFFFFFFFF))  # codesep_pos
    return tagged_hash("TapSighash", bytes(msg))
