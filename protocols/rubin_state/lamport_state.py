"""Faithful recreation of Jeremy Rubin's bitwise OP_SHA256 Lamport state scripts in Taproot.

Primary sources (verified verbatim from rubin.io):
1. Jeremy Rubin, "CheckSigFromStack for 5 Byte Values" (2021-07-02, PDF edition 2026-12-18):
   https://rubin.io/blog/2021/07/02/signing-5-bytes/
   - Bitwise Lamport hash-preimage state decoding via OP_SHA256 + weighted 1<<i OP_ADD.
   - Range / monotonicity bounding via OP_WITHIN and relative timelock binding via OP_CHECKSEQUENCEVERIFY.
   - Dual-preimage equivocation burn/slashing when any pair (K_i_0, K_i_1) is revealed.
2. Jeremy Rubin, "Quantum Proofing Bitcoin with a CAT" (2021-07-06):
   https://rubin.io/blog/2021/07/06/quantum-bitcoin/
   - Nesting 32-byte OP_SHA256 hash-based state scripts inside BIP-341 Tapscript trees with
     multiple one-time keys and explicit analysis of the BIP-341 key-path quantum residual.
3. Jeremy Rubin, "Fun with CSFS I" (2025-03-05):
   https://rubin.io/bitcoin/2025/03/05/csfs-fun/
   - NUMS-keypath Irreplaceable Irreusable Taproot Addresses with permissionless equivocation bonds.

Zero external pip dependencies (Python stdlib + src/shrincvm only).
"""

from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    CompiledTapscript,
    OP_0,
    OP_ADD,
    OP_CHECKSIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_IF,
    OP_SHA256,
    OP_SWAP,
    OP_VERIFY,
    OP_WITHIN,
    ScriptBuilder,
)

OP_CHECKSIGVERIFY = 0xAD

MAX_LAMPORT_STATE_BITS = 30  # 1 << 29 = 536,870,912 safely fits signed 4-byte CScriptNum


@dataclass(frozen=True)
class LamportStatePublicKey:
    """Public hash-pair commitments `(H(K_i_0), H(K_i_1))` for an `n_bits` Lamport state integer."""

    label: str
    n_bits: int
    bit_hashes: tuple[tuple[bytes, bytes], ...]  # index i -> (SHA256(K_i_0), SHA256(K_i_1))

    def __post_init__(self) -> None:
        if not (1 <= self.n_bits <= MAX_LAMPORT_STATE_BITS):
            raise ValueError(f"n_bits must be in 1..{MAX_LAMPORT_STATE_BITS}, got {self.n_bits}")
        if len(self.bit_hashes) != self.n_bits:
            raise ValueError("bit_hashes length must match n_bits")
        for h0, h1 in self.bit_hashes:
            if len(h0) != 32 or len(h1) != 32:
                raise ValueError("Lamport bit hashes must be 32-byte SHA-256 digests")

    @property
    def max_value(self) -> int:
        return (1 << self.n_bits) - 1

    def digest(self) -> str:
        h = hashlib.sha256(b"SHRINCVM/RUBIN-LAMPORT-PK/v1\x00" + self.label.encode("ascii"))
        for h0, h1 in self.bit_hashes:
            h.update(h0)
            h.update(h1)
        return h.hexdigest()


@dataclass(frozen=True)
class LamportStateSignature:
    """One-time Lamport preimage witness for an integer state value `0 <= value < 2**n_bits`."""

    label: str
    n_bits: int
    value: int
    preimages: tuple[bytes, ...]  # preimages[i] == K_i_{bit_i} for i = 0..n_bits-1

    def witness_items(self) -> list[bytes]:
        """Witness items ordered bottom-to-top `[K_{n-1}, ..., K_1, K_0]` (K_0 on top)."""
        return list(reversed(self.preimages))


@dataclass(frozen=True)
class LamportEquivocationWitness:
    """Permissionless bond-slashing witness exposing `(K_i_0, K_i_1)` at a differing bit `i`."""

    label: str
    bit_index: int
    value_a: int
    value_b: int
    preimage_0: bytes
    preimage_1: bytes

    def witness_items(self) -> list[bytes]:
        """Witness items bottom-to-top `[K_i_1, K_i_0]` for `compile_rubin_lamport_equivocation_slash`."""
        return [self.preimage_1, self.preimage_0]


class LamportStateKeypair:
    """Deterministic OP_SHA256 Lamport keypair reproducing Rubin (2021-07-02)."""

    def __init__(self, master_seed: bytes, label: str, n_bits: int = 16) -> None:
        if not (1 <= n_bits <= MAX_LAMPORT_STATE_BITS):
            raise ValueError(f"n_bits must be in 1..{MAX_LAMPORT_STATE_BITS}")
        self.label = label
        self.n_bits = n_bits
        secrets_pairs: list[tuple[bytes, bytes]] = []
        hash_pairs: list[tuple[bytes, bytes]] = []
        for i in range(n_bits):
            k0 = hashlib.sha256(
                b"SHRINCVM/RUBIN-LAMPORT-SK/v1\x00"
                + label.encode("ascii")
                + b"\x00"
                + struct.pack(">IB", i, 0)
                + master_seed
            ).digest()
            k1 = hashlib.sha256(
                b"SHRINCVM/RUBIN-LAMPORT-SK/v1\x00"
                + label.encode("ascii")
                + b"\x00"
                + struct.pack(">IB", i, 1)
                + master_seed
            ).digest()
            secrets_pairs.append((k0, k1))
            hash_pairs.append((hashlib.sha256(k0).digest(), hashlib.sha256(k1).digest()))
        self._secrets: tuple[tuple[bytes, bytes], ...] = tuple(secrets_pairs)
        self.public_key = LamportStatePublicKey(
            label=label,
            n_bits=n_bits,
            bit_hashes=tuple(hash_pairs),
        )

    def sign(self, value: int) -> LamportStateSignature:
        if not (0 <= value < (1 << self.n_bits)):
            raise ValueError(f"value {value} out of range for {self.n_bits}-bit Lamport key")
        pres = tuple(self._secrets[i][(value >> i) & 1] for i in range(self.n_bits))
        return LamportStateSignature(
            label=self.label,
            n_bits=self.n_bits,
            value=value,
            preimages=pres,
        )


def verify_lamport_state_signature(pk: LamportStatePublicKey, sig: LamportStateSignature) -> bool:
    """Public verifier reconstructing `value` from Lamport preimages and verifying every SHA-256 image."""
    if sig.n_bits != pk.n_bits or len(sig.preimages) != pk.n_bits:
        return False
    acc = 0
    for i, (pre, (h0, h1)) in enumerate(zip(sig.preimages, pk.bit_hashes)):
        if len(pre) != 32:
            return False
        dig = hashlib.sha256(pre).digest()
        if dig == h1:
            acc += 1 << i
        elif dig == h0:
            pass
        else:
            return False
    return acc == sig.value


def extract_lamport_equivocation(
    pk: LamportStatePublicKey,
    sig_a: LamportStateSignature,
    sig_b: LamportStateSignature,
) -> LamportEquivocationWitness | None:
    """Extract `(K_i_0, K_i_1)` slashing witness whenever one Lamport key signs two distinct values."""
    if sig_a.value == sig_b.value:
        return None
    if not (verify_lamport_state_signature(pk, sig_a) and verify_lamport_state_signature(pk, sig_b)):
        return None
    diff = sig_a.value ^ sig_b.value
    for i in range(pk.n_bits):
        if (diff >> i) & 1:
            bit_a = (sig_a.value >> i) & 1
            pre0 = sig_b.preimages[i] if bit_a == 1 else sig_a.preimages[i]
            pre1 = sig_a.preimages[i] if bit_a == 1 else sig_b.preimages[i]
            return LamportEquivocationWitness(
                label=pk.label,
                bit_index=i,
                value_a=sig_a.value,
                value_b=sig_b.value,
                preimage_0=pre0,
                preimage_1=pre1,
            )
    return None


def forge_reused_lamport_combination(
    pk: LamportStatePublicKey,
    sig_a: LamportStateSignature,
    sig_b: LamportStateSignature,
    target_value: int,
) -> LamportStateSignature:
    """Reproduce Rubin's (2021-07-02) reuse-forgery warning: signing `4` and `2` lets anyone forge `6`.

    Given valid signatures on `sig_a.value` and `sig_b.value`, any third party can assemble a
    valid signature on any `target_value` whose bits each appear in either `sig_a` or `sig_b`.
    """
    if not (verify_lamport_state_signature(pk, sig_a) and verify_lamport_state_signature(pk, sig_b)):
        raise ValueError("input signatures must be valid")
    if not (0 <= target_value < (1 << pk.n_bits)):
        raise ValueError("target_value out of range")
    forged: list[bytes] = []
    for i in range(pk.n_bits):
        want = (target_value >> i) & 1
        ba = (sig_a.value >> i) & 1
        bb = (sig_b.value >> i) & 1
        if want == ba:
            forged.append(sig_a.preimages[i])
        elif want == bb:
            forged.append(sig_b.preimages[i])
        else:
            raise ValueError(f"target bit {i}={want} not covered by ({sig_a.value}, {sig_b.value})")
    out = LamportStateSignature(pk.label, pk.n_bits, target_value, tuple(forged))
    assert verify_lamport_state_signature(pk, out)
    return out


def compile_rubin_lamport_state_script(
    pk: LamportStatePublicKey,
    *,
    min_state: int = 0,
    max_state: int | None = None,
    require_csv: bool = False,
    auth_xonly: bytes | None = None,
    leaf_name: str | None = None,
) -> CompiledTapscript:
    """Compile Rubin's exact bitwise OP_SHA256 Lamport state script into BIP-342 Tapscript.

    Exact script structure from https://rubin.io/blog/2021/07/02/signing-5-bytes/:
        [<auth_xonly> OP_CHECKSIGVERIFY]
        OP_0
        For i = 0 .. n_bits - 1:
            OP_SWAP OP_SHA256 OP_DUP <H(K_i_1)> OP_EQUAL
            OP_IF OP_DROP <1 << i> OP_ADD
            OP_ELSE <H(K_i_0)> OP_EQUALVERIFY
            OP_ENDIF
        [OP_DUP <min_state> <max_state + 1> OP_WITHIN OP_VERIFY OP_CHECKSEQUENCEVERIFY OP_DROP OP_1]
        or (when require_csv=False):
        [<min_state> <max_state + 1> OP_WITHIN]

    Witness layout (bottom -> top):
        [K_{n-1}, ..., K_1, K_0]                        (when auth_xonly is None)
        [K_{n-1}, ..., K_1, K_0, schnorr_sig]           (when auth_xonly is 32B x-only pubkey)
    """
    hi_incl = pk.max_value if max_state is None else max_state
    if not (0 <= min_state <= hi_incl <= pk.max_value):
        raise ValueError(f"invalid state bounds [{min_state}, {hi_incl}] for {pk.n_bits}-bit key")
    if auth_xonly is not None and len(auth_xonly) != 32:
        raise ValueError("auth_xonly must be 32-byte BIP-340 x-only pubkey")

    init_items = pk.n_bits + (1 if auth_xonly is not None else 0)
    sb = ScriptBuilder(initial_main=init_items)

    if auth_xonly is not None:
        sb.push_data(auth_xonly)
        sb.op(OP_CHECKSIGVERIFY, -2)

    # Accumulator = 0 on top of [K_{n-1}, ..., K_0]
    sb.op(OP_0, +1)

    for i, (h0, h1) in enumerate(pk.bit_hashes):
        # Stack: [..., K_i, acc]
        sb.op(OP_SWAP, 0)         # [..., acc, K_i]
        sb.op(OP_SHA256, 0)       # [..., acc, H(K_i)]
        sb.op(OP_DUP, +1)         # [..., acc, H(K_i), H(K_i)]
        sb.push_data(h1)          # [..., acc, H(K_i), H(K_i), H(K_i_1)]
        sb.op(OP_EQUAL, -1)       # [..., acc, H(K_i), is_one]
        sb.op(OP_IF, -1)          # [..., acc, H(K_i)]
        sb.op(OP_DROP, -1)        # [..., acc]
        sb.push_num(1 << i)       # [..., acc, 1<<i]
        sb.op(OP_ADD, -1)         # [..., acc + (1<<i)]
        sb.op(OP_ELSE, 0)         # Else branch starts from same [..., acc, H(K_i)] (height +1 vs IF end)
        # Note: ScriptBuilder tracks linear deltas; adjust manually around IF/ELSE so height stays exact:
        sb.main += 1              # restore H(K_i) on ELSE entry
        sb.push_data(h0)          # [..., acc, H(K_i), H(K_i_0)]
        sb.op(OP_EQUALVERIFY, -2) # [..., acc]
        sb.op(OP_ENDIF, 0)        # both branches converge at [..., acc']!

    # Stack now holds exact [decoded_state] (height == 1)
    assert sb.main == 1 and sb.alt == 0

    if require_csv:
        sb.op(OP_DUP, +1)
        sb.push_num(min_state)
        sb.push_num(hi_incl + 1)
        sb.op(OP_WITHIN, -2)
        sb.op(OP_VERIFY, -1)
        sb.op(OP_CHECKSEQUENCEVERIFY, 0)
        sb.op(OP_DROP, -1)
        sb.push_num(1)
    else:
        sb.push_num(min_state)
        sb.push_num(hi_incl + 1)
        sb.op(OP_WITHIN, -2)

    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(
        leaf_name or f"RUBIN_LAMPORT_STATE_{pk.label}",
        sb.to_bytes(),
        sb.peak_stack,
    )


def compile_rubin_lamport_equivocation_slash(
    pk: LamportStatePublicKey,
    bit_index: int,
    *,
    leaf_name: str | None = None,
) -> CompiledTapscript:
    """Permissionless Tapscript leaf slashing Lamport key reuse at bit `bit_index`.

    Directly implements Rubin (2021-07-02) & Rubin (2025-03-05):
    revealing BOTH `K_i_0` and `K_i_1` lets ANY permissionless watcher spend/slash the bond!

    Witness layout (bottom -> top): `[K_i_1, K_i_0]`
    """
    if not (0 <= bit_index < pk.n_bits):
        raise ValueError(f"bit_index {bit_index} out of range for {pk.n_bits}-bit key")
    h0, h1 = pk.bit_hashes[bit_index]
    sb = ScriptBuilder(initial_main=2)
    sb.op(OP_SHA256, 0)
    sb.push_data(h0)
    sb.op(OP_EQUALVERIFY, -2)
    sb.op(OP_SHA256, 0)
    sb.push_data(h1)
    sb.op(OP_EQUAL, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(
        leaf_name or f"SLASH_LAMPORT_BIT_{bit_index:02d}",
        sb.to_bytes(),
        sb.peak_stack,
    )


def lamport_script_metrics(pk: LamportStatePublicKey, compiled: CompiledTapscript) -> dict[str, Any]:
    """Return exact script and witness size accounting matching Rubin (2021-07-02)."""
    return {
        "label": pk.label,
        "n_bits": pk.n_bits,
        "script_bytes": compiled.size_bytes,
        "peak_stack": compiled.peak_stack,
        "witness_preimages_bytes": pk.n_bits * 33,  # 1B length prefix + 32B SHA-256 preimage per bit
        "bytes_per_bit_script": round(compiled.size_bytes / pk.n_bits, 2),
    }
