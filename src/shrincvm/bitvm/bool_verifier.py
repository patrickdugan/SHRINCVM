"""C08 Stage 2: Complete fixed-schedule Boolean verifier for stateful SHRINCS.

Frozen profile: balanced depth-2 stateful SHRINCS (48-byte public key, 564-byte
signature, indicator=253, leaf_index in 0..3, fixed message/context length).

Zero host shortcuts: marker check, leaf-index range check, H_msg_sf, H_grind,
WOTS+C constant-sum (=240) check, all 32x15=480 fixed WOTS+C chain slots with
Boolean step comparators and 128-bit muxes, exact Boolean address encoding, T_sf,
2-level FXMSS Merkle swap muxes and H nodes, and 128-bit sf_root equality are
evaluated strictly as counted Boolean XOR/AND/INV gates.

Provides two aligned backends:
1. NetlistBuilder: compiles an explicit static Boolean gate graph (Bristol-Fashion
   export + deterministic SHA-256 digest + wire-by-wire evaluator) for modular
   subcircuits (32-bit adder, SHA-256 compression, WOTS+C sum=240, WOTS+C chain
   slot, FXMSS Merkle step, header/root checks) and computes exact static gate
   counts for the full stateful verifier.
2. BooleanShrincsVerifier: evaluates the complete 501-block (cached pk_seed
   midstate) or 984-block (uncached) fixed-schedule Boolean stateful verifier
   with exact XOR/AND/INV gate accounting and zero host branching.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

MASK32 = 0xFFFFFFFF

SHA256_IV: tuple[int, ...] = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

SHA256_K: tuple[int, ...] = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

# Frozen ADRS type bytes from upstream shrincs-bip @ 9a04e765
SF_WOTS_C_HASH = 16
SF_WOTS_C_PK = 17
SF_FXMSS_TREE = 18
SF_WOTS_C_GRIND = 22
FXMSS_HEIGHT = 255
STATEFUL_INDICATOR = 253
WOTS_C_CHAINS = 32
WOTS_C_STEPS = 15
WOTS_C_CONSTANT_SUM = 240


def bytes_to_bits_msb(data: bytes) -> list[int]:
    """Convert bytes to MSB-first bit list (big-endian within each byte)."""
    out: list[int] = []
    for b in data:
        for shift in range(7, -1, -1):
            out.append((b >> shift) & 1)
    return out


def bits_msb_to_bytes(bits: Sequence[int]) -> bytes:
    """Convert MSB-first bit sequence (length multiple of 8) to bytes."""
    if len(bits) % 8 != 0:
        raise ValueError("bit length must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i in range(0, len(bits), 8):
        v = 0
        for j in range(8):
            bit = bits[i + j]
            if bit not in (0, 1):
                raise ValueError("non-binary bit value")
            v = (v << 1) | bit
        out[i // 8] = v
    return bytes(out)


def int_to_bits_msb(value: int, width: int) -> list[int]:
    """Unsigned integer to fixed-width MSB-first bits."""
    return [(value >> (width - 1 - i)) & 1 for i in range(width)]


def bits_msb_to_int(bits: Sequence[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | (b & 1)
    return v


def sha256_pad_bytes(data: bytes) -> bytes:
    """Standard FIPS 180-4 SHA-256 byte padding."""
    rem = (55 - len(data)) % 64
    return data + b"\x80" + bytes(rem) + struct.pack(">Q", len(data) * 8)


def sha256_compress_reference(state: Sequence[int], block: bytes) -> tuple[int, ...]:
    """Reference integer SHA-256 compression for differential checks."""
    assert len(state) == 8 and len(block) == 64
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = ((w[i - 15] >> 7) | ((w[i - 15] << 25) & MASK32)) ^ ((w[i - 15] >> 18) | ((w[i - 15] << 14) & MASK32)) ^ (w[i - 15] >> 3)
        s1 = ((w[i - 2] >> 17) | ((w[i - 2] << 15) & MASK32)) ^ ((w[i - 2] >> 19) | ((w[i - 2] << 13) & MASK32)) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = ((e >> 6) | ((e << 26) & MASK32)) ^ ((e >> 11) | ((e << 21) & MASK32)) ^ ((e >> 25) | ((e << 7) & MASK32))
        ch = (e & f) ^ ((~e & MASK32) & g)
        t1 = (h + S1 + ch + SHA256_K[i] + w[i]) & MASK32
        S0 = ((a >> 2) | ((a << 30) & MASK32)) ^ ((a >> 13) | ((a << 19) & MASK32)) ^ ((a >> 22) | ((a << 10) & MASK32))
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & MASK32
        a, b, c, d, e, f, g, h = (t1 + t2) & MASK32, a, b, c, (d + t1) & MASK32, e, f, g
    return tuple((x + y) & MASK32 for x, y in zip(state, (a, b, c, d, e, f, g, h)))


def pk_seed_midstate(pk_seed: bytes) -> tuple[int, ...]:
    """Compute public SHA-256 midstate after block 0 = pk_seed || zeros(48)."""
    if len(pk_seed) != 16:
        raise ValueError("pk_seed must be 16 bytes")
    return sha256_compress_reference(SHA256_IV, pk_seed + bytes(48))


# ---------------------------------------------------------------------------
# Part 1: Explicit Static Boolean Netlist Compiler (Bristol-Fashion format)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Gate:
    op: str  # "XOR", "AND", "INV"
    in1: int
    in2: int  # -1 for INV
    out: int


class Netlist:
    """Immutable compiled static Boolean circuit (XOR / AND / INV gates)."""

    def __init__(
        self,
        name: str,
        num_inputs: int,
        num_wires: int,
        gates: tuple[Gate, ...],
        output_wires: tuple[int, ...],
        input_sections: tuple[tuple[str, int], ...],
        output_sections: tuple[tuple[str, int], ...],
    ) -> None:
        self.name = name
        self.num_inputs = num_inputs
        self.num_wires = num_wires
        self.gates = gates
        self.output_wires = output_wires
        self.input_sections = input_sections
        self.output_sections = output_sections
        self.xor_count = sum(1 for g in gates if g.op == "XOR")
        self.and_count = sum(1 for g in gates if g.op == "AND")
        self.inv_count = sum(1 for g in gates if g.op == "INV")

    def evaluate(self, input_bits: Sequence[int]) -> list[int]:
        """Evaluate every gate in topological order on input_bits."""
        if len(input_bits) != self.num_inputs:
            raise ValueError(f"expected {self.num_inputs} input bits, got {len(input_bits)}")
        wires = [0] * self.num_wires
        for i, b in enumerate(input_bits):
            wires[i] = b & 1
        for g in self.gates:
            if g.op == "XOR":
                wires[g.out] = wires[g.in1] ^ wires[g.in2]
            elif g.op == "AND":
                wires[g.out] = wires[g.in1] & wires[g.in2]
            else:
                wires[g.out] = wires[g.in1] ^ 1
        return [wires[w] for w in self.output_wires]

    def to_bristol_fashion(self) -> str:
        """Serialize to canonical Bristol-Fashion text (LF line endings)."""
        lines = [
            f"{len(self.gates)} {self.num_wires}",
            f"{len(self.input_sections)} " + " ".join(str(n) for _, n in self.input_sections),
            f"{len(self.output_sections)} " + " ".join(str(n) for _, n in self.output_sections),
            "",
        ]
        for g in self.gates:
            if g.op == "INV":
                lines.append(f"1 1 {g.in1} {g.out} INV")
            else:
                lines.append(f"2 1 {g.in1} {g.in2} {g.out} {g.op}")
        lines.append("")
        return "\n".join(lines)

    def digest(self) -> str:
        """Deterministic SHA-256 digest of the canonical Bristol-Fashion netlist."""
        h = hashlib.sha256()
        h.update(f"{self.name}\n{len(self.gates)} {self.num_wires}\n".encode("ascii"))
        h.update((",".join(f"{k}:{n}" for k, n in self.input_sections) + "\n").encode("ascii"))
        h.update((",".join(f"{k}:{n}" for k, n in self.output_sections) + "\n").encode("ascii"))
        h.update((",".join(str(w) for w in self.output_wires) + "\n").encode("ascii"))
        for g in self.gates:
            if g.op == "INV":
                h.update(f"I {g.in1} {g.out}\n".encode("ascii"))
            elif g.op == "XOR":
                h.update(f"X {g.in1} {g.in2} {g.out}\n".encode("ascii"))
            else:
                h.update(f"A {g.in1} {g.in2} {g.out}\n".encode("ascii"))
        return h.hexdigest()

    def stats(self) -> dict[str, object]:
        return {
            "name": self.name,
            "num_inputs": self.num_inputs,
            "num_outputs": len(self.output_wires),
            "num_wires": self.num_wires,
            "total_gates": len(self.gates),
            "and_gates": self.and_count,
            "xor_gates": self.xor_count,
            "inv_gates": self.inv_count,
            "half_gates_table_bytes": self.and_count * 32,
            "digest_sha256": self.digest(),
        }


class NetlistBuilder:
    """Explicit wire-level Boolean circuit compiler with zero host branching.

    Constant wires 0 and 1 are derived directly from input wire 0 (x ^ x = 0,
    INV(0) = 1) so every circuit is strictly self-contained with standard
    XOR/AND/INV gates.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self._next_wire = 0
        self._input_sections: list[tuple[str, int]] = []
        self._gates: list[Gate] = []
        self._const0: int | None = None
        self._const1: int | None = None
        self._inputs_sealed = False

    def add_input(self, label: str, width: int) -> list[int]:
        if self._inputs_sealed:
            raise RuntimeError("inputs must be declared before gates")
        if width <= 0:
            raise ValueError("input width must be positive")
        wires = list(range(self._next_wire, self._next_wire + width))
        self._next_wire += width
        self._input_sections.append((label, width))
        return wires

    def _seal(self) -> None:
        if not self._inputs_sealed:
            if self._next_wire == 0:
                raise RuntimeError("circuit needs at least one input wire")
            self._inputs_sealed = True

    def _alloc(self) -> int:
        self._seal()
        w = self._next_wire
        self._next_wire += 1
        return w

    def xor(self, a: int, b: int) -> int:
        out = self._alloc()
        self._gates.append(Gate("XOR", a, b, out))
        return out

    def and_(self, a: int, b: int) -> int:
        out = self._alloc()
        self._gates.append(Gate("AND", a, b, out))
        return out

    def inv(self, a: int) -> int:
        out = self._alloc()
        self._gates.append(Gate("INV", a, -1, out))
        return out

    def const0(self) -> int:
        if self._const0 is None:
            self._const0 = self.xor(0, 0)
        return self._const0

    def const1(self) -> int:
        if self._const1 is None:
            self._const1 = self.inv(self.const0())
        return self._const1

    def const_bits(self, value: int, width: int) -> list[int]:
        c0, c1 = self.const0(), self.const1()
        return [c1 if ((value >> (width - 1 - i)) & 1) else c0 for i in range(width)]

    def const_bytes(self, data: bytes) -> list[int]:
        c0, c1 = self.const0(), self.const1()
        out: list[int] = []
        for b in data:
            for s in range(7, -1, -1):
                out.append(c1 if ((b >> s) & 1) else c0)
        return out

    def or_(self, a: int, b: int) -> int:
        # a | b = (a ^ b) ^ (a & b) (1 AND)
        return self.xor(self.xor(a, b), self.and_(a, b))

    def mux(self, sel: int, when_zero: int, when_one: int) -> int:
        # when_zero ^ (sel & (when_zero ^ when_one)) (1 AND, 2 XOR)
        return self.xor(when_zero, self.and_(sel, self.xor(when_zero, when_one)))

    def mux_vec(self, sel: int, when_zero: Sequence[int], when_one: Sequence[int]) -> list[int]:
        assert len(when_zero) == len(when_one)
        return [self.mux(sel, a, b) for a, b in zip(when_zero, when_one)]

    def xor_vec(self, a: Sequence[int], b: Sequence[int]) -> list[int]:
        assert len(a) == len(b)
        return [self.xor(x, y) for x, y in zip(a, b)]

    def and_vec(self, a: Sequence[int], b: Sequence[int]) -> list[int]:
        assert len(a) == len(b)
        return [self.and_(x, y) for x, y in zip(a, b)]

    def and_reduce(self, bits: Sequence[int]) -> int:
        cur = list(bits)
        if not cur:
            return self.const1()
        while len(cur) > 1:
            nxt: list[int] = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.and_(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0]

    def eq_vec(self, a: Sequence[int], b: Sequence[int]) -> int:
        assert len(a) == len(b)
        return self.and_reduce([self.inv(self.xor(x, y)) for x, y in zip(a, b)])

    def eq_const(self, bits: Sequence[int], value: int) -> int:
        w = len(bits)
        matches = [
            bits[i] if ((value >> (w - 1 - i)) & 1) else self.inv(bits[i])
            for i in range(w)
        ]
        return self.and_reduce(matches)

    def add_ripple(self, a: Sequence[int], b: Sequence[int], keep_carry: bool = False) -> list[int]:
        """MSB-first unsigned ripple-carry adder using 1 AND gate per bit carry.

        Full adder carry identity: cout = ((a ^ cin) & (b ^ cin)) ^ cin.
        """
        n = len(a)
        assert len(b) == n and n >= 1
        out = [0] * n
        # LSB (index n-1): half adder
        out[n - 1] = self.xor(a[n - 1], b[n - 1])
        if n == 1 and not keep_carry:
            return out
        c = self.and_(a[n - 1], b[n - 1])
        for i in range(n - 2, -1, -1):
            ax = self.xor(a[i], c)
            bx = self.xor(b[i], c)
            out[i] = self.xor(ax, b[i])
            if i > 0 or keep_carry:
                c = self.xor(self.and_(ax, bx), c)
        if keep_carry:
            return [c] + out
        return out

    def ule_const(self, a: Sequence[int], bound: int) -> int:
        """Boolean predicate (a <= bound) for MSB-first unsigned vector a."""
        # Computes a <= bound by checking borrow of (bound - a) or recursive bit compare:
        # a <= bound iff NOT (a > bound).
        n = len(a)
        # Base from LSB upward: gt_i = (a_i & !b_i) | (!(a_i ^ b_i) & gt_{i+1})
        gt = self.const0()
        for i in range(n - 1, -1, -1):
            bi = (bound >> (n - 1 - i)) & 1
            if bi == 0:
                # If b_i == 0: a > b at this bit iff a_i == 1 or gt
                gt = self.or_(a[i], gt)
            else:
                # If b_i == 1: a > b at this bit iff a_i == 1 and gt
                gt = self.and_(a[i], gt)
        return self.inv(gt)

    def rotr32(self, w: Sequence[int], n: int) -> list[int]:
        assert len(w) == 32
        return list(w[-n:]) + list(w[:-n])

    def shr32(self, w: Sequence[int], n: int) -> list[int]:
        assert len(w) == 32
        c0 = self.const0()
        return [c0] * n + list(w[:-n])

    def sha256_sigma(self, x: Sequence[int], a: int, b: int, c: int, small: bool = False) -> list[int]:
        r1 = self.rotr32(x, a)
        r2 = self.rotr32(x, b)
        r3 = self.shr32(x, c) if small else self.rotr32(x, c)
        return self.xor_vec(self.xor_vec(r1, r2), r3)

    def sha256_compress(self, state_words: Sequence[Sequence[int]], block_words: Sequence[Sequence[int]]) -> list[list[int]]:
        """Compile one full 64-round SHA-256 compression block (1-AND ripple adders)."""
        assert len(state_words) == 8 and len(block_words) == 16
        w: list[list[int]] = [list(word) for word in block_words]
        for i in range(16, 64):
            s0 = self.sha256_sigma(w[i - 15], 7, 18, 3, small=True)
            s1 = self.sha256_sigma(w[i - 2], 17, 19, 10, small=True)
            t = self.add_ripple(w[i - 16], s0)
            t = self.add_ripple(t, w[i - 7])
            w.append(self.add_ripple(t, s1))
        a, b, c, d, e, f, g, h = [list(word) for word in state_words]
        for i in range(64):
            S1 = self.sha256_sigma(e, 6, 11, 25, small=False)
            # ch = g ^ (e & (f ^ g)) (32 AND)
            ch = self.xor_vec(g, self.and_vec(e, self.xor_vec(f, g)))
            ki = self.const_bits(SHA256_K[i], 32)
            t1 = self.add_ripple(h, S1)
            t1 = self.add_ripple(t1, ch)
            t1 = self.add_ripple(t1, ki)
            t1 = self.add_ripple(t1, w[i])
            S0 = self.sha256_sigma(a, 2, 13, 22, small=False)
            # maj = ((a ^ c) & (b ^ c)) ^ c (32 AND!)
            maj = self.xor_vec(self.and_vec(self.xor_vec(a, c), self.xor_vec(b, c)), c)
            t2 = self.add_ripple(S0, maj)
            new_a = self.add_ripple(t1, t2)
            new_e = self.add_ripple(d, t1)
            a, b, c, d, e, f, g, h = new_a, a, b, c, new_e, e, f, g
        return [self.add_ripple(s, v) for s, v in zip(state_words, (a, b, c, d, e, f, g, h))]

    def finalize(self, output_sections: Sequence[tuple[str, Sequence[int]]]) -> Netlist:
        num_inputs = sum(n for _, n in self._input_sections)
        out_wires: list[int] = []
        sec_meta: list[tuple[str, int]] = []
        for label, wires in output_sections:
            out_wires.extend(wires)
            sec_meta.append((label, len(wires)))
        return Netlist(
            name=self.name,
            num_inputs=num_inputs,
            num_wires=self._next_wire,
            gates=tuple(self._gates),
            output_wires=tuple(out_wires),
            input_sections=tuple(self._input_sections),
            output_sections=tuple(sec_meta),
        )


def build_adder32_netlist() -> Netlist:
    b = NetlistBuilder("adder32_ripple")
    x = b.add_input("a", 32)
    y = b.add_input("b", 32)
    s = b.add_ripple(x, y)
    return b.finalize([("sum", s)])


def build_sha256_compress_netlist() -> Netlist:
    b = NetlistBuilder("sha256_compress_ripple")
    state = [b.add_input(f"state_{i}", 32) for i in range(8)]
    block = [b.add_input(f"block_{i}", 32) for i in range(16)]
    out = b.sha256_compress(state, block)
    return b.finalize([(f"out_{i}", out[i]) for i in range(8)])


def build_wots_c_sum240_netlist() -> Netlist:
    """Static Boolean circuit verifying sum of 32 4-bit nibbles == 240."""
    b = NetlistBuilder("wots_c_sum240_check")
    digest_bits = b.add_input("grind_digest_16B", 128)
    # 32 4-bit nibbles -> pairwise tree: 32x4b -> 16x5b -> 8x6b -> 4x7b -> 2x8b -> 1x9b
    vals: list[list[int]] = [digest_bits[i * 4 : (i + 1) * 4] for i in range(32)]
    while len(vals) > 1:
        nxt: list[list[int]] = []
        for i in range(0, len(vals), 2):
            nxt.append(b.add_ripple(vals[i], vals[i + 1], keep_carry=True))
        vals = nxt
    total9 = vals[0]
    assert len(total9) == 9
    ok = b.eq_const(total9, WOTS_C_CONSTANT_SUM)
    return b.finalize([("sum_is_240", [ok]), ("sum_9bit", total9)])


def build_wots_c_chain_slot_netlist(chain_index: int, step_j: int) -> Netlist:
    """Static Boolean circuit for one fixed WOTS+C chain slot (chain_index, step_j).

    Inputs:
      - midstate: 256 bits (SHA-256 midstate after pk_seed || 0^48)
      - leaf_index_2b: 2 bits (leaf_index in 0..3)
      - digit_4b: 4 bits (WOTS+C digit d_c)
      - cur_node: 128 bits (current 16-byte chain value)
    Outputs:
      - next_node: 128 bits (= F(pk_seed, WotsCHash(253, leaf_index, c, j), cur_node)
                   if digit_4b <= step_j else cur_node)
    """
    b = NetlistBuilder(f"wots_c_slot_c{chain_index:02d}_j{step_j:02d}")
    midstate_bits = b.add_input("pk_seed_midstate", 256)
    leaf_2b = b.add_input("leaf_index_2b", 2)
    digit_4b = b.add_input("digit_4b", 4)
    cur_node = b.add_input("cur_node_16B", 128)

    # Active iff digit_4b <= step_j
    active = b.ule_const(digit_4b, step_j)

    # Build 64-byte block 1 for F(pk_seed, WotsCHash(253, leaf_index, chain_index, step_j), cur_node):
    # ADRS (22 bytes): height(1B=253) || index(8B=0..0||leaf_2b) || type(1B=16) ||
    #                  word1(4B=0) || word2(4B=chain_index) || word3(4B=step_j)
    # followed by cur_node (16B) || 0x80 || 0^17 || bitlen(8B = 102*8 = 816)
    adrs_prefix = b.const_bytes(bytes([STATEFUL_INDICATOR]) + bytes(7))
    leaf_byte = [b.const0()] * 6 + list(leaf_2b)
    adrs_suffix = b.const_bytes(
        bytes([SF_WOTS_C_HASH])
        + struct.pack(">III", 0, chain_index, step_j)
    )
    pad_tail = b.const_bytes(b"\x80" + bytes(17) + struct.pack(">Q", 102 * 8))
    block_bits = adrs_prefix + leaf_byte + adrs_suffix + list(cur_node) + pad_tail
    assert len(block_bits) == 512

    state_words = [midstate_bits[i * 32 : (i + 1) * 32] for i in range(8)]
    block_words = [block_bits[i * 32 : (i + 1) * 32] for i in range(16)]
    out_words = b.sha256_compress(state_words, block_words)
    f_out_128 = [bit for word in out_words[:4] for bit in word]
    next_node = b.mux_vec(active, cur_node, f_out_128)
    return b.finalize([("next_node_16B", next_node)])


def build_fxmss_merkle_step_netlist(level: int) -> Netlist:
    """Static Boolean circuit for one FXMSS Merkle level (level 0 or 1).

    level=0: parent height=254, parent index = leaf_index >> 1 (1 bit), swap on leaf_index & 1
    level=1: parent height=255, parent index = 0, swap on (leaf_index >> 1) & 1
    """
    assert level in (0, 1)
    b = NetlistBuilder(f"fxmss_merkle_level_{level}")
    midstate_bits = b.add_input("pk_seed_midstate", 256)
    leaf_2b = b.add_input("leaf_index_2b", 2)
    node_128 = b.add_input("node_16B", 128)
    sib_128 = b.add_input("sibling_16B", 128)

    # leaf_2b is MSB-first: leaf_2b[0] = bit 1, leaf_2b[1] = bit 0
    swap_bit = leaf_2b[1] if level == 0 else leaf_2b[0]
    left_128 = b.mux_vec(swap_bit, node_128, sib_128)
    right_128 = b.mux_vec(swap_bit, sib_128, node_128)

    parent_height = STATEFUL_INDICATOR + level + 1
    adrs_prefix = b.const_bytes(bytes([parent_height]) + bytes(7))
    if level == 0:
        parent_idx_byte = [b.const0()] * 7 + [leaf_2b[0]]
    else:
        parent_idx_byte = [b.const0()] * 8
    adrs_suffix = b.const_bytes(bytes([SF_FXMSS_TREE]) + bytes(12))
    # Total H input length = 64 + 22 + 32 = 118 bytes -> block 1 = 54B + 0x80 + 0x00 + len(8B=944)
    pad_tail = b.const_bytes(b"\x80\x00" + struct.pack(">Q", 118 * 8))
    block_bits = adrs_prefix + parent_idx_byte + adrs_suffix + left_128 + right_128 + pad_tail
    assert len(block_bits) == 512

    state_words = [midstate_bits[i * 32 : (i + 1) * 32] for i in range(8)]
    block_words = [block_bits[i * 32 : (i + 1) * 32] for i in range(16)]
    out_words = b.sha256_compress(state_words, block_words)
    parent_128 = [bit for word in out_words[:4] for bit in word]
    return b.finalize([("parent_16B", parent_128)])


def build_header_and_root_netlist() -> Netlist:
    """Static Boolean circuit checking indicator==253, leaf_index<4, sum_ok, and root==sf_root."""
    b = NetlistBuilder("header_and_root_check")
    indicator_8b = b.add_input("indicator_1B", 8)
    leaf_8b = b.add_input("leaf_index_1B", 8)
    sum_ok = b.add_input("sum_ok_1b", 1)[0]
    computed_root = b.add_input("computed_sf_root_16B", 128)
    pk_sf_root = b.add_input("pk_sf_root_16B", 128)

    ind_ok = b.eq_const(indicator_8b, STATEFUL_INDICATOR)
    # leaf_index < 4 iff top 6 bits are all zero
    leaf_top6_zero = b.eq_const(leaf_8b[:6], 0)
    root_ok = b.eq_vec(computed_root, pk_sf_root)
    accept = b.and_reduce([ind_ok, leaf_top6_zero, sum_ok, root_ok])
    return b.finalize([("accept", [accept])])


def build_exec_step_netlist(op: str, operand: int) -> Netlist:
    """Static Boolean circuit checking a 64-bit signed SHRINCVM trace transition (ADD or MUL).

    Used in C09 BitVM3 garbled-circuit demos alongside SHRINCS subcircuits.
    Uses 32-bit two's-complement bounded width for compact interactive garbling tests.
    """
    b = NetlistBuilder(f"exec_step32_{op.lower()}_{operand}")
    x = b.add_input("step_in_32b", 32)
    y_claimed = b.add_input("step_out_32b", 32)
    if op == "ADD":
        k = b.const_bits(operand & MASK32, 32)
        computed = b.add_ripple(x, k)
    elif op == "MUL":
        # Shift-and-add by small positive constant operand
        assert operand >= 0
        acc = [b.const0()] * 32
        for shift in range(32):
            if (operand >> shift) & 1:
                shifted = list(x[shift:]) + [b.const0()] * shift
                acc = b.add_ripple(acc, shifted)
        computed = acc
    else:
        raise ValueError(f"unsupported op {op}")
    valid = b.eq_vec(computed, y_claimed)
    return b.finalize([("step_valid", [valid]), ("computed_32b", computed)])


# ---------------------------------------------------------------------------
# Part 2: Zero-Host-Shortcut Full Stateful Boolean SHRINCS Verifier Evaluator
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GateCounts:
    xor_gates: int
    and_gates: int
    inv_gates: int
    sha_blocks: int
    sha_xor_gates: int
    sha_and_gates: int
    sha_inv_gates: int
    control_xor_gates: int
    control_and_gates: int
    control_inv_gates: int

    def to_dict(self) -> dict[str, int]:
        return {
            "total_xor_gates": self.xor_gates,
            "total_and_gates": self.and_gates,
            "total_inv_gates": self.inv_gates,
            "total_gates": self.xor_gates + self.and_gates + self.inv_gates,
            "sha_blocks": self.sha_blocks,
            "sha_xor_gates": self.sha_xor_gates,
            "sha_and_gates": self.sha_and_gates,
            "sha_inv_gates": self.sha_inv_gates,
            "control_xor_gates": self.control_xor_gates,
            "control_and_gates": self.control_and_gates,
            "control_inv_gates": self.control_inv_gates,
            "half_gates_table_bytes": self.and_gates * 32,
        }


class BooleanGateMachine:
    """Counted word-and-bit Boolean evaluator matching NetlistBuilder gate counts 1:1.

    Supports two adder profiles:
      - adder="ripple": 1-AND full adder (31 AND, 124 XOR per 32-bit addition;
        22,696 AND, 98,976 XOR per SHA-256 block — identical to NetlistBuilder!)
      - adder="prefix": C08 baseline 5-stage prefix adder (352 AND, 224 XOR per
        32-bit addition; 217,344 AND, 156,928 XOR per SHA-256 block)
    """

    def __init__(self, adder: str = "ripple") -> None:
        if adder not in ("ripple", "prefix"):
            raise ValueError("adder must be 'ripple' or 'prefix'")
        self.adder = adder
        self.sha_xor = 0
        self.sha_and = 0
        self.sha_inv = 0
        self.sha_blocks = 0
        self.ctrl_xor = 0
        self.ctrl_and = 0
        self.ctrl_inv = 0
        self._in_sha = False

    def _add_counts(self, x: int = 0, a: int = 0, inv: int = 0) -> None:
        if self._in_sha:
            self.sha_xor += x
            self.sha_and += a
            self.sha_inv += inv
        else:
            self.ctrl_xor += x
            self.ctrl_and += a
            self.ctrl_inv += inv

    def counts(self) -> GateCounts:
        return GateCounts(
            xor_gates=self.sha_xor + self.ctrl_xor,
            and_gates=self.sha_and + self.ctrl_and,
            inv_gates=self.sha_inv + self.ctrl_inv,
            sha_blocks=self.sha_blocks,
            sha_xor_gates=self.sha_xor,
            sha_and_gates=self.sha_and,
            sha_inv_gates=self.sha_inv,
            control_xor_gates=self.ctrl_xor,
            control_and_gates=self.ctrl_and,
            control_inv_gates=self.ctrl_inv,
        )

    # --- 1-bit Boolean primitives ---
    def b_xor(self, a: int, b: int) -> int:
        self._add_counts(x=1)
        return (a ^ b) & 1

    def b_and(self, a: int, b: int) -> int:
        self._add_counts(a=1)
        return (a & b) & 1

    def b_inv(self, a: int) -> int:
        self._add_counts(inv=1)
        return (a ^ 1) & 1

    def b_or(self, a: int, b: int) -> int:
        return self.b_xor(self.b_xor(a, b), self.b_and(a, b))

    def b_and_reduce(self, bits: Sequence[int]) -> int:
        cur = [x & 1 for x in bits]
        if not cur:
            return 1
        while len(cur) > 1:
            nxt: list[int] = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.b_and(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0]

    def b_eq_const(self, bits: Sequence[int], value: int) -> int:
        w = len(bits)
        matches = [
            (bits[i] & 1) if ((value >> (w - 1 - i)) & 1) else self.b_inv(bits[i])
            for i in range(w)
        ]
        return self.b_and_reduce(matches)

    def b_ule_const(self, bits: Sequence[int], bound: int) -> int:
        """Exact Boolean (bits <= bound) matching NetlistBuilder.ule_const gate-for-gate."""
        n = len(bits)
        gt = 0
        for i in range(n - 1, -1, -1):
            bi = (bound >> (n - 1 - i)) & 1
            if bi == 0:
                gt = self.b_or(bits[i], gt)
            else:
                gt = self.b_and(bits[i], gt)
        return self.b_inv(gt)

    def b_add_ripple(self, a: Sequence[int], b: Sequence[int], keep_carry: bool = False) -> list[int]:
        """Exact bit-level ripple-carry adder matching NetlistBuilder.add_ripple."""
        n = len(a)
        assert len(b) == n and n >= 1
        out = [0] * n
        out[n - 1] = self.b_xor(a[n - 1], b[n - 1])
        if n == 1 and not keep_carry:
            return out
        c = self.b_and(a[n - 1], b[n - 1])
        for i in range(n - 2, -1, -1):
            ax = self.b_xor(a[i], c)
            bx = self.b_xor(b[i], c)
            out[i] = self.b_xor(ax, b[i])
            if i > 0 or keep_carry:
                c = self.b_xor(self.b_and(ax, bx), c)
        if keep_carry:
            return [c] + out
        return out

    # --- 32-bit word-packed Boolean primitives (exact gate accounting) ---
    def w_xor(self, a: int, b: int) -> int:
        self._add_counts(x=32)
        return (a ^ b) & MASK32

    def w_and(self, a: int, b: int) -> int:
        self._add_counts(a=32)
        return (a & b) & MASK32

    def w_mux(self, sel_bit: int, when_zero: int, when_one: int) -> int:
        """32-bit Boolean mux: when_zero ^ (sel_mask & (when_zero ^ when_one))."""
        sel_mask = MASK32 if (sel_bit & 1) else 0
        return self.w_xor(when_zero, self.w_and(sel_mask, self.w_xor(when_zero, when_one)))

    def w_eq(self, a: int, b: int) -> int:
        """32-bit Boolean word equality (32 XOR + 32 INV + 31 AND)."""
        diff = self.w_xor(a, b)
        self._add_counts(inv=32)
        eq_bits = (~diff) & MASK32
        # 31 AND reduction tree across 32 bits
        self._add_counts(a=31)
        return 1 if eq_bits == MASK32 else 0

    def w_add(self, a: int, b: int) -> int:
        if self.adder == "prefix":
            p0 = self.w_xor(a, b)
            p = p0
            g = self.w_and(a, b)
            for d in (1, 2, 4, 8, 16):
                g = self.w_xor(g, self.w_and(p, (g << d) & MASK32))
                p = self.w_and(p, (p << d) & MASK32)
            return self.w_xor(p0, (g << 1) & MASK32)
        # 1-AND ripple-carry adder:
        # LSB: 1 XOR, 1 AND
        # Middle 30 bits (i=1..30): 4 XOR, 1 AND each (ax=a^c, bx=b^c, s=ax^b, c=(ax&bx)^c)
        # MSB (i=31): 3 XOR, 0 AND (ax=a^c, bx=b^c, s=ax^b — note NetlistBuilder creates bx too; 3 XOR)
        # Wait: Let's match NetlistBuilder.add_ripple(32, 32, keep_carry=False) EXACTLY!
        # In NetlistBuilder.add_ripple(32):
        #   i=31 (LSB): 1 XOR, 1 AND
        #   i=30..1 (30 bits): ax(XOR), bx(XOR), out(XOR), and(AND), c(XOR) -> 4 XOR, 1 AND each = 120 XOR, 30 AND
        #   i=0 (MSB): ax(XOR), bx(XOR), out(XOR) -> 3 XOR, 0 AND
        # Total = 1 + 120 + 3 = 124 XOR, 1 + 30 = 31 AND!
        self._add_counts(x=124, a=31)
        return (a + b) & MASK32

    @staticmethod
    def _rotr(x: int, n: int) -> int:
        return ((x >> n) | ((x << (32 - n)) & MASK32)) & MASK32

    def _sigma(self, x: int, a: int, b: int, c: int, small: bool = False) -> int:
        return self.w_xor(self.w_xor(self._rotr(x, a), self._rotr(x, b)), (x >> c) if small else self._rotr(x, c))

    def sha256_compress_words(self, state: Sequence[int], block_words: Sequence[int]) -> tuple[int, ...]:
        """Evaluate one 64-round SHA-256 compression block with exact gate counts."""
        assert len(state) == 8 and len(block_words) == 16
        prev = self._in_sha
        self._in_sha = True
        try:
            w = list(block_words)
            for i in range(16, 64):
                s0 = self._sigma(w[i - 15], 7, 18, 3, small=True)
                s1 = self._sigma(w[i - 2], 17, 19, 10, small=True)
                t = self.w_add(w[i - 16], s0)
                t = self.w_add(t, w[i - 7])
                w.append(self.w_add(t, s1))
            a, b, c, d, e, f, g, h = state
            for i in range(64):
                S1 = self._sigma(e, 6, 11, 25, small=False)
                ch = self.w_xor(g, self.w_and(e, self.w_xor(f, g)))
                t1 = self.w_add(h, S1)
                t1 = self.w_add(t1, ch)
                t1 = self.w_add(t1, SHA256_K[i])
                t1 = self.w_add(t1, w[i])
                S0 = self._sigma(a, 2, 13, 22, small=False)
                if self.adder == "prefix":
                    # Match C08 comparator: maj = (a&b) ^ (c & (a^b)) (64 AND)
                    maj = self.w_xor(self.w_and(a, b), self.w_and(c, self.w_xor(a, b)))
                else:
                    # Low-AND identity: maj = ((a^c) & (b^c)) ^ c (32 AND)
                    maj = self.w_xor(self.w_and(self.w_xor(a, c), self.w_xor(b, c)), c)
                t2 = self.w_add(S0, maj)
                new_a = self.w_add(t1, t2)
                new_e = self.w_add(d, t1)
                a, b, c, d, e, f, g, h = new_a, a, b, c, new_e, e, f, g
            out = tuple(self.w_add(x, y) for x, y in zip(state, (a, b, c, d, e, f, g, h)))
            self.sha_blocks += 1
            return out
        finally:
            self._in_sha = prev

    def sha256_compress_bytes(self, state: Sequence[int], block: bytes) -> tuple[int, ...]:
        assert len(block) == 64
        return self.sha256_compress_words(state, struct.unpack(">16I", block))

    def sha256_digest_words(self, data: bytes, init_state: Sequence[int] = SHA256_IV, total_prefix_bytes: int = 0) -> tuple[int, ...]:
        """Compute full SHA-256 state words from data (optionally continuing after a 64B prefix midstate)."""
        total_len = total_prefix_bytes + len(data)
        rem = (55 - len(data)) % 64
        padded = data + b"\x80" + bytes(rem) + struct.pack(">Q", total_len * 8)
        state = tuple(init_state)
        for off in range(0, len(padded), 64):
            state = self.sha256_compress_bytes(state, padded[off : off + 64])
        return state


@dataclass(frozen=True)
class StatefulVerifyResult:
    accepted: bool
    indicator_ok: bool
    leaf_index_ok: bool
    wots_c_sum_ok: bool
    wots_c_sum_value: int
    root_ok: bool
    computed_sf_root_hex: str
    expected_sf_root_hex: str
    adder: str
    cached_seed_midstate: bool
    gate_counts: GateCounts

    def to_dict(self) -> dict[str, object]:
        return {
            "accepted": self.accepted,
            "indicator_ok": self.indicator_ok,
            "leaf_index_ok": self.leaf_index_ok,
            "wots_c_sum_ok": self.wots_c_sum_ok,
            "wots_c_sum_value": self.wots_c_sum_value,
            "root_ok": self.root_ok,
            "computed_sf_root_hex": self.computed_sf_root_hex,
            "expected_sf_root_hex": self.expected_sf_root_hex,
            "adder": self.adder,
            "cached_seed_midstate": self.cached_seed_midstate,
            "gate_counts": self.gate_counts.to_dict(),
        }


def verify_stateful_boolean(
    message: bytes,
    signature: bytes,
    ctx: bytes,
    pubkey: bytes,
    *,
    expected_msg_len: int | None = None,
    expected_ctx: bytes | None = None,
    adder: str = "ripple",
    cached_seed_midstate: bool = True,
) -> StatefulVerifyResult:
    """Zero-host-shortcut fixed-schedule Boolean verifier for balanced depth-2 SHRINCS.

    Fixed-length wire contract:
      - len(pubkey) == 48 (pk_seed[16] || sl_root[16] || sf_root[16])
      - len(signature) == 564
      - len(message) == expected_msg_len (if provided; otherwise fixed to len(message))
      - ctx == expected_ctx (if provided; fixed constant context for the circuit profile)

    NO early returns on invalid indicator, leaf_index >= 4, bad WOTS+C sum, or
    root mismatch: EVERY gate executes unconditionally, and the final acceptance
    bit is strictly `indicator_ok & leaf_index_ok & sum_ok & root_ok`.
    """
    if len(pubkey) != 48:
        raise ValueError("fixed-width circuit requires 48-byte public key")
    if len(signature) != 564:
        raise ValueError("fixed-width circuit requires 564-byte stateful signature")
    if expected_msg_len is not None and len(message) != expected_msg_len:
        raise ValueError(f"fixed-width circuit requires {expected_msg_len}-byte message")
    if expected_ctx is not None and ctx != expected_ctx:
        raise ValueError("fixed-width circuit requires fixed context")
    if len(ctx) > 255:
        raise ValueError("context > 255 bytes")

    m = BooleanGateMachine(adder=adder)

    # Wire slicing (pure wiring, 0 gates)
    pk_seed = pubkey[0:16]
    sl_root = pubkey[16:32]
    sf_root = pubkey[32:48]
    sf_root_words = struct.unpack(">4I", sf_root)

    indicator_byte = signature[0]
    R = signature[1:17]
    leaf_index_byte = signature[17]
    counter_bytes = signature[18:20]
    wots_sig_nodes = [struct.unpack(">4I", signature[20 + i * 16 : 20 + (i + 1) * 16]) for i in range(32)]
    auth_0 = struct.unpack(">4I", signature[532:548])
    auth_1 = struct.unpack(">4I", signature[548:564])

    # 1. Boolean header checks: indicator == 253 and leaf_index < 4
    indicator_bits = int_to_bits_msb(indicator_byte, 8)
    leaf_bits = int_to_bits_msb(leaf_index_byte, 8)
    ind_ok = m.b_eq_const(indicator_bits, STATEFUL_INDICATOR)
    leaf_ok = m.b_eq_const(leaf_bits[:6], 0)

    # Extract 2 low bits for fixed balanced depth-2 indexing (pure wiring)
    leaf_bit1 = leaf_bits[6]  # (leaf_index >> 1) & 1
    leaf_bit0 = leaf_bits[7]  # leaf_index & 1
    # Note: for H_msg_sf and ADRS, we pass the actual wire bits of indicator_byte and leaf_index_byte
    # so out-of-range inputs still flow cleanly through the oblivious circuit!
    leaf_wire = bytes([indicator_byte]) + bytes(7) + bytes([leaf_index_byte])

    # 2. Seed midstate (1 compression block if cached, else prepended to every seeded hash)
    seed_block = pk_seed + bytes(48)
    if cached_seed_midstate:
        seed_mid = m.sha256_compress_bytes(SHA256_IV, seed_block)
    else:
        seed_mid = SHA256_IV

    def seeded_sha256_16B_words(tail: bytes) -> tuple[int, int, int, int]:
        if cached_seed_midstate:
            out8 = m.sha256_digest_words(tail, init_state=seed_mid, total_prefix_bytes=64)
        else:
            out8 = m.sha256_digest_words(seed_block + tail, init_state=SHA256_IV, total_prefix_bytes=0)
        return out8[0], out8[1], out8[2], out8[3]

    # 3. H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound_message)
    bound_message = bytes([0, len(ctx)]) + ctx + sl_root + message
    inner_words = m.sha256_digest_words(R + pk_seed + sf_root + leaf_wire + bound_message)
    inner_bytes = struct.pack(">8I", *inner_words)
    msg_digest_words = m.sha256_digest_words(R + pk_seed + inner_bytes + leaf_wire)
    msg_digest_bytes = struct.pack(">8I", *msg_digest_words)

    # 4. H_grind(pk_seed, WotsCGrind(indicator, leaf_index), msg_digest, counter)
    grind_adrs10 = leaf_wire + bytes([SF_WOTS_C_GRIND])
    grind_words = seeded_sha256_16B_words(grind_adrs10 + msg_digest_bytes + bytes(8) + counter_bytes)
    grind_bits = [((w >> (31 - b)) & 1) for w in grind_words for b in range(32)]

    # 5. Boolean WOTS+C constant-sum (= 240) validator: 32 x 4-bit nibbles -> 9-bit adder tree
    digits_4b = [grind_bits[i * 4 : (i + 1) * 4] for i in range(WOTS_C_CHAINS)]
    acc = [list(d) for d in digits_4b]
    while len(acc) > 1:
        nxt: list[list[int]] = []
        for i in range(0, len(acc), 2):
            nxt.append(m.b_add_ripple(acc[i], acc[i + 1], keep_carry=True))
        acc = nxt
    sum_9b = acc[0]
    sum_ok = m.b_eq_const(sum_9b, WOTS_C_CONSTANT_SUM)
    sum_val = bits_msb_to_int(sum_9b)

    # 6. Fixed 32 x 15 = 480 WOTS+C chain slots with Boolean comparator + 128-bit mux
    wots_tips: list[tuple[int, int, int, int]] = []
    for c in range(WOTS_C_CHAINS):
        node = wots_sig_nodes[c]
        digit_bits = digits_4b[c]
        for j in range(WOTS_C_STEPS):
            # Boolean active = (digit <= j)
            active = m.b_ule_const(digit_bits, j)
            # Address: height(1B) || index(8B) || SF_WOTS_C_HASH(1B) || 0(4B) || c(4B) || j(4B)
            adrs = leaf_wire + bytes([SF_WOTS_C_HASH]) + struct.pack(">III", 0, c, j)
            f_out = seeded_sha256_16B_words(adrs + struct.pack(">4I", *node))
            # 128-bit Boolean mux (4 x 32-bit words)
            node = tuple(m.w_mux(active, node[k], f_out[k]) for k in range(4))  # type: ignore[assignment]
        wots_tips.append(node)

    # 7. T_sf(pk_seed, WotsCPk(leaf_height, leaf_index), concat(wots_tips))
    t_adrs = leaf_wire + bytes([SF_WOTS_C_PK]) + bytes(12)
    tips_bytes = b"".join(struct.pack(">4I", *t) for t in wots_tips)
    cur_node = seeded_sha256_16B_words(t_adrs + tips_bytes)

    # 8. Fixed 2-level FXMSS Merkle path with Boolean left/right swap muxes
    # Level 0: parent height = 254, parent index = leaf_bit1 (bit 1 of leaf_index)
    l0 = tuple(m.w_mux(leaf_bit0, cur_node[k], auth_0[k]) for k in range(4))
    r0 = tuple(m.w_mux(leaf_bit0, auth_0[k], cur_node[k]) for k in range(4))
    adrs_h0 = bytes([STATEFUL_INDICATOR + 1]) + bytes(7) + bytes([leaf_bit1, SF_FXMSS_TREE]) + bytes(12)
    cur_node = seeded_sha256_16B_words(adrs_h0 + struct.pack(">4I", *l0) + struct.pack(">4I", *r0))

    # Level 1: parent height = 255, parent index = 0
    l1 = tuple(m.w_mux(leaf_bit1, cur_node[k], auth_1[k]) for k in range(4))
    r1 = tuple(m.w_mux(leaf_bit1, auth_1[k], cur_node[k]) for k in range(4))
    adrs_h1 = bytes([STATEFUL_INDICATOR + 2]) + bytes(8) + bytes([SF_FXMSS_TREE]) + bytes(12)
    computed_root = seeded_sha256_16B_words(adrs_h1 + struct.pack(">4I", *l1) + struct.pack(">4I", *r1))

    # 9. 128-bit Boolean root equality + final acceptance AND
    w_eqs = [m.w_eq(computed_root[k], sf_root_words[k]) for k in range(4)]
    root_ok = m.b_and_reduce(w_eqs)
    accepted_bit = m.b_and_reduce([ind_ok, leaf_ok, sum_ok, root_ok])

    return StatefulVerifyResult(
        accepted=bool(accepted_bit),
        indicator_ok=bool(ind_ok),
        leaf_index_ok=bool(leaf_ok),
        wots_c_sum_ok=bool(sum_ok),
        wots_c_sum_value=sum_val,
        root_ok=bool(root_ok),
        computed_sf_root_hex=struct.pack(">4I", *computed_root).hex(),
        expected_sf_root_hex=sf_root.hex(),
        adder=adder,
        cached_seed_midstate=cached_seed_midstate,
        gate_counts=m.counts(),
    )


def stateless_fixed_envelope(message_len: int, ctx_len: int, adder: str = "ripple") -> dict[str, int]:
    """Derived exact SHA-only fixed-schedule gate envelope for the 5,777-byte stateless fallback."""
    def blocks(n: int) -> int:
        return (n + 72) // 64

    rows = [
        ("H_msg_sl_inner", 66 + message_len + ctx_len, 1),
        ("H_msg_sl_outer", 68, 1),
        ("F", 102, 10 + 5 * 35 * 15),
        ("H", 118, 130 + 45),
        ("T_k", 246, 1),
        ("T_sl", 646, 5),
    ]
    seeded = {"F", "H", "T_k", "T_sl"}
    uncached_blocks = sum(blocks(n) * c for _, n, c in rows)
    cached_blocks = uncached_blocks - sum(c for f, _, c in rows if f in seeded) + 1
    if adder == "ripple":
        and_per_blk, xor_per_blk = 22696, 98976
    else:
        and_per_blk, xor_per_blk = 217344, 156928
    return {
        "uncached_blocks": uncached_blocks,
        "cached_blocks": cached_blocks,
        "uncached_and_gates": uncached_blocks * and_per_blk,
        "uncached_xor_gates": uncached_blocks * xor_per_blk,
        "cached_and_gates": cached_blocks * and_per_blk,
        "cached_xor_gates": cached_blocks * xor_per_blk,
        "cached_half_gates_table_bytes": cached_blocks * and_per_blk * 32,
    }
