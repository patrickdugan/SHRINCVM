"""C09 Track 1 (BitVM3): Free-XOR + Half-Gates Yao garbled-circuit protocol.

Implements Zahur-Rosulek-Evans (EUROCRYPT 2015) Half-Gates + Free-XOR garbling
directly over compiled `Netlist` circuits from C08, with strict actor isolation:

- `Garbler`: holds private global offset `delta` and wire zero-labels; publishes
  garbled tables (32 bytes per AND gate, 0 bytes per XOR/INV gate) plus SHA-256
  commitments to all input and output wire labels.
- `Evaluator`: receives ONLY public netlist, garbled tables, commitments, and
  revealed active input labels for the public input vector. Has ZERO access to
  `Garbler` private state.

Supports honest evaluation, malformed-table detection, input-label equivocation
recovery (`L0 ^ L1 == delta`), and deterministic transcript hashing.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Sequence

from .bool_verifier import Netlist


def _xor16(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(16, "big")


def _prf16(seed: bytes, domain: bytes, index: int) -> bytes:
    return hashlib.sha256(b"SHRINCVM/GC-PRF/v1\x00" + domain + struct.pack(">Q", index) + seed).digest()[:16]


def _hg_hash(label: bytes, tweak: int) -> bytes:
    return hashlib.sha256(b"SHRINCVM/HG/v1\x00" + struct.pack(">Q", tweak) + label).digest()[:16]


def commit_label(role: str, wire_index: int, bit_value: int, label: bytes) -> str:
    """SHA-256 commitment to a 16-byte wire label (directly verifiable in Bitcoin Script)."""
    if type(bit_value) is not int or bit_value not in (0, 1):
        raise ValueError("bit_value must be strict 0 or 1")
    if not isinstance(label, bytes) or len(label) != 16:
        raise ValueError("label must be 16 bytes")
    if type(wire_index) is not int or not (0 <= wire_index <= 0xFFFFFFFF):
        raise ValueError("wire_index out of range")
    return hashlib.sha256(
        b"SHRINCVM/GC-COMMIT/v1\x00"
        + role.encode("ascii")
        + b"\x00"
        + struct.pack(">IB", wire_index, bit_value)
        + label
    ).hexdigest()


@dataclass(frozen=True)
class GarbledPackage:
    """Public garbled-circuit artifact published by Garbler (contains NO secrets)."""

    circuit_name: str
    circuit_digest: str
    num_inputs: int
    num_outputs: int
    and_gates: int
    garbled_tables: bytes  # 32 bytes per AND gate (TG || TE)
    tables_sha256: str
    input_commitments: tuple[tuple[str, str], ...]  # (commit_0, commit_1) per input wire
    output_commitments: tuple[tuple[str, str], ...]  # (commit_0, commit_1) per output wire


@dataclass(frozen=True)
class EvaluationResult:
    status: str  # "HONEST_MATCH", "MALFORMED_TABLE_OR_COMMIT", "BAD_INPUT_COMMIT", "EQUIVOCATION_SLASH"
    decoded_outputs: tuple[int | None, ...]
    expected_outputs: tuple[int, ...]
    output_labels_hex: tuple[str, ...]
    bad_output_indices: tuple[int, ...]
    recovered_delta_hex: str | None = None


class Garbler:
    """Isolated BitVM3 garbler actor owning private `delta` and wire labels."""

    def __init__(self, netlist: Netlist, seed: bytes) -> None:
        if not isinstance(seed, bytes) or len(seed) < 16:
            raise ValueError("garbler seed must be >= 16 bytes")
        self._netlist = netlist
        # Domain-separate garbler seed by circuit digest so cross-circuit seed
        # reuse cannot reuse Free-XOR delta or input wire labels.
        self._seed = hashlib.sha256(
            b"SHRINCVM/GC-CIRCUIT-SEED/v1\x00"
            + bytes.fromhex(netlist.digest())
            + seed
        ).digest()
        # Free-XOR global delta with point-and-permute LSB forced to 1
        d = bytearray(_prf16(self._seed, b"DELTA", 0))
        d[-1] |= 1
        self._delta = bytes(d)
        self._zero_labels: list[bytes] = []
        self._package: GarbledPackage | None = None
        self._opened_inputs: tuple[int, ...] | None = None

    def garble(self, corrupt_and_gate_index: int | None = None) -> GarbledPackage:
        """Garble every gate in `netlist`. Optionally corrupt one AND gate for negative controls."""
        if self._package is not None:
            raise RuntimeError("Garbler instance already garbled; create a new Garbler with a fresh seed")
        nl = self._netlist
        delta = self._delta
        zero: list[bytes] = [b""] * nl.num_wires
        for i in range(nl.num_inputs):
            zero[i] = _prf16(self._seed, b"IN", i)

        tables = bytearray()
        and_idx = 0
        for g in nl.gates:
            if g.op == "XOR":
                zero[g.out] = _xor16(zero[g.in1], zero[g.in2])
            elif g.op == "INV":
                zero[g.out] = _xor16(zero[g.in1], delta)
            elif g.op == "AND":
                la0 = zero[g.in1]
                la1 = _xor16(la0, delta)
                lb0 = zero[g.in2]
                lb1 = _xor16(lb0, delta)
                pa = la0[-1] & 1
                pb = lb0[-1] & 1
                jg = 2 * and_idx
                je = 2 * and_idx + 1

                ha0 = _hg_hash(la0, jg)
                ha1 = _hg_hash(la1, jg)
                tg = _xor16(ha0, ha1)
                if pb:
                    tg = _xor16(tg, delta)
                wg0 = _xor16(ha0, tg) if pa else ha0

                hb0 = _hg_hash(lb0, je)
                hb1 = _hg_hash(lb1, je)
                te = _xor16(_xor16(hb0, hb1), la0)
                we0 = _xor16(hb0, _xor16(te, la0)) if pb else hb0

                zero[g.out] = _xor16(wg0, we0)

                if corrupt_and_gate_index is not None and and_idx == corrupt_and_gate_index:
                    # Corrupt the gate's published ciphertext table relative to downstream labels
                    # so evaluation on ANY input diverges from the committed output wire label.
                    tg = bytes([tg[0] ^ 0x01]) + tg[1:]
                    te = bytes([te[0] ^ 0x01]) + te[1:]
                    zero[g.out] = bytes([zero[g.out][0] ^ 0x02]) + zero[g.out][1:]

                tables.extend(tg)
                tables.extend(te)
                and_idx += 1
            else:
                raise ValueError(f"unknown gate op {g.op}")

        if and_idx != nl.and_count or len(tables) != nl.and_count * 32:
            raise RuntimeError("garbled table size invariant violated")
        self._zero_labels = zero

        in_commits = tuple(
            (commit_label("IN", i, 0, zero[i]), commit_label("IN", i, 1, _xor16(zero[i], delta)))
            for i in range(nl.num_inputs)
        )
        out_commits = tuple(
            (commit_label("OUT", idx, 0, zero[w]), commit_label("OUT", idx, 1, _xor16(zero[w], delta)))
            for idx, w in enumerate(nl.output_wires)
        )
        tbytes = bytes(tables)
        self._package = GarbledPackage(
            circuit_name=nl.name,
            circuit_digest=nl.digest(),
            num_inputs=nl.num_inputs,
            num_outputs=len(nl.output_wires),
            and_gates=nl.and_count,
            garbled_tables=tbytes,
            tables_sha256=hashlib.sha256(tbytes).hexdigest(),
            input_commitments=in_commits,
            output_commitments=out_commits,
        )
        return self._package

    def open_inputs(self, input_bits: Sequence[int]) -> tuple[bytes, ...]:
        """Release ONLY the active label for each input bit (never reveals delta or complementary labels)."""
        if not self._zero_labels:
            raise RuntimeError("call garble() before open_inputs()")
        if len(input_bits) != self._netlist.num_inputs:
            raise ValueError("input bit length mismatch")
        if any(type(b) is not int or b not in (0, 1) for b in input_bits):
            raise ValueError("input bits must be strict 0 or 1")
        bits_tuple = tuple(input_bits)
        if self._opened_inputs is not None and self._opened_inputs != bits_tuple:
            raise RuntimeError("cannot open a second distinct input vector on one garbled circuit (leaks Free-XOR delta)")
        self._opened_inputs = bits_tuple
        return tuple(
            _xor16(self._zero_labels[i], self._delta) if bit else self._zero_labels[i]
            for i, bit in enumerate(bits_tuple)
        )

    def leak_equivocation_pair(self, wire_index: int) -> tuple[bytes, bytes]:
        """Adversarial test helper: models a dishonest garbler revealing BOTH L0 and L1 on one input wire."""
        if not self._zero_labels:
            raise RuntimeError("call garble() first")
        if type(wire_index) is not int or not (0 <= wire_index < self._netlist.num_inputs):
            raise ValueError("wire_index out of range")
        l0 = self._zero_labels[wire_index]
        return l0, _xor16(l0, self._delta)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


class Evaluator:
    """Isolated BitVM3 evaluator/watcher holding ZERO garbler secrets."""

    def __init__(self, netlist: Netlist, package: GarbledPackage) -> None:
        if package.circuit_digest != netlist.digest():
            raise ValueError("package circuit digest mismatch")
        if package.num_inputs != netlist.num_inputs:
            raise ValueError("package num_inputs mismatch")
        if package.num_outputs != len(netlist.output_wires):
            raise ValueError("package num_outputs mismatch")
        if package.and_gates != netlist.and_count:
            raise ValueError("package and_gates mismatch")
        if not isinstance(package.garbled_tables, bytes) or len(package.garbled_tables) != netlist.and_count * 32:
            raise ValueError("garbled table length mismatch")
        if hashlib.sha256(package.garbled_tables).hexdigest() != package.tables_sha256:
            raise ValueError("garbled tables sha256 mismatch")
        if len(package.input_commitments) != netlist.num_inputs:
            raise ValueError("input_commitments length mismatch")
        if len(package.output_commitments) != len(netlist.output_wires):
            raise ValueError("output_commitments length mismatch")
        for pair in package.input_commitments:
            if not isinstance(pair, tuple) or len(pair) != 2 or not _is_hex64(pair[0]) or not _is_hex64(pair[1]):
                raise ValueError("malformed input commitment")
        for pair in package.output_commitments:
            if not isinstance(pair, tuple) or len(pair) != 2 or not _is_hex64(pair[0]) or not _is_hex64(pair[1]):
                raise ValueError("malformed output commitment")
        self._netlist = netlist
        self._pkg = package

    def check_equivocation(self, wire_index: int, label_0: bytes, label_1: bytes) -> EvaluationResult | None:
        """If two labels open BOTH commitments on `wire_index`, recover delta and return slash witness."""
        if type(wire_index) is not int or not (0 <= wire_index < self._netlist.num_inputs):
            raise ValueError("wire_index out of range")
        if not isinstance(label_0, bytes) or not isinstance(label_1, bytes) or len(label_0) != 16 or len(label_1) != 16:
            return None
        c0, c1 = self._pkg.input_commitments[wire_index]
        if (
            commit_label("IN", wire_index, 0, label_0) == c0
            and commit_label("IN", wire_index, 1, label_1) == c1
        ):
            delta = _xor16(label_0, label_1)
            return EvaluationResult(
                status="EQUIVOCATION_SLASH",
                decoded_outputs=(),
                expected_outputs=(),
                output_labels_hex=(),
                bad_output_indices=(wire_index,),
                recovered_delta_hex=delta.hex(),
            )
        return None

    def evaluate(self, input_bits: Sequence[int], active_input_labels: Sequence[bytes]) -> EvaluationResult:
        """Verify input commitments, evaluate Half-Gates garbled tables, and audit output commitments."""
        nl = self._netlist
        pkg = self._pkg
        if len(input_bits) != nl.num_inputs or len(active_input_labels) != nl.num_inputs:
            raise ValueError("input length mismatch")
        if any(type(b) is not int or b not in (0, 1) for b in input_bits):
            raise ValueError("input bits must be strict 0 or 1")

        # 1. Verify every active input label opens its declared bit commitment
        for i, (bit, lbl) in enumerate(zip(input_bits, active_input_labels)):
            expected_commit = pkg.input_commitments[i][bit]
            if not isinstance(lbl, bytes) or len(lbl) != 16 or commit_label("IN", i, bit, lbl) != expected_commit:
                return EvaluationResult(
                    status="BAD_INPUT_COMMIT",
                    decoded_outputs=(),
                    expected_outputs=tuple(nl.evaluate(input_bits)),
                    output_labels_hex=(),
                    bad_output_indices=(i,),
                )

        # 2. Evaluate circuit wire-by-wire using ONLY public garbled tables + active labels
        wires: list[bytes] = [b""] * nl.num_wires
        for i, lbl in enumerate(active_input_labels):
            wires[i] = lbl

        tables = pkg.garbled_tables
        and_idx = 0
        for g in nl.gates:
            if g.op == "XOR":
                wires[g.out] = _xor16(wires[g.in1], wires[g.in2])
            elif g.op == "INV":
                wires[g.out] = wires[g.in1]
            elif g.op == "AND":
                la = wires[g.in1]
                lb = wires[g.in2]
                sa = la[-1] & 1
                sb = lb[-1] & 1
                off = and_idx * 32
                tg = tables[off : off + 16]
                te = tables[off + 16 : off + 32]
                wg = _hg_hash(la, 2 * and_idx)
                if sa:
                    wg = _xor16(wg, tg)
                we = _hg_hash(lb, 2 * and_idx + 1)
                if sb:
                    we = _xor16(we, _xor16(te, la))
                wires[g.out] = _xor16(wg, we)
                and_idx += 1

        # 3. Decode output labels against public output commitments and compare to plaintext f(x)
        expected_plain = tuple(nl.evaluate(input_bits))
        decoded: list[int | None] = []
        out_hex: list[str] = []
        bad_indices: list[int] = []
        for idx, w in enumerate(nl.output_wires):
            lbl = wires[w]
            out_hex.append(lbl.hex())
            c0, c1 = pkg.output_commitments[idx]
            if commit_label("OUT", idx, 0, lbl) == c0:
                bit_out: int | None = 0
            elif commit_label("OUT", idx, 1, lbl) == c1:
                bit_out = 1
            else:
                bit_out = None
            decoded.append(bit_out)
            if bit_out != expected_plain[idx]:
                bad_indices.append(idx)

        status = "HONEST_MATCH" if not bad_indices else "MALFORMED_TABLE_OR_COMMIT"
        return EvaluationResult(
            status=status,
            decoded_outputs=tuple(decoded),
            expected_outputs=expected_plain,
            output_labels_hex=tuple(out_hex),
            bad_output_indices=tuple(bad_indices),
        )
