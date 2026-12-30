"""C09 Track 2 (BitVM2): Chunked SHRINCS+Execution DAG and Winternitz Witness Protocol.

Decomposes full real balanced-depth-2 stateful SHRINCS verification (564B sig,
48B PK, 264B claim transcript) plus SHRINCVM trace execution into 501+6 = 507
individually disprovable micro-chunks, where every SHA-256 chunk is ONE single
64-byte compression block (leveraging the public `pk_seed || 0^48` midstate!).

Commits intermediate chunk states with Bitcoin-native `OP_SHA256` Winternitz OTS
(w = 16, 4-bit nibbles + big-endian checksum nibbles, 32-byte hash chains ->
128-bit quantum preimage security, zero RIPEMD-160 dependency).

Enforces strict actor separation:
- `BitVMWotsSigner` (Operator): owns WOTS secret seeds; signs intermediate values
  published in `Assert`.
- `BitVMWatcher` (Challenger): holds ZERO operator WOTS secrets and ZERO SHRINCS
  secret key; reads ONLY public contract parameters and `AssertBundle`; verifies
  every chunk and produces a self-contained `DisproveWitness` for the exact
  faulty chunk (or equivocation pair) ready for native Bitcoin Core 31.1 Tapscript.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Any, Sequence

from .bool_verifier import (
    SF_FXMSS_TREE,
    SF_WOTS_C_GRIND,
    SF_WOTS_C_HASH,
    SF_WOTS_C_PK,
    SHA256_IV,
    STATEFUL_INDICATOR,
    WOTS_C_CHAINS,
    WOTS_C_CONSTANT_SUM,
    WOTS_C_STEPS,
    pk_seed_midstate,
    sha256_compress_reference,
    sha256_pad_bytes,
)

WOTS_W = 16
WOTS_MAX_DIGIT = 15


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def wots_iter_sha256(x: bytes, steps: int) -> bytes:
    cur = x
    for _ in range(steps):
        cur = hashlib.sha256(cur).digest()
    return cur


def bytes_to_nibbles(data: bytes) -> list[int]:
    out: list[int] = []
    for b in data:
        out.append((b >> 4) & 0xF)
        out.append(b & 0xF)
    return out


def nibbles_to_bytes(nibbles: Sequence[int]) -> bytes:
    if len(nibbles) % 2 != 0:
        raise ValueError("nibble count must be even")
    return bytes(((nibbles[i] & 0xF) << 4) | (nibbles[i + 1] & 0xF) for i in range(0, len(nibbles), 2))


def wots_checksum_nibbles(msg_nibbles: Sequence[int]) -> tuple[int, list[int]]:
    """Compute BitVM WOTS checksum nibbles (sum of (15 - d_i)) in big-endian base-16."""
    max_sum = len(msg_nibbles) * WOTS_MAX_DIGIT
    # Number of checksum nibbles required to represent max_sum
    c_len = 1
    while (16**c_len) - 1 < max_sum:
        c_len += 1
    checksum = sum(WOTS_MAX_DIGIT - d for d in msg_nibbles)
    c_nibs = [(checksum >> (4 * (c_len - 1 - i))) & 0xF for i in range(c_len)]
    return c_len, c_nibs


def wots_digits_with_checksum(data: bytes) -> list[int]:
    m_nibs = bytes_to_nibbles(data)
    _, c_nibs = wots_checksum_nibbles(m_nibs)
    return m_nibs + c_nibs


@dataclass(frozen=True)
class WotsPublicKey:
    label: str
    msg_bytes: int
    pub_hashes: tuple[bytes, ...]  # one 32-byte SHA-256 chain tip per nibble (msg + checksum)

    def digest(self) -> str:
        return hashlib.sha256(b"".join(self.pub_hashes)).hexdigest()


@dataclass(frozen=True)
class WotsSignature:
    label: str
    value: bytes
    digits: tuple[int, ...]
    preimages: tuple[bytes, ...]  # 32-byte hash at step d_i for each nibble


class WotsKeypair:
    """Bitcoin-native OP_SHA256 Winternitz OTS keypair (w=16, 4-bit nibbles, 32-byte hashes)."""

    def __init__(self, master_seed: bytes, label: str, msg_bytes: int) -> None:
        if not isinstance(master_seed, bytes) or len(master_seed) == 0:
            raise ValueError("master_seed must be non-empty bytes")
        if type(msg_bytes) is not int or msg_bytes <= 0:
            raise ValueError("msg_bytes must be a positive int")
        self.label = label
        self.msg_bytes = msg_bytes
        m_nibs = msg_bytes * 2
        c_len, _ = wots_checksum_nibbles([0] * m_nibs)
        self.total_digits = m_nibs + c_len
        self._secrets: tuple[bytes, ...] = tuple(
            hashlib.sha256(
                b"SHRINCVM/WOTS-SK/v1\x00" + label.encode("ascii") + b"\x00" + struct.pack(">I", i) + master_seed
            ).digest()
            for i in range(self.total_digits)
        )
        self.public_key = WotsPublicKey(
            label=label,
            msg_bytes=msg_bytes,
            pub_hashes=tuple(wots_iter_sha256(sk, WOTS_MAX_DIGIT) for sk in self._secrets),
        )

    def sign(self, value: bytes) -> WotsSignature:
        if not isinstance(value, bytes) or len(value) != self.msg_bytes:
            raise ValueError(f"WOTS key {self.label} expects {self.msg_bytes} bytes, got {len(value) if isinstance(value, bytes) else type(value).__name__}")
        digits = wots_digits_with_checksum(value)
        if len(digits) != self.total_digits:
            raise RuntimeError("WOTS digit length mismatch")
        preimages = tuple(wots_iter_sha256(sk, d) for sk, d in zip(self._secrets, digits))
        return WotsSignature(
            label=self.label,
            value=value,
            digits=tuple(digits),
            preimages=preimages,
        )


def verify_wots_signature(pk: WotsPublicKey, sig: WotsSignature) -> bool:
    """Verify a Bitcoin-native OP_SHA256 Winternitz signature (100% public check)."""
    if type(pk.msg_bytes) is not int or pk.msg_bytes <= 0:
        return False
    if not isinstance(sig.value, bytes) or len(sig.value) != pk.msg_bytes:
        return False
    digits = wots_digits_with_checksum(sig.value)
    if len(digits) != len(pk.pub_hashes) or len(sig.preimages) != len(pk.pub_hashes):
        return False
    if tuple(digits) != sig.digits:
        return False
    for pre, d, tip in zip(sig.preimages, digits, pk.pub_hashes):
        if not isinstance(pre, bytes) or len(pre) != 32 or not isinstance(tip, bytes) or len(tip) != 32:
            return False
        if wots_iter_sha256(pre, WOTS_MAX_DIGIT - d) != tip:
            return False
    return True


def verify_wots_equivocation(pk: WotsPublicKey, sig_a: WotsSignature, sig_b: WotsSignature) -> bool:
    """True iff both signatures are valid under `pk` for distinct committed values."""
    return sig_a.value != sig_b.value and verify_wots_signature(pk, sig_a) and verify_wots_signature(pk, sig_b)


# ---------------------------------------------------------------------------
# Complete 513-Chunk SHRINCS-BitVM2 Execution & Verification DAG
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ChunkRecord:
    chunk_id: str
    kind: str  # "SHA_COMPRESS", "H_GRIND_SUM", "WOTS_F", "FXMSS_H", "ROOT_EQ", "EXEC_STEP", "EXEC_BOUNDARY"
    inputs: dict[str, Any]
    claimed_output: dict[str, Any]


@dataclass(frozen=True)
class AssertBundle:
    """Public data published by Operator in Assert (contains ZERO private keys)."""

    pubkey_hex: str
    message_hex: str
    ctx_hex: str
    signature_hex: str
    program: tuple[tuple[str, int], ...]
    input_value: int
    claimed_output: int
    trace: tuple[int, ...]
    chunks: tuple[ChunkRecord, ...]
    wots_pubkeys: dict[str, WotsPublicKey]
    wots_openings: dict[str, WotsSignature]


@dataclass(frozen=True)
class DisproveWitness:
    """Self-contained fraud witness extracted purely from Watcher's public view."""

    chunk_id: str
    kind: str
    reason: str
    inputs: dict[str, Any]
    claimed_output: dict[str, Any]
    expected_output: dict[str, Any]
    wots_pubkeys: dict[str, WotsPublicKey]
    wots_openings: dict[str, WotsSignature]


def _words_to_bytes(words: Sequence[int]) -> bytes:
    return struct.pack(f">{len(words)}I", *words)


def _bytes_to_words(data: bytes) -> tuple[int, ...]:
    return struct.unpack(f">{len(data) // 4}I", data)


def build_honest_chunks(
    pubkey: bytes,
    message: bytes,
    ctx: bytes,
    signature: bytes,
    program: tuple[tuple[str, int], ...],
    input_value: int,
    trace: tuple[int, ...],
    claimed_output: int,
) -> list[ChunkRecord]:
    """Build the complete deterministic 513-chunk DAG for balanced depth-2 SHRINCS + execution."""
    assert len(pubkey) == 48 and len(signature) == 564
    pk_seed = pubkey[0:16]
    sl_root = pubkey[16:32]
    sf_root = pubkey[32:48]
    midstate = pk_seed_midstate(pk_seed)
    mid_hex = _words_to_bytes(midstate).hex()

    indicator = signature[0]
    R = signature[1:17]
    leaf_index = signature[17]
    counter_bytes = signature[18:20]
    wots_nodes = [signature[20 + i * 16 : 20 + (i + 1) * 16] for i in range(WOTS_C_CHAINS)]
    auth_0 = signature[532:548]
    auth_1 = signature[548:564]
    leaf_wire = bytes([indicator]) + bytes(7) + bytes([leaf_index])

    chunks: list[ChunkRecord] = []

    # 1. H_msg_sf inner (padded blocks)
    bound_msg = bytes([0, len(ctx)]) + ctx + sl_root + message
    inner_padded = sha256_pad_bytes(R + pk_seed + sf_root + leaf_wire + bound_msg)
    state = SHA256_IV
    for b_idx in range(0, len(inner_padded), 64):
        blk = inner_padded[b_idx : b_idx + 64]
        nxt = sha256_compress_reference(state, blk)
        chunks.append(ChunkRecord(
            chunk_id=f"H_MSG_INNER_{b_idx // 64}",
            kind="SHA_COMPRESS",
            inputs={"state_hex": _words_to_bytes(state).hex(), "block_hex": blk.hex()},
            claimed_output={"next_state_hex": _words_to_bytes(nxt).hex()},
        ))
        state = nxt
    inner_digest = _words_to_bytes(state)

    # 2. H_msg_sf outer (2 blocks)
    outer_padded = sha256_pad_bytes(R + pk_seed + inner_digest + leaf_wire)
    state = SHA256_IV
    for b_idx in range(0, len(outer_padded), 64):
        blk = outer_padded[b_idx : b_idx + 64]
        nxt = sha256_compress_reference(state, blk)
        chunks.append(ChunkRecord(
            chunk_id=f"H_MSG_OUTER_{b_idx // 64}",
            kind="SHA_COMPRESS",
            inputs={"state_hex": _words_to_bytes(state).hex(), "block_hex": blk.hex()},
            claimed_output={"next_state_hex": _words_to_bytes(nxt).hex()},
        ))
        state = nxt
    msg_digest = _words_to_bytes(state)

    # 3. H_grind + WOTS+C constant-sum=240 chunk (1 single SHA-256 block from pk_seed midstate!)
    grind_tail = leaf_wire + bytes([SF_WOTS_C_GRIND]) + msg_digest + bytes(8) + counter_bytes
    grind_blk = grind_tail + b"\x80" + bytes((55 - len(grind_tail)) % 64) + struct.pack(">Q", (64 + len(grind_tail)) * 8)
    assert len(grind_blk) == 64
    grind_out8 = sha256_compress_reference(midstate, grind_blk)
    grind_16 = _words_to_bytes(grind_out8[:4])
    digits = bytes_to_nibbles(grind_16)
    digit_sum = sum(digits)
    chunks.append(ChunkRecord(
        chunk_id="H_GRIND_AND_SUM",
        kind="H_GRIND_SUM",
        inputs={
            "midstate_hex": mid_hex,
            "block_hex": grind_blk.hex(),
            "leaf_index": leaf_index,
            "counter_hex": counter_bytes.hex(),
            "msg_digest_hex": msg_digest.hex(),
        },
        claimed_output={
            "grind_16_hex": grind_16.hex(),
            "digits": digits,
            "digit_sum": digit_sum,
            "sum_is_240": digit_sum == WOTS_C_CONSTANT_SUM,
        },
    ))

    # 4. 32 x 15 = 480 fixed WOTS+C chain slots (each active slot is 1 SHA-256 block from midstate!)
    wots_tips: list[bytes] = []
    for c in range(WOTS_C_CHAINS):
        cur = wots_nodes[c]
        d_c = digits[c]
        for j in range(WOTS_C_STEPS):
            active = d_c <= j
            adrs = leaf_wire + bytes([SF_WOTS_C_HASH]) + struct.pack(">III", 0, c, j)
            tail = adrs + cur
            blk = tail + b"\x80" + bytes((55 - len(tail)) % 64) + struct.pack(">Q", (64 + len(tail)) * 8)
            assert len(blk) == 64
            if active:
                nxt_node = _words_to_bytes(sha256_compress_reference(midstate, blk)[:4])
            else:
                nxt_node = cur
            chunks.append(ChunkRecord(
                chunk_id=f"WOTS_F_c{c:02d}_j{j:02d}",
                kind="WOTS_F",
                inputs={
                    "midstate_hex": mid_hex,
                    "chain": c,
                    "step": j,
                    "leaf_index": leaf_index,
                    "digit": d_c,
                    "active": active,
                    "node_in_hex": cur.hex(),
                    "adrs_hex": adrs.hex(),
                    "block_hex": blk.hex(),
                },
                claimed_output={"node_out_hex": nxt_node.hex()},
            ))
            cur = nxt_node
        wots_tips.append(cur)

    # 5. T_sf (9 single-block SHA-256 compressions starting from pk_seed midstate)
    t_tail = leaf_wire + bytes([SF_WOTS_C_PK]) + bytes(12) + b"".join(wots_tips)
    t_padded = t_tail + b"\x80" + bytes((55 - len(t_tail)) % 64) + struct.pack(">Q", (64 + len(t_tail)) * 8)
    state = midstate
    for b_idx in range(0, len(t_padded), 64):
        blk = t_padded[b_idx : b_idx + 64]
        nxt = sha256_compress_reference(state, blk)
        chunks.append(ChunkRecord(
            chunk_id=f"T_SF_{b_idx // 64}",
            kind="SHA_COMPRESS",
            inputs={"state_hex": _words_to_bytes(state).hex(), "block_hex": blk.hex()},
            claimed_output={"next_state_hex": _words_to_bytes(nxt).hex()},
        ))
        state = nxt
    leaf_pk = _words_to_bytes(state[:4])

    # 6. 2-level FXMSS Merkle tree (2 single-block H compressions from pk_seed midstate)
    cur_merkle = leaf_pk
    for level, sib in ((0, auth_0), (1, auth_1)):
        anc = leaf_index >> level
        parent_h = STATEFUL_INDICATOR + level + 1
        parent_idx = anc >> 1
        adrs = bytes([parent_h]) + struct.pack(">Q", parent_idx) + bytes([SF_FXMSS_TREE]) + bytes(12)
        left, right = (cur_merkle, sib) if (anc % 2 == 0) else (sib, cur_merkle)
        tail = adrs + left + right
        blk = tail + b"\x80" + bytes((55 - len(tail)) % 64) + struct.pack(">Q", (64 + len(tail)) * 8)
        assert len(blk) == 64
        parent = _words_to_bytes(sha256_compress_reference(midstate, blk)[:4])
        chunks.append(ChunkRecord(
            chunk_id=f"FXMSS_H_{level}",
            kind="FXMSS_H",
            inputs={
                "midstate_hex": mid_hex,
                "level": level,
                "leaf_index": leaf_index,
                "adrs_hex": adrs.hex(),
                "left_hex": left.hex(),
                "right_hex": right.hex(),
                "block_hex": blk.hex(),
            },
            claimed_output={"parent_hex": parent.hex()},
        ))
        cur_merkle = parent

    # 7. Root & header equality chunk
    chunks.append(ChunkRecord(
        chunk_id="ROOT_EQ",
        kind="ROOT_EQ",
        inputs={
            "indicator": indicator,
            "leaf_index": leaf_index,
            "computed_sf_root_hex": cur_merkle.hex(),
            "expected_sf_root_hex": sf_root.hex(),
        },
        claimed_output={
            "accepted": (indicator == STATEFUL_INDICATOR and 0 <= leaf_index < 4 and cur_merkle == sf_root),
        },
    ))

    # 8. Execution trace boundary + step chunks
    chunks.append(ChunkRecord(
        chunk_id="EXEC_BOUNDARY_IN",
        kind="EXEC_BOUNDARY",
        inputs={"index": 0, "expected_value": input_value},
        claimed_output={"trace_value": trace[0]},
    ))
    for i, (op, operand) in enumerate(program):
        chunks.append(ChunkRecord(
            chunk_id=f"EXEC_STEP_{i}",
            kind="EXEC_STEP",
            inputs={"step_index": i, "op": op, "operand": operand, "value_in": trace[i]},
            claimed_output={"value_out": trace[i + 1]},
        ))
    chunks.append(ChunkRecord(
        chunk_id="EXEC_BOUNDARY_OUT",
        kind="EXEC_BOUNDARY",
        inputs={"index": len(program), "expected_value": claimed_output},
        claimed_output={"trace_value": trace[-1]},
    ))
    return chunks


class BitVMOperator:
    """Isolated Operator actor owning ONLY WOTS commitment secrets (no watcher state)."""

    def __init__(self, wots_seed: bytes) -> None:
        self._wots_seed = wots_seed
        self._keys: dict[str, WotsKeypair] = {}

    def _key(self, label: str, msg_bytes: int) -> WotsKeypair:
        if label not in self._keys:
            self._keys[label] = WotsKeypair(self._wots_seed, label, msg_bytes)
        kp = self._keys[label]
        assert kp.msg_bytes == msg_bytes
        return kp

    def public_key(self, label: str, msg_bytes: int) -> WotsPublicKey:
        return self._key(label, msg_bytes).public_key

    def commit_value(self, label: str, value: bytes) -> WotsSignature:
        return self._key(label, len(value)).sign(value)

    def build_assert(
        self,
        pubkey: bytes,
        message: bytes,
        ctx: bytes,
        signature: bytes,
        program: tuple[tuple[str, int], ...],
        input_value: int,
        trace: tuple[int, ...],
        claimed_output: int,
        *,
        corrupt_chunk_id: str | None = None,
        corrupt_output_override: dict[str, Any] | None = None,
    ) -> AssertBundle:
        """Produce public AssertBundle committing key disputed chunk boundaries via WOTS."""
        chunks = build_honest_chunks(pubkey, message, ctx, signature, program, input_value, trace, claimed_output)
        if corrupt_chunk_id is not None and corrupt_output_override is not None:
            patched: list[ChunkRecord] = []
            found = False
            for ch in chunks:
                if ch.chunk_id == corrupt_chunk_id:
                    patched.append(ChunkRecord(ch.chunk_id, ch.kind, ch.inputs, corrupt_output_override))
                    found = True
                else:
                    patched.append(ch)
            if not found:
                raise ValueError(f"unknown corrupt_chunk_id {corrupt_chunk_id}")
            chunks = patched

        # Commit canonical chunk state witnesses with Bitcoin-native OP_SHA256 WOTS keys:
        # We commit the key checkpoint transitions exercised natively in C10 + any corrupted chunk!
        wots_pks: dict[str, WotsPublicKey] = {}
        wots_sigs: dict[str, WotsSignature] = {}

        def _bind(label: str, raw: bytes) -> None:
            sig = self.commit_value(label, raw)
            wots_pks[label] = self.public_key(label, len(raw))
            wots_sigs[label] = sig

        by_id = {c.chunk_id: c for c in chunks}
        # Bind H_GRIND_AND_SUM inputs & outputs
        hg = by_id["H_GRIND_AND_SUM"]
        _bind("H_GRIND:msg_digest", bytes.fromhex(hg.inputs["msg_digest_hex"]))
        _bind("H_GRIND:counter", bytes.fromhex(hg.inputs["counter_hex"]))
        _bind("H_GRIND:out16", bytes.fromhex(hg.claimed_output["grind_16_hex"]))

        # Bind first active WOTS+C F link (and any explicitly targeted WOTS_F chunk)
        first_active = next(c for c in chunks if c.kind == "WOTS_F" and c.inputs["active"])
        targets = [first_active.chunk_id, "FXMSS_H_0", "FXMSS_H_1", "ROOT_EQ"]
        if corrupt_chunk_id and corrupt_chunk_id not in targets:
            targets.append(corrupt_chunk_id)

        for tid in targets:
            ch = by_id[tid]
            if ch.kind == "WOTS_F":
                _bind(f"{tid}:node_in", bytes.fromhex(ch.inputs["node_in_hex"]))
                _bind(f"{tid}:node_out", bytes.fromhex(ch.claimed_output["node_out_hex"]))
            elif ch.kind == "FXMSS_H":
                _bind(f"{tid}:left", bytes.fromhex(ch.inputs["left_hex"]))
                _bind(f"{tid}:right", bytes.fromhex(ch.inputs["right_hex"]))
                _bind(f"{tid}:parent", bytes.fromhex(ch.claimed_output["parent_hex"]))
            elif ch.kind == "ROOT_EQ":
                _bind("ROOT_EQ:computed_root", bytes.fromhex(ch.inputs["computed_sf_root_hex"]))

        # Bind all execution trace values (4-byte signed int encoding matching Bitcoin Script numbers)
        for idx, val in enumerate(trace):
            _bind(f"TRACE:{idx}", struct.pack(">q", val))

        return AssertBundle(
            pubkey_hex=pubkey.hex(),
            message_hex=message.hex(),
            ctx_hex=ctx.hex(),
            signature_hex=signature.hex(),
            program=program,
            input_value=input_value,
            claimed_output=claimed_output,
            trace=trace,
            chunks=tuple(chunks),
            wots_pubkeys=wots_pks,
            wots_openings=wots_sigs,
        )


EXEC_VALUE_MIN = -(1 << 28)
EXEC_VALUE_MAX = (1 << 28) - 1


def _is_strict_int(v: Any) -> bool:
    return type(v) is int


def _in_exec_range(v: Any) -> bool:
    return type(v) is int and EXEC_VALUE_MIN <= v <= EXEC_VALUE_MAX


def _pick_wots(
    bundle: AssertBundle,
    labels: Sequence[str],
) -> tuple[dict[str, WotsPublicKey], dict[str, WotsSignature]]:
    pks = {k: bundle.wots_pubkeys[k] for k in labels if k in bundle.wots_pubkeys}
    sigs = {k: bundle.wots_openings[k] for k in labels if k in bundle.wots_openings}
    return pks, sigs


class BitVMWatcher:
    """Isolated Watcher/Challenger actor holding ZERO secret keys.

    Inspects ONLY the public AssertBundle, verifies every WOTS opening, the
    complete chunk-to-chunk DAG wiring from the public bundle header through
    every SHRINCS + execution micro-chunk, and WOTS value bindings, and
    extracts the first exact DisproveWitness on fraud.
    """

    def audit(self, bundle: AssertBundle) -> DisproveWitness | None:
        # 1. Verify all published WOTS openings against their public keys
        for label, sig in bundle.wots_openings.items():
            pk = bundle.wots_pubkeys.get(label)
            if pk is None:
                return DisproveWitness(
                    chunk_id=f"WOTS_OPENING:{label}",
                    kind="WOTS_INVALID",
                    reason="MISSING_WOTS_PUBKEY",
                    inputs={"label": label},
                    claimed_output={"value_hex": sig.value.hex() if isinstance(sig.value, bytes) else ""},
                    expected_output={"valid_wots": True},
                    wots_pubkeys={},
                    wots_openings={label: sig},
                )
            if pk.label != label or sig.label != label or not verify_wots_signature(pk, sig):
                return DisproveWitness(
                    chunk_id=f"WOTS_OPENING:{label}",
                    kind="WOTS_INVALID",
                    reason="INVALID_WOTS_OPENING",
                    inputs={"label": label},
                    claimed_output={"value_hex": sig.value.hex() if isinstance(sig.value, bytes) else ""},
                    expected_output={"valid_wots": True},
                    wots_pubkeys={label: pk},
                    wots_openings={label: sig},
                )

        for label, pk in bundle.wots_pubkeys.items():
            if label not in bundle.wots_openings:
                return DisproveWitness(
                    chunk_id=f"WOTS_OPENING:{label}",
                    kind="WOTS_INVALID",
                    reason="MISSING_WOTS_OPENING",
                    inputs={"label": label},
                    claimed_output={},
                    expected_output={"valid_wots": True},
                    wots_pubkeys={label: pk},
                    wots_openings={},
                )

        # 2. Validate public AssertBundle header fields before DAG replay
        try:
            pubkey = bytes.fromhex(bundle.pubkey_hex)
            message = bytes.fromhex(bundle.message_hex)
            ctx = bytes.fromhex(bundle.ctx_hex)
            signature = bytes.fromhex(bundle.signature_hex)
        except (TypeError, ValueError):
            return DisproveWitness(
                chunk_id="BUNDLE_HEADER",
                kind="BUNDLE_INVALID",
                reason="INVALID_HEADER_HEX",
                inputs={},
                claimed_output={},
                expected_output={"valid_header": True},
                wots_pubkeys={},
                wots_openings={},
            )

        if (
            len(pubkey) != 48
            or len(signature) != 564
            or len(ctx) > 255
            or not _is_strict_int(bundle.input_value)
            or not _is_strict_int(bundle.claimed_output)
            or len(bundle.trace) != len(bundle.program) + 1
            or any(not _is_strict_int(v) for v in bundle.trace)
        ):
            return DisproveWitness(
                chunk_id="BUNDLE_HEADER",
                kind="BUNDLE_INVALID",
                reason="INVALID_BUNDLE_HEADER",
                inputs={"pubkey_len": len(pubkey), "signature_len": len(signature), "ctx_len": len(ctx)},
                claimed_output={"trace_len": len(bundle.trace)},
                expected_output={"pubkey_len": 48, "signature_len": 564, "trace_len": len(bundle.program) + 1},
                wots_pubkeys={},
                wots_openings={},
            )

        for step_idx, step_spec in enumerate(bundle.program):
            if (
                not isinstance(step_spec, tuple)
                or len(step_spec) != 2
                or step_spec[0] not in ("ADD", "MUL")
                or not _in_exec_range(step_spec[1])
            ):
                return DisproveWitness(
                    chunk_id=f"EXEC_STEP_{step_idx}",
                    kind="EXEC_STEP",
                    reason="INVALID_PROGRAM_STEP",
                    inputs={"step_index": step_idx, "step": step_spec},
                    claimed_output={},
                    expected_output={"valid_op": True},
                    wots_pubkeys={},
                    wots_openings={},
                )

        pk_seed = pubkey[0:16]
        sl_root = pubkey[16:32]
        sf_root = pubkey[32:48]
        midstate = pk_seed_midstate(pk_seed)
        mid_hex = _words_to_bytes(midstate).hex()

        indicator = signature[0]
        R = signature[1:17]
        leaf_index = signature[17]
        counter_bytes = signature[18:20]
        wots_nodes = [signature[20 + i * 16 : 20 + (i + 1) * 16] for i in range(WOTS_C_CHAINS)]
        auth_0 = signature[532:548]
        auth_1 = signature[548:564]
        leaf_wire = bytes([indicator]) + bytes(7) + bytes([leaf_index])

        chunks = bundle.chunks
        pos = 0

        def _next_chunk(expected_id: str, expected_kind: str) -> tuple[ChunkRecord | None, DisproveWitness | None]:
            nonlocal pos
            if pos >= len(chunks):
                return None, DisproveWitness(
                    chunk_id=expected_id,
                    kind=expected_kind,
                    reason="MISSING_CHUNK",
                    inputs={"expected_chunk_id": expected_id, "expected_kind": expected_kind},
                    claimed_output={},
                    expected_output={"chunk_id": expected_id, "kind": expected_kind},
                    wots_pubkeys={},
                    wots_openings={},
                )
            ch = chunks[pos]
            pos += 1
            if ch.chunk_id != expected_id or ch.kind != expected_kind:
                return None, DisproveWitness(
                    chunk_id=expected_id,
                    kind=expected_kind,
                    reason="CHUNK_STRUCTURE_MISMATCH",
                    inputs={"got_chunk_id": ch.chunk_id, "got_kind": ch.kind},
                    claimed_output=ch.claimed_output,
                    expected_output={"chunk_id": expected_id, "kind": expected_kind},
                    wots_pubkeys={},
                    wots_openings={},
                )
            return ch, None

        # 3a. H_msg_sf inner SHA-256 compression chain
        bound_msg = bytes([0, len(ctx)]) + ctx + sl_root + message
        inner_padded = sha256_pad_bytes(R + pk_seed + sf_root + leaf_wire + bound_msg)
        state = SHA256_IV
        for b_idx in range(0, len(inner_padded), 64):
            cid = f"H_MSG_INNER_{b_idx // 64}"
            ch, err = _next_chunk(cid, "SHA_COMPRESS")
            if err is not None:
                return err
            assert ch is not None
            blk = inner_padded[b_idx : b_idx + 64]
            exp_in_state_hex = _words_to_bytes(state).hex()
            if ch.inputs.get("state_hex") != exp_in_state_hex or ch.inputs.get("block_hex") != blk.hex():
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="DAG_WIRING_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"state_hex": exp_in_state_hex, "block_hex": blk.hex()},
                    wots_pubkeys=bundle.wots_pubkeys,
                    wots_openings=bundle.wots_openings,
                )
            nxt = sha256_compress_reference(state, blk)
            exp = _words_to_bytes(nxt).hex()
            if ch.claimed_output.get("next_state_hex") != exp:
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="SHA_COMPRESS_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"next_state_hex": exp},
                    wots_pubkeys=bundle.wots_pubkeys,
                    wots_openings=bundle.wots_openings,
                )
            state = nxt
        inner_digest = _words_to_bytes(state)

        # 3b. H_msg_sf outer SHA-256 compression chain
        outer_padded = sha256_pad_bytes(R + pk_seed + inner_digest + leaf_wire)
        state = SHA256_IV
        for b_idx in range(0, len(outer_padded), 64):
            cid = f"H_MSG_OUTER_{b_idx // 64}"
            ch, err = _next_chunk(cid, "SHA_COMPRESS")
            if err is not None:
                return err
            assert ch is not None
            blk = outer_padded[b_idx : b_idx + 64]
            exp_in_state_hex = _words_to_bytes(state).hex()
            if ch.inputs.get("state_hex") != exp_in_state_hex or ch.inputs.get("block_hex") != blk.hex():
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="DAG_WIRING_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"state_hex": exp_in_state_hex, "block_hex": blk.hex()},
                    wots_pubkeys=bundle.wots_pubkeys,
                    wots_openings=bundle.wots_openings,
                )
            nxt = sha256_compress_reference(state, blk)
            exp = _words_to_bytes(nxt).hex()
            if ch.claimed_output.get("next_state_hex") != exp:
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="SHA_COMPRESS_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"next_state_hex": exp},
                    wots_pubkeys=bundle.wots_pubkeys,
                    wots_openings=bundle.wots_openings,
                )
            state = nxt
        msg_digest = _words_to_bytes(state)

        # 3c. H_GRIND_AND_SUM chunk
        ch_hg, err = _next_chunk("H_GRIND_AND_SUM", "H_GRIND_SUM")
        if err is not None:
            return err
        assert ch_hg is not None
        grind_tail = leaf_wire + bytes([SF_WOTS_C_GRIND]) + msg_digest + bytes(8) + counter_bytes
        grind_blk = grind_tail + b"\x80" + bytes((55 - len(grind_tail)) % 64) + struct.pack(">Q", (64 + len(grind_tail)) * 8)
        hg_pks, hg_sigs = _pick_wots(bundle, ("H_GRIND:msg_digest", "H_GRIND:counter", "H_GRIND:out16"))
        if (
            ch_hg.inputs.get("midstate_hex") != mid_hex
            or ch_hg.inputs.get("block_hex") != grind_blk.hex()
            or not _is_strict_int(ch_hg.inputs.get("leaf_index"))
            or ch_hg.inputs.get("leaf_index") != leaf_index
            or ch_hg.inputs.get("counter_hex") != counter_bytes.hex()
            or ch_hg.inputs.get("msg_digest_hex") != msg_digest.hex()
        ):
            return DisproveWitness(
                chunk_id=ch_hg.chunk_id,
                kind=ch_hg.kind,
                reason="DAG_WIRING_MISMATCH",
                inputs=ch_hg.inputs,
                claimed_output=ch_hg.claimed_output,
                expected_output={
                    "midstate_hex": mid_hex,
                    "block_hex": grind_blk.hex(),
                    "leaf_index": leaf_index,
                    "counter_hex": counter_bytes.hex(),
                    "msg_digest_hex": msg_digest.hex(),
                },
                wots_pubkeys=hg_pks,
                wots_openings=hg_sigs,
            )
        exp_16 = _words_to_bytes(sha256_compress_reference(midstate, grind_blk)[:4])
        exp_digits = bytes_to_nibbles(exp_16)
        exp_sum = sum(exp_digits)
        if (
            ch_hg.claimed_output.get("grind_16_hex") != exp_16.hex()
            or ch_hg.claimed_output.get("digits") != exp_digits
            or not _is_strict_int(ch_hg.claimed_output.get("digit_sum"))
            or ch_hg.claimed_output.get("digit_sum") != exp_sum
            or exp_sum != WOTS_C_CONSTANT_SUM
            or ch_hg.claimed_output.get("sum_is_240") is not True
        ):
            return DisproveWitness(
                chunk_id=ch_hg.chunk_id,
                kind=ch_hg.kind,
                reason="H_GRIND_OR_SUM240_FRAUD",
                inputs=ch_hg.inputs,
                claimed_output=ch_hg.claimed_output,
                expected_output={"grind_16_hex": exp_16.hex(), "digit_sum": exp_sum, "sum_is_240": exp_sum == WOTS_C_CONSTANT_SUM},
                wots_pubkeys=hg_pks,
                wots_openings=hg_sigs,
            )

        # 3d. 32 x 15 = 480 WOTS_F chain chunks (full wiring + active predicate verification)
        wots_tips: list[bytes] = []
        wots_f_values: dict[str, tuple[bytes, bytes, bool]] = {}
        for c in range(WOTS_C_CHAINS):
            cur = wots_nodes[c]
            d_c = exp_digits[c]
            for j in range(WOTS_C_STEPS):
                cid = f"WOTS_F_c{c:02d}_j{j:02d}"
                ch, err = _next_chunk(cid, "WOTS_F")
                if err is not None:
                    return err
                assert ch is not None
                exp_active = d_c <= j
                adrs = leaf_wire + bytes([SF_WOTS_C_HASH]) + struct.pack(">III", 0, c, j)
                tail = adrs + cur
                blk = tail + b"\x80" + bytes((55 - len(tail)) % 64) + struct.pack(">Q", (64 + len(tail)) * 8)
                f_pks, f_sigs = _pick_wots(bundle, (f"{cid}:node_in", f"{cid}:node_out"))
                if (
                    ch.inputs.get("midstate_hex") != mid_hex
                    or not _is_strict_int(ch.inputs.get("chain"))
                    or ch.inputs.get("chain") != c
                    or not _is_strict_int(ch.inputs.get("step"))
                    or ch.inputs.get("step") != j
                    or not _is_strict_int(ch.inputs.get("leaf_index"))
                    or ch.inputs.get("leaf_index") != leaf_index
                    or not _is_strict_int(ch.inputs.get("digit"))
                    or ch.inputs.get("digit") != d_c
                    or ch.inputs.get("active") is not exp_active
                    or ch.inputs.get("node_in_hex") != cur.hex()
                    or ch.inputs.get("adrs_hex") != adrs.hex()
                    or ch.inputs.get("block_hex") != blk.hex()
                ):
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="DAG_WIRING_MISMATCH",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"active": exp_active, "node_in_hex": cur.hex(), "block_hex": blk.hex()},
                        wots_pubkeys=f_pks,
                        wots_openings=f_sigs,
                    )
                exp_out_bytes = _words_to_bytes(sha256_compress_reference(midstate, blk)[:4]) if exp_active else cur
                if ch.claimed_output.get("node_out_hex") != exp_out_bytes.hex():
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WOTS_F_STEP_MISMATCH",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"node_out_hex": exp_out_bytes.hex()},
                        wots_pubkeys=f_pks,
                        wots_openings=f_sigs,
                    )
                wots_f_values[cid] = (cur, exp_out_bytes, exp_active)
                cur = exp_out_bytes
            wots_tips.append(cur)

        # 3e. T_SF 9-block SHA-256 compression chain from midstate
        t_tail = leaf_wire + bytes([SF_WOTS_C_PK]) + bytes(12) + b"".join(wots_tips)
        t_padded = t_tail + b"\x80" + bytes((55 - len(t_tail)) % 64) + struct.pack(">Q", (64 + len(t_tail)) * 8)
        state = midstate
        for b_idx in range(0, len(t_padded), 64):
            cid = f"T_SF_{b_idx // 64}"
            ch, err = _next_chunk(cid, "SHA_COMPRESS")
            if err is not None:
                return err
            assert ch is not None
            blk = t_padded[b_idx : b_idx + 64]
            exp_in_state_hex = _words_to_bytes(state).hex()
            if ch.inputs.get("state_hex") != exp_in_state_hex or ch.inputs.get("block_hex") != blk.hex():
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="DAG_WIRING_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"state_hex": exp_in_state_hex, "block_hex": blk.hex()},
                    wots_pubkeys=bundle.wots_pubkeys,
                    wots_openings=bundle.wots_openings,
                )
            nxt = sha256_compress_reference(state, blk)
            exp = _words_to_bytes(nxt).hex()
            if ch.claimed_output.get("next_state_hex") != exp:
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="SHA_COMPRESS_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"next_state_hex": exp},
                    wots_pubkeys=bundle.wots_pubkeys,
                    wots_openings=bundle.wots_openings,
                )
            state = nxt
        leaf_pk = _words_to_bytes(state[:4])

        # 3f. 2-level FXMSS Merkle tree
        cur_merkle = leaf_pk
        fxmss_values: dict[str, tuple[bytes, bytes, bytes]] = {}
        for level, sib in ((0, auth_0), (1, auth_1)):
            cid = f"FXMSS_H_{level}"
            ch, err = _next_chunk(cid, "FXMSS_H")
            if err is not None:
                return err
            assert ch is not None
            anc = leaf_index >> level
            parent_h = STATEFUL_INDICATOR + level + 1
            parent_idx = anc >> 1
            adrs = bytes([parent_h]) + struct.pack(">Q", parent_idx) + bytes([SF_FXMSS_TREE]) + bytes(12)
            left, right = (cur_merkle, sib) if (anc % 2 == 0) else (sib, cur_merkle)
            tail = adrs + left + right
            blk = tail + b"\x80" + bytes((55 - len(tail)) % 64) + struct.pack(">Q", (64 + len(tail)) * 8)
            h_pks, h_sigs = _pick_wots(bundle, (f"{cid}:left", f"{cid}:right", f"{cid}:parent"))
            if (
                ch.inputs.get("midstate_hex") != mid_hex
                or not _is_strict_int(ch.inputs.get("level"))
                or ch.inputs.get("level") != level
                or not _is_strict_int(ch.inputs.get("leaf_index"))
                or ch.inputs.get("leaf_index") != leaf_index
                or ch.inputs.get("adrs_hex") != adrs.hex()
                or ch.inputs.get("left_hex") != left.hex()
                or ch.inputs.get("right_hex") != right.hex()
                or ch.inputs.get("block_hex") != blk.hex()
            ):
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="DAG_WIRING_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"left_hex": left.hex(), "right_hex": right.hex(), "block_hex": blk.hex()},
                    wots_pubkeys=h_pks,
                    wots_openings=h_sigs,
                )
            exp_parent_bytes = _words_to_bytes(sha256_compress_reference(midstate, blk)[:4])
            if ch.claimed_output.get("parent_hex") != exp_parent_bytes.hex():
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="FXMSS_H_PARENT_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"parent_hex": exp_parent_bytes.hex()},
                    wots_pubkeys=h_pks,
                    wots_openings=h_sigs,
                )
            fxmss_values[cid] = (left, right, exp_parent_bytes)
            cur_merkle = exp_parent_bytes

        # 3g. ROOT_EQ chunk (bound to header sf_root + FXMSS_H_1 output)
        ch_root, err = _next_chunk("ROOT_EQ", "ROOT_EQ")
        if err is not None:
            return err
        assert ch_root is not None
        root_pks, root_sigs = _pick_wots(bundle, ("ROOT_EQ:computed_root",))
        if (
            not _is_strict_int(ch_root.inputs.get("indicator"))
            or ch_root.inputs.get("indicator") != indicator
            or not _is_strict_int(ch_root.inputs.get("leaf_index"))
            or ch_root.inputs.get("leaf_index") != leaf_index
            or ch_root.inputs.get("computed_sf_root_hex") != cur_merkle.hex()
            or ch_root.inputs.get("expected_sf_root_hex") != sf_root.hex()
        ):
            return DisproveWitness(
                chunk_id=ch_root.chunk_id,
                kind=ch_root.kind,
                reason="DAG_WIRING_MISMATCH",
                inputs=ch_root.inputs,
                claimed_output=ch_root.claimed_output,
                expected_output={
                    "indicator": indicator,
                    "leaf_index": leaf_index,
                    "computed_sf_root_hex": cur_merkle.hex(),
                    "expected_sf_root_hex": sf_root.hex(),
                },
                wots_pubkeys=root_pks,
                wots_openings=root_sigs,
            )
        root_ok = (
            indicator == STATEFUL_INDICATOR
            and 0 <= leaf_index < 4
            and cur_merkle == sf_root
        )
        if not root_ok or ch_root.claimed_output.get("accepted") is not True:
            return DisproveWitness(
                chunk_id=ch_root.chunk_id,
                kind=ch_root.kind,
                reason="SF_ROOT_MISMATCH",
                inputs=ch_root.inputs,
                claimed_output=ch_root.claimed_output,
                expected_output={"accepted": root_ok},
                wots_pubkeys=root_pks,
                wots_openings=root_sigs,
            )

        # 3h. Execution boundary IN
        ch_in, err = _next_chunk("EXEC_BOUNDARY_IN", "EXEC_BOUNDARY")
        if err is not None:
            return err
        assert ch_in is not None
        t0_pks, t0_sigs = _pick_wots(bundle, ("TRACE:0",))
        if (
            not _is_strict_int(ch_in.inputs.get("index"))
            or ch_in.inputs.get("index") != 0
            or not _is_strict_int(ch_in.inputs.get("expected_value"))
            or ch_in.inputs.get("expected_value") != bundle.input_value
        ):
            return DisproveWitness(
                chunk_id=ch_in.chunk_id,
                kind=ch_in.kind,
                reason="DAG_WIRING_MISMATCH",
                inputs=ch_in.inputs,
                claimed_output=ch_in.claimed_output,
                expected_output={"index": 0, "expected_value": bundle.input_value},
                wots_pubkeys=t0_pks,
                wots_openings=t0_sigs,
            )
        tv_in = ch_in.claimed_output.get("trace_value")
        if not _in_exec_range(tv_in) or not _in_exec_range(bundle.input_value) or tv_in != bundle.trace[0] or tv_in != bundle.input_value:
            return DisproveWitness(
                chunk_id=ch_in.chunk_id,
                kind=ch_in.kind,
                reason="EXEC_BOUNDARY_FRAUD",
                inputs=ch_in.inputs,
                claimed_output=ch_in.claimed_output,
                expected_output={"trace_value": bundle.input_value},
                wots_pubkeys=t0_pks,
                wots_openings=t0_sigs,
            )

        # 3i. Execution steps (strict signed 28-bit domain matching Bitcoin Tapscript)
        for i, (op, operand) in enumerate(bundle.program):
            cid = f"EXEC_STEP_{i}"
            ch, err = _next_chunk(cid, "EXEC_STEP")
            if err is not None:
                return err
            assert ch is not None
            st_pks, st_sigs = _pick_wots(bundle, (f"TRACE:{i}", f"TRACE:{i + 1}"))
            vin = bundle.trace[i]
            if (
                not _is_strict_int(ch.inputs.get("step_index"))
                or ch.inputs.get("step_index") != i
                or ch.inputs.get("op") != op
                or not _is_strict_int(ch.inputs.get("operand"))
                or ch.inputs.get("operand") != operand
                or not _is_strict_int(ch.inputs.get("value_in"))
                or ch.inputs.get("value_in") != vin
            ):
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="DAG_WIRING_MISMATCH",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"step_index": i, "op": op, "operand": operand, "value_in": vin},
                    wots_pubkeys=st_pks,
                    wots_openings=st_sigs,
                )
            vout = ch.claimed_output.get("value_out")
            exp_v = vin + operand if op == "ADD" else vin * operand
            if (
                not _in_exec_range(vin)
                or not _in_exec_range(vout)
                or not _in_exec_range(exp_v)
                or vout != exp_v
                or vout != bundle.trace[i + 1]
            ):
                return DisproveWitness(
                    chunk_id=ch.chunk_id,
                    kind=ch.kind,
                    reason="EXEC_STEP_FRAUD",
                    inputs=ch.inputs,
                    claimed_output=ch.claimed_output,
                    expected_output={"value_out": exp_v},
                    wots_pubkeys=st_pks,
                    wots_openings=st_sigs,
                )

        # 3j. Execution boundary OUT
        ch_out, err = _next_chunk("EXEC_BOUNDARY_OUT", "EXEC_BOUNDARY")
        if err is not None:
            return err
        assert ch_out is not None
        last_idx = len(bundle.program)
        tn_pks, tn_sigs = _pick_wots(bundle, (f"TRACE:{last_idx}",))
        if (
            not _is_strict_int(ch_out.inputs.get("index"))
            or ch_out.inputs.get("index") != last_idx
            or not _is_strict_int(ch_out.inputs.get("expected_value"))
            or ch_out.inputs.get("expected_value") != bundle.claimed_output
        ):
            return DisproveWitness(
                chunk_id=ch_out.chunk_id,
                kind=ch_out.kind,
                reason="DAG_WIRING_MISMATCH",
                inputs=ch_out.inputs,
                claimed_output=ch_out.claimed_output,
                expected_output={"index": last_idx, "expected_value": bundle.claimed_output},
                wots_pubkeys=tn_pks,
                wots_openings=tn_sigs,
            )
        tv_out = ch_out.claimed_output.get("trace_value")
        if not _in_exec_range(tv_out) or not _in_exec_range(bundle.claimed_output) or tv_out != bundle.trace[-1] or tv_out != bundle.claimed_output:
            return DisproveWitness(
                chunk_id=ch_out.chunk_id,
                kind=ch_out.kind,
                reason="EXEC_BOUNDARY_FRAUD",
                inputs=ch_out.inputs,
                claimed_output=ch_out.claimed_output,
                expected_output={"trace_value": bundle.claimed_output},
                wots_pubkeys=tn_pks,
                wots_openings=tn_sigs,
            )

        # 3k. Reject any trailing or unexpected chunks
        if pos != len(chunks):
            extra = chunks[pos]
            return DisproveWitness(
                chunk_id=extra.chunk_id,
                kind=extra.kind,
                reason="EXTRA_CHUNK",
                inputs=extra.inputs,
                claimed_output=extra.claimed_output,
                expected_output={"expected_total_chunks": pos},
                wots_pubkeys={},
                wots_openings={},
            )

        # 4. Verify WOTS opening completeness & exact value binding to verified DAG/trace
        required_wots: dict[str, bytes] = {
            "H_GRIND:msg_digest": msg_digest,
            "H_GRIND:counter": counter_bytes,
            "H_GRIND:out16": exp_16,
            "FXMSS_H_0:left": fxmss_values["FXMSS_H_0"][0],
            "FXMSS_H_0:right": fxmss_values["FXMSS_H_0"][1],
            "FXMSS_H_0:parent": fxmss_values["FXMSS_H_0"][2],
            "FXMSS_H_1:left": fxmss_values["FXMSS_H_1"][0],
            "FXMSS_H_1:right": fxmss_values["FXMSS_H_1"][1],
            "FXMSS_H_1:parent": fxmss_values["FXMSS_H_1"][2],
            "ROOT_EQ:computed_root": cur_merkle,
        }
        for idx, val in enumerate(bundle.trace):
            required_wots[f"TRACE:{idx}"] = struct.pack(">q", val)

        for label, expected_val in required_wots.items():
            sig = bundle.wots_openings.get(label)
            if sig is None:
                return DisproveWitness(
                    chunk_id=f"WOTS_BINDING:{label}",
                    kind="WOTS_BINDING",
                    reason="MISSING_REQUIRED_WOTS_OPENING",
                    inputs={"label": label},
                    claimed_output={},
                    expected_output={"value_hex": expected_val.hex()},
                    wots_pubkeys={},
                    wots_openings={},
                )
            if sig.value != expected_val:
                pks, sigs = _pick_wots(bundle, (label,))
                return DisproveWitness(
                    chunk_id=f"WOTS_BINDING:{label}",
                    kind="WOTS_BINDING",
                    reason="WOTS_VALUE_MISMATCH",
                    inputs={"label": label},
                    claimed_output={"value_hex": sig.value.hex()},
                    expected_output={"value_hex": expected_val.hex()},
                    wots_pubkeys=pks,
                    wots_openings=sigs,
                )

        bound_active_wots_f = False
        for label, sig in bundle.wots_openings.items():
            if label in required_wots:
                continue
            if ":" in label:
                prefix, field = label.rsplit(":", 1)
                if prefix in wots_f_values and field in ("node_in", "node_out"):
                    node_in, node_out, is_active = wots_f_values[prefix]
                    expected_val = node_in if field == "node_in" else node_out
                    if sig.value != expected_val:
                        pks, sigs = _pick_wots(bundle, (label,))
                        return DisproveWitness(
                            chunk_id=f"WOTS_BINDING:{label}",
                            kind="WOTS_BINDING",
                            reason="WOTS_VALUE_MISMATCH",
                            inputs={"label": label},
                            claimed_output={"value_hex": sig.value.hex()},
                            expected_output={"value_hex": expected_val.hex()},
                            wots_pubkeys=pks,
                            wots_openings=sigs,
                        )
                    if (
                        is_active
                        and f"{prefix}:node_in" in bundle.wots_openings
                        and f"{prefix}:node_out" in bundle.wots_openings
                    ):
                        bound_active_wots_f = True
                    continue
            pks, sigs = _pick_wots(bundle, (label,))
            return DisproveWitness(
                chunk_id=f"WOTS_BINDING:{label}",
                kind="WOTS_BINDING",
                reason="UNBOUND_WOTS_OPENING",
                inputs={"label": label},
                claimed_output={"value_hex": sig.value.hex()},
                expected_output={"bound_label": True},
                wots_pubkeys=pks,
                wots_openings=sigs,
            )

        if not bound_active_wots_f:
            return DisproveWitness(
                chunk_id="WOTS_BINDING:WOTS_F",
                kind="WOTS_BINDING",
                reason="MISSING_ACTIVE_WOTS_F_OPENING",
                inputs={},
                claimed_output={},
                expected_output={"active_wots_f_bound": True},
                wots_pubkeys={},
                wots_openings={},
            )

        return None


def witness_inventory() -> list[dict[str, str]]:
    """C09 complete witness knowledge & ownership table across all actors."""
    return [
        {
            "artifact": "SHRINCS secret key (82B) & durable leaf counter",
            "creator": "SHRINCS Signer",
            "disclosed_to": "Never disclosed; only released 564B/5777B signature leaves signer boundary",
            "predicate": "shrincs_verify(M, sig, ctx, pk)",
            "withheld_or_malformed": "No valid claim signature can be forged without breaking SHRINCS",
        },
        {
            "artifact": "SHRINCS stateful signature (564B) & canonical claim M (264B)",
            "creator": "SHRINCS Signer -> Claimant/Operator",
            "disclosed_to": "Public on Assert publication (data availability premise)",
            "predicate": "501 SHRINCS verification + 6 execution chunks (H_msg_sf, H_grind+sum240, 480 WOTS_F, T_sf, 2 FXMSS_H, ROOT_EQ, EXEC)",
            "withheld_or_malformed": "Watcher disproves the exact lying chunk in 1 Bitcoin Core Tapscript tx",
        },
        {
            "artifact": "BitVM OP_SHA256 WOTS secret seeds (per committed intermediate state)",
            "creator": "BitVM Operator",
            "disclosed_to": "Only single-value WOTS chain preimages revealed in Assert witness; complementary preimages remain secret",
            "predicate": "Tapscript OP_SHA256 WOTS verification + Disprove_EQUIVOCATION if two values signed",
            "withheld_or_malformed": "Assert tx fails Tapscript WOTS check; equivocation lets Watcher slash immediately",
        },
        {
            "artifact": "BitVM3 Free-XOR global offset delta & unopened wire labels",
            "creator": "BitVM3 Garbler",
            "disclosed_to": "Only active input labels L_i^{x_i} disclosed to Evaluator; unopened labels stay private",
            "predicate": "Half-Gates evaluation + SHA-256 input/output label commitments",
            "withheld_or_malformed": "Malformed table fails output commitment; dual input opening reveals delta -> slash",
        },
        {
            "artifact": "Presigned Take / Assert committee signatures (BitVM2 stock Core 31.1)",
            "creator": "1-of-N Setup Committee (deleted after setup ceremony)",
            "disclosed_to": "Public in Take / Assert transactions",
            "predicate": "Tapscript OP_CHECKSIG + CSV 10-block relative timelock (stock Core 31.1)",
            "withheld_or_malformed": "Destination substitution rejected by Core; ECC residual eliminated only under covenant soft fork",
        },
        {
            "artifact": "Terminal Disprove witness (Operator's Assert WOTS openings + Taproot control block)",
            "creator": "Permissionless Watcher (constructed purely from public Assert tx + contract spec)",
            "disclosed_to": "Bitcoin Node (on-chain Disprove transaction)",
            "predicate": "Disprove_<chunk> Tapscript (WOTS OP_SHA256 + u4 SHA-256 compression / sum240 / EXEC_STEP)",
            "withheld_or_malformed": "If no watcher acts before 10-block CSV timeout, false claim settles to Claimant (liveness assumption)",
        },
    ]
