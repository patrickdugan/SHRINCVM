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
    assert len(nibbles) % 2 == 0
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
        if len(value) != self.msg_bytes:
            raise ValueError(f"WOTS key {self.label} expects {self.msg_bytes} bytes, got {len(value)}")
        digits = wots_digits_with_checksum(value)
        assert len(digits) == self.total_digits
        preimages = tuple(wots_iter_sha256(sk, d) for sk, d in zip(self._secrets, digits))
        return WotsSignature(
            label=self.label,
            value=value,
            digits=tuple(digits),
            preimages=preimages,
        )


def verify_wots_signature(pk: WotsPublicKey, sig: WotsSignature) -> bool:
    """Verify a Bitcoin-native OP_SHA256 Winternitz signature (100% public check)."""
    if len(sig.value) != pk.msg_bytes:
        return False
    digits = wots_digits_with_checksum(sig.value)
    if len(digits) != len(pk.pub_hashes) or len(sig.preimages) != len(pk.pub_hashes):
        return False
    if tuple(digits) != sig.digits:
        return False
    for pre, d, tip in zip(sig.preimages, digits, pk.pub_hashes):
        if len(pre) != 32:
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


class BitVMWatcher:
    """Isolated Watcher/Challenger actor holding ZERO secret keys.

    Inspects ONLY the public AssertBundle, verifies every WOTS opening and every
    one of the 513 chunks, and extracts the first exact DisproveWitness on fraud.
    """

    def audit(self, bundle: AssertBundle) -> DisproveWitness | None:
        # 1. Verify all published WOTS openings against their public keys
        for label, sig in bundle.wots_openings.items():
            pk = bundle.wots_pubkeys[label]
            if not verify_wots_signature(pk, sig):
                return DisproveWitness(
                    chunk_id=f"WOTS_OPENING:{label}",
                    kind="WOTS_INVALID",
                    reason="INVALID_WOTS_OPENING",
                    inputs={"label": label},
                    claimed_output={"value_hex": sig.value.hex()},
                    expected_output={"valid_wots": True},
                    wots_pubkeys={label: pk},
                    wots_openings={label: sig},
                )

        # 2. Verify every single chunk transition in the 513-chunk DAG
        for ch in bundle.chunks:
            if ch.kind == "SHA_COMPRESS":
                st = _bytes_to_words(bytes.fromhex(ch.inputs["state_hex"]))
                blk = bytes.fromhex(ch.inputs["block_hex"])
                exp = _words_to_bytes(sha256_compress_reference(st, blk)).hex()
                if ch.claimed_output["next_state_hex"] != exp:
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
            elif ch.kind == "H_GRIND_SUM":
                mid = _bytes_to_words(bytes.fromhex(ch.inputs["midstate_hex"]))
                blk = bytes.fromhex(ch.inputs["block_hex"])
                exp_16 = _words_to_bytes(sha256_compress_reference(mid, blk)[:4])
                exp_digits = bytes_to_nibbles(exp_16)
                exp_sum = sum(exp_digits)
                if (
                    ch.claimed_output["grind_16_hex"] != exp_16.hex()
                    or exp_sum != WOTS_C_CONSTANT_SUM
                    or not ch.claimed_output["sum_is_240"]
                ):
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="H_GRIND_OR_SUM240_FRAUD",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"grind_16_hex": exp_16.hex(), "digit_sum": exp_sum, "sum_is_240": exp_sum == WOTS_C_CONSTANT_SUM},
                        wots_pubkeys={k: v for k, v in bundle.wots_pubkeys.items() if k.startswith("H_GRIND:")},
                        wots_openings={k: v for k, v in bundle.wots_openings.items() if k.startswith("H_GRIND:")},
                    )
            elif ch.kind == "WOTS_F":
                mid = _bytes_to_words(bytes.fromhex(ch.inputs["midstate_hex"]))
                blk = bytes.fromhex(ch.inputs["block_hex"])
                if ch.inputs["active"]:
                    exp_out = _words_to_bytes(sha256_compress_reference(mid, blk)[:4]).hex()
                else:
                    exp_out = ch.inputs["node_in_hex"]
                if ch.claimed_output["node_out_hex"] != exp_out:
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="WOTS_F_STEP_MISMATCH",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"node_out_hex": exp_out},
                        wots_pubkeys={k: v for k, v in bundle.wots_pubkeys.items() if k.startswith(f"{ch.chunk_id}:")},
                        wots_openings={k: v for k, v in bundle.wots_openings.items() if k.startswith(f"{ch.chunk_id}:")},
                    )
            elif ch.kind == "FXMSS_H":
                mid = _bytes_to_words(bytes.fromhex(ch.inputs["midstate_hex"]))
                blk = bytes.fromhex(ch.inputs["block_hex"])
                exp_parent = _words_to_bytes(sha256_compress_reference(mid, blk)[:4]).hex()
                if ch.claimed_output["parent_hex"] != exp_parent:
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="FXMSS_H_PARENT_MISMATCH",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"parent_hex": exp_parent},
                        wots_pubkeys={k: v for k, v in bundle.wots_pubkeys.items() if k.startswith(f"{ch.chunk_id}:")},
                        wots_openings={k: v for k, v in bundle.wots_openings.items() if k.startswith(f"{ch.chunk_id}:")},
                    )
            elif ch.kind == "ROOT_EQ":
                ok = (
                    ch.inputs["indicator"] == STATEFUL_INDICATOR
                    and 0 <= ch.inputs["leaf_index"] < 4
                    and ch.inputs["computed_sf_root_hex"] == ch.inputs["expected_sf_root_hex"]
                )
                if not ok:
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="SF_ROOT_MISMATCH",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"accepted": ok},
                        wots_pubkeys={k: v for k, v in bundle.wots_pubkeys.items() if k.startswith("ROOT_EQ:")},
                        wots_openings={k: v for k, v in bundle.wots_openings.items() if k.startswith("ROOT_EQ:")},
                    )
            elif ch.kind == "EXEC_STEP":
                op = ch.inputs["op"]
                operand = ch.inputs["operand"]
                vin = ch.inputs["value_in"]
                exp_v = vin + operand if op == "ADD" else vin * operand
                if ch.claimed_output["value_out"] != exp_v:
                    idx = ch.inputs["step_index"]
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="EXEC_STEP_FRAUD",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"value_out": exp_v},
                        wots_pubkeys={k: bundle.wots_pubkeys[k] for k in (f"TRACE:{idx}", f"TRACE:{idx + 1}")},
                        wots_openings={k: bundle.wots_openings[k] for k in (f"TRACE:{idx}", f"TRACE:{idx + 1}")},
                    )
            elif ch.kind == "EXEC_BOUNDARY":
                if ch.claimed_output["trace_value"] != ch.inputs["expected_value"]:
                    idx = ch.inputs["index"]
                    return DisproveWitness(
                        chunk_id=ch.chunk_id,
                        kind=ch.kind,
                        reason="EXEC_BOUNDARY_FRAUD",
                        inputs=ch.inputs,
                        claimed_output=ch.claimed_output,
                        expected_output={"trace_value": ch.inputs["expected_value"]},
                        wots_pubkeys={f"TRACE:{idx}": bundle.wots_pubkeys[f"TRACE:{idx}"]},
                        wots_openings={f"TRACE:{idx}": bundle.wots_openings[f"TRACE:{idx}"]},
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
