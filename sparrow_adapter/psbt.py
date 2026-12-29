"""Sparrow-compatible BIP-174 PSBT proprietary Stateful SHRINCS + VM/ZK extension.

Implements:
1. Canonical BIP-174/370 proprietary key-value codec (key type `0xFC`, identifier `b"SHRN"`)
   readable directly by Sparrow Wallet / Drongo's `PSBT` & `PSBTInput` classes:
   - Global (`0xFC` + `"SHRN"`):
     * `0x01` `PSBT_GLOBAL_SHRINCS_MODE`: `fsm_only` | `zk_bound` | `hybrid_escalating`
     * `0x02` `PSBT_GLOBAL_SHRINCS_APP_SESSION`: canonical JSON `{app_id, contract_id, network, vault_id}`
     * `0x03` `PSBT_GLOBAL_SHRINCS_BOUNDARY_FLAGS`: canonical JSON proving non-custodial/non-mainnet flags
   - Input (`0xFC` + `"SHRN"`):
     * `0x10` `PSBT_IN_SHRINCS_PROFILE`: profile id (`wallet_single_utxo_600`, `contract_bitvm_600`, ...)
     * `0x11` `PSBT_IN_SHRINCS_PUBKEY48`: 48-byte `pk_seed || root`
     * `0x12` `PSBT_IN_SHRINCS_LEAF_SLOT`: `<I B` (u32 LE leaf slot + tier code: 0=primary, 1=reserve, 2=stateless)
     * `0x13` `PSBT_IN_SHRINCS_SIG`: stateful `< 600 B` (or reserve/stateless) SHRINCS signature bytes
     * `0x14` `PSBT_IN_SHRINCS_STATE_ROOT`: 32-byte post-transition Sparrow state root
     * `0x15` `PSBT_IN_SHRINCS_MERKLE_NV_ANCHOR`: 32-byte packed sparse Merkle NV anchor root
     * `0x16` `PSBT_IN_FSM_EDGE_DIGEST`: 32-byte deterministic FSM edge digest
     * `0x17` `PSBT_IN_VM_ENVELOPE_SHA256`: 32-byte SHRINCVM `TransitionEnvelope` SHA-256
     * `0x18` `PSBT_IN_ZK_RECEIPT_SHA256`: 32-byte WHIR/BitVM3 `VerificationReceipt` SHA-256 (empty if FSM_ONLY)
     * `0x19` `PSBT_IN_SHRINCS_ORIGIN_PATH`: ASCII BIP-363/Delving #3666 display path (`m/360'/...`)
2. Delving #3864 All-or-None PSBT Preflight (`preflight_sparrow_psbt`):
   Validates every input, UTXO amount, output conservation, dust floor, fee cap, RBF sequence,
   and state mode BEFORE reserving any stateful SHRINCS leaf (guaranteed 0 leaves burned on failure).
3. Real BIP-174 binary PSBT serialization (`b"psbt\xff"`) with minimal unsigned transaction
   (`0x00` global unsigned tx) so Sparrow/Drongo `new PSBT(bytes)` parses it cleanly!

Zero third-party dependencies (Python 3.11+ stdlib + first-party SHRINCVM imports).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import struct
from typing import Any, Mapping, Sequence

from sdk.types import DEFAULT_BOUNDARY_FLAGS, canonical_json_bytes

def _serialize_unsigned_legacy_tx(
    inputs: Sequence["SparrowPsbtInputSpec"],
    outputs: Sequence["SparrowPsbtOutputSpec"],
    *,
    version: int = 2,
    locktime: int = 0,
) -> bytes:
    """Serialize BIP-174 global unsigned non-witness transaction bytes."""
    buf = bytearray(struct.pack("<i", version))
    buf.extend(encode_compact_size(len(inputs)))
    for inp in inputs:
        buf.extend(bytes.fromhex(inp.txid_hex)[::-1])
        buf.extend(struct.pack("<I", inp.vout))
        buf.append(0x00)  # empty scriptSig for unsigned PSBT tx
        buf.extend(struct.pack("<I", inp.sequence))
    buf.extend(encode_compact_size(len(outputs)))
    for out in outputs:
        buf.extend(struct.pack("<q", out.amount_sat))
        buf.extend(encode_compact_size(len(out.script_pubkey)))
        buf.extend(out.script_pubkey)
    buf.extend(struct.pack("<I", locktime))
    return bytes(buf)

PSBT_MAGIC = b"psbt\xff"
PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_KEY_PROPRIETARY = 0xFC
SHRINCS_PROPRIETARY_ID = b"SHRN"

# Global proprietary subtypes
SUBTYPE_GLOBAL_MODE = 0x01
SUBTYPE_GLOBAL_APP_SESSION = 0x02
SUBTYPE_GLOBAL_BOUNDARY_FLAGS = 0x03

# Per-input proprietary subtypes
SUBTYPE_IN_PROFILE = 0x10
SUBTYPE_IN_PUBKEY48 = 0x11
SUBTYPE_IN_LEAF_SLOT = 0x12
SUBTYPE_IN_SIG = 0x13
SUBTYPE_IN_STATE_ROOT = 0x14
SUBTYPE_IN_MERKLE_NV_ANCHOR = 0x15
SUBTYPE_IN_FSM_EDGE_DIGEST = 0x16
SUBTYPE_IN_VM_ENVELOPE_SHA256 = 0x17
SUBTYPE_IN_ZK_RECEIPT_SHA256 = 0x18
SUBTYPE_IN_ORIGIN_PATH = 0x19

TIER_TO_BYTE: dict[str, int] = {"primary": 0, "reserve": 1, "stateless": 2}
BYTE_TO_TIER: dict[int, str] = {0: "primary", 1: "reserve", 2: "stateless"}

DUST_LIMIT_SAT = 330
DEFAULT_MAX_FEE_SAT = 250_000
RBF_SEQUENCE = 0xFFFFFFFD


class SparrowPsbtError(ValueError):
    """Raised when PSBT preflight, encoding, or proprietary SHRINCS parsing fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = str(code)
        super().__init__(f"{self.code}: {message}")


def encode_compact_size(n: int) -> bytes:
    if n < 0:
        raise SparrowPsbtError("NEGATIVE_COMPACT_SIZE", f"negative length {n}")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def decode_compact_size(buf: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(buf):
        raise SparrowPsbtError("TRUNCATED_COMPACT_SIZE", "unexpected EOF")
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > len(buf):
            raise SparrowPsbtError("TRUNCATED_COMPACT_SIZE_16", "unexpected EOF")
        return struct.unpack("<H", buf[offset : offset + 2])[0], offset + 2
    if first == 0xFE:
        if offset + 4 > len(buf):
            raise SparrowPsbtError("TRUNCATED_COMPACT_SIZE_32", "unexpected EOF")
        return struct.unpack("<I", buf[offset : offset + 4])[0], offset + 4
    if offset + 8 > len(buf):
        raise SparrowPsbtError("TRUNCATED_COMPACT_SIZE_64", "unexpected EOF")
    return struct.unpack("<Q", buf[offset : offset + 8])[0], offset + 8


def make_proprietary_key(subtype: int, key_data: bytes = b"") -> bytes:
    """Build BIP-174 proprietary key: `<0xFC><len(SHRN)><SHRN><compact(subtype)><key_data>`."""
    return (
        bytes([PSBT_KEY_PROPRIETARY])
        + encode_compact_size(len(SHRINCS_PROPRIETARY_ID))
        + SHRINCS_PROPRIETARY_ID
        + encode_compact_size(subtype)
        + key_data
    )


def parse_proprietary_key(key: bytes) -> tuple[int, bytes] | None:
    """Parse a BIP-174 proprietary SHRN key into `(subtype, key_data)`, or None if non-SHRN."""
    if not key or key[0] != PSBT_KEY_PROPRIETARY:
        return None
    id_len, off = decode_compact_size(key, 1)
    if off + id_len > len(key):
        return None
    ident = key[off : off + id_len]
    off += id_len
    if ident != SHRINCS_PROPRIETARY_ID:
        return None
    subtype, off = decode_compact_size(key, off)
    return subtype, key[off:]


def _write_kv_map(entries: Sequence[tuple[bytes, bytes]]) -> bytes:
    out = bytearray()
    for k, v in entries:
        out.extend(encode_compact_size(len(k)))
        out.extend(k)
        out.extend(encode_compact_size(len(v)))
        out.extend(v)
    out.append(0x00)
    return bytes(out)


def _read_kv_map(buf: bytes, offset: int) -> tuple[dict[bytes, bytes], int]:
    entries: dict[bytes, bytes] = {}
    while True:
        klen, offset = decode_compact_size(buf, offset)
        if klen == 0:
            return entries, offset
        if offset + klen > len(buf):
            raise SparrowPsbtError("TRUNCATED_PSBT_KEY", "unexpected EOF reading PSBT key")
        key = buf[offset : offset + klen]
        offset += klen
        vlen, offset = decode_compact_size(buf, offset)
        if offset + vlen > len(buf):
            raise SparrowPsbtError("TRUNCATED_PSBT_VALUE", "unexpected EOF reading PSBT value")
        val = buf[offset : offset + vlen]
        offset += vlen
        if key in entries:
            raise SparrowPsbtError("DUPLICATE_PSBT_KEY", f"duplicate PSBT key {key.hex()}")
        entries[key] = val


@dataclass(frozen=True)
class SparrowPsbtInputSpec:
    """One UTXO input in a Sparrow Stateful SHRINCS spend / RBF / app PSBT."""

    txid_hex: str
    vout: int
    amount_sat: int
    script_pubkey: bytes
    sequence: int = RBF_SEQUENCE
    method: str = "shrincs_stateful"
    allow_rbf: bool = True

    def outpoint_str(self) -> str:
        return f"{self.txid_hex}:{self.vout}"


@dataclass(frozen=True)
class SparrowPsbtOutputSpec:
    """One transaction output (destination, change, or OP_RETURN announcement)."""

    amount_sat: int
    script_pubkey: bytes
    is_op_return: bool = False
    label: str = ""


@dataclass(frozen=True)
class SparrowPsbtInputMetadata:
    """Proprietary SHRINCS + VM/ZK metadata attached to a signed Sparrow PSBT input."""

    profile_name: str
    pubkey48: bytes
    leaf_slot: int
    tier: str
    signature: bytes
    state_root_hex: str
    merkle_nv_anchor_hex: str
    fsm_edge_digest_hex: str
    vm_envelope_sha256: str = ""
    zk_receipt_sha256: str = ""
    origin_path: str = "m/360'/1'/0'/0'/0'/0'/0'"


@dataclass(frozen=True)
class PreflightResult:
    """Result of Delving #3864 all-or-none PSBT preflight check (zero leaves burned on reject)."""

    ok: bool
    total_input_sat: int
    total_output_sat: int
    fee_sat: int
    input_count: int
    output_count: int
    rbf_signaled: bool
    failure_code: str | None = None
    failure_reason: str | None = None


def preflight_sparrow_psbt(
    inputs: Sequence[SparrowPsbtInputSpec],
    outputs: Sequence[SparrowPsbtOutputSpec],
    *,
    max_fee_sat: int = DEFAULT_MAX_FEE_SAT,
    require_rbf: bool = False,
    allowed_methods: frozenset[str] = frozenset({"shrincs_stateful", "shrincs_stateless_recovery", "taproot_schnorr_hybrid"}),
) -> PreflightResult:
    """Strict Delving #3864 all-or-none preflight validation BEFORE touching any SHRINCS leaf."""
    max_money_sat = 21_000_000 * 100_000_000
    if type(max_fee_sat) is not int or max_fee_sat < 0 or max_fee_sat > max_money_sat:
        return PreflightResult(
            False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_BAD_MAX_FEE", f"invalid max_fee_sat {max_fee_sat!r}"
        )
    if not inputs:
        return PreflightResult(False, 0, 0, 0, 0, len(outputs), False, "PSBT_NO_INPUTS", "at least one input required")
    if not outputs:
        return PreflightResult(False, 0, 0, 0, len(inputs), 0, False, "PSBT_NO_OUTPUTS", "at least one output required")

    seen_outpoints: set[tuple[str, int]] = set()
    total_in = 0
    rbf_signaled = False
    for idx, inp in enumerate(inputs):
        if type(inp.txid_hex) is not str or len(inp.txid_hex) != 64:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_BAD_TXID", f"input {idx} invalid txid length"
            )
        try:
            bytes.fromhex(inp.txid_hex)
        except ValueError:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_BAD_TXID_HEX", f"input {idx} non-hex txid"
            )
        txid_norm = inp.txid_hex.lower()
        if type(inp.vout) is not int or inp.vout < 0 or inp.vout >= (1 << 32):
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_BAD_VOUT", f"input {idx} invalid vout"
            )
        if type(inp.sequence) is not int or inp.sequence < 0 or inp.sequence > 0xFFFFFFFF:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_BAD_SEQUENCE", f"input {idx} invalid sequence"
            )
        if (txid_norm, inp.vout) in seen_outpoints:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_DUPLICATE_INPUT", f"duplicate outpoint {inp.outpoint_str()}"
            )
        seen_outpoints.add((txid_norm, inp.vout))
        if type(inp.amount_sat) is not int or inp.amount_sat <= 0 or inp.amount_sat > max_money_sat:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_NONPOSITIVE_INPUT", f"input {idx} invalid amount"
            )
        if not inp.script_pubkey:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_EMPTY_INPUT_SPK", f"input {idx} empty scriptPubKey"
            )
        if inp.method not in allowed_methods:
            return PreflightResult(
                False,
                0,
                0,
                0,
                len(inputs),
                len(outputs),
                False,
                "PSBT_UNSUPPORTED_SIGNING_METHOD",
                f"input {idx} method {inp.method!r} disallowed by all-or-none policy",
            )
        if inp.sequence < 0xFFFFFFFE:
            rbf_signaled = True
        total_in += inp.amount_sat
        if total_in > max_money_sat:
            return PreflightResult(
                False, 0, 0, 0, len(inputs), len(outputs), False, "PSBT_INPUT_MONEY_OVERFLOW", "total inputs exceed max money"
            )

    if require_rbf and not rbf_signaled:
        return PreflightResult(
            False, total_in, 0, 0, len(inputs), len(outputs), False, "PSBT_RBF_NOT_SIGNALED", "RBF sequence < 0xFFFFFFFE required"
        )

    total_out = 0
    for idx, out in enumerate(outputs):
        if type(out.amount_sat) is not int or out.amount_sat < 0 or out.amount_sat > max_money_sat:
            return PreflightResult(
                False, total_in, total_out, 0, len(inputs), len(outputs), rbf_signaled, "PSBT_NEGATIVE_OUTPUT", f"output {idx} invalid amount"
            )
        if not out.script_pubkey:
            return PreflightResult(
                False, total_in, total_out, 0, len(inputs), len(outputs), rbf_signaled, "PSBT_EMPTY_OUTPUT_SPK", f"output {idx} empty spk"
            )
        is_op_ret = out.is_op_return or (out.script_pubkey[0] == 0x6A)
        if is_op_ret:
            if out.amount_sat != 0:
                return PreflightResult(
                    False,
                    total_in,
                    total_out,
                    0,
                    len(inputs),
                    len(outputs),
                    rbf_signaled,
                    "PSBT_NONZERO_OP_RETURN",
                    f"OP_RETURN output {idx} must have 0 sats",
                )
        elif out.amount_sat < DUST_LIMIT_SAT:
            return PreflightResult(
                False,
                total_in,
                total_out,
                0,
                len(inputs),
                len(outputs),
                rbf_signaled,
                "PSBT_DUST_OUTPUT",
                f"output {idx} ({out.amount_sat} sat) below dust floor {DUST_LIMIT_SAT}",
            )
        total_out += out.amount_sat

    if total_out > total_in:
        return PreflightResult(
            False,
            total_in,
            total_out,
            total_in - total_out,
            len(inputs),
            len(outputs),
            rbf_signaled,
            "PSBT_OUTPUTS_EXCEED_INPUTS",
            f"outputs {total_out} > inputs {total_in}",
        )
    fee_sat = total_in - total_out
    if fee_sat > max_fee_sat:
        return PreflightResult(
            False,
            total_in,
            total_out,
            fee_sat,
            len(inputs),
            len(outputs),
            rbf_signaled,
            "PSBT_FEE_EXCEEDS_POLICY_CEILING",
            f"fee {fee_sat} > max_fee_sat {max_fee_sat}",
        )

    return PreflightResult(
        ok=True,
        total_input_sat=total_in,
        total_output_sat=total_out,
        fee_sat=fee_sat,
        input_count=len(inputs),
        output_count=len(outputs),
        rbf_signaled=rbf_signaled,
    )


def build_sparrow_shrincs_psbt(
    *,
    inputs: Sequence[SparrowPsbtInputSpec],
    outputs: Sequence[SparrowPsbtOutputSpec],
    input_metadata: Sequence[SparrowPsbtInputMetadata],
    mode: str,
    app_session: Mapping[str, Any],
    locktime: int = 0,
    version: int = 2,
) -> bytes:
    """Serialize a valid BIP-174 binary PSBT with proprietary `SHRN` Stateful SHRINCS + VM/ZK fields."""
    if len(inputs) != len(input_metadata):
        raise SparrowPsbtError("INPUT_METADATA_COUNT_MISMATCH", f"{len(inputs)} inputs != {len(input_metadata)} metadata")

    unsigned_tx = _serialize_unsigned_legacy_tx(inputs, outputs, version=version, locktime=locktime)

    global_entries: list[tuple[bytes, bytes]] = [
        (bytes([PSBT_GLOBAL_UNSIGNED_TX]), unsigned_tx),
        (make_proprietary_key(SUBTYPE_GLOBAL_MODE), mode.encode("ascii")),
        (make_proprietary_key(SUBTYPE_GLOBAL_APP_SESSION), canonical_json_bytes(dict(app_session))),
        (
            make_proprietary_key(SUBTYPE_GLOBAL_BOUNDARY_FLAGS),
            canonical_json_bytes(DEFAULT_BOUNDARY_FLAGS.to_dict()),
        ),
    ]

    buf = bytearray(PSBT_MAGIC)
    buf.extend(_write_kv_map(global_entries))

    for inp, meta in zip(inputs, input_metadata):
        witness_utxo = (
            struct.pack("<q", inp.amount_sat)
            + encode_compact_size(len(inp.script_pubkey))
            + inp.script_pubkey
        )
        tier_b = TIER_TO_BYTE.get(meta.tier, 0)
        slot_u32 = 0xFFFFFFFF if meta.leaf_slot < 0 else int(meta.leaf_slot)
        in_entries: list[tuple[bytes, bytes]] = [
            (bytes([PSBT_IN_WITNESS_UTXO]), witness_utxo),
            (make_proprietary_key(SUBTYPE_IN_PROFILE), meta.profile_name.encode("ascii")),
            (make_proprietary_key(SUBTYPE_IN_PUBKEY48), meta.pubkey48),
            (make_proprietary_key(SUBTYPE_IN_LEAF_SLOT), struct.pack("<IB", slot_u32, tier_b)),
            (make_proprietary_key(SUBTYPE_IN_SIG), meta.signature),
            (make_proprietary_key(SUBTYPE_IN_STATE_ROOT), bytes.fromhex(meta.state_root_hex)),
            (make_proprietary_key(SUBTYPE_IN_MERKLE_NV_ANCHOR), bytes.fromhex(meta.merkle_nv_anchor_hex)),
            (make_proprietary_key(SUBTYPE_IN_FSM_EDGE_DIGEST), bytes.fromhex(meta.fsm_edge_digest_hex)),
            (make_proprietary_key(SUBTYPE_IN_ORIGIN_PATH), meta.origin_path.encode("ascii")),
        ]
        if meta.vm_envelope_sha256:
            in_entries.append((make_proprietary_key(SUBTYPE_IN_VM_ENVELOPE_SHA256), bytes.fromhex(meta.vm_envelope_sha256)))
        if meta.zk_receipt_sha256:
            in_entries.append((make_proprietary_key(SUBTYPE_IN_ZK_RECEIPT_SHA256), bytes.fromhex(meta.zk_receipt_sha256)))
        buf.extend(_write_kv_map(in_entries))

    for _ in outputs:
        buf.extend(_write_kv_map([]))

    return bytes(buf)


def parse_sparrow_shrincs_psbt(raw_psbt: bytes) -> dict[str, Any]:
    """Parse a BIP-174 binary PSBT and extract all proprietary `SHRN` Stateful SHRINCS + VM/ZK fields."""
    if not isinstance(raw_psbt, (bytes, bytearray)) or not bytes(raw_psbt).startswith(PSBT_MAGIC):
        raise SparrowPsbtError("BAD_PSBT_MAGIC", "missing psbt\\xff magic")
    raw_psbt = bytes(raw_psbt)
    off = len(PSBT_MAGIC)
    try:
        global_map, off = _read_kv_map(raw_psbt, off)
    except (ValueError, IndexError, struct.error) as exc:
        raise SparrowPsbtError("MALFORMED_PSBT_GLOBAL_MAP", str(exc)) from exc

    unsigned_tx = global_map.get(bytes([PSBT_GLOBAL_UNSIGNED_TX]))
    if not unsigned_tx or len(unsigned_tx) < 10:
        raise SparrowPsbtError("MISSING_UNSIGNED_TX", "PSBT missing or truncated global unsigned tx")

    # Bounded non-segwit unsigned tx parse (BIP-174 requires empty scriptSigs and exact length)
    tx_len = len(unsigned_tx)
    tx_off = 4  # version
    try:
        n_in, tx_off = decode_compact_size(unsigned_tx, tx_off)
    except (ValueError, IndexError, struct.error) as exc:
        raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", f"bad input count: {exc}") from exc
    if n_in > (tx_len - tx_off) // 41:
        raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", f"input count {n_in} exceeds remaining tx bytes")
    for _ in range(n_in):
        if tx_off + 36 > tx_len:
            raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", "truncated input outpoint")
        tx_off += 36  # txid + vout
        try:
            slen, tx_off = decode_compact_size(unsigned_tx, tx_off)
        except (ValueError, IndexError, struct.error) as exc:
            raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", f"bad scriptSig length: {exc}") from exc
        if slen != 0:
            raise SparrowPsbtError("NON_EMPTY_UNSIGNED_SCRIPTSIG", "BIP-174 unsigned tx input must have empty scriptSig")
        if tx_off + slen + 4 > tx_len:
            raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", "truncated input scriptSig or sequence")
        tx_off += slen + 4  # scriptSig + sequence
    try:
        n_out, tx_off = decode_compact_size(unsigned_tx, tx_off)
    except (ValueError, IndexError, struct.error) as exc:
        raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", f"bad output count: {exc}") from exc
    if n_out > (tx_len - tx_off) // 9:
        raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", f"output count {n_out} exceeds remaining tx bytes")
    for _ in range(n_out):
        if tx_off + 8 > tx_len:
            raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", "truncated output value")
        tx_off += 8
        try:
            spk_len, tx_off = decode_compact_size(unsigned_tx, tx_off)
        except (ValueError, IndexError, struct.error) as exc:
            raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", f"bad output scriptPubKey length: {exc}") from exc
        if spk_len > tx_len - tx_off:
            raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", "truncated output scriptPubKey")
        tx_off += spk_len
    if tx_off + 4 != tx_len:
        raise SparrowPsbtError("MALFORMED_UNSIGNED_TX", "unsigned tx trailing bytes or missing locktime")

    g_mode: str | None = None
    g_session: dict[str, Any] | None = None
    g_flags: dict[str, Any] | None = None
    try:
        for k, v in global_map.items():
            parsed = parse_proprietary_key(k)
            if parsed is None:
                continue
            subtype, _ = parsed
            if subtype == SUBTYPE_GLOBAL_MODE:
                g_mode = v.decode("ascii")
            elif subtype == SUBTYPE_GLOBAL_APP_SESSION:
                dec = json.loads(v.decode("ascii"))
                if not isinstance(dec, dict):
                    raise ValueError("app_session must be a JSON object")
                g_session = dec
            elif subtype == SUBTYPE_GLOBAL_BOUNDARY_FLAGS:
                dec = json.loads(v.decode("ascii"))
                if not isinstance(dec, dict):
                    raise ValueError("boundary_flags must be a JSON object")
                g_flags = dec

        parsed_inputs: list[dict[str, Any]] = []
        for _ in range(n_in):
            imap, off = _read_kv_map(raw_psbt, off)
            rec: dict[str, Any] = {}
            for k, v in imap.items():
                parsed = parse_proprietary_key(k)
                if parsed is None:
                    continue
                subtype, _ = parsed
                if subtype == SUBTYPE_IN_PROFILE:
                    rec["profile_name"] = v.decode("ascii")
                elif subtype == SUBTYPE_IN_PUBKEY48:
                    rec["pubkey48_hex"] = v.hex()
                elif subtype == SUBTYPE_IN_LEAF_SLOT:
                    if len(v) != 5:
                        raise ValueError(f"bad leaf_slot payload length {len(v)} != 5")
                    slot_u32, tier_b = struct.unpack("<IB", v)
                    rec["leaf_slot"] = -1 if slot_u32 == 0xFFFFFFFF else slot_u32
                    rec["tier"] = BYTE_TO_TIER.get(tier_b, "unknown")
                elif subtype == SUBTYPE_IN_SIG:
                    rec["signature_hex"] = v.hex()
                    rec["signature_bytes"] = len(v)
                elif subtype == SUBTYPE_IN_STATE_ROOT:
                    rec["state_root_hex"] = v.hex()
                elif subtype == SUBTYPE_IN_MERKLE_NV_ANCHOR:
                    rec["merkle_nv_anchor_hex"] = v.hex()
                elif subtype == SUBTYPE_IN_FSM_EDGE_DIGEST:
                    rec["fsm_edge_digest_hex"] = v.hex()
                elif subtype == SUBTYPE_IN_VM_ENVELOPE_SHA256:
                    rec["vm_envelope_sha256"] = v.hex()
                elif subtype == SUBTYPE_IN_ZK_RECEIPT_SHA256:
                    rec["zk_receipt_sha256"] = v.hex()
                elif subtype == SUBTYPE_IN_ORIGIN_PATH:
                    rec["origin_path"] = v.decode("ascii")
            parsed_inputs.append(rec)

        for _ in range(n_out):
            _, off = _read_kv_map(raw_psbt, off)
    except SparrowPsbtError:
        raise
    except (ValueError, IndexError, UnicodeDecodeError, json.JSONDecodeError, struct.error) as exc:
        raise SparrowPsbtError("MALFORMED_PSBT_FIELDS", str(exc)) from exc

    if off != len(raw_psbt):
        raise SparrowPsbtError("TRAILING_PSBT_BYTES", f"unexpected {len(raw_psbt) - off} trailing byte(s) after PSBT outputs")

    return {
        "psbt_bytes_len": len(raw_psbt),
        "psbt_sha256": hashlib.sha256(raw_psbt).hexdigest(),
        "unsigned_tx_hex": unsigned_tx.hex(),
        "unsigned_txid_hex": hashlib.sha256(hashlib.sha256(unsigned_tx).digest()).digest()[::-1].hex(),
        "input_count": n_in,
        "output_count": n_out,
        "mode": g_mode,
        "app_session": g_session,
        "boundary_flags": g_flags,
        "inputs": parsed_inputs,
    }
