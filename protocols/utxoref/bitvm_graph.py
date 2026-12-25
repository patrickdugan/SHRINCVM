"""UTXORef V2 BitVM Assertion Graph, Bound-Predicate Trace, Reserve Vault, and SHRINCS Slashing.

Faithfully recreates:
- `UTXO-Ref/bitvm3/utxo_referee/bitvm_trace_v2.js`
- `UTXO-Ref/bitvm3/utxo_referee/bitvm_assertion_graph_v2.js`
- `UTXO-Ref/bitvm3/utxo_referee/tradelayer_bitvm_circuit.js`
- `UTXO-Ref/bitvm3/utxo_referee/tradelayer_bitvm_gadgets.js`
- `UTXO-Ref/bitvm3/utxo_referee/taproot_reserve_vault.js`

Upgraded for SHRINCVM with:
- SHRINCS stateful PQ state-checkpoint verification (`verify_signed_state_checkpoint_v2`)
- On-chain `DISPROVE_SHRINCS_EQUIVOCATION` (64-round `u4` SHA-256 Tapscript leaf from
  `state/bitvm_bridge.py`) slashing bonded SHRINCS leaf-reuse double-references in a
  single ~67 kvB stock Bitcoin Core 31.1 transaction!
- Optional Huffman-skewed BIP-341 TapTree (`build_asymmetric_taptree`) placing the
  cooperative CSV settlement leaf at depth 1 (`65 B` control block) + universal
  `certify_taptree_resources` compile-time bounds verification (`max_push <= 520`,
  `peak_stack <= 1000`, `vsize < 100 kvB`).
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsPublicKey  # noqa: E402
from shrincvm.bitvm.taproot import (  # noqa: E402
    PrevOut,
    TapLeaf,
    TapTreeOutput,
    TxIn,
    TxOut,
    build_taptree,
    lift_x,
    schnorr_sign,
    schnorr_verify,
    taproot_sighash,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    OP_CHECKSIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    ScriptBuilder,
    push_bytes,
    push_int,
)
from state.bitvm_bridge import (  # noqa: E402
    build_asymmetric_taptree,
    certify_taptree_resources,
    compile_disprove_shrincs_equivocation,
    inspect_script_max_push,
)

from .checkpoint_v2 import (  # noqa: E402
    DEFAULT_CHALLENGE_CSV_BLOCKS,
    DEFAULT_MAX_STATE_AGE_BLOCKS,
    DEFAULT_RECOVERY_CSV_BLOCKS,
    MIN_CHALLENGE_CSV_BLOCKS,
    MIN_PAYOUT_SATS,
    SignedStateCheckpointV2,
    UtxoRefError,
    VERSION,
    assert_hex,
    assert_hex_any,
    build_unsigned_settlement_tx_hex,
    build_utxoref_commitment_v2,
    canonical_json,
    derive_pnl_payouts_v2,
    normalize_network,
    output_vector_hash_v2,
    sha256_bytes,
    sha256_hex,
    to_u32,
    to_u64,
    verify_signed_state_checkpoint_v2,
)

OP_CHECKSIGVERIFY = 0xAD
OP_RETURN = 0x6A
OP_PUSH32 = 0x20

NUMS_ASSERTION_DOMAIN = "UTXORef BitVM assertion NUMS internal key v2"
NUMS_RESERVE_DOMAIN = "UTXORef reserve vault NUMS internal key v1"
PREDICATE_POLICY = "verifier-derived-inputs-terminal-one-v1"

TAG_WIRE = b"UTXOREF_BITVM_WIRE_V2\x00"
TAG_NODE = b"UTXOREF_BITVM_TRACE_NODE_V2\x00"
TAG_META = b"UTXOREF_BITVM_TRACE_META_V2\x00"
TAG_ROOT = b"UTXOREF_BITVM_TRACE_ROOT_V2\x00"
TAG_TEMPLATE = b"UTXOREF_BITVM_ASSERTION_TEMPLATE_V2\x00"
TAG_GRAPH = b"UTXOREF_BITVM_ASSERTION_GRAPH_V2\x00"
TAG_UNSIGNED_GRAPH = b"UTXOREF_BITVM_ASSERTION_GRAPH_UNSIGNED_V2\x00"

DEFAULT_RESERVE_RECOVERY_CSV = 2016
DEFAULT_RESERVE_RISK_MARGIN = 144

VERIFIED_FACT_INPUTS: dict[str, str] = {
    "state_checkpoint_valid": "SHRINCS signed state checkpoint verifies under allowlisted key",
    "payout_vector_exact": "settlement outputs equal exact PNL payouts derived from signed state",
}

BINDING_HASH_INPUTS: dict[str, str] = {
    "state_hash": "stateCheckpointHash",
    "outputs_hash": "outputsHash",
}

GATES: dict[str, tuple[int, Any]] = {
    "and": (2, lambda a, b: a & b),
    "or": (2, lambda a, b: a | b),
    "xor": (2, lambda a, b: a ^ b),
    "nand": (2, lambda a, b: 1 - (a & b)),
    "not": (1, lambda a: 1 - a),
}

_PRIVATE_FIELD_RE = re.compile(
    r"^(operatorSecret|challengerSecret|privateKey|preimage0|preimage1|secretWires)$", re.IGNORECASE
)


def _assert_xonly(value: str, field_name: str) -> str:
    h = assert_hex(value, 32, field_name)
    try:
        lift_x(bytes.fromhex(h))
    except ValueError as exc:
        raise UtxoRefError(f"{field_name} is not a valid x-only secp256k1 key") from exc
    return h


def _tagged_obj_hash(tag: bytes, obj: Mapping[str, Any]) -> str:
    return sha256_hex(tag + canonical_json(obj).encode("utf-8"))


def _label_bytes(label: str) -> bytes:
    raw = str(label).encode("utf-8")
    if not (1 <= len(raw) <= 255):
        raise UtxoRefError("wire label must be 1..255 bytes")
    return bytes([len(raw)]) + raw


def contains_private_material(value: Any) -> bool:
    if isinstance(value, list) or isinstance(value, tuple):
        return any(contains_private_material(v) for v in value)
    if isinstance(value, Mapping):
        for k, v in value.items():
            if _PRIVATE_FIELD_RE.match(str(k)):
                return True
            if contains_private_material(v):
                return True
    return False


# ---------------------------------------------------------------------------
# Deterministic NUMS Key Derivation (No Key-Path Escape!)
# ---------------------------------------------------------------------------


def derive_assertion_nums_xonly(network: str) -> str:
    """Deterministic hash-to-curve NUMS internal key matching `bitvm_assertion_graph_v2.js`."""
    net = normalize_network(network)
    for counter in range(1024):
        cand = sha256_bytes(f"{NUMS_ASSERTION_DOMAIN}:{net}:{counter}".encode("utf-8"))
        try:
            lift_x(cand)
            return cand.hex()
        except ValueError:
            continue
    raise UtxoRefError("failed to derive assertion NUMS key")


def derive_reserve_vault_nums_xonly(network: str) -> str:
    """Deterministic hash-to-curve NUMS internal key matching `taproot_reserve_vault.js`."""
    net = normalize_network(network)
    for counter in range(1024):
        cand = sha256_bytes(f"{NUMS_RESERVE_DOMAIN}:{net}:{counter}".encode("utf-8"))
        try:
            lift_x(cand)
            return cand.hex()
        except ValueError:
            continue
    raise UtxoRefError("failed to derive reserve vault NUMS key")


# ---------------------------------------------------------------------------
# BitVM Trace V2 (Wire Commitments, Gates, Secret-Safe Reveals, BVM-1)
# ---------------------------------------------------------------------------


def build_wire_secret_set_v2(labels: Sequence[str], *, seed: bytes) -> dict[str, Any]:
    """Deterministically generate unique 32B bit-commitment pairs `(pre0, pre1)` for every wire."""
    if not labels:
        raise UtxoRefError("wire labels must be non-empty")
    unique = sorted(set(str(x) for x in labels))
    if len(unique) != len(labels):
        raise UtxoRefError("wire labels must be unique")
    public_wires: dict[str, dict[str, str]] = {}
    secret_wires: dict[str, dict[str, str]] = {}
    for lbl in unique:
        pre0 = sha256_bytes(b"UTXOREF/WIRE/v2\x00" + seed + b"|" + lbl.encode("utf-8") + b"|0")
        pre1 = sha256_bytes(b"UTXOREF/WIRE/v2\x00" + seed + b"|" + lbl.encode("utf-8") + b"|1")
        if pre0 == pre1:
            raise UtxoRefError("wire preimages must differ")
        h0, h1 = sha256_hex(pre0), sha256_hex(pre1)
        public_wires[lbl] = {"label": lbl, "hash0": h0, "hash1": h1}
        secret_wires[lbl] = {
            "label": lbl,
            "preimage0": pre0.hex(),
            "preimage1": pre1.hex(),
            "hash0": h0,
            "hash1": h1,
        }
    return {
        "kind": "utxoref_bitvm_wire_bundle_v2",
        "version": VERSION,
        "publicWires": public_wires,
        "secretWires": secret_wires,
    }


def validate_gates(gates: Sequence[Mapping[str, Any]], public_wires: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, g in enumerate(gates):
        gtype = str(g.get("type") or "")
        if gtype not in GATES:
            raise UtxoRefError(f"gate[{idx}] unsupported type: {gtype}")
        arity, _ = GATES[gtype]
        inputs = [str(x) for x in (g.get("inputs") or [])]
        if len(inputs) != arity:
            raise UtxoRefError(f"gate[{idx}] arity mismatch")
        output = str(g.get("output") or "")
        for lbl in [*inputs, output]:
            if lbl not in public_wires:
                raise UtxoRefError(f"gate[{idx}] unknown wire: {lbl}")
        out.append({"index": idx, "type": gtype, "inputs": inputs, "output": output})
    return out


def validate_circuit_structure(
    gates: Sequence[Mapping[str, Any]], public_wires: Mapping[str, Mapping[str, str]]
) -> dict[str, Any]:
    if not gates:
        raise UtxoRefError("circuit must contain at least one gate")
    labels = sorted(public_wires.keys())
    owners: dict[str, str] = {}
    for lbl in labels:
        w = public_wires[lbl]
        if w.get("label") != lbl:
            raise UtxoRefError(f"wire {lbl} label mismatch")
        h0 = assert_hex(w.get("hash0", ""), 32, f"{lbl}.hash0")
        h1 = assert_hex(w.get("hash1", ""), 32, f"{lbl}.hash1")
        if h0 == h1:
            raise UtxoRefError(f"wire {lbl} commitments must differ")
        for bit, h in ((0, h0), (1, h1)):
            if h in owners:
                raise UtxoRefError(f"wire commitment reused by {owners[h]} and {lbl}:{bit}")
            owners[h] = f"{lbl}:{bit}"

    producer: dict[str, int] = {}
    for g in gates:
        if g["output"] in producer:
            raise UtxoRefError(f"wire {g['output']} has multiple producers")
        producer[g["output"]] = int(g["index"])

    used: set[str] = set()
    consumed: set[str] = set()
    for g in gates:
        used.add(g["output"])
        for inp in g["inputs"]:
            used.add(inp)
            consumed.add(inp)
            if inp in producer and producer[inp] >= int(g["index"]):
                raise UtxoRefError(f"gate[{g['index']}] not topologically ordered at wire {inp}")

    orphans = [lbl for lbl in labels if lbl not in used]
    if orphans:
        raise UtxoRefError(f"circuit has orphan wires: {','.join(orphans)}")
    primary_inputs = [lbl for lbl in labels if lbl not in producer]
    if not primary_inputs:
        raise UtxoRefError("circuit requires at least one primary input")
    terminals = sorted(w for w in producer if w not in consumed)
    if len(terminals) != 1:
        raise UtxoRefError("circuit must have exactly one terminal output")
    return {"primaryInputs": primary_inputs, "terminalOutput": terminals[0]}


def _wire_record_hash(label: str, wire: Mapping[str, str], reveal: Mapping[str, Any]) -> bytes:
    return sha256_bytes(
        TAG_WIRE
        + _label_bytes(label)
        + bytes.fromhex(assert_hex(wire["hash0"], 32, f"{label}.hash0"))
        + bytes.fromhex(assert_hex(wire["hash1"], 32, f"{label}.hash1"))
        + bytes([int(reveal["bit"])])
        + bytes.fromhex(assert_hex(reveal["preimage"], 32, f"{label}.preimage"))
    )


def _trace_merkle_root(hashes: Sequence[bytes]) -> bytes:
    if not hashes:
        raise UtxoRefError("trace requires wire hashes")
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(sha256_bytes(TAG_NODE + level[-1] + level[-1]))
        level = [sha256_bytes(TAG_NODE + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def compute_trace_commitment(trace: Mapping[str, Any]) -> dict[str, str]:
    labels = sorted((trace.get("publicWires") or {}).keys())
    hashes = [_wire_record_hash(lbl, trace["publicWires"][lbl], trace["reveals"][lbl]) for lbl in labels]
    wire_root = _trace_merkle_root(hashes)
    gates_hash = sha256_bytes(canonical_json(trace["gates"]).encode("utf-8"))
    binding_hash = sha256_bytes(canonical_json(trace["binding"]).encode("utf-8"))
    meta_hash = sha256_bytes(TAG_META + _label_bytes(trace["circuitId"]) + gates_hash + binding_hash)
    trace_root = sha256_bytes(TAG_ROOT + meta_hash + wire_root)
    return {
        "wireRoot": wire_root.hex(),
        "gatesHash": gates_hash.hex(),
        "bindingHash": binding_hash.hex(),
        "traceRoot": trace_root.hex(),
    }


def build_public_trace_v2(
    *,
    circuit_id: str,
    binding: Mapping[str, Any],
    gates: Sequence[Mapping[str, Any]],
    wire_bundle: Mapping[str, Any],
    values: Mapping[str, int],
) -> dict[str, Any]:
    if wire_bundle.get("kind") != "utxoref_bitvm_wire_bundle_v2":
        raise UtxoRefError("wire_bundle must be utxoref_bitvm_wire_bundle_v2")
    if not circuit_id:
        raise UtxoRefError("circuit_id is required")
    public_wires = wire_bundle["publicWires"]
    canonical_gates = validate_gates(gates, public_wires)
    validate_circuit_structure(canonical_gates, public_wires)
    reveals: dict[str, dict[str, Any]] = {}
    for lbl in sorted(public_wires.keys()):
        bit = int(values[lbl])
        if bit not in (0, 1):
            raise UtxoRefError(f"trace value for {lbl} must be 0 or 1")
        sec = wire_bundle["secretWires"][lbl]
        reveals[lbl] = {"bit": bit, "preimage": sec["preimage1"] if bit == 1 else sec["preimage0"]}
    trace = {
        "kind": "utxoref_bitvm_public_trace_v2",
        "version": VERSION,
        "circuitId": str(circuit_id),
        "binding": dict(binding),
        "gates": canonical_gates,
        "publicWires": public_wires,
        "reveals": reveals,
    }
    return {**trace, **compute_trace_commitment(trace)}


def verify_public_trace_v2(trace: Mapping[str, Any], *, expected_binding_hash: str | None = None) -> dict[str, Any]:
    try:
        if trace.get("kind") != "utxoref_bitvm_public_trace_v2" or trace.get("version") != VERSION:
            return {"ok": False, "reason": "WRONG_TRACE_KIND_OR_VERSION"}
        if contains_private_material(trace):
            return {"ok": False, "reason": "PUBLIC_TRACE_LEAKS_SECRET_PREIMAGE_PAIR"}
        public_wires = trace.get("publicWires") or {}
        reveals = trace.get("reveals") or {}
        labels = sorted(public_wires.keys())
        if not labels or sorted(reveals.keys()) != labels:
            return {"ok": False, "reason": "TRACE_REVEAL_SET_MISMATCH"}
        gates = validate_gates(trace.get("gates") or [], public_wires)
        circuit = validate_circuit_structure(gates, public_wires)
        if canonical_json(gates) != canonical_json(trace["gates"]):
            return {"ok": False, "reason": "TRACE_GATES_NON_CANONICAL"}

        values: dict[str, int] = {}
        for lbl in labels:
            rev = reveals[lbl]
            bit = rev.get("bit")
            if bit not in (0, 1):
                return {"ok": False, "reason": f"INVALID_REVEAL_BIT:{lbl}"}
            pre = bytes.fromhex(assert_hex(rev.get("preimage", ""), 32, f"{lbl}.preimage"))
            expected_hash = public_wires[lbl]["hash1"] if bit == 1 else public_wires[lbl]["hash0"]
            if sha256_hex(pre) != expected_hash:
                return {"ok": False, "reason": f"SELECTED_PREIMAGE_MISMATCH:{lbl}"}
            values[lbl] = bit

        comm = compute_trace_commitment(trace)
        for field in ("wireRoot", "gatesHash", "bindingHash", "traceRoot"):
            if trace.get(field) != comm[field]:
                return {"ok": False, "reason": f"TRACE_{field.upper()}_MISMATCH"}
        if expected_binding_hash and trace["bindingHash"] != expected_binding_hash:
            return {"ok": False, "reason": "TRACE_BINDING_HASH_MISMATCH"}

        frauds: list[dict[str, Any]] = []
        for g in gates:
            _, fn = GATES[g["type"]]
            in_bits = [values[x] for x in g["inputs"]]
            exp = fn(*in_bits)
            act = values[g["output"]]
            if act != exp:
                frauds.append({"gate": g, "inputs": in_bits, "expected": exp, "actual": act})
        return {"ok": True, "traceRoot": trace["traceRoot"], "values": values, "frauds": frauds, "circuit": circuit}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


# ---------------------------------------------------------------------------
# Tapscript Builders (Gate/Input/Output/Wire-Equivocation, Settlement, Recovery)
# ---------------------------------------------------------------------------


def build_reveal_disprove_script(expected_hashes_hex: Sequence[str], challenger_xonly: str) -> bytes:
    """Exact UTXORef reveal-punishment Tapscript: checks preimages (top->bottom) + challenger sig.

    Witness (bottom -> top): `[challenger_sig, pre_0, pre_1, ..., pre_{n-1}, script, control_block]`.
    """
    pk = bytes.fromhex(_assert_xonly(challenger_xonly, "challengerXonly"))
    parts: list[bytes] = []
    for h_hex in reversed(expected_hashes_hex):
        h = bytes.fromhex(assert_hex(h_hex, 32, "expectedHash"))
        parts.append(bytes([OP_SHA256, OP_PUSH32]) + h + bytes([OP_EQUALVERIFY]))
    parts.append(bytes([OP_PUSH32]) + pk + bytes([OP_CHECKSIG]))
    return b"".join(parts)


def build_wire_equivocation_script(hash0_hex: str, hash1_hex: str, challenger_xonly: str) -> bytes:
    """Exact `tradelayer_bitvm_gadgets.js` wire equivocation punishment script."""
    return build_reveal_disprove_script([hash0_hex, hash1_hex], challenger_xonly)


def build_cooperative_settlement_script(
    operator_xonly: str, challenger_xonly: str, challenge_csv_blocks: int
) -> bytes:
    op_pk = bytes.fromhex(_assert_xonly(operator_xonly, "operatorXonly"))
    ch_pk = bytes.fromhex(_assert_xonly(challenger_xonly, "challengerXonly"))
    return (
        push_int(challenge_csv_blocks)
        + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_PUSH32])
        + op_pk
        + bytes([OP_CHECKSIGVERIFY, OP_PUSH32])
        + ch_pk
        + bytes([OP_CHECKSIG])
    )


def build_emergency_recovery_script(operator_xonly: str, recovery_csv_blocks: int) -> bytes:
    op_pk = bytes.fromhex(_assert_xonly(operator_xonly, "operatorXonly"))
    return (
        push_int(recovery_csv_blocks)
        + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_PUSH32])
        + op_pk
        + bytes([OP_CHECKSIG])
    )


def build_trace_commitment_script(trace_root_hex: str) -> bytes:
    return bytes([OP_RETURN, OP_PUSH32]) + bytes.fromhex(assert_hex(trace_root_hex, 32, "traceRoot"))


def gate_invalid_rows(gate_type: str) -> list[dict[str, Any]]:
    arity, fn = GATES[gate_type]
    combos = [[0], [1]] if arity == 1 else [[0, 0], [0, 1], [1, 0], [1, 1]]
    return [{"inputs": c, "output": 1 - fn(*c)} for c in combos]


def derive_expected_inputs_v2(primary_inputs: Sequence[str], binding: Mapping[str, Any]) -> dict[str, int]:
    """BVM-1: verifier derives every primary input bit directly from the signed state binding."""
    derived: dict[str, int] = {}
    for lbl in sorted(primary_inputs):
        if lbl in VERIFIED_FACT_INPUTS:
            derived[lbl] = 1
            continue
        m_hash = re.fullmatch(r"(state_hash|outputs_hash)_bit_(\d{1,3})", lbl)
        if m_hash and int(m_hash.group(2)) < 256:
            hex_val = assert_hex(binding[BINDING_HASH_INPUTS[m_hash.group(1)]], 32, m_hash.group(1))
            bit_idx = int(m_hash.group(2))
            derived[lbl] = (bytes.fromhex(hex_val)[bit_idx // 8] >> (7 - (bit_idx % 8))) & 1
            continue
        m_tot = re.fullmatch(r"payout_total_bit_(\d{1,2})", lbl)
        if m_tot and int(m_tot.group(1)) < 64:
            tot = to_u64(binding["payoutTotalSats"], "payoutTotalSats")
            derived[lbl] = (tot >> int(m_tot.group(1))) & 1
            continue
        raise UtxoRefError(f"BVM-1 VIOLATION: primary input {lbl} has no verifier-derived binding")
    return derived


def build_settlement_trace_binding_v2(
    state_envelope: SignedStateCheckpointV2 | Mapping[str, Any], fee_sats: int
) -> dict[str, Any]:
    data = state_envelope.to_dict() if isinstance(state_envelope, SignedStateCheckpointV2) else dict(state_envelope)
    if data.get("kind") != "utxoref_signed_state_checkpoint_v2" or data.get("version") != VERSION:
        raise UtxoRefError("V2 signed state checkpoint required for trace binding")
    body = data["body"]
    derived = derive_pnl_payouts_v2(body)
    outs = [{"valueSats": p["amountSats"], "scriptPubKeyHex": p["scriptPubKeyHex"]} for p in derived["payouts"]]
    fee = to_u64(fee_sats, "feeSats")
    payout_total = sum(int(p["amountSats"]) for p in derived["payouts"])
    return {
        "kind": "utxoref_settlement_trace_binding_v2",
        "version": VERSION,
        "network": normalize_network(body["network"]),
        "chainGenesisHash": assert_hex(body["chainGenesisHash"], 32, "chainGenesisHash"),
        "contractId": assert_hex(body["contractId"], 32, "contractId"),
        "epochId": str(to_u64(body["epochId"], "epochId")),
        "stateCheckpointHash": assert_hex(data["bodyHash"], 32, "stateCheckpointHash"),
        "outputsHash": output_vector_hash_v2(outs),
        "payoutTotalSats": str(payout_total),
        "feeSats": str(fee),
        "assertionAmountSats": str(payout_total + fee),
    }


def build_standard_referee_circuit_v2(
    binding: Mapping[str, Any],
    *,
    wire_seed: bytes,
    inject_gate_fraud: bool = False,
    inject_input_fraud: bool = False,
    inject_output_fraud: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a canonical UTXORef V2 bound-predicate BitVM circuit & public trace.

    Wires (all verifier-derived per BVM-1):
    - `state_checkpoint_valid` (expected 1)
    - `payout_vector_exact` (expected 1)
    - `state_hash_bit_0` (MSB of `stateCheckpointHash`)
    - `outputs_hash_bit_0` (MSB of `outputsHash`)
    - `g0_valid_facts = AND(state_checkpoint_valid, payout_vector_exact)`
    - `g1_hash_parity = XOR(state_hash_bit_0, outputs_hash_bit_0)`
    - `g2_not_parity = NOT(g1_hash_parity)`
    - `g3_bound_tautology = OR(g1_hash_parity, g2_not_parity)`  (always 1 if hashes honestly wired!)
    - `terminal_ok = AND(g0_valid_facts, g3_bound_tautology)`  (must be 1 per BVM-1!)
    """
    labels = [
        "state_checkpoint_valid",
        "payout_vector_exact",
        "state_hash_bit_0",
        "outputs_hash_bit_0",
        "g0_valid_facts",
        "g1_hash_parity",
        "g2_not_parity",
        "g3_bound_tautology",
        "terminal_ok",
    ]
    gates = [
        {"type": "and", "inputs": ["state_checkpoint_valid", "payout_vector_exact"], "output": "g0_valid_facts"},
        {"type": "xor", "inputs": ["state_hash_bit_0", "outputs_hash_bit_0"], "output": "g1_hash_parity"},
        {"type": "not", "inputs": ["g1_hash_parity"], "output": "g2_not_parity"},
        {"type": "or", "inputs": ["g1_hash_parity", "g2_not_parity"], "output": "g3_bound_tautology"},
        {"type": "and", "inputs": ["g0_valid_facts", "g3_bound_tautology"], "output": "terminal_ok"},
    ]
    bundle = build_wire_secret_set_v2(labels, seed=wire_seed)
    exp = derive_expected_inputs_v2(
        ["state_checkpoint_valid", "payout_vector_exact", "state_hash_bit_0", "outputs_hash_bit_0"], binding
    )
    vals = dict(exp)
    if inject_input_fraud:
        vals["payout_vector_exact"] = 0
    vals["g0_valid_facts"] = vals["state_checkpoint_valid"] & vals["payout_vector_exact"]
    vals["g1_hash_parity"] = vals["state_hash_bit_0"] ^ vals["outputs_hash_bit_0"]
    vals["g2_not_parity"] = 1 - vals["g1_hash_parity"]
    vals["g3_bound_tautology"] = vals["g1_hash_parity"] | vals["g2_not_parity"]
    vals["terminal_ok"] = vals["g0_valid_facts"] & vals["g3_bound_tautology"]
    if inject_gate_fraud:
        # Flip g0_valid_facts output while keeping primary inputs valid -> gate 0 invalid row!
        vals["g0_valid_facts"] = 1 - vals["g0_valid_facts"]
        vals["terminal_ok"] = vals["g0_valid_facts"] & vals["g3_bound_tautology"]
    if inject_output_fraud:
        vals["terminal_ok"] = 0

    trace = build_public_trace_v2(
        circuit_id="utxoref-shrincvm-bound-predicate-v2",
        binding=binding,
        gates=gates,
        wire_bundle=bundle,
        values=vals,
    )
    return bundle, trace


# ---------------------------------------------------------------------------
# Assertion Template V2 & TapTree Builder (NUMS + Skewed + SHRINCS Equiv Leaf)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AssertionTemplateV2:
    network: str
    trace_root: str
    trace_binding_hash: str
    expected_inputs: dict[str, int]
    terminal_output: str
    operator_xonly: str
    challenger_xonly: str
    challenge_csv_blocks: int
    recovery_csv_blocks: int
    internal_xonly: str
    taptree: TapTreeOutput
    skewed: bool
    leaf_kinds: dict[str, str]
    template_hash: str
    resource_certificate: dict[str, Any]

    @property
    def assertion_tree_root(self) -> str:
        assert self.taptree.merkle_root is not None
        return self.taptree.merkle_root.hex()

    @property
    def p2tr_script_pubkey_hex(self) -> str:
        return self.taptree.script_pubkey.hex()


def build_bitvm_assertion_template_v2(
    *,
    network: str,
    public_trace: Mapping[str, Any],
    operator_xonly: str,
    challenger_xonly: str,
    challenge_csv_blocks: int = DEFAULT_CHALLENGE_CSV_BLOCKS,
    recovery_csv_blocks: int = DEFAULT_RECOVERY_CSV_BLOCKS,
    internal_xonly: str | None = None,
    use_skewed_taptree: bool = True,
    shrincs_equivocation_leaf: tuple[bytes, int, int, int, int, WotsPublicKey] | None = None,
) -> AssertionTemplateV2:
    """Build deterministic NUMS-keyed UTXORef V2 Taproot Assertion Template.

    `shrincs_equivocation_leaf` optionally embeds a real BitVM-SHRINCS 64-round `u4` SHA-256
    `DISPROVE_SHRINCS_EQUIVOCATION` leaf `(pk_shrincs_48B, leaf_h, leaf_idx, chain_c, step_prev, wots_pk_node_a)`
    slashing bonded SHRINCS leaf-reuse equivocation on-chain!
    """
    tchk = verify_public_trace_v2(public_trace)
    if not tchk["ok"]:
        raise UtxoRefError(f"invalid public trace: {tchk['reason']}")
    net = normalize_network(network)
    op_x = _assert_xonly(operator_xonly, "operatorXonly")
    ch_x = _assert_xonly(challenger_xonly, "challengerXonly")
    if op_x == ch_x:
        raise UtxoRefError("operator and challenger keys must differ")
    ch_csv = to_u32(challenge_csv_blocks, "challengeCsvBlocks")
    rec_csv = to_u32(recovery_csv_blocks, "recoveryCsvBlocks")
    if ch_csv < MIN_CHALLENGE_CSV_BLOCKS:
        raise UtxoRefError(f"challengeCsvBlocks must be >= {MIN_CHALLENGE_CSV_BLOCKS}")
    if rec_csv <= ch_csv:
        raise UtxoRefError("recoveryCsvBlocks must exceed challengeCsvBlocks")

    circuit = validate_circuit_structure(public_trace["gates"], public_trace["publicWires"])
    expected_inputs = derive_expected_inputs_v2(circuit["primaryInputs"], public_trace["binding"])

    nums_x = derive_assertion_nums_xonly(net)
    if internal_xonly is not None and assert_hex(internal_xonly, 32, "internalXonly") != nums_x:
        raise UtxoRefError("CUSTOM_INTERNAL_KEY_FORBIDDEN:V2_REQUIRES_DETERMINISTIC_NUMS")

    weighted_leaves: list[tuple[TapLeaf, int]] = []
    leaf_kinds: dict[str, str] = {}
    leaf_meta: dict[str, dict[str, Any]] = {}

    # 1. Cooperative settlement leaf (highest weight -> depth 1 in skewed TapTree!)
    settle_script = build_cooperative_settlement_script(op_x, ch_x, ch_csv)
    weighted_leaves.append((TapLeaf("settlement", settle_script), 10_000_000))
    leaf_kinds["settlement"] = "cooperative-settlement-csv-v2"
    leaf_meta["settlement"] = {"peak_stack": 4, "worst_case_witness_items": 2, "worst_case_witness_body_bytes": 132}

    # 2. Emergency recovery leaf
    rec_script = build_emergency_recovery_script(op_x, rec_csv)
    weighted_leaves.append((TapLeaf("recovery", rec_script), 500_000))
    leaf_kinds["recovery"] = "emergency-recovery-csv-v2"
    leaf_meta["recovery"] = {"peak_stack": 3, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 66}

    # 3. Unspendable trace-root commitment leaf (binds traceRoot into Taproot Merkle root)
    trace_comm_script = build_trace_commitment_script(public_trace["traceRoot"])
    weighted_leaves.append((TapLeaf("trace-commitment", trace_comm_script), 1_000))
    leaf_kinds["trace-commitment"] = "trace-root-commitment-v2"
    leaf_meta["trace-commitment"] = {"peak_stack": 2, "worst_case_witness_items": 0, "worst_case_witness_body_bytes": 0}

    # 4. Gate-disprove leaves (every invalid truth-table row of every gate)
    public_wires = public_trace["publicWires"]
    for g in public_trace["gates"]:
        for row in gate_invalid_rows(g["type"]):
            hashes = [
                public_wires[inp]["hash1" if bit == 1 else "hash0"]
                for inp, bit in zip(g["inputs"], row["inputs"])
            ]
            hashes.append(public_wires[g["output"]]["hash1" if row["output"] == 1 else "hash0"])
            lid = f"gate:{g['index']}:{''.join(str(b) for b in row['inputs'])}:{row['output']}"
            scr = build_reveal_disprove_script(hashes, ch_x)
            weighted_leaves.append((TapLeaf(lid, scr), 10_000))
            leaf_kinds[lid] = "gate-disprove-v2"
            leaf_meta[lid] = {
                "peak_stack": len(hashes) + 3,
                "worst_case_witness_items": 1 + len(hashes),
                "worst_case_witness_body_bytes": 65 + len(hashes) * 33,
            }

    # 5. Input-binding disprove leaves (BVM-1)
    for lbl, exp_bit in sorted(expected_inputs.items()):
        wrong_bit = 1 - exp_bit
        h_wrong = public_wires[lbl]["hash1" if wrong_bit == 1 else "hash0"]
        lid = f"input:{lbl}:{wrong_bit}"
        scr = build_reveal_disprove_script([h_wrong], ch_x)
        weighted_leaves.append((TapLeaf(lid, scr), 50_000))
        leaf_kinds[lid] = "input-binding-disprove-v2"
        leaf_meta[lid] = {"peak_stack": 4, "worst_case_witness_items": 2, "worst_case_witness_body_bytes": 98}

    # 6. Output-binding disprove leaf (terminal output must be 1 per BVM-1)
    term = circuit["terminalOutput"]
    lid_out = f"output:{term}:0"
    scr_out = build_reveal_disprove_script([public_wires[term]["hash0"]], ch_x)
    weighted_leaves.append((TapLeaf(lid_out, scr_out), 50_000))
    leaf_kinds[lid_out] = "output-binding-disprove-v2"
    leaf_meta[lid_out] = {"peak_stack": 4, "worst_case_witness_items": 2, "worst_case_witness_body_bytes": 98}

    # 7. Wire equivocation punishment leaves (revealing both preimage0 & preimage1 for any wire!)
    for lbl in sorted(public_wires.keys()):
        w = public_wires[lbl]
        lid_eq = f"wire-equiv:{lbl}"
        scr_eq = build_wire_equivocation_script(w["hash0"], w["hash1"], ch_x)
        weighted_leaves.append((TapLeaf(lid_eq, scr_eq), 5_000))
        leaf_kinds[lid_eq] = "wire-equivocation-disprove-v2"
        leaf_meta[lid_eq] = {"peak_stack": 5, "worst_case_witness_items": 3, "worst_case_witness_body_bytes": 131}

    # 8. Optional BitVM-SHRINCS on-chain stateful leaf-reuse equivocation slashing leaf!
    if shrincs_equivocation_leaf is not None:
        pk48, leaf_h, leaf_idx, chain_c, step_prev, wots_pk_node_a = shrincs_equivocation_leaf
        mid = pk_seed_midstate(pk48[:16])
        eq_comp = compile_disprove_shrincs_equivocation(mid, leaf_h, leaf_idx, chain_c, step_prev, wots_pk_node_a)
        lid_se = "DISPROVE_SHRINCS_EQUIVOCATION"
        weighted_leaves.append((TapLeaf(lid_se, eq_comp.script), 250_000))
        leaf_kinds[lid_se] = "shrincs-equivocation-disprove-v2"
        leaf_meta[lid_se] = {
            "peak_stack": eq_comp.peak_stack,
            "worst_case_witness_items": 32 + 2 * len(wots_pk_node_a.pub_hashes),
            "worst_case_witness_body_bytes": 32 * 2 + len(wots_pk_node_a.pub_hashes) * 35,
        }

    nums_bytes = bytes.fromhex(nums_x)
    if use_skewed_taptree:
        tree = build_asymmetric_taptree(nums_bytes, weighted_leaves)
    else:
        tree = build_taptree(nums_bytes, [lf for lf, _ in weighted_leaves])

    cert = certify_taptree_resources(tree, leaf_meta)
    assert cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS", cert

    core_summary = {
        "kind": "utxoref_bitvm_assertion_template_v2",
        "version": VERSION,
        "network": net,
        "predicatePolicy": PREDICATE_POLICY,
        "traceRoot": public_trace["traceRoot"],
        "traceBindingHash": public_trace["bindingHash"],
        "expectedInputs": expected_inputs,
        "terminalOutput": term,
        "operatorXonly": op_x,
        "challengerXonly": ch_x,
        "challengeCsvBlocks": ch_csv,
        "recoveryCsvBlocks": rec_csv,
        "internalXonly": nums_x,
        "skewed": use_skewed_taptree,
        "assertionTreeRoot": tree.merkle_root.hex() if tree.merkle_root else "",
        "p2trScriptPubKey": tree.script_pubkey.hex(),
        "leafIds": sorted(tree.leaves.keys()),
    }
    return AssertionTemplateV2(
        network=net,
        trace_root=public_trace["traceRoot"],
        trace_binding_hash=public_trace["bindingHash"],
        expected_inputs=expected_inputs,
        terminal_output=term,
        operator_xonly=op_x,
        challenger_xonly=ch_x,
        challenge_csv_blocks=ch_csv,
        recovery_csv_blocks=rec_csv,
        internal_xonly=nums_x,
        taptree=tree,
        skewed=use_skewed_taptree,
        leaf_kinds=leaf_kinds,
        template_hash=_tagged_obj_hash(TAG_TEMPLATE, core_summary),
        resource_certificate=cert,
    )


# ---------------------------------------------------------------------------
# Separated-Role 3-Step Signing Ceremony (BVM-4) & Disprove Construction
# ---------------------------------------------------------------------------


def find_fraud_evidence_v2(
    template: AssertionTemplateV2,
    public_trace: Mapping[str, Any],
    *,
    fraud_type: str | None = None,
) -> dict[str, Any] | None:
    """Locate a constructible BitVM disprove (gate, input-binding, or output-binding) from public trace."""
    tchk = verify_public_trace_v2(public_trace)
    if not tchk["ok"]:
        raise UtxoRefError(f"invalid public trace: {tchk['reason']}")
    reveals = public_trace["reveals"]

    # 1. Gate fraud
    gate_ev = None
    if tchk["frauds"]:
        f0 = tchk["frauds"][0]
        g = f0["gate"]
        lid = f"gate:{g['index']}:{''.join(str(b) for b in f0['inputs'])}:{f0['actual']}"
        gate_ev = {
            "fraudType": "gate",
            "leafId": lid,
            "gateIndex": g["index"],
            "revealPreimages": [reveals[x]["preimage"] for x in g["inputs"]] + [reveals[g["output"]]["preimage"]],
        }

    # 2. Input-binding fraud (BVM-1)
    input_ev = None
    for lbl, exp_bit in sorted(template.expected_inputs.items()):
        act = reveals[lbl]["bit"]
        if act != exp_bit:
            input_ev = {
                "fraudType": "input",
                "leafId": f"input:{lbl}:{act}",
                "label": lbl,
                "expectedBit": exp_bit,
                "actualBit": act,
                "revealPreimages": [reveals[lbl]["preimage"]],
            }
            break

    # 3. Output-binding fraud (terminal output != 1)
    output_ev = None
    if reveals[template.terminal_output]["bit"] != 1:
        output_ev = {
            "fraudType": "output",
            "leafId": f"output:{template.terminal_output}:0",
            "label": template.terminal_output,
            "expectedBit": 1,
            "actualBit": 0,
            "revealPreimages": [reveals[template.terminal_output]["preimage"]],
        }

    if fraud_type == "gate":
        return gate_ev
    if fraud_type == "input":
        return input_ev
    if fraud_type == "output":
        return output_ev
    return gate_ev or input_ev or output_ev


def build_unsigned_assertion_graph_v2(
    *,
    template: AssertionTemplateV2,
    public_trace: Mapping[str, Any],
    state_envelope: SignedStateCheckpointV2,
    trusted_shrincs_pubkeys: Mapping[str, bytes],
    assertion_txid: str,
    assertion_vout: int,
    assertion_amount_sats: int,
    fee_sats: int,
    recovery_script_pubkey_hex: str,
    recovery_fee_sats: int | None = None,
    current_height: int | None = None,
    max_age_blocks: int = DEFAULT_MAX_STATE_AGE_BLOCKS,
    reference_module: Any = None,
) -> dict[str, Any]:
    """BVM-4 Step 1 (public data only): build unsigned settlement + recovery graph bound to assertion outpoint."""
    if contains_private_material(public_trace):
        raise UtxoRefError("unsigned graph must not contain private material")

    state_chk = verify_signed_state_checkpoint_v2(
        state_envelope,
        trusted_shrincs_pubkeys=trusted_shrincs_pubkeys,
        expected_network=template.network,
        current_height=current_height,
        max_age_blocks=max_age_blocks,
        reference_module=reference_module,
    )
    if not state_chk["ok"]:
        raise UtxoRefError(f"invalid SHRINCS state checkpoint: {state_chk['reason']}")

    binding = build_settlement_trace_binding_v2(state_envelope, fee_sats)
    if canonical_json(public_trace["binding"]) != canonical_json(binding):
        raise UtxoRefError("public trace binding does not match SHRINCS state checkpoint & payouts")

    atxid = assert_hex(assertion_txid, 32, "assertion_txid")
    avout = to_u32(assertion_vout, "assertion_vout")
    aamt = to_u64(assertion_amount_sats, "assertion_amount_sats")
    if str(aamt) != binding["assertionAmountSats"]:
        raise UtxoRefError("assertion outpoint amount != payout total + fee")

    derived = derive_pnl_payouts_v2(state_chk["body"])
    outpoint_rec = {
        "txid": atxid,
        "vout": avout,
        "amountSats": str(aamt),
        "scriptPubKeyHex": template.p2tr_script_pubkey_hex,
    }
    commitment = build_utxoref_commitment_v2(
        network=template.network,
        chain_genesis_hash=state_chk["body"]["chainGenesisHash"],
        contract_id=state_chk["body"]["contractId"],
        epoch_id=state_chk["body"]["epochId"],
        funding_outpoints=[outpoint_rec],
        payouts=derived["payouts"],
        fee_sats=fee_sats,
        state_checkpoint_hash=state_chk["bodyHash"],
        operator_xonly=template.operator_xonly,
        challenger_xonly=template.challenger_xonly,
        trace_root=public_trace["traceRoot"],
        assertion_tree_root=template.assertion_tree_root,
        challenge_csv_blocks=template.challenge_csv_blocks,
        recovery_csv_blocks=template.recovery_csv_blocks,
    )

    settle_unsigned_hex, settle_txid = build_unsigned_settlement_tx_hex(
        atxid, avout, template.challenge_csv_blocks, commitment["outputs"]
    )
    prevout = PrevOut(aamt, template.taptree.script_pubkey)
    settle_vin = [TxIn(atxid, avout, sequence=template.challenge_csv_blocks)]
    settle_vout = [TxOut(int(o["valueSats"]), bytes.fromhex(o["scriptPubKeyHex"])) for o in commitment["outputs"]]
    settle_leaf = template.taptree.leaves["settlement"]
    settle_sighash = taproot_sighash(2, settle_vin, settle_vout, [prevout], 0, leaf_hash=settle_leaf.leaf_hash)

    rec_fee = to_u64(fee_sats if recovery_fee_sats is None else recovery_fee_sats, "recovery_fee_sats")
    rec_val = aamt - rec_fee
    if rec_val < MIN_PAYOUT_SATS:
        raise UtxoRefError("emergency recovery output below V2 dust floor")
    rec_spk_hex = assert_hex_any(recovery_script_pubkey_hex, "recoveryScriptPubKeyHex")
    rec_outputs = [{"valueSats": str(rec_val), "scriptPubKeyHex": rec_spk_hex}]
    rec_unsigned_hex, rec_txid = build_unsigned_settlement_tx_hex(atxid, avout, template.recovery_csv_blocks, rec_outputs)
    rec_vin = [TxIn(atxid, avout, sequence=template.recovery_csv_blocks)]
    rec_vout = [TxOut(rec_val, bytes.fromhex(rec_spk_hex))]
    rec_leaf = template.taptree.leaves["recovery"]
    rec_sighash = taproot_sighash(2, rec_vin, rec_vout, [prevout], 0, leaf_hash=rec_leaf.leaf_hash)

    body = {
        "kind": "utxoref_bitvm_assertion_graph_unsigned_v2",
        "version": VERSION,
        "templateHash": template.template_hash,
        "assertionOutpoint": outpoint_rec,
        "commitment": commitment,
        "settlementTxid": settle_txid,
        "settlementUnsignedTxHex": settle_unsigned_hex,
        "settlementSighash": settle_sighash.hex(),
        "recoveryTxid": rec_txid,
        "recoveryUnsignedTxHex": rec_unsigned_hex,
        "recoverySighash": rec_sighash.hex(),
        "recoveryFeeSats": str(rec_fee),
        "recoveryScriptPubKeyHex": rec_spk_hex,
    }
    return {**body, "unsignedGraphHash": _tagged_obj_hash(TAG_UNSIGNED_GRAPH, body)}


def challenger_sign_assertion_graph_v2(
    unsigned_graph: Mapping[str, Any],
    template: AssertionTemplateV2,
    public_trace: Mapping[str, Any],
    *,
    challenger_secret: bytes,
    allow_fraudulent_trace: bool = False,
) -> dict[str, Any]:
    """BVM-4 Step 2 (challenger host): verifies trace is fraud-free (unless drill) and signs settlement."""
    if xonly_pubkey(challenger_secret).hex() != template.challenger_xonly:
        raise UtxoRefError("challenger_secret does not match template challengerXonly")
    fraud = find_fraud_evidence_v2(template, public_trace)
    if fraud is not None and not allow_fraudulent_trace:
        raise UtxoRefError(f"CHALLENGER_REFUSES_FRAUDULENT_TRACE:{fraud['fraudType']}:{fraud['leafId']}")
    sighash = bytes.fromhex(unsigned_graph["settlementSighash"])
    sig = schnorr_sign(sighash, challenger_secret)
    return {
        "kind": "utxoref_bitvm_challenger_settlement_signature_v2",
        "version": VERSION,
        "unsignedGraphHash": unsigned_graph["unsignedGraphHash"],
        "challengerXonly": template.challenger_xonly,
        "sighash": unsigned_graph["settlementSighash"],
        "signatureHex": sig.hex(),
    }


def operator_finalize_assertion_graph_v2(
    unsigned_graph: Mapping[str, Any],
    challenger_sig_pkg: Mapping[str, Any],
    template: AssertionTemplateV2,
    *,
    operator_secret: bytes,
) -> dict[str, Any]:
    """BVM-4 Step 3 (operator host): verifies challenger signature and finalizes settlement + recovery txs."""
    if xonly_pubkey(operator_secret).hex() != template.operator_xonly:
        raise UtxoRefError("operator_secret does not match template operatorXonly")
    if (
        challenger_sig_pkg.get("unsignedGraphHash") != unsigned_graph["unsignedGraphHash"]
        or challenger_sig_pkg.get("sighash") != unsigned_graph["settlementSighash"]
    ):
        raise UtxoRefError("challenger signature not bound to unsigned graph")
    s_sighash = bytes.fromhex(unsigned_graph["settlementSighash"])
    ch_sig = bytes.fromhex(assert_hex(challenger_sig_pkg["signatureHex"], 64, "challengerSig"))
    if not schnorr_verify(s_sighash, bytes.fromhex(template.challenger_xonly), ch_sig):
        raise UtxoRefError("invalid challenger settlement signature")

    op_sig = schnorr_sign(s_sighash, operator_secret)
    outpt = unsigned_graph["assertionOutpoint"]
    s_vin = [TxIn(outpt["txid"], int(outpt["vout"]), sequence=template.challenge_csv_blocks)]
    s_vout = [
        TxOut(int(o["valueSats"]), bytes.fromhex(o["scriptPubKeyHex"]))
        for o in unsigned_graph["commitment"]["outputs"]
    ]
    s_leaf = template.taptree.leaves["settlement"]
    # Script: <csv> CSV DROP <op> CHECKSIGVERIFY <ch> CHECKSIG -> witness stack (bottom->top): [ch_sig, op_sig, script, cb]
    s_wit = [ch_sig, op_sig, s_leaf.script, template.taptree.control_block("settlement")]
    s_metrics = tx_metrics(2, s_vin, s_vout, [s_wit])

    r_sighash = bytes.fromhex(unsigned_graph["recoverySighash"])
    r_sig = schnorr_sign(r_sighash, operator_secret)
    rec_val = int(outpt["amountSats"]) - int(unsigned_graph["recoveryFeeSats"])
    r_vin = [TxIn(outpt["txid"], int(outpt["vout"]), sequence=template.recovery_csv_blocks)]
    r_vout = [TxOut(rec_val, bytes.fromhex(unsigned_graph["recoveryScriptPubKeyHex"]))]
    r_leaf = template.taptree.leaves["recovery"]
    r_wit = [r_sig, r_leaf.script, template.taptree.control_block("recovery")]
    r_metrics = tx_metrics(2, r_vin, r_vout, [r_wit])

    body = {
        "kind": "utxoref_bitvm_assertion_graph_v2",
        "version": VERSION,
        "unsignedGraphHash": unsigned_graph["unsignedGraphHash"],
        "templateHash": template.template_hash,
        "assertionOutpoint": outpt,
        "commitment": unsigned_graph["commitment"],
        "settlementPath": {
            "leafId": "settlement",
            "sighash": unsigned_graph["settlementSighash"],
            "operatorSignature": op_sig.hex(),
            "challengerSignature": ch_sig.hex(),
            "txMetrics": s_metrics,
        },
        "recoveryPath": {
            "leafId": "recovery",
            "sighash": unsigned_graph["recoverySighash"],
            "operatorSignature": r_sig.hex(),
            "txMetrics": r_metrics,
        },
    }
    return {**body, "graphHash": _tagged_obj_hash(TAG_GRAPH, body)}


def build_disprove_spend_tx_v2(
    template: AssertionTemplateV2,
    assertion_outpoint: Mapping[str, Any],
    *,
    leaf_id: str,
    reveal_preimages_hex: Sequence[str],
    challenger_secret: bytes,
    dest_script_pubkey_hex: str,
    fee_sats: int,
) -> dict[str, Any]:
    """Build signed immediate disprove transaction (gate, input, output, or wire-equivocation)."""
    if xonly_pubkey(challenger_secret).hex() != template.challenger_xonly:
        raise UtxoRefError("challenger_secret mismatch")
    leaf = template.taptree.leaves[leaf_id]
    amt = to_u64(assertion_outpoint["amountSats"], "amountSats")
    fee = to_u64(fee_sats, "fee_sats")
    out_val = amt - fee
    if out_val < MIN_PAYOUT_SATS:
        raise UtxoRefError("disprove payout below dust floor")
    vin = [TxIn(assertion_outpoint["txid"], int(assertion_outpoint["vout"]), sequence=0xFFFFFFFD)]
    vout = [TxOut(out_val, bytes.fromhex(assert_hex_any(dest_script_pubkey_hex, "destSpk")))]
    prev = PrevOut(amt, template.taptree.script_pubkey)
    sh = taproot_sighash(2, vin, vout, [prev], 0, leaf_hash=leaf.leaf_hash)
    ch_sig = schnorr_sign(sh, challenger_secret)
    wit = [ch_sig] + [bytes.fromhex(p) for p in reveal_preimages_hex] + [leaf.script, template.taptree.control_block(leaf_id)]
    metrics = tx_metrics(2, vin, vout, [wit])
    return {
        "kind": "utxoref_bitvm_disprove_v2",
        "version": VERSION,
        "leafId": leaf_id,
        "sighash": sh.hex(),
        "txMetrics": metrics,
    }


# ---------------------------------------------------------------------------
# Taproot Reserve Vault (`taproot_reserve_vault.js`: NUMS + On-Chain Liveness)
# ---------------------------------------------------------------------------


def build_reserve_vault_template(
    *,
    network: str,
    operator_xonly: str,
    guardian_xonly: str,
    recovery_xonly: str | None = None,
    recovery_csv_delay: int = DEFAULT_RESERVE_RECOVERY_CSV,
    binding_hash: str | None = None,
    internal_xonly: str | None = None,
) -> dict[str, Any]:
    """Exact `taproot_reserve_vault.js` NUMS-keyed P2TR vault with guardian immediate + CSV recovery leaves."""
    net = normalize_network(network)
    op_x = _assert_xonly(operator_xonly, "operatorXonly")
    gu_x = _assert_xonly(guardian_xonly, "guardianXonly")
    rec_x = _assert_xonly(recovery_xonly or op_x, "recoveryXonly")
    csv = to_u32(recovery_csv_delay, "recoveryCsvDelay")
    if not (1 <= csv <= 0xFFFF):
        raise UtxoRefError("recoveryCsvDelay must be in 1..65535")

    nums_x = derive_reserve_vault_nums_xonly(net)
    if internal_xonly is not None and assert_hex(internal_xonly, 32, "internalXonly") != nums_x:
        raise UtxoRefError("CUSTOM_INTERNAL_KEY_FORBIDDEN:RESERVE_VAULT_REQUIRES_NUMS")

    prefix = b""
    bhash = None
    if binding_hash:
        bhash = assert_hex(binding_hash, 32, "bindingHash")
        prefix = bytes([OP_PUSH32]) + bytes.fromhex(bhash) + bytes([OP_DROP])

    imm_script = (
        prefix
        + bytes([OP_PUSH32])
        + bytes.fromhex(op_x)
        + bytes([OP_CHECKSIGVERIFY, OP_PUSH32])
        + bytes.fromhex(gu_x)
        + bytes([OP_CHECKSIG])
    )
    rec_script = (
        prefix
        + push_int(csv)
        + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_PUSH32])
        + bytes.fromhex(rec_x)
        + bytes([OP_CHECKSIG])
    )
    tree = build_taptree(
        bytes.fromhex(nums_x),
        [TapLeaf("immediate-operator-guardian", imm_script), TapLeaf("recovery-operator-csv", rec_script)],
    )
    return {
        "network": net,
        "bindingHash": bhash,
        "operatorXonly": op_x,
        "guardianXonly": gu_x,
        "recoveryXonly": rec_x,
        "recoveryCsvDelay": csv,
        "internalXonly": nums_x,
        "merkleRoot": tree.merkle_root.hex() if tree.merkle_root else "",
        "p2trScriptPubKey": tree.script_pubkey.hex(),
        "taptree": tree,
    }


def verify_reserve_vault_on_chain(
    *,
    template: Mapping[str, Any],
    funding_txid: str,
    funding_vout: int,
    expected_amount_sats: int,
    observed_at_height: int,
    current_height: int,
    txout_info: Mapping[str, Any] | None,
    recovery_risk_margin_blocks: int = DEFAULT_RESERVE_RISK_MARGIN,
) -> dict[str, Any]:
    """Verify reserve vault UTXO is unspent, exact amount/scriptPubKey, and safely outside recovery risk window."""
    _ = (assert_hex(funding_txid, 32, "funding_txid"), to_u32(funding_vout, "funding_vout"))
    if txout_info is None:
        return {"ok": False, "counted": False, "reason": "VAULT_UTXO_SPENT_OR_MISSING"}

    if "valueSats" in txout_info:
        obs_amt = to_u64(txout_info["valueSats"], "txout.valueSats")
    else:
        obs_amt = round(float(txout_info["value"]) * 1e8)
    if obs_amt != expected_amount_sats:
        return {"ok": False, "counted": False, "reason": f"VAULT_AMOUNT_MISMATCH:{obs_amt}!={expected_amount_sats}"}

    spk_raw = txout_info.get("scriptPubKey")
    obs_spk = (spk_raw.get("hex") if isinstance(spk_raw, Mapping) else str(spk_raw or "")).lower()
    if obs_spk != template["p2trScriptPubKey"]:
        return {"ok": False, "counted": False, "reason": "VAULT_SCRIPTPUBKEY_MISMATCH"}

    maturity = observed_at_height + int(template["recoveryCsvDelay"])
    risk_height = maturity - recovery_risk_margin_blocks
    if current_height < observed_at_height:
        return {"ok": False, "counted": False, "reason": "CURRENT_HEIGHT_PRECEDES_OBSERVED"}
    if current_height >= maturity:
        return {"ok": False, "counted": False, "reason": "RECOVERY_PATH_MATURE"}
    if current_height >= risk_height:
        return {"ok": False, "counted": False, "reason": "RECOVERY_PATH_INSIDE_RISK_WINDOW"}

    return {
        "ok": True,
        "counted": True,
        "reason": None,
        "amountSats": expected_amount_sats,
        "remainingBlocksToMaturity": maturity - current_height,
    }
