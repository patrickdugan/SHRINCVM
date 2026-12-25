"""UTXORef V2 signed state checkpoints, PNL netting, commitments, and SHRINCS WAL/lineage.

Faithfully recreates `UTXO-Ref/bitvm3/utxo_referee/utxoref_v2.js`,
`tradelayer_pnl_state_netting.js`, and `zk-groth16-bitvm/statement.cjs`, upgraded to:
- **SHRINCS stateful PQ signatures** (`WALLET_SINGLE_UTXO_600` / `CONTRACT_BITVM_600`,
  548-660 B, verified by unmodified upstream `shrincs_verify`) replacing Ed25519
  state-checkpoint signing.
- **Per-UTXORef outpoint `DurableStateWAL`** (`ContractScope(network, funding_txid,
  funding_vout, contract_id, component_policy="stateful_only")`) with automatic
  primary -> crash-reserve leaf escalation (zero stateless fallback on crashes!).
- **`ShrincsStateBatchV1` continuity lineage** (`StateTransitionEdge`,
  `commit_state_batch`, `audit_state_batch`) binding monotonic outpoint epochs and
  rejecting omission, duplication, reordering, rollback, and cross-UTXO substitution.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.taproot import TxIn, TxOut, compact_size, serialize_tx_legacy  # noqa: E402
from state.bitvm_bridge import (  # noqa: E402
    ShrincsStateBatchV1,
    StateTransitionEdge,
    audit_state_batch,
    commit_state_batch,
)
from state.merkle_offload import COUNTER_EXHAUSTED, PackedSparseMerkleState, StreamingHardwareStateAnchor  # noqa: E402
from state.profiles import (  # noqa: E402
    AsymmetricKeypair,
    CONTRACT_BITVM_600,
    FxmssProfile,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
    parse_stateful_signature_header,
)
from state.storage import ContractScope, DurableStateWAL, StorageError, WalCheckpoint  # noqa: E402

VERSION = 2
ZERO32_HEX = "00" * 32
DEFAULT_MAX_STATE_AGE_BLOCKS = 6
DEFAULT_CHALLENGE_CSV_BLOCKS = 144
DEFAULT_RECOVERY_CSV_BLOCKS = 2016
MIN_CHALLENGE_CSV_BLOCKS = 6
MIN_PAYOUT_SATS = 330
U64_MAX = (1 << 64) - 1
U32_MAX = (1 << 32) - 1

SHRINCS_CHECKPOINT_CTX = b"UTXOREF:V2:STATE-CHECKPOINT:SHRINCS"

TAGS: dict[str, bytes] = {
    "state": b"UTXOREF_STATE_CHECKPOINT_V2\x00",
    "payout_leaf": b"UTXOREF_PAYOUT_LEAF_V2\x00",
    "payout_node": b"UTXOREF_PAYOUT_NODE_V2\x00",
    "payout_empty": b"UTXOREF_PAYOUT_EMPTY_V2\x00",
    "funding_leaf": b"UTXOREF_FUNDING_LEAF_V2\x00",
    "funding_node": b"UTXOREF_FUNDING_NODE_V2\x00",
    "funding_empty": b"UTXOREF_FUNDING_EMPTY_V2\x00",
    "outputs": b"UTXOREF_OUTPUT_VECTOR_V2\x00",
    "commitment": b"UTXOREF_COMMITMENT_V2\x00",
    "request": b"UTXOREF_REQUEST_ID_V2\x00",
    "statement_v0": b"UTXOREF_L2_SETTLEMENT_GROTH16_V0\x00",
}

PAYOUT_ROLE_CODES: dict[str, int] = {
    "pnl-netted-winner": 1,
    "withdrawal": 2,
    "refund": 3,
    "rollover": 4,
    "reserve": 5,
}

STATEMENT_V0_NETWORKS: dict[str, int] = {
    "bitcoin-regtest": 0,
    "bitcoin-testnet4": 1,
}


class UtxoRefError(ValueError):
    """Raised when a UTXORef V2 protocol invariant, proof, or scope check fails."""


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def assert_hex(value: str, byte_len: int, field_name: str) -> str:
    text = str(value or "").lower()
    if len(text) != byte_len * 2 or any(c not in "0123456789abcdef" for c in text):
        raise UtxoRefError(f"{field_name} must be {byte_len} bytes of lowercase hex")
    return text


def assert_hex_any(value: str, field_name: str, *, allow_empty: bool = False) -> str:
    text = str(value or "").lower()
    if (not allow_empty and not text) or len(text) % 2 != 0 or any(c not in "0123456789abcdef" for c in text):
        raise UtxoRefError(f"{field_name} must be even-length hex")
    return text


def to_u64(value: int | str, field_name: str) -> int:
    if isinstance(value, bool):
        raise UtxoRefError(f"{field_name} must be u64")
    try:
        v = int(value)
    except (TypeError, ValueError) as exc:
        raise UtxoRefError(f"{field_name} must be an unsigned integer") from exc
    if not (0 <= v <= U64_MAX):
        raise UtxoRefError(f"{field_name} must fit u64")
    return v


def to_u32(value: int | str, field_name: str) -> int:
    if isinstance(value, bool):
        raise UtxoRefError(f"{field_name} must be u32")
    try:
        v = int(value)
    except (TypeError, ValueError) as exc:
        raise UtxoRefError(f"{field_name} must be an integer") from exc
    if not (0 <= v <= U32_MAX):
        raise UtxoRefError(f"{field_name} must fit u32")
    return v


def normalize_network(network: str) -> str:
    n = str(network or "").strip().lower()
    if not n:
        raise UtxoRefError("network is required")
    return n


def _scope_network_for(utxoref_network: str) -> str:
    n = normalize_network(utxoref_network)
    if "regtest" in n:
        return "regtest"
    if "testnet" in n:
        return "testnet"
    if "signet" in n:
        return "signet"
    if n in ("mainnet", "bitcoin"):
        return "mainnet"
    return "regtest"


def length_prefixed(data: bytes, field_name: str, max_len: int = 10_000) -> bytes:
    if len(data) > max_len or len(data) > 0xFFFF:
        raise UtxoRefError(f"{field_name} exceeds {min(max_len, 0xFFFF)} bytes")
    return struct.pack("<H", len(data)) + data


def _trunc_div(num: int, den: int) -> int:
    """Integer division truncating toward zero (matching JS BigInt `/` semantics)."""
    if den == 0:
        raise UtxoRefError("division by zero")
    q, _ = divmod(abs(num), abs(den))
    return -q if (num < 0) ^ (den < 0) else q


def _empty_hash(tag: bytes, level: int) -> bytes:
    return sha256_bytes(tag + struct.pack("<I", level))


def merkle_root_v2(hashes_hex: Sequence[str], node_tag: bytes, empty_tag: bytes) -> str:
    """Exact UTXORef V2 domain-separated Merkle root with per-level empty hash padding."""
    if not hashes_hex:
        raise UtxoRefError("Merkle tree requires at least one leaf")
    level = [bytes.fromhex(assert_hex(h, 32, f"leafHash[{i}]")) for i, h in enumerate(hashes_hex)]
    depth = 0
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(_empty_hash(empty_tag, depth))
        nxt = [sha256_bytes(node_tag + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        level = nxt
        depth += 1
    return level[0].hex()


def request_id_hash(request_id: str) -> str:
    text = str(request_id or "")
    if not text:
        raise UtxoRefError("requestId is required")
    return sha256_hex(TAGS["request"] + text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Deterministic TradeLayer PNL Netting (tradelayer_pnl_state_netting.js)
# ---------------------------------------------------------------------------


def derive_pnl_payouts_v2(state_body: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically recompute bilateral PNL rows, gross edges, net balances, and ordered payouts."""
    raw_rows = state_body.get("pnlRows")
    if not isinstance(raw_rows, list) or not raw_rows:
        raise UtxoRefError("state body requires non-empty pnlRows")
    settlement_map = state_body.get("settlementAddressMap")
    if not isinstance(settlement_map, dict):
        raise UtxoRefError("state body requires settlementAddressMap")

    marks = state_body.get("marks") or {}
    contract_id = assert_hex(state_body["contractId"], 32, "contractId")
    epoch_id = str(to_u64(state_body["epochId"], "epochId"))

    rows: list[dict[str, Any]] = []
    seen_row_ids: set[str] = set()
    for idx, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            raise UtxoRefError(f"pnlRows[{idx}] must be an object")
        row_contract = str(raw.get("contractId") or contract_id)
        row_id = str(raw.get("rowId") or raw.get("id") or f"{row_contract}:{idx}")
        if row_id in seen_row_ids:
            raise UtxoRefError(f"duplicate signed PNL row: {row_id}")
        seen_row_ids.add(row_id)

        if raw.get("longAddress") and raw.get("shortAddress"):
            side = "long"
            trader = str(raw["longAddress"])
            counterparty = str(raw["shortAddress"])
            long_addr, short_addr = trader, counterparty
        else:
            side = str(raw.get("side") or "long").lower()
            if side not in ("long", "short"):
                raise UtxoRefError(f"pnlRows[{idx}].side must be long or short")
            trader = str(raw.get("traderAddress") or "")
            counterparty = str(raw.get("counterpartyAddress") or "")
            if not trader or not counterparty:
                raise UtxoRefError(f"pnlRows[{idx}] missing trader/counterparty addresses")
            long_addr = trader if side == "long" else counterparty
            short_addr = counterparty if side == "long" else trader

        entry_price = int(raw["entryPrice"])
        if "closePrice" in raw and raw["closePrice"] is not None:
            close_price = int(raw["closePrice"])
        elif isinstance(marks, Mapping) and row_contract in marks and "price" in marks[row_contract]:
            close_price = int(marks[row_contract]["price"])
        elif isinstance(marks, Mapping) and "price" in marks:
            close_price = int(marks["price"])
        else:
            raise UtxoRefError(f"missing closePrice for PNL row {row_id}")

        qty = int(raw.get("quantityUnits", 1))
        scale = int(raw.get("priceScale", 1))
        collateral = to_u64(raw["collateralSats"], f"pnlRows[{idx}].collateralSats")
        if qty <= 0 or scale <= 0 or collateral <= 0:
            raise UtxoRefError(f"pnlRows[{idx}] qty/scale/collateral must be positive")

        direction = 1 if side == "long" else -1
        raw_pnl = _trunc_div((close_price - entry_price) * qty * direction, scale)
        if "rawPnlSats" in raw and raw["rawPnlSats"] is not None and int(raw["rawPnlSats"]) != raw_pnl:
            raise UtxoRefError(f"pnlRows[{idx}] claimed PNL mismatch")
        transfer = min(abs(raw_pnl), collateral)
        winner = trader if raw_pnl >= 0 else counterparty
        loser = counterparty if raw_pnl >= 0 else trader

        core = {
            "rowId": row_id,
            "contractId": row_contract,
            "side": side,
            "longAddress": long_addr,
            "shortAddress": short_addr,
            "winnerAddress": winner,
            "loserAddress": loser,
            "entryPrice": str(entry_price),
            "closePrice": str(close_price),
            "quantityUnits": str(qty),
            "priceScale": str(scale),
            "collateralSats": str(collateral),
            "rawPnlSats": str(raw_pnl),
            "transferSats": str(transfer),
        }
        rows.append({**core, "rowHash": sha256_hex(canonical_json(core).encode("utf-8"))})

    gross_edges: list[dict[str, Any]] = []
    for r in rows:
        if int(r["transferSats"]) > 0:
            ecore = {
                "edgeIndex": len(gross_edges),
                "rowId": r["rowId"],
                "contractId": r["contractId"],
                "fromAddress": r["loserAddress"],
                "toAddress": r["winnerAddress"],
                "sats": r["transferSats"],
                "rowHash": r["rowHash"],
            }
            gross_edges.append({**ecore, "edgeId": sha256_hex(canonical_json(ecore).encode("utf-8"))[:24]})

    net_map: dict[str, int] = {}
    for edge in gross_edges:
        sats = int(edge["sats"])
        net_map[edge["fromAddress"]] = net_map.get(edge["fromAddress"], 0) - sats
        net_map[edge["toAddress"]] = net_map.get(edge["toAddress"], 0) + sats

    net_balances = [
        {"address": addr, "netSats": str(val), "direction": "receive" if val > 0 else "pay"}
        for addr, val in sorted(net_map.items(), key=lambda kv: kv[0])
        if val != 0
    ]

    winners = [b for b in net_balances if int(b["netSats"]) > 0]
    if not winners:
        raise UtxoRefError("signed state produces no positive PNL payouts")

    payouts: list[dict[str, Any]] = []
    for idx, w in enumerate(winners):
        dest = settlement_map.get(w["address"])
        if not isinstance(dest, Mapping) or not dest.get("scriptPubKeyHex"):
            raise UtxoRefError(f"missing signed settlement scriptPubKeyHex for {w['address']}")
        spk_hex = assert_hex_any(dest["scriptPubKeyHex"], f"settlementAddressMap[{w['address']}].scriptPubKeyHex")
        payouts.append(
            {
                "index": idx,
                "contractId": contract_id,
                "epochId": epoch_id,
                "requestId": f"pnl:{contract_id}:{epoch_id}:{w['address']}",
                "role": "pnl-netted-winner",
                "accountAddress": w["address"],
                "destinationAddress": dest.get("address"),
                "amountSats": w["netSats"],
                "scriptPubKeyHex": spk_hex,
            }
        )
    return {"rows": rows, "grossEdges": gross_edges, "netBalances": net_balances, "payouts": payouts}


# ---------------------------------------------------------------------------
# Funding Set, Payout Set, Canonical Output Vector, and V2 Commitment
# ---------------------------------------------------------------------------


def normalize_funding_outpoint(item: Mapping[str, Any], index: int) -> dict[str, Any]:
    amt = to_u64(item.get("amountSats", item.get("sats")), f"funding[{index}].amountSats")
    if amt <= 0:
        raise UtxoRefError(f"funding[{index}].amountSats must be positive")
    spk_hex = assert_hex_any(item.get("scriptPubKeyHex", ""), f"funding[{index}].scriptPubKeyHex")
    return {
        "index": index,
        "txid": assert_hex(item.get("txid", ""), 32, f"funding[{index}].txid"),
        "vout": to_u32(item.get("vout"), f"funding[{index}].vout"),
        "amountSats": str(amt),
        "scriptPubKeyHex": spk_hex,
    }


def funding_leaf_hash_v2(funding: Mapping[str, Any]) -> str:
    spk = bytes.fromhex(funding["scriptPubKeyHex"])
    raw = (
        TAGS["funding_leaf"]
        + struct.pack("<I", int(funding["index"]))
        + bytes.fromhex(funding["txid"])
        + struct.pack("<I", int(funding["vout"]))
        + struct.pack("<Q", int(funding["amountSats"]))
        + length_prefixed(spk, "funding scriptPubKey")
    )
    return sha256_hex(raw)


def build_funding_set_v2(funding_outpoints: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if not funding_outpoints:
        raise UtxoRefError("fundingOutpoints must be non-empty")
    funding = [normalize_funding_outpoint(f, i) for i, f in enumerate(funding_outpoints)]
    seen: set[tuple[str, int]] = set()
    for item in funding:
        key = (item["txid"], item["vout"])
        if key in seen:
            raise UtxoRefError(f"duplicate funding outpoint: {item['txid']}:{item['vout']}")
        seen.add(key)
    leaf_hashes = [funding_leaf_hash_v2(f) for f in funding]
    return {
        "funding": funding,
        "leafHashes": leaf_hashes,
        "fundingRoot": merkle_root_v2(leaf_hashes, TAGS["funding_node"], TAGS["funding_empty"]),
        "fundingCount": len(funding),
        "fundingTotalSats": str(sum(int(f["amountSats"]) for f in funding)),
    }


def normalize_payout_v2(payout: Mapping[str, Any], expected_index: int, context: Mapping[str, Any]) -> dict[str, Any]:
    idx = to_u32(payout.get("index"), f"payout[{expected_index}].index")
    if idx != expected_index:
        raise UtxoRefError(f"payout index mismatch: expected {expected_index}, got {idx}")
    role = str(payout.get("role") or "")
    role_code = PAYOUT_ROLE_CODES.get(role)
    if role_code is None:
        raise UtxoRefError(f"unsupported payout role: {role}")
    amt = to_u64(payout.get("amountSats"), f"payout[{idx}].amountSats")
    if amt < MIN_PAYOUT_SATS:
        raise UtxoRefError(f"payout[{idx}].amountSats below V2 dust floor ({MIN_PAYOUT_SATS})")
    spk_hex = assert_hex_any(payout.get("scriptPubKeyHex", ""), f"payout[{idx}].scriptPubKeyHex")
    if len(bytes.fromhex(spk_hex)) > 10_000:
        raise UtxoRefError(f"payout[{idx}].scriptPubKey exceeds 10000 bytes")
    req_id = str(payout.get("requestId") or "")
    req_hash = request_id_hash(req_id)
    if payout.get("requestIdHash") and assert_hex(payout["requestIdHash"], 32, "requestIdHash") != req_hash:
        raise UtxoRefError(f"payout[{idx}].requestIdHash mismatch")
    return {
        "index": idx,
        "contractId": assert_hex(payout.get("contractId") or context.get("contractId", ""), 32, "contractId"),
        "epochId": str(to_u64(payout.get("epochId", context.get("epochId")), "epochId")),
        "requestId": req_id,
        "requestIdHash": req_hash,
        "role": role,
        "roleCode": role_code,
        "accountAddress": str(payout["accountAddress"]) if payout.get("accountAddress") else None,
        "destinationAddress": str(payout["destinationAddress"]) if payout.get("destinationAddress") else None,
        "amountSats": str(amt),
        "scriptPubKeyHex": spk_hex,
    }


def payout_leaf_hash_v2(payout: Mapping[str, Any]) -> str:
    spk = bytes.fromhex(payout["scriptPubKeyHex"])
    body = (
        struct.pack("<H", VERSION)
        + bytes.fromhex(payout["contractId"])
        + struct.pack("<Q", int(payout["epochId"]))
        + struct.pack("<I", int(payout["index"]))
        + bytes.fromhex(payout["requestIdHash"])
        + bytes([int(payout["roleCode"])])
        + struct.pack("<Q", int(payout["amountSats"]))
        + length_prefixed(spk, "scriptPubKey")
    )
    return sha256_hex(TAGS["payout_leaf"] + body)


def build_payout_set_v2(payouts: Sequence[Mapping[str, Any]], context: Mapping[str, Any]) -> dict[str, Any]:
    if not payouts:
        raise UtxoRefError("payouts must be non-empty")
    normalized = [normalize_payout_v2(p, i, context) for i, p in enumerate(payouts)]
    seen_req: set[str] = set()
    for p in normalized:
        if p["requestIdHash"] in seen_req:
            raise UtxoRefError(f"duplicate payout request: {p['requestId']}")
        seen_req.add(p["requestIdHash"])
    leaf_hashes = [payout_leaf_hash_v2(p) for p in normalized]
    return {
        "payouts": normalized,
        "leafHashes": leaf_hashes,
        "payoutRoot": merkle_root_v2(leaf_hashes, TAGS["payout_node"], TAGS["payout_empty"]),
        "payoutCount": len(normalized),
        "payoutTotalSats": str(sum(int(p["amountSats"]) for p in normalized)),
    }


def canonical_output_bytes(outputs: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], bytes]:
    if not outputs:
        raise UtxoRefError("outputs must be non-empty")
    norm: list[dict[str, Any]] = []
    parts = [compact_size(len(outputs))]
    for i, out in enumerate(outputs):
        val = to_u64(out.get("valueSats", out.get("amountSats")), f"outputs[{i}].valueSats")
        if val <= 0:
            raise UtxoRefError(f"outputs[{i}].valueSats must be positive")
        spk_hex = assert_hex_any(out.get("scriptPubKeyHex", ""), f"outputs[{i}].scriptPubKeyHex")
        spk = bytes.fromhex(spk_hex)
        norm.append({"index": i, "valueSats": str(val), "scriptPubKeyHex": spk_hex})
        parts.append(struct.pack("<Q", val) + compact_size(len(spk)) + spk)
    return norm, b"".join(parts)


def output_vector_hash_v2(outputs: Sequence[Mapping[str, Any]]) -> str:
    _, raw = canonical_output_bytes(outputs)
    return sha256_hex(TAGS["outputs"] + raw)


def serialize_commitment_v2(core: Mapping[str, Any]) -> bytes:
    return b"".join(
        [
            TAGS["commitment"],
            struct.pack("<H", VERSION),
            length_prefixed(core["network"].encode("utf-8"), "network", 64),
            bytes.fromhex(core["chainGenesisHash"]),
            bytes.fromhex(core["contractId"]),
            struct.pack("<Q", int(core["epochId"])),
            bytes.fromhex(core["fundingRoot"]),
            struct.pack("<I", int(core["fundingCount"])),
            struct.pack("<Q", int(core["fundingTotalSats"])),
            bytes.fromhex(core["stateCheckpointHash"]),
            bytes.fromhex(core["payoutRoot"]),
            struct.pack("<I", int(core["payoutCount"])),
            struct.pack("<Q", int(core["payoutTotalSats"])),
            bytes.fromhex(core["outputsHash"]),
            struct.pack("<Q", int(core["feeSats"])),
            bytes.fromhex(core["traceRoot"]),
            bytes.fromhex(core["assertionTreeRoot"]),
            struct.pack("<I", int(core["challengeCsvBlocks"])),
            struct.pack("<I", int(core["recoveryCsvBlocks"])),
            bytes.fromhex(core["operatorXonly"]),
            bytes.fromhex(core["challengerXonly"]),
        ]
    )


def build_utxoref_commitment_v2(
    *,
    network: str,
    chain_genesis_hash: str,
    contract_id: str,
    epoch_id: int | str,
    funding_outpoints: Sequence[Mapping[str, Any]],
    payouts: Sequence[Mapping[str, Any]],
    fee_sats: int | str,
    state_checkpoint_hash: str,
    operator_xonly: str,
    challenger_xonly: str,
    trace_root: str = ZERO32_HEX,
    assertion_tree_root: str = ZERO32_HEX,
    challenge_csv_blocks: int = DEFAULT_CHALLENGE_CSV_BLOCKS,
    recovery_csv_blocks: int = DEFAULT_RECOVERY_CSV_BLOCKS,
    outputs: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    net = normalize_network(network)
    gen = assert_hex(chain_genesis_hash, 32, "chainGenesisHash")
    cid = assert_hex(contract_id, 32, "contractId")
    ep = str(to_u64(epoch_id, "epochId"))
    fset = build_funding_set_v2(funding_outpoints)
    pset = build_payout_set_v2(payouts, {"contractId": cid, "epochId": ep})
    out_list = outputs or [
        {"valueSats": p["amountSats"], "scriptPubKeyHex": p["scriptPubKeyHex"]} for p in pset["payouts"]
    ]
    norm_outs, raw_outs = canonical_output_bytes(out_list)
    fee = to_u64(fee_sats, "feeSats")
    if int(pset["payoutTotalSats"]) + fee != int(fset["fundingTotalSats"]):
        raise UtxoRefError("payout total plus fee must equal funding total")
    if len(norm_outs) != pset["payoutCount"]:
        raise UtxoRefError("output count must equal payout count")
    for i, (p, o) in enumerate(zip(pset["payouts"], norm_outs)):
        if p["amountSats"] != o["valueSats"] or p["scriptPubKeyHex"] != o["scriptPubKeyHex"]:
            raise UtxoRefError(f"output {i} does not exactly match payout {i}")
    ch_csv = to_u32(challenge_csv_blocks, "challengeCsvBlocks")
    rec_csv = to_u32(recovery_csv_blocks, "recoveryCsvBlocks")
    if rec_csv <= ch_csv:
        raise UtxoRefError("recoveryCsvBlocks must exceed challengeCsvBlocks")

    core = {
        "kind": "utxoref_commitment_v2",
        "version": VERSION,
        "network": net,
        "chainGenesisHash": gen,
        "contractId": cid,
        "epochId": ep,
        "fundingRoot": fset["fundingRoot"],
        "fundingCount": fset["fundingCount"],
        "fundingTotalSats": fset["fundingTotalSats"],
        "stateCheckpointHash": assert_hex(state_checkpoint_hash, 32, "stateCheckpointHash"),
        "payoutRoot": pset["payoutRoot"],
        "payoutCount": pset["payoutCount"],
        "payoutTotalSats": pset["payoutTotalSats"],
        "outputsHash": sha256_hex(TAGS["outputs"] + raw_outs),
        "feeSats": str(fee),
        "traceRoot": assert_hex(trace_root, 32, "traceRoot"),
        "assertionTreeRoot": assert_hex(assertion_tree_root, 32, "assertionTreeRoot"),
        "challengeCsvBlocks": ch_csv,
        "recoveryCsvBlocks": rec_csv,
        "operatorXonly": assert_hex(operator_xonly, 32, "operatorXonly"),
        "challengerXonly": assert_hex(challenger_xonly, 32, "challengerXonly"),
    }
    raw_commit = serialize_commitment_v2(core)
    return {
        "kind": "utxoref_commitment_v2",
        "version": VERSION,
        "commitmentHash": sha256_hex(raw_commit),
        "commitmentHex": raw_commit.hex(),
        "core": core,
        "funding": fset["funding"],
        "payouts": pset["payouts"],
        "outputs": norm_outs,
    }


# ---------------------------------------------------------------------------
# SHRINCS-Upgraded Signed State Checkpoint V2 + Per-Outpoint WAL & Lineage
# ---------------------------------------------------------------------------


def normalize_state_body_v2(body: Mapping[str, Any]) -> dict[str, Any]:
    pnl_rows = body.get("pnlRows")
    if not isinstance(pnl_rows, list) or not pnl_rows:
        raise UtxoRefError("state body requires non-empty pnlRows")
    settlement_map = body.get("settlementAddressMap")
    if not isinstance(settlement_map, dict) or not settlement_map:
        raise UtxoRefError("state body requires settlementAddressMap")
    return {
        "kind": "utxoref_state_checkpoint_v2",
        "version": VERSION,
        "network": normalize_network(body.get("network", "")),
        "chainGenesisHash": assert_hex(body.get("chainGenesisHash", ""), 32, "chainGenesisHash"),
        "contractId": assert_hex(body.get("contractId", ""), 32, "contractId"),
        "epochId": str(to_u64(body.get("epochId"), "epochId")),
        "snapshotHeight": to_u32(body.get("snapshotHeight"), "snapshotHeight"),
        "snapshotBlockHash": assert_hex(body.get("snapshotBlockHash", ""), 32, "snapshotBlockHash"),
        "anchorOutpoint": {
            "txid": assert_hex(body.get("anchorOutpoint", {}).get("txid", ""), 32, "anchorOutpoint.txid"),
            "vout": to_u32(body.get("anchorOutpoint", {}).get("vout"), "anchorOutpoint.vout"),
        },
        "marks": body.get("marks") or {},
        "pnlRows": pnl_rows,
        "settlementAddressMap": settlement_map,
    }


def state_checkpoint_signing_bytes(body: Mapping[str, Any]) -> bytes:
    norm = normalize_state_body_v2(body)
    return TAGS["state"] + canonical_json(norm).encode("utf-8")


@dataclass(frozen=True)
class SignedStateCheckpointV2:
    """UTXORef V2 State Checkpoint authenticated by a SHRINCS stateful PQ signature."""

    signer_key_id: str
    signer_pubkey_hex: str  # 48B SHRINCS public key
    signer_profile: str
    signature_hex: str
    signature_bytes: int
    leaf_height: int
    leaf_index: int
    slot: int
    tier: str
    scope_digest: str
    body_hash: str
    body: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "utxoref_signed_state_checkpoint_v2",
            "version": VERSION,
            "signer": {
                "algorithm": "shrincs-fxmss-stateful",
                "profile": self.signer_profile,
                "keyId": self.signer_key_id,
                "publicKeyHex": self.signer_pubkey_hex,
                "leafHeight": self.leaf_height,
                "leafIndex": self.leaf_index,
                "slot": self.slot,
                "tier": self.tier,
                "scopeDigest": self.scope_digest,
            },
            "bodyHash": self.body_hash,
            "signatureHex": self.signature_hex,
            "signatureBytes": self.signature_bytes,
            "body": self.body,
        }


def verify_signed_state_checkpoint_v2(
    envelope: SignedStateCheckpointV2 | Mapping[str, Any],
    *,
    trusted_shrincs_pubkeys: Mapping[str, bytes],
    expected_network: str | None = None,
    expected_genesis_hash: str | None = None,
    expected_anchor_outpoint: tuple[str, int] | None = None,
    current_height: int | None = None,
    max_age_blocks: int = DEFAULT_MAX_STATE_AGE_BLOCKS,
    reference_module: Any = None,
    require_stateful: bool = True,
) -> dict[str, Any]:
    """Verify a SHRINCS-authenticated UTXORef V2 State Checkpoint (with upstream `shrincs_verify`)."""
    try:
        data = envelope.to_dict() if isinstance(envelope, SignedStateCheckpointV2) else dict(envelope)
        if data.get("kind") != "utxoref_signed_state_checkpoint_v2" or data.get("version") != VERSION:
            return {"ok": False, "reason": "WRONG_CHECKPOINT_KIND_OR_VERSION"}
        signer = data.get("signer") or {}
        if signer.get("algorithm") != "shrincs-fxmss-stateful":
            return {"ok": False, "reason": "UNSUPPORTED_SIGNER_ALGORITHM"}

        body = normalize_state_body_v2(data.get("body") or {})
        if expected_network and body["network"] != normalize_network(expected_network):
            return {"ok": False, "reason": "CHECKPOINT_NETWORK_MISMATCH"}
        if expected_genesis_hash and body["chainGenesisHash"] != assert_hex(expected_genesis_hash, 32, "expectedGenesis"):
            return {"ok": False, "reason": "CHECKPOINT_GENESIS_MISMATCH"}
        if expected_anchor_outpoint is not None:
            exp_txid, exp_vout = assert_hex(expected_anchor_outpoint[0], 32, "exp_txid"), to_u32(
                expected_anchor_outpoint[1], "exp_vout"
            )
            if body["anchorOutpoint"]["txid"] != exp_txid or body["anchorOutpoint"]["vout"] != exp_vout:
                return {"ok": False, "reason": "CROSS_UTXO_ANCHOR_MISMATCH"}

        key_id = str(signer.get("keyId") or "")
        pk48 = trusted_shrincs_pubkeys.get(key_id)
        if pk48 is None or len(pk48) != 48:
            return {"ok": False, "reason": "SIGNER_NOT_ALLOWLISTED"}
        if hashlib.sha256(pk48).hexdigest() != key_id or signer.get("publicKeyHex") != pk48.hex():
            return {"ok": False, "reason": "SIGNER_KEY_ID_MISMATCH"}

        msg_bytes = state_checkpoint_signing_bytes(body)
        body_hash = sha256_hex(msg_bytes)
        if body_hash != data.get("bodyHash"):
            return {"ok": False, "reason": "STATE_BODY_HASH_MISMATCH"}

        sig = bytes.fromhex(assert_hex_any(data.get("signatureHex", ""), "signatureHex"))
        hdr = parse_stateful_signature_header(sig)
        if require_stateful and hdr["component"] != "stateful":
            return {"ok": False, "reason": "STATELESS_FALLBACK_FORBIDDEN_ON_HOT_UTXOREF"}

        # Verify against both internal verifier AND pinned upstream `shrincs_verify` when supplied!
        if not fxmss_profile_verify_stateful(msg_bytes, sig, SHRINCS_CHECKPOINT_CTX, pk48):
            return {"ok": False, "reason": "INVALID_SHRINCS_STATEFUL_SIGNATURE"}
        if reference_module is not None:
            if not reference_module.shrincs_verify(msg_bytes, sig, SHRINCS_CHECKPOINT_CTX, pk48):
                return {"ok": False, "reason": "UPSTREAM_SHRINCS_VERIFY_FAILED"}

        age_blocks: int | None = None
        if current_height is not None:
            cur_h = to_u32(current_height, "currentHeight")
            age_blocks = cur_h - body["snapshotHeight"]
            if age_blocks < 0:
                return {"ok": False, "reason": "CURRENT_HEIGHT_PRECEDES_CHECKPOINT", "ageBlocks": age_blocks}
            if age_blocks > to_u32(max_age_blocks, "maxAgeBlocks"):
                return {"ok": False, "reason": "STALE_STATE_CHECKPOINT", "ageBlocks": age_blocks}

        return {
            "ok": True,
            "body": body,
            "bodyHash": body_hash,
            "keyId": key_id,
            "leafHeight": hdr["leaf_height"],
            "leafIndex": hdr["leaf_index"],
            "signatureBytes": len(sig),
            "upstreamVerified": reference_module is not None,
            "ageBlocks": age_blocks,
        }
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


class OutpointScopedUtxoRefSigner:
    """Manages per-UTXORef outpoint SHRINCS signing via `DurableStateWAL` & `ShrincsStateBatchV1`.

    Enforces:
    - Strict `ContractScope(network, funding_txid, funding_vout, contract_id, "stateful_only")`
      preventing cross-UTXO key/leaf reuse.
    - Store-then-Sign durable fsync'd WAL with crash-stranded leaf isolation and clean
      escalation into asymmetric crash-reserve leaves (`WALLET_SINGLE_UTXO_600` or
      `CONTRACT_BITVM_600`) without ever hitting the 5,777 B stateless fallback.
    - Monotonic `PackedSparseMerkleState` + `StreamingHardwareStateAnchor` state-root tracking.
    - Content-addressed `ShrincsStateBatchV1` continuity lineage across epochs for the outpoint.
    - Spent-outpoint registry rejecting transitions anchored to an already-spent UTXORef outpoint.
    """

    def __init__(
        self,
        seed48: bytes,
        wal_dir: Path,
        *,
        network: str = "bitcoin-regtest",
        funding_txid: str,
        funding_vout: int,
        contract_id: str,
        profile: FxmssProfile = CONTRACT_BITVM_600,
        reference_module: Any = None,
    ) -> None:
        self.wal_dir = Path(wal_dir)
        self.network = normalize_network(network)
        self.funding_txid = assert_hex(funding_txid, 32, "funding_txid")
        self.funding_vout = to_u32(funding_vout, "funding_vout")
        self.contract_id = assert_hex(contract_id, 32, "contract_id")
        self.profile = profile
        self.reference_module = reference_module

        self.keypair: AsymmetricKeypair = fxmss_profile_keygen(
            seed48, profile, reference_module=reference_module, enable_stateless=False
        )
        self.scope = ContractScope(
            network=_scope_network_for(self.network),
            funding_txid=self.funding_txid,
            funding_vout=self.funding_vout,
            contract_id=self.contract_id,
            component_policy="stateful_only",
        )
        self.wallet_id_hex = sha256_hex(
            b"UTXOREF/OUTPOINT-WALLET/v2\x00" + self.scope.scope_digest.encode("ascii")
        )
        self._wal: DurableStateWAL | None = DurableStateWAL(
            self.wal_dir, self.keypair.key_id, self.profile, self.scope
        )
        self._checkpoint: WalCheckpoint = self._wal.checkpoint
        self.host_merkle = PackedSparseMerkleState(height=8, pack_size=32)
        self.hw_anchor = StreamingHardwareStateAnchor(height=8, pack_size=32)
        self.edges: list[StateTransitionEdge] = []
        self._spent_outpoints: set[tuple[str, int]] = set()

    @property
    def outpoint(self) -> tuple[str, int]:
        return (self.funding_txid, self.funding_vout)

    @property
    def wal(self) -> DurableStateWAL:
        if self._wal is None:
            self._wal = DurableStateWAL(
                self.wal_dir,
                self.keypair.key_id,
                self.profile,
                self.scope,
                trusted_checkpoint=self._checkpoint,
            )
        return self._wal

    def mark_outpoint_spent(self, txid: str, vout: int) -> None:
        self._spent_outpoints.add((assert_hex(txid, 32, "txid"), to_u32(vout, "vout")))

    def is_outpoint_spent(self, txid: str, vout: int) -> bool:
        return (assert_hex(txid, 32, "txid"), to_u32(vout, "vout")) in self._spent_outpoints

    def simulate_crash_and_restart(self) -> WalCheckpoint:
        """Close in-memory WAL handle keeping only external monotonic checkpoint (crash-recovery drill)."""
        if self._wal is not None:
            self._checkpoint = self._wal.checkpoint
            self._wal = None
        return self._checkpoint

    def sign_state_checkpoint(
        self,
        body: Mapping[str, Any],
        *,
        override_scope: ContractScope | None = None,
        stop_at: str | None = None,
        prefer_reserve_tier: bool = False,
    ) -> SignedStateCheckpointV2:
        """Sign a UTXORef V2 State Checkpoint under strict per-outpoint Store-then-Sign discipline."""
        norm = normalize_state_body_v2(body)
        anchor = (norm["anchorOutpoint"]["txid"], norm["anchorOutpoint"]["vout"])
        if self.is_outpoint_spent(*anchor):
            raise UtxoRefError(f"SPENT_UTXOREF_OUTPOINT_REJECTED:{anchor[0]}:{anchor[1]}")
        if anchor != self.outpoint:
            raise UtxoRefError("CROSS_UTXO_OUTPOINT_SUBSTITUTION_REJECTED")
        if norm["contractId"] != self.contract_id:
            raise UtxoRefError("CROSS_CONTRACT_ID_MISMATCH")

        use_scope = override_scope or self.scope
        msg_bytes = state_checkpoint_signing_bytes(norm)
        body_hash = sha256_hex(msg_bytes)

        wal = self.wal
        lease = wal.reserve_for_sign(
            msg_bytes,
            SHRINCS_CHECKPOINT_CTX,
            use_scope,
            allow_stateless_fallback=False,
            prefer_reserve_tier=prefer_reserve_tier,
        )
        self._checkpoint = lease.checkpoint

        if lease.reused_cached_signature is not None:
            sig = lease.reused_cached_signature
            hdr = parse_stateful_signature_header(sig)
            return SignedStateCheckpointV2(
                signer_key_id=self.keypair.key_id,
                signer_pubkey_hex=self.keypair.public_key.hex(),
                signer_profile=self.profile.name,
                signature_hex=sig.hex(),
                signature_bytes=len(sig),
                leaf_height=hdr["leaf_height"],
                leaf_index=hdr["leaf_index"],
                slot=lease.slot,
                tier=lease.tier,
                scope_digest=use_scope.scope_digest,
                body_hash=body_hash,
                body=norm,
            )

        # Advance hardware sparse Merkle anchor BEFORE signing (Store-then-Sign!)
        proof = self.host_merkle.open_key(0)
        receipt = self.hw_anchor.verify_and_advance_stream(
            0,
            proof.packet_before,
            proof.steps,
            max_stateful_leaves=self.profile.total_leaves,
        )
        self.host_merkle.set_counter(0, receipt.new_counter)
        assert self.host_merkle.root == self.hw_anchor.root

        if stop_at == "after_reserve":
            raise UtxoRefError("INJECTED_CRASH_AFTER_WAL_RESERVE")

        sig = fxmss_profile_sign_stateful(self.keypair, lease.slot, msg_bytes, SHRINCS_CHECKPOINT_CTX)
        assert fxmss_profile_verify_stateful(msg_bytes, sig, SHRINCS_CHECKPOINT_CTX, self.keypair.public_key)
        if self.reference_module is not None:
            assert self.reference_module.shrincs_verify(
                msg_bytes, sig, SHRINCS_CHECKPOINT_CTX, self.keypair.public_key
            )

        self._checkpoint = wal.commit_release(lease, sig)
        hdr = parse_stateful_signature_header(sig)
        edge = StateTransitionEdge(
            epoch=len(self.edges) + 1,
            wallet_id_hex=self.wallet_id_hex,
            key_id=self.keypair.key_id,
            leaf_height=hdr["leaf_height"],
            leaf_index=hdr["leaf_index"],
            old_counter=receipt.old_counter,
            new_counter=receipt.new_counter,
            old_state_root_hex=receipt.old_root_hex,
            new_state_root_hex=receipt.new_root_hex,
            msg_sha256=body_hash,
            sig_sha256=sha256_hex(sig),
        )
        self.edges.append(edge)
        return SignedStateCheckpointV2(
            signer_key_id=self.keypair.key_id,
            signer_pubkey_hex=self.keypair.public_key.hex(),
            signer_profile=self.profile.name,
            signature_hex=sig.hex(),
            signature_bytes=len(sig),
            leaf_height=hdr["leaf_height"],
            leaf_index=hdr["leaf_index"],
            slot=lease.slot,
            tier=lease.tier,
            scope_digest=use_scope.scope_digest,
            body_hash=body_hash,
            body=norm,
        )

    def commit_lineage_batch(self) -> ShrincsStateBatchV1:
        return commit_state_batch(self.wallet_id_hex, self.edges)

    def audit_lineage(self, batch: ShrincsStateBatchV1 | None = None) -> dict[str, Any]:
        b = batch or self.commit_lineage_batch()
        return audit_state_batch(b, self.edges)


# ---------------------------------------------------------------------------
# UTXORef Settlement Statement V0 Codec (`UTXO-Ref-kan/zk-groth16-bitvm/statement.cjs`)
# ---------------------------------------------------------------------------


def encode_settlement_statement_v0(
    *,
    network: str,
    chain_genesis_hash: str,
    contract_id: str,
    commitment_hash: str,
    assertion_txid: str,
    assertion_vout: int,
    settlement_txid: str,
    epoch_id: int | str,
    program_hash: str,
    verifying_key_hash: str,
    policy_hash: str,
) -> dict[str, Any]:
    """Exact byte-for-byte codec matching `UTXO-Ref-kan/zk-groth16-bitvm/statement.cjs`."""
    net = normalize_network(network)
    if net not in STATEMENT_V0_NETWORKS:
        raise UtxoRefError("only bitcoin-regtest and bitcoin-testnet4 are supported in statement V0")
    hash_fields = [
        ("chainGenesisHash", assert_hex(chain_genesis_hash, 32, "chainGenesisHash")),
        ("contractId", assert_hex(contract_id, 32, "contractId")),
        ("commitmentHash", assert_hex(commitment_hash, 32, "commitmentHash")),
        ("assertionTxid", assert_hex(assertion_txid, 32, "assertionTxid")),
        ("settlementTxid", assert_hex(settlement_txid, 32, "settlementTxid")),
        ("programHash", assert_hex(program_hash, 32, "programHash")),
        ("verifyingKeyHash", assert_hex(verifying_key_hash, 32, "verifyingKeyHash")),
        ("policyHash", assert_hex(policy_hash, 32, "policyHash")),
    ]
    ep = to_u64(epoch_id, "epochId")
    vout = to_u32(assertion_vout, "assertionVout")
    raw = b"".join(
        [
            TAGS["statement_v0"],
            struct.pack("<H", 0),
            bytes([STATEMENT_V0_NETWORKS[net]]),
            *(bytes.fromhex(val) for _, val in hash_fields),
            struct.pack("<Q", ep),
            struct.pack("<I", vout),
        ]
    )
    digest = sha256_hex(raw)
    limbs = [str(int(digest[:32], 16)), str(int(digest[32:], 16))]
    return {
        "kind": "utxoref_l2_settlement_groth16_v0",
        "version": 0,
        "network": net,
        **dict(hash_fields),
        "epochId": str(ep),
        "assertionVout": vout,
        "encodedHex": raw.hex(),
        "digest": digest,
        "publicInputs128": limbs,
    }


def build_unsigned_settlement_tx_hex(
    assertion_txid: str,
    assertion_vout: int,
    challenge_csv_blocks: int,
    outputs: Sequence[Mapping[str, Any]],
) -> tuple[str, str]:
    """Serialize canonical version-2 locktime-0 unsigned settlement transaction & its txid."""
    vin = [TxIn(assert_hex(assertion_txid, 32, "assertion_txid"), to_u32(assertion_vout, "vout"), sequence=challenge_csv_blocks)]
    vout = [TxOut(int(o["valueSats"]), bytes.fromhex(o["scriptPubKeyHex"])) for o in outputs]
    raw = serialize_tx_legacy(2, vin, vout, 0)
    txid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    return raw.hex(), txid
