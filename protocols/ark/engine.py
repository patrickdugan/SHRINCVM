"""Executable Ark protocol engine on SHRINCVM with stateful SHRINCS signatures.

Implements:
- `ArkShrincsSigner`: Store-then-Sign per-VTXO / per-round `DurableStateWAL` signer using
  asymmetric ~600 B SHRINCS profiles (`WALLET_SINGLE_UTXO_600` for user wallets,
  `CONTRACT_BITVM_600` for ASP commitments) cross-checked against upstream `shrincs_verify`.
- `ArkProtocolEngine`:
  1. Boarding intents with SHRINCS stateful authorization.
  2. Round pool creation with binary VTXO Transaction Tree & sequential Connector Output Chain.
  3. Cooperative round refresh with atomic 2-input Forfeit transactions (old VTXO + Connector).
  4. Out-of-Round (OOR / Arkoor) virtual spends with ordered `ShrincsStateBatchV1` lineage.
  5. Unilateral exit path export, 6-rule + BIP-341/340 cryptographic `verify_exit_chain`
     (aligned with vtxo-exit-proof), `VtxoClaimManifest` (aligned with vtxo-claim-export v1),
     and CSV-delayed unilateral exit claim construction.
  6. VTXO expiry health assessment (aligned with Arke) & CLTV ASP round sweep.
  7. BitVM-SHRINCS double-forfeit / round equivocation detection & on-chain slashing leaf
     (`extract_equivocation_preimage_from_sigs` + `compile_disprove_shrincs_equivocation`).
  8. Direction-neutral Arkade-Lightning VHTLC boundary adapter (aligned with ark-lightning-boundary).
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Sequence

from shrincvm.bitvm.bool_verifier import pk_seed_midstate
from shrincvm.bitvm.chunked_protocol import WotsKeypair
from shrincvm.bitvm.taproot import (
    BIP341_NUMS_X,
    PrevOut,
    TapLeaf,
    TapTreeOutput,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    schnorr_verify,
    tapbranch_hash,
    tapleaf_hash,
    taproot_sighash,
    tweak_pubkey,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (
    OP_CHECKSIG,
    compile_assert_wots_script,
    compile_take_timelock_script,
    encode_script_num,
    eval_tapscript,
    wots_witness_items,
)
from state.bitvm_bridge import (
    ShrincsStateBatchV1,
    StateTransitionEdge,
    audit_state_batch,
    build_asymmetric_taptree,
    certify_taptree_resources,
    commit_state_batch,
    compile_disprove_shrincs_equivocation,
    extract_equivocation_preimage_from_sigs,
)
from state.profiles import (
    CONTRACT_BITVM_600,
    FxmssProfile,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
    parse_stateful_signature_header,
)
from state.storage import ContractScope, DurableStateWAL, WalCheckpoint
from state.wallet import ShrincsEquivocationProof, detect_shrincs_equivocation

from .scripts import (
    OP_CHECKSIGVERIFY,
    build_branch_skewed_taptree,
    build_connector_taptree,
    build_vhtlc_skewed_taptree,
    build_vtxo_claim_manifest,
    build_vtxo_skewed_taptree,
)
from .types import (
    ArkError,
    ArkParticipant,
    ArkRoundConfig,
    BoardingIntent,
    ClaimRole,
    ConnectorOutput,
    ExitChainHop,
    ExitChainOutput,
    ExitChainProof,
    ExitState,
    ForfeitBundle,
    OorSpendRecord,
    TreeTxNode,
    VhtlcBoundaryView,
    VhtlcTerms,
    VtxoClaimManifest,
    VtxoHealthPriority,
    VtxoHealthReport,
    VtxoRecord,
    VtxoStatus,
)

ARK_SHRINCS_CTX = b"SHRINCVM07:ark:v1"
REFUND_MTP_LAG_SECONDS = 7200  # 2h MTP buffer matching Arkade swap timing


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256_domain(domain: str, obj: Any) -> bytes:
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + _canonical_json(obj)).digest()


def _derive_participant_seed48(label: str) -> bytes:
    a = hashlib.sha256(f"SHRINCVM07/ARK/SEED-A/{label}".encode("ascii")).digest()
    b = hashlib.sha256(f"SHRINCVM07/ARK/SEED-B/{label}".encode("ascii")).digest()
    return (a + b)[:48]


def _derive_ecc_seckey(label: str) -> bytes:
    return hashlib.sha256(f"SHRINCVM07/ARK/SYNTH-ECC/{label}".encode("ascii")).digest()


def make_ark_participant(
    name: str,
    role: str,
    *,
    profile: FxmssProfile | None = None,
    reference_module: Any = None,
    enable_stateless: bool = False,
) -> ArkParticipant:
    """Create a deterministic synthetic Ark participant (ASP or user) with SHRINCS + Taproot keys."""
    if role not in ("asp", "user"):
        raise ArkError(f"INVALID_PARTICIPANT_ROLE:{role}")
    chosen_profile = profile or (CONTRACT_BITVM_600 if role == "asp" else WALLET_SINGLE_UTXO_600)
    kp = fxmss_profile_keygen(
        _derive_participant_seed48(f"{role}:{name}"),
        chosen_profile,
        reference_module=reference_module,
        enable_stateless=enable_stateless,
    )
    ecc_sec = _derive_ecc_seckey(f"{role}:{name}")
    return ArkParticipant(
        name=name,
        role=role,
        profile=chosen_profile,
        shrincs_keypair=kp,
        ecc_seckey=ecc_sec,
        ecc_xonly=xonly_pubkey(ecc_sec),
    )


# ---------------------------------------------------------------------------
# Stateful Store-then-Sign SHRINCS Signer (Per-VTXO / Per-Round WAL Scope)
# ---------------------------------------------------------------------------

class ArkShrincsSigner:
    """Per-scope `DurableStateWAL` signer for Ark VTXOs, boarding intents, and round trees."""

    def __init__(
        self,
        participant: ArkParticipant,
        wal_root: Path,
        *,
        reference_module: Any = None,
    ) -> None:
        self.participant = participant
        self.wal_root = Path(wal_root) / participant.name
        self.wal_root.mkdir(parents=True, exist_ok=True)
        self.reference_module = reference_module
        self._wals: dict[str, DurableStateWAL] = {}
        self._checkpoints: dict[str, WalCheckpoint] = {}

    def _open_wal(self, scope: ContractScope) -> DurableStateWAL:
        sd = scope.scope_digest
        wal = self._wals.get(sd)
        if wal is not None:
            return wal
        scoped_dir = self.wal_root / sd[:16]
        wal = DurableStateWAL(
            scoped_dir,
            self.participant.key_id,
            self.participant.profile,
            scope,
            trusted_checkpoint=self._checkpoints.get(sd),
        )
        self._wals[sd] = wal
        return wal

    def get_wal(self, scope: ContractScope) -> DurableStateWAL:
        return self._open_wal(scope)

    def simulate_restart(self, scope: ContractScope) -> WalCheckpoint | None:
        """Drop in-memory WAL handle while keeping external trusted checkpoint (crash recovery)."""
        sd = scope.scope_digest
        wal = self._wals.pop(sd, None)
        if wal is not None:
            self._checkpoints[sd] = wal.checkpoint
            return wal.checkpoint
        return self._checkpoints.get(sd)

    def sign_scoped(
        self,
        message: bytes,
        scope: ContractScope,
        *,
        ctx: bytes = ARK_SHRINCS_CTX,
        stop_at: str | None = None,
        prefer_reserve_tier: bool = False,
    ) -> dict[str, Any]:
        """Store-then-Sign stateful SHRINCS signature bound strictly to `scope`."""
        wal = self._open_wal(scope)
        lease = wal.reserve_for_sign(
            message,
            ctx,
            scope,
            allow_stateless_fallback=False,
            prefer_reserve_tier=prefer_reserve_tier,
        )
        self._checkpoints[scope.scope_digest] = lease.checkpoint

        if lease.reused_cached_signature is not None:
            sig = lease.reused_cached_signature
            return {
                "signature": sig,
                "slot": lease.slot,
                "tier": lease.tier,
                "sig_bytes": len(sig),
                "reused_cache": True,
                "checkpoint": lease.checkpoint,
                "upstream_verified": self._verify_sig(message, sig, ctx),
            }

        if stop_at == "after_reserve":
            raise ArkError("INJECTED_CRASH_AFTER_WAL_RESERVE")

        sig = fxmss_profile_sign_stateful(self.participant.shrincs_keypair, lease.slot, message, ctx)
        upstream_ok = self._verify_sig(message, sig, ctx)
        if not upstream_ok:
            raise ArkError("SHRINCS_SIGNATURE_VERIFICATION_FAILED")

        ckpt = wal.commit_release(lease, sig)
        self._checkpoints[scope.scope_digest] = ckpt
        return {
            "signature": sig,
            "slot": lease.slot,
            "tier": lease.tier,
            "sig_bytes": len(sig),
            "reused_cache": False,
            "checkpoint": ckpt,
            "upstream_verified": upstream_ok,
        }

    def _verify_sig(self, message: bytes, signature: bytes, ctx: bytes) -> bool:
        pk = self.participant.shrincs_pubkey
        ok_local = fxmss_profile_verify_stateful(message, signature, ctx, pk)
        if not ok_local:
            return False
        if self.reference_module is not None:
            return bool(self.reference_module.shrincs_verify(message, signature, ctx, pk))
        return True


# ---------------------------------------------------------------------------
# Minimal SegWit TX Parser & 6-Rule + BIP-341/340 Exit-Chain Proof Verifier
# ---------------------------------------------------------------------------

def _read_varint(raw: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(raw):
        raise ArkError("TRUNCATED_VARINT")
    first = raw[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    if offset + size > len(raw):
        raise ArkError("TRUNCATED_VARINT_BODY")
    return int.from_bytes(raw[offset : offset + size], "little"), offset + size


def parse_raw_tx(raw_hex: str) -> dict[str, Any]:
    """Parse consensus-serialized SegWit or legacy Bitcoin transaction into structured dict."""
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ArkError("TX_BAD_HEX") from exc
    raw_len = len(raw)
    if raw_len < 10:
        raise ArkError("TX_TOO_SHORT")
    version = struct.unpack("<I", raw[0:4])[0]
    i = 4
    segwit = raw[i : i + 2] == b"\x00\x01"
    if segwit:
        i += 2

    vin_count, i = _read_varint(raw, i)
    if vin_count > (raw_len - i) // 41:
        raise ArkError("TX_VIN_COUNT_EXCEEDS_BYTES")
    vin: list[dict[str, Any]] = []
    for _ in range(vin_count):
        if i + 36 > raw_len:
            raise ArkError("TX_TRUNCATED_INPUT")
        prev_txid_le = raw[i : i + 32]
        prev_vout = struct.unpack("<I", raw[i + 32 : i + 36])[0]
        i += 36
        ss_len, i = _read_varint(raw, i)
        if ss_len > raw_len - i or i + ss_len + 4 > raw_len:
            raise ArkError("TX_TRUNCATED_SCRIPTSIG")
        script_sig = raw[i : i + ss_len]
        i += ss_len
        seq = struct.unpack("<I", raw[i : i + 4])[0]
        i += 4
        vin.append(
            {
                "txid_hex": prev_txid_le[::-1].hex(),
                "vout": prev_vout,
                "script_sig": script_sig,
                "sequence": seq,
                "witness": [],
            }
        )

    vout_count, i = _read_varint(raw, i)
    if vout_count > (raw_len - i) // 9:
        raise ArkError("TX_VOUT_COUNT_EXCEEDS_BYTES")
    vout: list[dict[str, Any]] = []
    for _ in range(vout_count):
        if i + 8 > raw_len:
            raise ArkError("TX_TRUNCATED_OUTPUT")
        val = struct.unpack("<Q", raw[i : i + 8])[0]
        i += 8
        spk_len, i = _read_varint(raw, i)
        if spk_len > raw_len - i:
            raise ArkError("TX_TRUNCATED_SPK")
        spk = raw[i : i + spk_len]
        i += spk_len
        vout.append({"value_sat": val, "script_pubkey": spk})

    if segwit:
        for inp in vin:
            w_cnt, i = _read_varint(raw, i)
            if w_cnt > raw_len - i:
                raise ArkError("TX_WITNESS_COUNT_EXCEEDS_BYTES")
            w_items: list[bytes] = []
            for _ in range(w_cnt):
                w_len, i = _read_varint(raw, i)
                if w_len > raw_len - i:
                    raise ArkError("TX_TRUNCATED_WITNESS_ITEM")
                w_items.append(raw[i : i + w_len])
                i += w_len
            inp["witness"] = w_items

    if i + 4 != raw_len:
        raise ArkError("TX_TRAILING_OR_MISSING_LOCKTIME")
    locktime = struct.unpack("<I", raw[i : i + 4])[0]

    # Reconstruct stripped (non-witness) tx bytes to compute exact txid and stripped size
    from shrincvm.bitvm.taproot import serialize_tx_legacy

    tx_ins = [TxIn(x["txid_hex"], x["vout"], x["sequence"], x["script_sig"]) for x in vin]
    tx_outs = [TxOut(x["value_sat"], x["script_pubkey"]) for x in vout]
    stripped = serialize_tx_legacy(version, tx_ins, tx_outs, locktime)
    txid = hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()
    wtxid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    return {
        "version": version,
        "vin": vin,
        "vout": vout,
        "locktime": locktime,
        "stripped_bytes": len(stripped),
        "total_bytes": len(raw),
        "weight": len(stripped) * 3 + len(raw),
        "txid": txid,
        "wtxid": wtxid,
    }


def _verify_p2tr_cosign_script_spend(
    parsed_tx: dict[str, Any],
    input_index: int,
    prevout: PrevOut,
) -> tuple[bool, str]:
    """Verify BIP-341 Tapscript Merkle commitment and BIP-340 Schnorr N-of-N cosign witness."""
    spk = prevout.script_pubkey
    if len(spk) != 34 or spk[0] != 0x51 or spk[1] != 0x20:
        return False, "PREVOUT_NOT_P2TR"
    expected_q = spk[2:34]
    wit: list[bytes] = parsed_tx["vin"][input_index]["witness"]
    if len(wit) < 3:
        return False, "WITNESS_TOO_SHORT"

    control_block = wit[-1]
    script = wit[-2]
    sig_stack = wit[:-2]

    if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
        return False, "BAD_CONTROL_BLOCK_LENGTH"
    leaf_ver = control_block[0] & 0xFE
    parity = control_block[0] & 1
    internal_key = control_block[1:33]
    if leaf_ver != 0xC0:
        return False, "UNSUPPORTED_LEAF_VERSION"

    lf_hash = tapleaf_hash(script, leaf_ver)
    cur = lf_hash
    for off in range(33, len(control_block), 32):
        cur = tapbranch_hash(cur, control_block[off : off + 32])
    try:
        out_q, out_parity, _ = tweak_pubkey(internal_key, cur)
    except ValueError:
        return False, "INVALID_INTERNAL_PUBKEY_OR_TWEAK"
    if out_q != expected_q or out_parity != parity:
        return False, "TAPROOT_COMMITMENT_MISMATCH"

    # Parse N-of-N script: (<32B pk> OP_CHECKSIGVERIFY)* <32B pk> OP_CHECKSIG
    if not script:
        return False, "EMPTY_EXIT_HOP_SCRIPT"
    pubkeys: list[bytes] = []
    pc = 0
    while pc < len(script):
        if script[pc] != 0x20 or pc + 33 >= len(script):
            return False, "UNSUPPORTED_EXIT_HOP_SCRIPT"
        pk = script[pc + 1 : pc + 33]
        op = script[pc + 33]
        pubkeys.append(pk)
        pc += 34
        if pc < len(script):
            if op != OP_CHECKSIGVERIFY:
                return False, "EXPECTED_CHECKSIGVERIFY"
        else:
            if op != OP_CHECKSIG:
                return False, "EXPECTED_FINAL_CHECKSIG"

    if len(sig_stack) != len(pubkeys):
        return False, f"SIG_COUNT_MISMATCH:{len(sig_stack)}!={len(pubkeys)}"

    tx_ins = [TxIn(x["txid_hex"], x["vout"], x["sequence"], x["script_sig"]) for x in parsed_tx["vin"]]
    tx_outs = [TxOut(x["value_sat"], x["script_pubkey"]) for x in parsed_tx["vout"]]
    sighash = taproot_sighash(
        parsed_tx["version"],
        tx_ins,
        tx_outs,
        [prevout],
        input_index,
        locktime=parsed_tx["locktime"],
        leaf_hash=lf_hash,
    )
    # Witness is bottom->top [sig_{n-1}, ..., sig_0]; script consumes sig_0 first!
    for pk, sig in zip(pubkeys, reversed(sig_stack)):
        if not schnorr_verify(sighash, pk, sig):
            return False, "INVALID_SCHNORR_SIGNATURE"
    return True, "OK"


def verify_exit_chain(
    proof: ExitChainProof,
    *,
    max_money_sat: int = 2_100_000_000_000_000,
) -> dict[str, Any]:
    """Validate an Ark VTXO unilateral exit chain against all 6 vtxo-exit-proof rules + BIP-341/340.

    Rules verified (matching vtxo-exit-proof/prover/src/lib.cairo):
      1. Non-empty chain; non-null prevout; single input per transaction linking exact prevout.
      2. Every input passes BIP-341 Taproot commitment + BIP-340 Schnorr Tapscript verification.
      3. No inflation: every output in [0, MAX_MONEY], sum(outputs) <= input amount.
      4. Zero wait on unroll hops: no active absolute nLockTime and no active non-zero BIP-68 CSV.
      5. Standalone size limit: stripped_bytes * 4 <= 4,000,000 weight units.
      6. Final selected output of T_n equals `proof.vtxo` with matching recomputed txid.
    """
    if not proof.transactions:
        return {"ok": False, "reason": "EMPTY_CHAIN"}
    if not (0 <= proof.anchor.amount_sat <= max_money_sat):
        return {"ok": False, "reason": "INVALID_ANCHOR_AMOUNT"}

    prev = proof.anchor
    total_fees = 0
    for idx, hop in enumerate(proof.transactions):
        if prev.txid == "00" * 32 and prev.vout == 0xFFFFFFFF:
            return {"ok": False, "reason": "NULL_PREVOUT", "hop_index": idx}
        try:
            tx = parse_raw_tx(hop.raw_hex)
        except Exception as exc:
            return {"ok": False, "reason": f"PARSE_ERROR:{exc}", "hop_index": idx}

        if len(tx["vin"]) != 1:
            return {"ok": False, "reason": "INPUT_COUNT", "hop_index": idx}
        inp0 = tx["vin"][0]
        if inp0["txid_hex"] != prev.txid or inp0["vout"] != prev.vout:
            return {"ok": False, "reason": "BROKEN_LINK", "hop_index": idx}

        out_sum = 0
        for o in tx["vout"]:
            val = o["value_sat"]
            if val < 0 or val > max_money_sat:
                return {"ok": False, "reason": "INVALID_AMOUNT", "hop_index": idx}
            out_sum += val
            if out_sum > prev.amount_sat:
                return {"ok": False, "reason": "INFLATION", "hop_index": idx}
        total_fees += prev.amount_sat - out_sum

        # Rule 4: No waiting on exit-chain hops
        if tx["locktime"] != 0 and inp0["sequence"] != 0xFFFFFFFF:
            return {"ok": False, "reason": "ABSOLUTE_LOCKTIME", "hop_index": idx}
        if tx["version"] not in (0, 1) and inp0["sequence"] < 0x80000000:
            if (inp0["sequence"] & 0xFFFF) != 0:
                return {"ok": False, "reason": "RELATIVE_LOCKTIME", "hop_index": idx}

        # Rule 5: Standalone size check
        if tx["stripped_bytes"] * 4 > 4_000_000:
            return {"ok": False, "reason": "OVERSIZE", "hop_index": idx}

        # Rule 2: BIP-341 Tapscript & BIP-340 Schnorr check
        ok_script, script_reason = _verify_p2tr_cosign_script_spend(
            tx,
            0,
            PrevOut(prev.amount_sat, bytes.fromhex(prev.script_pubkey_hex)),
        )
        if not ok_script:
            return {"ok": False, "reason": f"SCRIPT_VERIFY_FAILED:{script_reason}", "hop_index": idx}

        if hop.output_index < 0 or hop.output_index >= len(tx["vout"]):
            return {"ok": False, "reason": "OUTPUT_INDEX", "hop_index": idx}
        chosen = tx["vout"][hop.output_index]
        prev = ExitChainOutput(
            txid=tx["txid"],
            vout=hop.output_index,
            amount_sat=chosen["value_sat"],
            script_pubkey_hex=chosen["script_pubkey"].hex(),
        )

    if prev != proof.vtxo:
        return {"ok": False, "reason": "WRONG_FINAL_OUTPUT"}
    return {
        "ok": True,
        "reason": "EXIT_CHAIN_VERIFIED",
        "hops_verified": len(proof.transactions),
        "total_fees_sat": total_fees,
        "vtxo_id": f"{prev.txid}:{prev.vout}",
    }


# ---------------------------------------------------------------------------
# Ark Round & Protocol Engine
# ---------------------------------------------------------------------------

class ArkRound:
    """Confirmed or prepared Ark round containing its binary VTXO tree and Connector chain."""

    def __init__(
        self,
        *,
        round_id: str,
        round_txid: str,
        tree_vout: int,
        conn_vout: int,
        root_amount_sat: int,
        conn_root_amount_sat: int,
        expiry_height: int,
        exit_delta: int,
        round_commitment_hex: str,
        root_taptree: TapTreeOutput,
        root_resource_cert: dict[str, Any],
        conn_root_taptree: TapTreeOutput,
        tree_nodes: list[TreeTxNode],
        connectors: list[ConnectorOutput],
        leaf_vtxo_ids: list[str],
    ) -> None:
        self.round_id = round_id
        self.round_txid = round_txid
        self.tree_vout = tree_vout
        self.conn_vout = conn_vout
        self.root_amount_sat = root_amount_sat
        self.conn_root_amount_sat = conn_root_amount_sat
        self.expiry_height = expiry_height
        self.exit_delta = exit_delta
        self.round_commitment_hex = round_commitment_hex
        self.root_taptree = root_taptree
        self.root_resource_cert = root_resource_cert
        self.conn_root_taptree = conn_root_taptree
        self.tree_nodes = tree_nodes
        self.connectors = connectors
        self.leaf_vtxo_ids = leaf_vtxo_ids


class ArkProtocolEngine:
    """Complete stateful SHRINCS Ark protocol coordinator (ASP + user wallets)."""

    def __init__(
        self,
        wal_dir: Path,
        *,
        config: ArkRoundConfig | None = None,
        user_names: Sequence[str] = ("alice", "bob", "carol", "dave", "erin"),
        reference_module: Any = None,
    ) -> None:
        self.wal_dir = Path(wal_dir)
        self.wal_dir.mkdir(parents=True, exist_ok=True)
        self.config = config or ArkRoundConfig()
        self.reference_module = reference_module

        self.asp = make_ark_participant("asp", "asp", profile=CONTRACT_BITVM_600, reference_module=reference_module)
        self.users: dict[str, ArkParticipant] = {
            name: make_ark_participant(name, "user", profile=WALLET_SINGLE_UTXO_600, reference_module=reference_module)
            for name in user_names
        }
        self.signers: dict[str, ArkShrincsSigner] = {
            "asp": ArkShrincsSigner(self.asp, self.wal_dir, reference_module=reference_module),
            **{
                name: ArkShrincsSigner(part, self.wal_dir, reference_module=reference_module)
                for name, part in self.users.items()
            },
        }

        self.rounds: dict[str, ArkRound] = {}
        self.vtxos: dict[str, VtxoRecord] = {}
        self.tree_nodes: dict[str, TreeTxNode] = {}
        self.forfeits: dict[str, ForfeitBundle] = {}
        self.oor_records: list[OorSpendRecord] = []

        # Ordered state continuity ledger for ShrincsStateBatchV1 (OOR + refresh audit)
        self.ledger_wallet_id_hex = hashlib.sha256(b"SHRINCVM07/ARK/LEDGER-ID/v1" + self.asp.shrincs_pubkey).hexdigest()
        self._state_root_hex = hashlib.sha256(b"SHRINCVM07/ARK/GENESIS-STATE/v1").hexdigest()
        self._state_counter = 0
        self.state_edges: list[StateTransitionEdge] = []

    def participant(self, name: str) -> ArkParticipant:
        if name == "asp":
            return self.asp
        if name not in self.users:
            raise ArkError(f"UNKNOWN_PARTICIPANT:{name}")
        return self.users[name]

    # ------------------------------------------------------------------
    # 1. Boarding Intent (SHRINCS Stateful Authorization)
    # ------------------------------------------------------------------

    def create_boarding_intent(
        self,
        participant_name: str,
        *,
        amount_sat: int,
        funding_txid: str,
        funding_vout: int,
        target_round_id: str,
    ) -> BoardingIntent:
        if amount_sat <= 0:
            raise ArkError("BOARDING_AMOUNT_MUST_BE_POSITIVE")
        user = self.participant(participant_name)
        scope = ContractScope(
            network=self.config.network,
            funding_txid=funding_txid,
            funding_vout=funding_vout,
            contract_id=f"ark:board:{target_round_id}:{participant_name}",
            component_policy="stateful_only",
        )
        transcript = _sha256_domain(
            "SHRINCVM07/ARK/BOARD-INTENT/v1",
            {
                "network": self.config.network,
                "participant": participant_name,
                "amount_sat": amount_sat,
                "funding_txid": funding_txid,
                "funding_vout": funding_vout,
                "target_round_id": target_round_id,
                "owner_xonly": user.ecc_xonly.hex(),
                "asp_shrincs_pk": self.asp.shrincs_pubkey.hex(),
            },
        )
        signed = self.signers[participant_name].sign_scoped(transcript, scope)
        return BoardingIntent(
            participant_name=participant_name,
            amount_sat=amount_sat,
            funding_txid=funding_txid,
            funding_vout=funding_vout,
            owner_shrincs_pubkey_hex=user.shrincs_pubkey.hex(),
            owner_xonly_hex=user.ecc_xonly.hex(),
            shrincs_signature_hex=signed["signature"].hex(),
            shrincs_slot=signed["slot"],
            shrincs_tier=signed["tier"],
            shrincs_sig_bytes=signed["sig_bytes"],
            scope_digest=scope.scope_digest,
            transcript_sha256=transcript.hex(),
        )

    def verify_boarding_intent(self, intent: BoardingIntent) -> bool:
        pk = bytes.fromhex(intent.owner_shrincs_pubkey_hex)
        sig = bytes.fromhex(intent.shrincs_signature_hex)
        msg = bytes.fromhex(intent.transcript_sha256)
        ok = fxmss_profile_verify_stateful(msg, sig, ARK_SHRINCS_CTX, pk)
        if ok and self.reference_module is not None:
            return bool(self.reference_module.shrincs_verify(msg, sig, ARK_SHRINCS_CTX, pk))
        return ok

    # ------------------------------------------------------------------
    # 2. Round Pool Creation: Binary VTXO Tree + Connector Output Chain
    # ------------------------------------------------------------------

    @staticmethod
    def _binary_tree_internal_node_count(num_leaves: int) -> int:
        if num_leaves < 2 or (num_leaves & (num_leaves - 1)) != 0:
            raise ArkError("VTXO_TREE_LEAVES_MUST_BE_POWER_OF_TWO_GE_2")
        return num_leaves - 1

    def prepare_round_funding_outputs(
        self,
        round_id: str,
        allocations: Sequence[tuple[str, int]],
        *,
        expiry_height: int,
        connector_count: int = 1,
        internal_key: bytes = BIP341_NUMS_X,
    ) -> dict[str, Any]:
        """Compute exact Taproot outputs & amounts needed on-chain to anchor a new Ark round."""
        n = len(allocations)
        internal_nodes = self._binary_tree_internal_node_count(n)
        if connector_count < 1:
            raise ArkError("CONNECTOR_COUNT_MUST_BE_GE_1")
        for uname, amt in allocations:
            self.participant(uname)
            if amt < 1000:
                raise ArkError(f"VTXO_AMOUNT_TOO_SMALL:{uname}:{amt}")

        leaf_sum = sum(amt for _, amt in allocations)
        root_amount_sat = leaf_sum + internal_nodes * self.config.fee_per_hop_sat
        conn_root_amount_sat = connector_count * (self.config.connector_sat + self.config.fee_per_hop_sat)

        round_commitment = _sha256_domain(
            "SHRINCVM07/ARK/ROUND-COMMITMENT/v1",
            {
                "round_id": round_id,
                "expiry_height": expiry_height,
                "exit_delta": self.config.exit_delta_blocks,
                "asp_shrincs_pk": self.asp.shrincs_pubkey.hex(),
                "allocations": [
                    {"user": u, "amount_sat": amt, "shrincs_pk": self.participant(u).shrincs_pubkey.hex()}
                    for u, amt in allocations
                ],
                "connector_count": connector_count,
            },
        )
        cosigners = [self.participant(u).ecc_xonly for u, _ in allocations]
        root_tree, root_cert = build_branch_skewed_taptree(
            self.asp.ecc_xonly,
            cosigners,
            expiry_height=expiry_height,
            round_commitment_sha256=round_commitment,
            internal_key=internal_key,
        )
        conn_root_tree = build_connector_taptree(self.asp.ecc_xonly, internal_key=internal_key)

        return {
            "round_id": round_id,
            "allocations": tuple(allocations),
            "expiry_height": expiry_height,
            "connector_count": connector_count,
            "root_amount_sat": root_amount_sat,
            "conn_root_amount_sat": conn_root_amount_sat,
            "round_commitment": round_commitment,
            "root_taptree": root_tree,
            "root_resource_cert": root_cert,
            "conn_root_taptree": conn_root_tree,
            "internal_key": internal_key,
        }

    def finalize_round_from_anchor(
        self,
        prepared: dict[str, Any],
        *,
        round_txid: str,
        tree_vout: int = 0,
        conn_vout: int = 1,
    ) -> ArkRound:
        """Build all pre-signed binary VTXO tree transactions and the Connector Output Chain."""
        round_id: str = prepared["round_id"]
        if round_id in self.rounds:
            raise ArkError(f"DUPLICATE_ROUND_ID:{round_id}")

        allocations: tuple[tuple[str, int], ...] = prepared["allocations"]
        expiry_height: int = prepared["expiry_height"]
        connector_count: int = prepared["connector_count"]
        root_tree: TapTreeOutput = prepared["root_taptree"]
        root_cert: dict[str, Any] = prepared["root_resource_cert"]
        conn_root_tree: TapTreeOutput = prepared["conn_root_taptree"]
        root_amount_sat: int = prepared["root_amount_sat"]
        conn_root_amount_sat: int = prepared["conn_root_amount_sat"]
        round_commitment: bytes = prepared["round_commitment"]
        internal_key: bytes = prepared["internal_key"]

        round_scope = ContractScope(
            network=self.config.network,
            funding_txid=round_txid,
            funding_vout=tree_vout,
            contract_id=f"ark:round:{round_id}",
            component_policy="stateful_only",
        )

        created_nodes: list[TreeTxNode] = []
        created_vtxo_ids: list[str] = []

        def _subtree_required_sat(slice_allocs: Sequence[tuple[str, int]]) -> int:
            if len(slice_allocs) == 1:
                return slice_allocs[0][1]
            return sum(a for _, a in slice_allocs) + (len(slice_allocs) - 1) * self.config.fee_per_hop_sat

        def _build_subtree(
            slice_allocs: Sequence[tuple[str, int]],
            parent_txid: str,
            parent_vout: int,
            parent_amount: int,
            parent_tree: TapTreeOutput,
            level: int,
            path_node_ids: tuple[str, ...],
            path_out_indices: tuple[int, ...],
            node_tag: str,
        ) -> None:
            mid = len(slice_allocs) // 2
            left_slice = slice_allocs[:mid]
            right_slice = slice_allocs[mid:]

            children_spec: list[tuple[Sequence[tuple[str, int]], int, TapTreeOutput, dict[str, Any] | None, str]] = []
            for side_name, sub in (("L", left_slice), ("R", right_slice)):
                amt = _subtree_required_sat(sub)
                if len(sub) == 1:
                    uname, _ = sub[0]
                    user = self.participant(uname)
                    vtree, vcert = build_vtxo_skewed_taptree(
                        user.ecc_xonly,
                        self.asp.ecc_xonly,
                        user.shrincs_pubkey,
                        exit_delta=self.config.exit_delta_blocks,
                        expiry_height=expiry_height,
                        internal_key=internal_key,
                    )
                    children_spec.append((sub, amt, vtree, vcert, f"{node_tag}_{side_name}_{uname}"))
                else:
                    sub_cosigners = [self.participant(u).ecc_xonly for u, _ in sub]
                    btree, bcert = build_branch_skewed_taptree(
                        self.asp.ecc_xonly,
                        sub_cosigners,
                        expiry_height=expiry_height,
                        round_commitment_sha256=round_commitment,
                        internal_key=internal_key,
                    )
                    children_spec.append((sub, amt, btree, bcert, f"{node_tag}_{side_name}"))

            # Construct & cosign this internal tree transaction
            vin = [TxIn(parent_txid, parent_vout, sequence=0xFFFFFFFE)]
            vout = [TxOut(amt, tree.script_pubkey) for _, amt, tree, _, _ in children_spec]
            assert sum(o.value_sat for o in vout) + self.config.fee_per_hop_sat == parent_amount

            lf = parent_tree.leaves["TREE_UNROLL_BRANCH"]
            prev = PrevOut(parent_amount, parent_tree.script_pubkey)
            sighash = taproot_sighash(2, vin, vout, [prev], 0, locktime=0, leaf_hash=lf.leaf_hash)

            # Cosigners in script order: [user_0, ..., user_{k-1}, asp] -> witness bottom->top is reversed!
            cosigner_parts = [self.participant(u) for u, _ in slice_allocs] + [self.asp]
            sigs_bottom_to_top = [schnorr_sign(sighash, p.ecc_seckey) for p in reversed(cosigner_parts)]
            wit = sigs_bottom_to_top + [lf.script, parent_tree.control_block("TREE_UNROLL_BRANCH")]
            m = tx_metrics(2, vin, vout, [wit], locktime=0)

            # ASP SHRINCS stateful attestation for this tree tx
            att_msg = _sha256_domain(
                "SHRINCVM07/ARK/TREE-NODE/v1",
                {
                    "round_id": round_id,
                    "node_id": node_tag,
                    "txid": m["txid"],
                    "parent_txid": parent_txid,
                    "parent_vout": parent_vout,
                },
            )
            att = self.signers["asp"].sign_scoped(att_msg, round_scope)
            node = TreeTxNode(
                node_id=node_tag,
                level=level,
                parent_txid=parent_txid,
                parent_vout=parent_vout,
                parent_amount_sat=parent_amount,
                parent_script_pubkey_hex=parent_tree.script_pubkey.hex(),
                txid=str(m["txid"]),
                wtxid=str(m["wtxid"]),
                raw_hex=str(m["raw_hex"]),
                vsize=int(m["vsize"]),
                weight=int(m["weight"]),
                outputs=tuple((o.value_sat, o.script_pubkey.hex()) for o in vout),
                cosigner_names=tuple(p.name for p in cosigner_parts),
                shrincs_attestation_hex=att["signature"].hex(),
                shrincs_slot=att["slot"],
            )
            self.tree_nodes[node.node_id] = node
            created_nodes.append(node)

            for out_idx, (sub, amt, ctree, ccert, child_tag) in enumerate(children_spec):
                next_nodes = path_node_ids + (node.node_id,)
                next_indices = path_out_indices + (out_idx,)
                if len(sub) == 1:
                    uname, _ = sub[0]
                    user = self.participant(uname)
                    vtxo_id = f"{node.txid}:{out_idx}"
                    rec = VtxoRecord(
                        vtxo_id=vtxo_id,
                        round_id=round_id,
                        owner_name=uname,
                        owner_shrincs_pubkey_hex=user.shrincs_pubkey.hex(),
                        owner_xonly_hex=user.ecc_xonly.hex(),
                        asp_xonly_hex=self.asp.ecc_xonly.hex(),
                        txid=node.txid,
                        vout=out_idx,
                        amount_sat=amt,
                        script_pubkey_hex=ctree.script_pubkey.hex(),
                        exit_delta=self.config.exit_delta_blocks,
                        expiry_height=expiry_height,
                        is_oor=False,
                        parent_vtxo_id=None,
                        taptree=ctree,
                        taptree_resource_cert=ccert or {},
                        anchor_txid=round_txid,
                        anchor_vout=tree_vout,
                        anchor_amount_sat=root_amount_sat,
                        anchor_script_pubkey_hex=root_tree.script_pubkey.hex(),
                        exit_path_node_ids=next_nodes,
                        exit_path_output_indices=next_indices,
                    )
                    self.vtxos[vtxo_id] = rec
                    created_vtxo_ids.append(vtxo_id)
                else:
                    _build_subtree(
                        sub,
                        node.txid,
                        out_idx,
                        amt,
                        ctree,
                        level + 1,
                        next_nodes,
                        next_indices,
                        child_tag,
                    )

        _build_subtree(
            allocations,
            round_txid,
            tree_vout,
            root_amount_sat,
            root_tree,
            0,
            (),
            (),
            f"{round_id}_root",
        )

        # Build sequential Connector Output Chain descending from (round_txid, conn_vout)
        connectors: list[ConnectorOutput] = []
        cur_txid = round_txid
        cur_vout = conn_vout
        cur_amt = conn_root_amount_sat
        cur_tree = conn_root_tree

        for idx in range(connector_count):
            remaining = connector_count - idx - 1
            conn_leaf_tree = build_connector_taptree(self.asp.ecc_xonly, internal_key=internal_key)
            vout_list = [TxOut(self.config.connector_sat, conn_leaf_tree.script_pubkey)]
            next_tree: TapTreeOutput | None = None
            rem_amt = 0
            if remaining > 0:
                rem_amt = cur_amt - self.config.connector_sat - self.config.fee_per_hop_sat
                next_tree = build_connector_taptree(self.asp.ecc_xonly, internal_key=internal_key)
                vout_list.append(TxOut(rem_amt, next_tree.script_pubkey))

            vin_c = [TxIn(cur_txid, cur_vout, sequence=0xFFFFFFFD)]
            lf_c = cur_tree.leaves["CONNECTOR_SPEND"]
            sh_c = taproot_sighash(
                2,
                vin_c,
                vout_list,
                [PrevOut(cur_amt, cur_tree.script_pubkey)],
                0,
                leaf_hash=lf_c.leaf_hash,
            )
            sig_c = schnorr_sign(sh_c, self.asp.ecc_seckey)
            wit_c = [sig_c, lf_c.script, cur_tree.control_block("CONNECTOR_SPEND")]
            mc = tx_metrics(2, vin_c, vout_list, [wit_c])

            connectors.append(
                ConnectorOutput(
                    round_id=round_id,
                    index=idx,
                    txid=str(mc["txid"]),
                    vout=0,
                    amount_sat=self.config.connector_sat,
                    script_pubkey_hex=conn_leaf_tree.script_pubkey.hex(),
                    raw_tx_hex=str(mc["raw_hex"]),
                    tx_vsize=int(mc["vsize"]),
                    taptree=conn_leaf_tree,
                )
            )
            if remaining > 0 and next_tree is not None:
                cur_txid = str(mc["txid"])
                cur_vout = 1
                cur_amt = rem_amt
                cur_tree = next_tree

        rnd = ArkRound(
            round_id=round_id,
            round_txid=round_txid,
            tree_vout=tree_vout,
            conn_vout=conn_vout,
            root_amount_sat=root_amount_sat,
            conn_root_amount_sat=conn_root_amount_sat,
            expiry_height=expiry_height,
            exit_delta=self.config.exit_delta_blocks,
            round_commitment_hex=round_commitment.hex(),
            root_taptree=root_tree,
            root_resource_cert=root_cert,
            conn_root_taptree=conn_root_tree,
            tree_nodes=created_nodes,
            connectors=connectors,
            leaf_vtxo_ids=created_vtxo_ids,
        )
        self.rounds[round_id] = rnd
        return rnd

    # ------------------------------------------------------------------
    # 3. Cooperative Round Refresh & Atomic Connector-Bound Forfeit
    # ------------------------------------------------------------------

    def create_atomic_forfeit(
        self,
        old_vtxo_id: str,
        new_round_id: str,
        *,
        connector_index: int = 0,
        asp_reclaim_spk: bytes,
    ) -> ForfeitBundle:
        """Sign an atomic 2-input Forfeit tx spending `(old_vtxo, new_round_connector)`.

        Atomicity invariant:
        - `vin[0]` spends `old_vtxo` via depth-1 `COOP_FORFEIT` (2-of-2 user + ASP).
        - `vin[1]` spends `new_round.connectors[connector_index]` (`CONNECTOR_SPEND`).
        - Because BIP-341 `SIGHASH_ALL` commits to `sha_prevouts` across BOTH inputs, the ASP
          cannot claim `old_vtxo` without confirming `new_round` and its connector chain!
        - User additionally signs the forfeit transcript with their per-VTXO SHRINCS WAL scope.
        """
        if old_vtxo_id not in self.vtxos:
            raise ArkError(f"UNKNOWN_VTXO:{old_vtxo_id}")
        if new_round_id not in self.rounds:
            raise ArkError(f"UNKNOWN_ROUND:{new_round_id}")
        vtxo = self.vtxos[old_vtxo_id]
        if vtxo.status != VtxoStatus.SPENDABLE:
            raise ArkError(f"VTXO_NOT_SPENDABLE:{vtxo.status.value}")
        new_round = self.rounds[new_round_id]
        if not (0 <= connector_index < len(new_round.connectors)):
            raise ArkError(f"BAD_CONNECTOR_INDEX:{connector_index}")

        conn = new_round.connectors[connector_index]
        user = self.participant(vtxo.owner_name)
        payout_sat = vtxo.amount_sat + conn.amount_sat - self.config.fee_per_hop_sat
        if payout_sat <= 546:
            raise ArkError("FORFEIT_PAYOUT_BELOW_DUST")

        vin = [
            TxIn(vtxo.txid, vtxo.vout, sequence=0xFFFFFFFD),
            TxIn(conn.txid, conn.vout, sequence=0xFFFFFFFD),
        ]
        vout = [TxOut(payout_sat, asp_reclaim_spk)]
        prevouts = [
            PrevOut(vtxo.amount_sat, bytes.fromhex(vtxo.script_pubkey_hex)),
            PrevOut(conn.amount_sat, bytes.fromhex(conn.script_pubkey_hex)),
        ]

        # Input 0: old VTXO depth-1 COOP_FORFEIT (2-of-2 user + ASP)
        lf_vtxo = vtxo.taptree.leaves["COOP_FORFEIT"]
        sh0 = taproot_sighash(2, vin, vout, prevouts, 0, leaf_hash=lf_vtxo.leaf_hash)
        user_sig = schnorr_sign(sh0, user.ecc_seckey)
        asp_sig0 = schnorr_sign(sh0, self.asp.ecc_seckey)
        wit0 = [asp_sig0, user_sig, lf_vtxo.script, vtxo.taptree.control_block("COOP_FORFEIT")]

        # Input 1: new round Connector (ASP CONNECTOR_SPEND)
        lf_conn = conn.taptree.leaves["CONNECTOR_SPEND"]
        sh1 = taproot_sighash(2, vin, vout, prevouts, 1, leaf_hash=lf_conn.leaf_hash)
        asp_sig1 = schnorr_sign(sh1, self.asp.ecc_seckey)
        wit1 = [asp_sig1, lf_conn.script, conn.taptree.control_block("CONNECTOR_SPEND")]

        m = tx_metrics(2, vin, vout, [wit0, wit1])

        # SHRINCS stateful authorization bound to this VTXO's durable WAL scope
        vtxo_scope = ContractScope(
            network=self.config.network,
            funding_txid=vtxo.txid,
            funding_vout=vtxo.vout,
            contract_id=f"ark:vtxo:{vtxo.vtxo_id}",
            component_policy="stateful_only",
        )
        transcript = _sha256_domain(
            "SHRINCVM07/ARK/FORFEIT/v1",
            {
                "old_vtxo_id": vtxo.vtxo_id,
                "old_round_id": vtxo.round_id,
                "new_round_id": new_round_id,
                "connector_outpoint": f"{conn.txid}:{conn.vout}",
                "forfeit_txid": m["txid"],
                "payout_sat": payout_sat,
            },
        )
        sh_res = self.signers[vtxo.owner_name].sign_scoped(transcript, vtxo_scope)

        bundle = ForfeitBundle(
            old_vtxo_id=vtxo.vtxo_id,
            old_round_id=vtxo.round_id,
            new_round_id=new_round_id,
            connector_txid=conn.txid,
            connector_vout=conn.vout,
            connector_amount_sat=conn.amount_sat,
            forfeit_txid=str(m["txid"]),
            forfeit_wtxid=str(m["wtxid"]),
            forfeit_raw_hex=str(m["raw_hex"]),
            forfeit_vsize=int(m["vsize"]),
            payout_sat=payout_sat,
            asp_reclaim_spk_hex=asp_reclaim_spk.hex(),
            user_forfeit_sig_hex=user_sig.hex(),
            asp_forfeit_sig_hex=asp_sig0.hex(),
            user_shrincs_sig_hex=sh_res["signature"].hex(),
            user_shrincs_slot=sh_res["slot"],
            user_shrincs_tier=sh_res["tier"],
            user_shrincs_sig_bytes=sh_res["sig_bytes"],
            forfeit_transcript_sha256=transcript.hex(),
        )
        vtxo.status = VtxoStatus.FORFEITED
        vtxo.exit_state = ExitState.VTXO_ALREADY_SPENT
        vtxo.forfeit_txid = bundle.forfeit_txid
        self.forfeits[vtxo.vtxo_id] = bundle
        self._append_state_edge(
            user.key_id,
            sh_res["signature"],
            transcript,
        )
        return bundle

    def build_connector_stripped_forfeit_forgery(self, bundle: ForfeitBundle) -> dict[str, Any]:
        """Adversarial negative control: ASP strips Connector vin[1] and reuses user's signature."""
        vtxo = self.vtxos[bundle.old_vtxo_id]
        lf_vtxo = vtxo.taptree.leaves["COOP_FORFEIT"]
        vin_bad = [TxIn(vtxo.txid, vtxo.vout, sequence=0xFFFFFFFD)]
        vout_bad = [TxOut(vtxo.amount_sat - self.config.fee_per_hop_sat, bytes.fromhex(bundle.asp_reclaim_spk_hex))]
        # ASP signs the stripped tx, but MUST reuse user's original signature (cannot forge user!)
        sh_bad = taproot_sighash(
            2,
            vin_bad,
            vout_bad,
            [PrevOut(vtxo.amount_sat, bytes.fromhex(vtxo.script_pubkey_hex))],
            0,
            leaf_hash=lf_vtxo.leaf_hash,
        )
        asp_sig_bad = schnorr_sign(sh_bad, self.asp.ecc_seckey)
        user_sig_orig = bytes.fromhex(bundle.user_forfeit_sig_hex)
        wit_bad = [asp_sig_bad, user_sig_orig, lf_vtxo.script, vtxo.taptree.control_block("COOP_FORFEIT")]
        return tx_metrics(2, vin_bad, vout_bad, [wit_bad])

    def verify_forfeit_atomicity(self, bundle: ForfeitBundle) -> dict[str, Any]:
        """Independently verify atomic 2-input connector binding + SHRINCS forfeit signature."""
        tx = parse_raw_tx(bundle.forfeit_raw_hex)
        if len(tx["vin"]) != 2:
            return {"ok": False, "reason": "FORFEIT_MUST_HAVE_TWO_INPUTS_WITH_CONNECTOR"}
        vtxo = self.vtxos[bundle.old_vtxo_id]
        if tx["vin"][0]["txid_hex"] != vtxo.txid or tx["vin"][0]["vout"] != vtxo.vout:
            return {"ok": False, "reason": "VIN0_NOT_OLD_VTXO"}
        if tx["vin"][1]["txid_hex"] != bundle.connector_txid or tx["vin"][1]["vout"] != bundle.connector_vout:
            return {"ok": False, "reason": "VIN1_NOT_ROUND_CONNECTOR"}

        # Verify user's BIP-340 signature binds BOTH inputs (via sha_prevouts)
        tx_ins = [TxIn(x["txid_hex"], x["vout"], x["sequence"], x["script_sig"]) for x in tx["vin"]]
        tx_outs = [TxOut(x["value_sat"], x["script_pubkey"]) for x in tx["vout"]]
        conn_obj = next(
            (c for c in self.rounds[bundle.new_round_id].connectors if c.txid == bundle.connector_txid and c.vout == bundle.connector_vout),
            None,
        )
        if conn_obj is None:
            return {"ok": False, "reason": "CONNECTOR_NOT_IN_NEW_ROUND"}
        prevouts = [
            PrevOut(vtxo.amount_sat, bytes.fromhex(vtxo.script_pubkey_hex)),
            PrevOut(conn_obj.amount_sat, bytes.fromhex(conn_obj.script_pubkey_hex)),
        ]
        lf = vtxo.taptree.leaves["COOP_FORFEIT"]
        sh0 = taproot_sighash(2, tx_ins, tx_outs, prevouts, 0, leaf_hash=lf.leaf_hash)
        user_ok = schnorr_verify(sh0, bytes.fromhex(vtxo.owner_xonly_hex), bytes.fromhex(bundle.user_forfeit_sig_hex))
        asp_ok = schnorr_verify(sh0, self.asp.ecc_xonly, bytes.fromhex(bundle.asp_forfeit_sig_hex))
        if not (user_ok and asp_ok):
            return {"ok": False, "reason": "FORFEIT_TAPROOT_SIG_INVALID"}

        # Verify SHRINCS signature (local + upstream)
        pk = bytes.fromhex(vtxo.owner_shrincs_pubkey_hex)
        sig = bytes.fromhex(bundle.user_shrincs_sig_hex)
        msg = bytes.fromhex(bundle.forfeit_transcript_sha256)
        sh_ok = fxmss_profile_verify_stateful(msg, sig, ARK_SHRINCS_CTX, pk)
        if sh_ok and self.reference_module is not None:
            sh_ok = bool(self.reference_module.shrincs_verify(msg, sig, ARK_SHRINCS_CTX, pk))
        if not sh_ok:
            return {"ok": False, "reason": "FORFEIT_SHRINCS_SIG_INVALID"}
        return {"ok": True, "reason": "ATOMIC_CONNECTOR_FORFEIT_VERIFIED"}

    # ------------------------------------------------------------------
    # 4. Out-of-Round (OOR / Arkoor) Virtual Spends + ShrincsStateBatchV1
    # ------------------------------------------------------------------

    def _append_state_edge(
        self,
        key_id: str,
        shrincs_sig: bytes,
        msg_bytes: bytes,
    ) -> StateTransitionEdge:
        hdr = parse_stateful_signature_header(shrincs_sig)
        old_root = self._state_root_hex
        old_ctr = self._state_counter
        new_ctr = old_ctr + 1
        sig_sha = hashlib.sha256(shrincs_sig).hexdigest()
        msg_sha = hashlib.sha256(msg_bytes).hexdigest()
        new_root = _sha256_domain(
            "SHRINCVM07/ARK/STATE-ROOT/v1",
            {"prev_root": old_root, "counter": new_ctr, "key_id": key_id, "sig_sha256": sig_sha},
        ).hex()
        edge = StateTransitionEdge(
            epoch=len(self.state_edges) + 1,
            wallet_id_hex=self.ledger_wallet_id_hex,
            key_id=key_id,
            leaf_height=int(hdr["leaf_height"]),
            leaf_index=int(hdr["leaf_index"]),
            old_counter=old_ctr,
            new_counter=new_ctr,
            old_state_root_hex=old_root,
            new_state_root_hex=new_root,
            msg_sha256=msg_sha,
            sig_sha256=sig_sha,
        )
        self.state_edges.append(edge)
        self._state_root_hex = new_root
        self._state_counter = new_ctr
        return edge

    def commit_lineage_batch(self) -> tuple[ShrincsStateBatchV1, dict[str, Any]]:
        """Commit all recorded Ark state transitions into a `ShrincsStateBatchV1` and audit continuity."""
        batch = commit_state_batch(self.ledger_wallet_id_hex, self.state_edges)
        audit = audit_state_batch(batch, self.state_edges)
        return batch, audit

    def spend_oor(
        self,
        parent_vtxo_id: str,
        recipient_name: str,
        send_amount_sat: int,
    ) -> OorSpendRecord:
        """Execute an Out-of-Round (Arkoor) virtual spend chaining off `parent_vtxo_id`.

        - Spends `parent_vtxo` via depth-1 `COOP_FORFEIT` (2-of-2 sender + ASP).
        - Child VTXO inherits `parent_vtxo.expiry_height` and extends its unilateral exit chain by 1 hop.
        - Signed statefully by both sender (`WALLET_SINGLE_UTXO_600`) and ASP (`CONTRACT_BITVM_600`)
          and anchored into the ordered `ShrincsStateBatchV1` state-continuity chain.
        """
        if parent_vtxo_id not in self.vtxos:
            raise ArkError(f"UNKNOWN_VTXO:{parent_vtxo_id}")
        parent = self.vtxos[parent_vtxo_id]
        if parent.status != VtxoStatus.SPENDABLE:
            raise ArkError(f"PARENT_VTXO_NOT_SPENDABLE:{parent.status.value}")
        fee = self.config.fee_per_hop_sat
        if send_amount_sat < 1000 or send_amount_sat + fee > parent.amount_sat:
            raise ArkError("INVALID_OOR_AMOUNT")

        sender = self.participant(parent.owner_name)
        recipient = self.participant(recipient_name)
        change_sat = parent.amount_sat - send_amount_sat - fee
        has_change = change_sat >= 1000
        if not has_change:
            fee = parent.amount_sat - send_amount_sat
            change_sat = 0

        child_tree, child_cert = build_vtxo_skewed_taptree(
            recipient.ecc_xonly,
            self.asp.ecc_xonly,
            recipient.shrincs_pubkey,
            exit_delta=parent.exit_delta,
            expiry_height=parent.expiry_height,
        )
        vout = [TxOut(send_amount_sat, child_tree.script_pubkey)]
        change_tree: TapTreeOutput | None = None
        change_cert: dict[str, Any] = {}
        if has_change:
            change_tree, change_cert = build_vtxo_skewed_taptree(
                sender.ecc_xonly,
                self.asp.ecc_xonly,
                sender.shrincs_pubkey,
                exit_delta=parent.exit_delta,
                expiry_height=parent.expiry_height,
            )
            vout.append(TxOut(change_sat, change_tree.script_pubkey))

        vin = [TxIn(parent.txid, parent.vout, sequence=0xFFFFFFFE)]
        lf = parent.taptree.leaves["COOP_FORFEIT"]
        sh = taproot_sighash(
            2,
            vin,
            vout,
            [PrevOut(parent.amount_sat, bytes.fromhex(parent.script_pubkey_hex))],
            0,
            locktime=0,
            leaf_hash=lf.leaf_hash,
        )
        sender_ecc_sig = schnorr_sign(sh, sender.ecc_seckey)
        asp_ecc_sig = schnorr_sign(sh, self.asp.ecc_seckey)
        wit = [asp_ecc_sig, sender_ecc_sig, lf.script, parent.taptree.control_block("COOP_FORFEIT")]
        m = tx_metrics(2, vin, vout, [wit], locktime=0)
        oor_txid = str(m["txid"])

        # Per-VTXO SHRINCS stateful authorization (sender + ASP)
        sender_scope = ContractScope(
            network=self.config.network,
            funding_txid=parent.txid,
            funding_vout=parent.vout,
            contract_id=f"ark:oor:{parent.vtxo_id}",
            component_policy="stateful_only",
        )
        asp_scope = ContractScope(
            network=self.config.network,
            funding_txid=parent.txid,
            funding_vout=parent.vout,
            contract_id=f"ark:asp-oor:{parent.vtxo_id}",
            component_policy="stateful_only",
        )
        oor_msg = _sha256_domain(
            "SHRINCVM07/ARK/OOR/v1",
            {
                "parent_vtxo_id": parent.vtxo_id,
                "oor_txid": oor_txid,
                "sender": sender.name,
                "recipient": recipient.name,
                "send_amount_sat": send_amount_sat,
                "change_sat": change_sat,
                "expiry_height": parent.expiry_height,
            },
        )
        s_sh = self.signers[sender.name].sign_scoped(oor_msg, sender_scope)
        a_sh = self.signers["asp"].sign_scoped(oor_msg, asp_scope)

        # Record TreeTxNode so exit chains traverse OOR hops seamlessly
        node_id = f"oor_{len(self.oor_records):03d}_{sender.name}_to_{recipient.name}"
        node = TreeTxNode(
            node_id=node_id,
            level=len(parent.exit_path_node_ids),
            parent_txid=parent.txid,
            parent_vout=parent.vout,
            parent_amount_sat=parent.amount_sat,
            parent_script_pubkey_hex=parent.script_pubkey_hex,
            txid=oor_txid,
            wtxid=str(m["wtxid"]),
            raw_hex=str(m["raw_hex"]),
            vsize=int(m["vsize"]),
            weight=int(m["weight"]),
            outputs=tuple((o.value_sat, o.script_pubkey.hex()) for o in vout),
            cosigner_names=(sender.name, "asp"),
            shrincs_attestation_hex=a_sh["signature"].hex(),
            shrincs_slot=a_sh["slot"],
        )
        self.tree_nodes[node_id] = node

        child_vtxo_id = f"{oor_txid}:0"
        child_rec = VtxoRecord(
            vtxo_id=child_vtxo_id,
            round_id=parent.round_id,
            owner_name=recipient.name,
            owner_shrincs_pubkey_hex=recipient.shrincs_pubkey.hex(),
            owner_xonly_hex=recipient.ecc_xonly.hex(),
            asp_xonly_hex=self.asp.ecc_xonly.hex(),
            txid=oor_txid,
            vout=0,
            amount_sat=send_amount_sat,
            script_pubkey_hex=child_tree.script_pubkey.hex(),
            exit_delta=parent.exit_delta,
            expiry_height=parent.expiry_height,
            is_oor=True,
            parent_vtxo_id=parent.vtxo_id,
            taptree=child_tree,
            taptree_resource_cert=child_cert,
            anchor_txid=parent.anchor_txid,
            anchor_vout=parent.anchor_vout,
            anchor_amount_sat=parent.anchor_amount_sat,
            anchor_script_pubkey_hex=parent.anchor_script_pubkey_hex,
            exit_path_node_ids=parent.exit_path_node_ids + (node_id,),
            exit_path_output_indices=parent.exit_path_output_indices + (0,),
        )
        self.vtxos[child_vtxo_id] = child_rec
        parent.oor_child_ids.append(child_vtxo_id)

        change_vtxo_id: str | None = None
        if has_change and change_tree is not None:
            change_vtxo_id = f"{oor_txid}:1"
            self.vtxos[change_vtxo_id] = VtxoRecord(
                vtxo_id=change_vtxo_id,
                round_id=parent.round_id,
                owner_name=sender.name,
                owner_shrincs_pubkey_hex=sender.shrincs_pubkey.hex(),
                owner_xonly_hex=sender.ecc_xonly.hex(),
                asp_xonly_hex=self.asp.ecc_xonly.hex(),
                txid=oor_txid,
                vout=1,
                amount_sat=change_sat,
                script_pubkey_hex=change_tree.script_pubkey.hex(),
                exit_delta=parent.exit_delta,
                expiry_height=parent.expiry_height,
                is_oor=True,
                parent_vtxo_id=parent.vtxo_id,
                taptree=change_tree,
                taptree_resource_cert=change_cert,
                anchor_txid=parent.anchor_txid,
                anchor_vout=parent.anchor_vout,
                anchor_amount_sat=parent.anchor_amount_sat,
                anchor_script_pubkey_hex=parent.anchor_script_pubkey_hex,
                exit_path_node_ids=parent.exit_path_node_ids + (node_id,),
                exit_path_output_indices=parent.exit_path_output_indices + (1,),
            )
            parent.oor_child_ids.append(change_vtxo_id)

        parent.status = VtxoStatus.OOR_SPENT
        parent.exit_state = ExitState.VTXO_ALREADY_SPENT

        edge = self._append_state_edge(sender.key_id, s_sh["signature"], oor_msg)
        rec = OorSpendRecord(
            oor_id=node_id,
            parent_vtxo_id=parent.vtxo_id,
            child_vtxo_id=child_vtxo_id,
            sender_name=sender.name,
            recipient_name=recipient.name,
            amount_sat=send_amount_sat,
            fee_sat=fee,
            change_vtxo_id=change_vtxo_id,
            oor_txid=oor_txid,
            oor_raw_hex=str(m["raw_hex"]),
            oor_vsize=int(m["vsize"]),
            sender_shrincs_sig_hex=s_sh["signature"].hex(),
            sender_shrincs_slot=s_sh["slot"],
            sender_shrincs_tier=s_sh["tier"],
            sender_shrincs_sig_bytes=s_sh["sig_bytes"],
            asp_shrincs_sig_hex=a_sh["signature"].hex(),
            asp_shrincs_slot=a_sh["slot"],
            state_epoch=edge.epoch,
            state_root_before_hex=edge.old_state_root_hex,
            state_root_after_hex=edge.new_state_root_hex,
        )
        self.oor_records.append(rec)
        return rec

    # ------------------------------------------------------------------
    # 5. Unilateral Exit Path Proof, Claim Manifest & CSV Exit Spend
    # ------------------------------------------------------------------

    def export_exit_chain(self, vtxo_id: str) -> ExitChainProof:
        """Export the complete signed unilateral exit chain from confirmed anchor to `vtxo_id`."""
        if vtxo_id not in self.vtxos:
            raise ArkError(f"UNKNOWN_VTXO:{vtxo_id}")
        v = self.vtxos[vtxo_id]
        hops: list[ExitChainHop] = []
        for nid, out_idx in zip(v.exit_path_node_ids, v.exit_path_output_indices):
            node = self.tree_nodes[nid]
            hops.append(
                ExitChainHop(
                    raw_hex=node.raw_hex,
                    output_index=out_idx,
                    txid=node.txid,
                    vsize=node.vsize,
                )
            )
        return ExitChainProof(
            vtxo_id=v.vtxo_id,
            round_id=v.round_id,
            anchor=ExitChainOutput(
                txid=v.anchor_txid,
                vout=v.anchor_vout,
                amount_sat=v.anchor_amount_sat,
                script_pubkey_hex=v.anchor_script_pubkey_hex,
            ),
            transactions=tuple(hops),
            vtxo=ExitChainOutput(
                txid=v.txid,
                vout=v.vout,
                amount_sat=v.amount_sat,
                script_pubkey_hex=v.script_pubkey_hex,
            ),
            exit_delta=v.exit_delta,
            expiry_height=v.expiry_height,
        )

    def export_claim_manifest(
        self,
        vtxo_id: str,
        *,
        settlement_hash: bytes | None = None,
    ) -> VtxoClaimManifest:
        """Export vtxo-claim-export v1 Taproot owner-CSV claim manifest for `vtxo_id`."""
        v = self.vtxos[vtxo_id]
        s_hash = settlement_hash or _sha256_domain("SHRINCVM07/ARK/SETTLEMENT/v1", {"vtxo_id": v.vtxo_id})
        encoding = _canonical_json(
            {
                "vtxo_id": v.vtxo_id,
                "round_id": v.round_id,
                "owner_shrincs_pk": v.owner_shrincs_pubkey_hex,
                "amount_sat": v.amount_sat,
                "exit_delta": v.exit_delta,
                "expiry_height": v.expiry_height,
                "spk": v.script_pubkey_hex,
            }
        )
        return build_vtxo_claim_manifest(
            v.vtxo_id,
            v.taptree,
            "OWNER_CSV_EXIT",
            ClaimRole.OWNER_CSV_EXIT,
            amount_sat=v.amount_sat,
            exit_delta=v.exit_delta,
            settlement_hash=s_hash,
            vtxo_encoding_bytes=encoding,
        )

    def build_unilateral_exit_claim_tx(
        self,
        vtxo_id: str,
        dest_spk: bytes,
        *,
        override_dest_after_sign: bytes | None = None,
        sequence_override: int | None = None,
        fee_sat: int | None = None,
    ) -> dict[str, Any]:
        """Build user's CSV-delayed unilateral exit claim tx spending `OWNER_CSV_EXIT`."""
        v = self.vtxos[vtxo_id]
        owner = self.participant(v.owner_name)
        fee = self.config.fee_per_hop_sat if fee_sat is None else fee_sat
        payout = v.amount_sat - fee
        if payout <= 546:
            raise ArkError("EXIT_CLAIM_PAYOUT_BELOW_DUST")

        seq = v.exit_delta if sequence_override is None else sequence_override
        vin = [TxIn(v.txid, v.vout, sequence=seq)]
        vout_signed = [TxOut(payout, dest_spk)]
        lf = v.taptree.leaves["OWNER_CSV_EXIT"]
        sh = taproot_sighash(
            2,
            vin,
            vout_signed,
            [PrevOut(v.amount_sat, bytes.fromhex(v.script_pubkey_hex))],
            0,
            leaf_hash=lf.leaf_hash,
        )
        sig = schnorr_sign(sh, owner.ecc_seckey)
        vout_final = [TxOut(payout, override_dest_after_sign or dest_spk)]
        wit = [sig, lf.script, v.taptree.control_block("OWNER_CSV_EXIT")]
        return tx_metrics(2, vin, vout_final, [wit])

    def advance_exit_state(
        self,
        vtxo_id: str,
        *,
        tip_height: int,
        vtxo_confirmed_height: int | None = None,
        claimed: bool = False,
    ) -> ExitState:
        """Deterministic exit state machine matching Arke/Bark `ParsedExitState` transitions."""
        v = self.vtxos[vtxo_id]
        if v.status in (VtxoStatus.FORFEITED, VtxoStatus.OOR_SPENT, VtxoStatus.EXPIRED_SWEPT):
            v.exit_state = ExitState.VTXO_ALREADY_SPENT
            return v.exit_state
        if claimed:
            v.status = VtxoStatus.EXITED
            v.exit_state = ExitState.CLAIMED
            return v.exit_state
        if vtxo_confirmed_height is None:
            v.exit_state = ExitState.PROCESSING
            return v.exit_state
        if tip_height + 1 - vtxo_confirmed_height < v.exit_delta:
            v.exit_state = ExitState.AWAITING_DELTA
            return v.exit_state
        v.exit_state = ExitState.CLAIMABLE
        return v.exit_state

    # ------------------------------------------------------------------
    # 6. VTXO Health Assessment & Round Expiry CLTV ASP Sweep
    # ------------------------------------------------------------------

    def assess_vtxo_health(self, owner_name: str, current_height: int) -> VtxoHealthReport:
        """Assess expiration health for an owner's spendable VTXOs (aligned with Arke VTXOHealth)."""
        threshold = self.config.vtxo_health_threshold_blocks
        expired: list[str] = []
        expiring_soon: list[str] = []
        healthy: list[str] = []
        exp_sat = 0
        soon_sat = 0

        for v in self.vtxos.values():
            if v.owner_name != owner_name or v.status != VtxoStatus.SPENDABLE:
                continue
            rem = v.expiry_height - current_height
            if rem <= 0:
                expired.append(v.vtxo_id)
                exp_sat += v.amount_sat
            elif rem <= threshold:
                expiring_soon.append(v.vtxo_id)
                soon_sat += v.amount_sat
            else:
                healthy.append(v.vtxo_id)

        priority = (
            VtxoHealthPriority.CRITICAL
            if expired
            else (VtxoHealthPriority.HIGH if expiring_soon else VtxoHealthPriority.NORMAL)
        )
        return VtxoHealthReport(
            current_height=current_height,
            threshold_blocks=threshold,
            expired_vtxo_ids=tuple(sorted(expired)),
            expiring_soon_vtxo_ids=tuple(sorted(expiring_soon)),
            healthy_vtxo_ids=tuple(sorted(healthy)),
            total_expired_sat=exp_sat,
            total_expiring_soon_sat=soon_sat,
            priority=priority,
        )

    def build_expiry_sweep_tx(
        self,
        *,
        target_txid: str,
        target_vout: int,
        target_amount_sat: int,
        taptree: TapTreeOutput,
        expiry_height: int,
        dest_spk: bytes,
        locktime_override: int | None = None,
        fee_sat: int | None = None,
    ) -> dict[str, Any]:
        """Build ASP CLTV expiry sweep tx spending `ASP_EXPIRY_SWEEP` (depth 1 on Round Root!)."""
        fee = self.config.fee_per_hop_sat if fee_sat is None else fee_sat
        payout = target_amount_sat - fee
        if payout <= 546:
            raise ArkError("SWEEP_PAYOUT_BELOW_DUST")
        locktime = expiry_height if locktime_override is None else locktime_override
        vin = [TxIn(target_txid, target_vout, sequence=0xFFFFFFFE)]
        vout = [TxOut(payout, dest_spk)]
        lf = taptree.leaves["ASP_EXPIRY_SWEEP"]
        sh = taproot_sighash(
            2,
            vin,
            vout,
            [PrevOut(target_amount_sat, taptree.script_pubkey)],
            0,
            locktime=locktime,
            leaf_hash=lf.leaf_hash,
        )
        sig = schnorr_sign(sh, self.asp.ecc_seckey)
        wit = [sig, lf.script, taptree.control_block("ASP_EXPIRY_SWEEP")]
        return tx_metrics(2, vin, vout, [wit], locktime=locktime)

    # ------------------------------------------------------------------
    # 7. BitVM-SHRINCS Double-Forfeit / Round Equivocation Slashing
    # ------------------------------------------------------------------

    def build_double_forfeit_slash_bundle(
        self,
        signer_name: str,
        msg_forfeit_a: bytes,
        msg_forfeit_b: bytes,
        *,
        reused_slot: int = 0,
        csv_settle_blocks: int = 6,
        num_extra_dispute_leaves: int = 30,
        wots_seed: bytes = b"SHRINCVM07-ARK-EQUIV-WOTS",
        ctx: bytes = ARK_SHRINCS_CTX,
    ) -> dict[str, Any]:
        """Construct & locally preflight BitVM-SHRINCS double-forfeit equivocation slashing trees.

        When a bonded Ark ASP or user reuses a SHRINCS stateful leaf `(sf_root, h, idx)` across
        two conflicting forfeit or round commitments `msg_forfeit_a != msg_forfeit_b`:
        1. Detects equivocation (`detect_shrincs_equivocation`).
        2. Extracts the exact 1-step WOTS+C preimage (`extract_equivocation_preimage_from_sigs`).
        3. Compiles `ASSERT_WOTS` funding tree + skewed Bonded SLA TapTree (`PRIMARY_SETTLE` at
           depth 1 -> 65 B control block; `DISPROVE_SHRINCS_EQUIVOCATION` via pure Tapscript 64-rd
           `u4` SHA-256), universally certified via `certify_taptree_resources`.
        4. Preflights BOTH positive slash and forged-preimage negative control in `eval_tapscript`.
        """
        part = self.participant(signer_name)
        kp = part.shrincs_keypair
        sig_a = fxmss_profile_sign_stateful(kp, reused_slot, msg_forfeit_a, ctx)
        sig_b = fxmss_profile_sign_stateful(kp, reused_slot, msg_forfeit_b, ctx)
        assert fxmss_profile_verify_stateful(msg_forfeit_a, sig_a, ctx, kp.public_key)
        assert fxmss_profile_verify_stateful(msg_forfeit_b, sig_b, ctx, kp.public_key)
        if self.reference_module is not None:
            assert self.reference_module.shrincs_verify(msg_forfeit_a, sig_a, ctx, kp.public_key)
            assert self.reference_module.shrincs_verify(msg_forfeit_b, sig_b, ctx, kp.public_key)

        proof: ShrincsEquivocationProof | None = detect_shrincs_equivocation(
            kp.public_key, ctx, msg_forfeit_a, sig_a, msg_forfeit_b, sig_b
        )
        if proof is None:
            raise ArkError("EXPECTED_VALID_SHRINCS_EQUIVOCATION")

        eq_wit = extract_equivocation_preimage_from_sigs(
            kp.public_key, ctx, msg_forfeit_a, sig_a, msg_forfeit_b, sig_b
        )
        node_a_bytes = bytes.fromhex(eq_wit["node_a_hex"])
        mid = pk_seed_midstate(kp.public_key[:16])

        wots_kp = WotsKeypair(wots_seed, "ARK_EQ:node_a", 16)
        wots_sig_a = wots_kp.sign(node_a_bytes)
        assert_compiled = compile_assert_wots_script([wots_kp.public_key], part.ecc_xonly)
        funding_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_compiled.script)])

        settle_compiled = compile_take_timelock_script(self.asp.ecc_xonly, csv_settle_blocks)
        eq_compiled = compile_disprove_shrincs_equivocation(
            mid,
            eq_wit["leaf_height"],
            eq_wit["leaf_index"],
            eq_wit["chain_index"],
            eq_wit["step_prev"],
            wots_kp.public_key,
        )

        weighted: list[tuple[TapLeaf, int]] = [
            (TapLeaf("PRIMARY_SETTLE", settle_compiled.script), 10_000_000),
            (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", eq_compiled.script), 100_000),
        ]
        leaf_meta: dict[str, dict[str, Any]] = {
            "PRIMARY_SETTLE": {
                "peak_stack": settle_compiled.peak_stack,
                "worst_case_witness_items": 1,
                "worst_case_witness_body_bytes": 65,
            },
            "DISPROVE_SHRINCS_EQUIVOCATION": {
                "peak_stack": eq_compiled.peak_stack,
                "worst_case_witness_items": 32 + 2 * len(wots_kp.public_key.pub_hashes),
                "worst_case_witness_body_bytes": 32 * 2 + len(wots_kp.public_key.pub_hashes) * 35,
            },
        }
        for i in range(num_extra_dispute_leaves):
            name = f"ARK_DISPUTE_SLOT_{i:02d}"
            filler_script = bytes([0x02]) + struct.pack(">H", i) + bytes([0x75, 0x00])
            weighted.append((TapLeaf(name, filler_script), 100))
            leaf_meta[name] = {"peak_stack": 4, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 32}

        skewed_tree = build_asymmetric_taptree(BIP341_NUMS_X, weighted)
        balanced_ref = build_taptree(BIP341_NUMS_X, [lf for lf, _ in weighted])
        cert = certify_taptree_resources(skewed_tree, leaf_meta)

        # Preflight pure-Tapscript SHA-256 VM locally
        pos_stack = list(eq_wit["preimage_witness_items"]) + wots_witness_items(wots_sig_a)
        pos_ok, pos_vm = eval_tapscript(eq_compiled.script, pos_stack)

        forged_pre = [encode_script_num((i * 7 + 3) & 0xF) for i in range(32)]
        neg_stack = forged_pre + wots_witness_items(wots_sig_a)
        neg_ok, neg_vm = eval_tapscript(eq_compiled.script, neg_stack)

        return {
            "signer_name": signer_name,
            "profile": part.profile.name,
            "sig_a_bytes": len(sig_a),
            "sig_b_bytes": len(sig_b),
            "proof": proof,
            "eq_wit": eq_wit,
            "node_a_bytes": node_a_bytes,
            "wots_keypair": wots_kp,
            "wots_sig_a": wots_sig_a,
            "funding_tree": funding_tree,
            "bond_tree": skewed_tree,
            "resource_certificate": cert,
            "skew_stats": {
                "total_leaves": len(weighted),
                "skewed_primary_depth": len(skewed_tree.merkle_paths["PRIMARY_SETTLE"]),
                "skewed_primary_cb_bytes": len(skewed_tree.control_block("PRIMARY_SETTLE")),
                "balanced_primary_depth": len(balanced_ref.merkle_paths["PRIMARY_SETTLE"]),
                "balanced_primary_cb_bytes": len(balanced_ref.control_block("PRIMARY_SETTLE")),
                "equiv_script_bytes": eq_compiled.size_bytes,
                "equiv_peak_stack": eq_compiled.peak_stack,
            },
            "local_vm_preflight": {
                "positive_slash_accepted": pos_ok,
                "positive_peak_stack": pos_vm["peak_stack"],
                "forged_preimage_rejected": not neg_ok,
                "negative_peak_stack": neg_vm["peak_stack"],
            },
        }

    # ------------------------------------------------------------------
    # 8. Arkade-Lightning VHTLC Boundary (ark-lightning-boundary port)
    # ------------------------------------------------------------------

    def build_vhtlc_terms(
        self,
        *,
        direction: str,
        swap_id: str,
        wallet_user_name: str,
        counterparty_name: str,
        payment_hash32: bytes,
        invoice_sats: int,
        htlc_sats: int,
        refund_locktime: int,
        arm_by: int,
    ) -> tuple[VhtlcTerms, TapTreeOutput, dict[str, Any]]:
        """Derive direction-neutral Arkade-Lightning VHTLC terms and skewed VHTLC TapTree."""
        if direction not in ("send", "receive"):
            raise ArkError(f"INVALID_VHTLC_DIRECTION:{direction}")
        if len(payment_hash32) != 32:
            raise ArkError("PAYMENT_HASH_MUST_BE_32B")
        if invoice_sats <= 0 or htlc_sats <= 0:
            raise ArkError("TERMS_MALFORMED_NONPOSITIVE_SATS")

        wallet_u = self.participant(wallet_user_name)
        cpty_u = self.participant(counterparty_name)
        if direction == "send":
            if htlc_sats < invoice_sats:
                raise ArkError("TERMS_MALFORMED_NEGATIVE_SPREAD")
            fee_sats = htlc_sats - invoice_sats
            htlc_sender, htlc_receiver = "wallet", "counterparty"
            sender_x, receiver_x = wallet_u.ecc_xonly, cpty_u.ecc_xonly
        else:
            if invoice_sats < htlc_sats:
                raise ArkError("TERMS_MALFORMED_NEGATIVE_SPREAD")
            fee_sats = invoice_sats - htlc_sats
            htlc_sender, htlc_receiver = "counterparty", "wallet"
            sender_x, receiver_x = cpty_u.ecc_xonly, wallet_u.ecc_xonly

        tree, cert = build_vhtlc_skewed_taptree(
            sender_x, receiver_x, self.asp.ecc_xonly, payment_hash32, refund_locktime
        )
        terms = VhtlcTerms(
            direction=direction,
            swap_id=swap_id,
            payment_hash_hex=payment_hash32.hex(),
            invoice_sats=invoice_sats,
            htlc_sats=htlc_sats,
            fee_sats=fee_sats,
            refund_locktime=refund_locktime,
            arm_by=arm_by,
            htlc_sender=htlc_sender,
            htlc_receiver=htlc_receiver,
            htlc_spk_hex=tree.script_pubkey.hex(),
            htlc_address=tree.address_bech32m("bcrt" if self.config.network == "regtest" else "bc"),
        )
        return terms, tree, cert

    @staticmethod
    def project_vhtlc_boundary(
        *,
        direction: str,
        swap_id: str,
        payment_hash_hex: str,
        rfq_state: str,
        refund_locktime: int,
        now_unix: int,
        lockup_spend_txids: Sequence[str] = (),
        refund_txid: str | None = None,
        reason: str | None = None,
    ) -> VhtlcBoundaryView:
        """Pure direction-neutral projection matching `ark-lightning-boundary` semantics."""
        phase_map = {
            "send": {
                "pending": "in_flight",
                "needs_counterparty": "blocked",
                "settled": "completed",
                "refunded": "reverted",
                "failed": "failed",
            },
            "receive": {
                "pending": "in_flight",
                "claimable": "claimable",
                "claimed": "claim_submitted",
                "needs_counterparty": "blocked",
                "settled": "completed",
                "refunded": "reverted",
                "failed": "failed",
            },
        }
        if direction not in phase_map or rfq_state not in phase_map[direction]:
            raise ArkError(f"STATE_NOT_IN_CORRIDOR:{direction}:{rfq_state}")
        phase = phase_map[direction][rfq_state]
        terminal = phase in ("completed", "reverted", "failed")
        if terminal:
            effect = {
                "send": {"completed": "debited", "reverted": "none", "failed": "unknown"},
                "receive": {"completed": "credited", "reverted": "none", "failed": "unknown"},
            }[direction][phase]
            ended_by = tuple(lockup_spend_txids) if lockup_spend_txids else ((refund_txid,) if refund_txid else ())
            return VhtlcBoundaryView(
                direction=direction,
                swap_id=swap_id,
                payment_hash_hex=payment_hash_hex,
                phase=phase,
                terminal=True,
                move="none",
                wallet_effect=effect,
                deadline_at=None,
                deadline_then=None,
                ended_by=ended_by,
                reason=reason if phase == "failed" else None,
            )

        refund_open = now_unix >= refund_locktime
        if phase == "in_flight":
            move = "refund" if (direction == "send" and refund_open) else "wait"
        elif phase == "claimable":
            move = "wait" if refund_open else "claim"
        elif phase == "claim_submitted":
            move = "wait"
        else:
            move = "none"

        if not refund_open:
            d_at = refund_locktime
            d_then = "refund_opens" if direction == "send" else "claim_closes"
        elif phase == "blocked":
            d_at, d_then = None, None
        else:
            d_at = refund_locktime + REFUND_MTP_LAG_SECONDS
            d_then = "watch_ends"

        return VhtlcBoundaryView(
            direction=direction,
            swap_id=swap_id,
            payment_hash_hex=payment_hash_hex,
            phase=phase,
            terminal=False,
            move=move,
            wallet_effect=None,
            deadline_at=d_at,
            deadline_then=d_then,
            ended_by=(),
            reason=reason if phase == "blocked" else None,
        )

    def build_vhtlc_claim_tx(
        self,
        *,
        funding_txid: str,
        funding_vout: int,
        funding_sat: int,
        vhtlc_tree: TapTreeOutput,
        receiver_name: str,
        preimage32: bytes,
        dest_spk: bytes,
        fee_sat: int | None = None,
    ) -> dict[str, Any]:
        """Build VHTLC hash-preimage claim tx spending `VHTLC_CLAIM` leaf."""
        fee = self.config.fee_per_hop_sat if fee_sat is None else fee_sat
        receiver = self.participant(receiver_name)
        vin = [TxIn(funding_txid, funding_vout, sequence=0xFFFFFFFD)]
        vout = [TxOut(funding_sat - fee, dest_spk)]
        lf = vhtlc_tree.leaves["VHTLC_CLAIM"]
        sh = taproot_sighash(
            2,
            vin,
            vout,
            [PrevOut(funding_sat, vhtlc_tree.script_pubkey)],
            0,
            leaf_hash=lf.leaf_hash,
        )
        sig = schnorr_sign(sh, receiver.ecc_seckey)
        wit = [sig, preimage32, lf.script, vhtlc_tree.control_block("VHTLC_CLAIM")]
        return tx_metrics(2, vin, vout, [wit])
