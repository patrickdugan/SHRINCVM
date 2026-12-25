"""Unified protocol adapters connecting all five SHRINCVM-07 protocols to `UnifiedAuthority`.

Provides clean, strongly-typed adapters uniting:
1. `ArkUnifiedAdapter` (`ProtocolId.ARK`):
   Boards BTC into an Ark VTXO pool, signs round/forfeit/OOR/exit intents via
   `UnifiedAuthority` (`CONTRACT_BITVM_600` for ASP, `WALLET_SINGLE_UTXO_600` for user),
   records every transition through `StateTransitionInvariantChecker`, and supports both
   atomic 2-input Connector+Forfeit refresh and CSV-delayed unilateral exits.
2. `RubinStateUnifiedAdapter` (`ProtocolId.RUBIN_STATE`):
   Bridges settled Ark/user state into Jeremy Rubin's Taproot state machine, compiling
   bitwise `OP_SHA256` Lamport state scripts, monotonic laddered WOTS state transitions,
   and a Huffman-skewed BIP-341 TapTree authorized by `UnifiedAuthority`.
3. `LnDlcUnifiedAdapter` (`ProtocolId.LN_DLC`):
   Opens and settles SatsHedgeZero synthetic-USD LN-DLC channels backed by
   `UnifiedAuthority` (3-of-5 SHRINCS oracle confederation + channel state commitments),
   supporting crash-after-reserve escalation (`596 B < 600 B`, zero stateless cliff),
   cooperative close, 3-of-5 PQ hash-quorum CET force-close, and 0-delay revocation penalty.
4. `WhirUnifiedAdapter` (`ProtocolId.WHIR`):
   Verifies the pinned `ethereum/spartan-whir@14d6da42` control proof, proves and verifies
   fresh multi-round PoW-grinding WHIR IOPP proofs attesting the running state-chain root,
   and compiles BitVM2 WHIR+SHRINCS chunks and skewed Tapscript sumcheck/Merkle disprove trees.
5. `UtxoRefUnifiedAdapter` (`ProtocolId.UTXOREF`):
   Signs freshness-bounded `UTXORef V2` state checkpoints over WHIR-attested payout vectors
   under canonical v8 `DomainTag` separation, builds the skewed NUMS assertion TapTree and
   `TaprootReserveVault`, and executes live cooperative CSV settlement & guardian audits.

Zero third-party dependencies (Python 3.11+ stdlib + `src/shrincvm` + `state` + `protocols` + `unified`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ark.engine import ArkProtocolEngine, ArkRound, parse_raw_tx, verify_exit_chain  # noqa: E402
from protocols.ark.types import ArkRoundConfig, ForfeitBundle, OorSpendRecord  # noqa: E402
from protocols.ln_dlc.channel import ChannelCommitmentState, derive_revocation_pair  # noqa: E402
from protocols.ln_dlc.oracle import (  # noqa: E402
    ORACLE_MEMBERS,
    ORACLE_QUORUM,
    HashRelease,
    HashlockCommitment,
    PqOracleAnnouncement,
    PqOraclePolicy,
    PqOracleStatement,
    derive_release_secret,
    release_commitment,
)
from protocols.ln_dlc.payoff import (  # noqa: E402
    CompressedCetRange,
    InverseContractSpec,
    PayoutSplit,
    apply_dust_and_fee_reserve,
    compress_cet_ranges,
    lookup_cet_for_price,
)
from protocols.ln_dlc.scripts import (  # noqa: E402
    build_channel_funding_taptree,
    build_commitment_local_taptree,
    build_dlc_buffer_taptree,
    sorted_party_keys,
)
from protocols.rubin_state.lamport_state import (  # noqa: E402
    LamportStateKeypair,
    LamportStateSignature,
    lamport_script_metrics,
)
from protocols.rubin_state.taproot_state_machine import (  # noqa: E402
    RubinTaprootStateTreeBundle,
    TaprootStateRecord,
    WotsStateTransitionSigner,
    WotsStateTransitionSignatures,
    build_rubin_shrincs_state_taptree,
    make_genesis_state,
    verify_wots_transition_signatures,
)
from protocols.utxoref.bitvm_graph import (  # noqa: E402
    AssertionTemplateV2,
    build_bitvm_assertion_template_v2,
    build_reserve_vault_template,
    build_settlement_trace_binding_v2,
    build_standard_referee_circuit_v2,
    challenger_sign_assertion_graph_v2,
    operator_finalize_assertion_graph_v2,
    verify_reserve_vault_on_chain,
)
from protocols.utxoref.checkpoint_v2 import (  # noqa: E402
    DEFAULT_MAX_STATE_AGE_BLOCKS,
    MIN_PAYOUT_SATS,
    SignedStateCheckpointV2,
    UtxoRefError,
    VERSION as UTXOREF_VERSION,
    assert_hex,
    assert_hex_any,
    build_unsigned_settlement_tx_hex,
    build_utxoref_commitment_v2,
    canonical_json as utxoref_canonical_json,
    derive_pnl_payouts_v2,
    encode_settlement_statement_v0,
    normalize_network as utxoref_normalize_network,
    normalize_state_body_v2,
    sha256_hex as utxoref_sha256_hex,
    state_checkpoint_signing_bytes,
    to_u32 as utxoref_to_u32,
    to_u64 as utxoref_to_u64,
)
from protocols.whir_verifier.bitvm_bridge import (  # noqa: E402
    WhirBitVMAssertBundle,
    WhirBitVMDisproveReport,
    WhirBitVMWatcher,
    build_whir_bitvm_chunks,
    build_whir_skewed_taptree,
    run_garbled_whir_sumcheck_demo,
)
from protocols.whir_verifier.field import KOALABEAR_P, Quintic  # noqa: E402
from protocols.whir_verifier.vectors import (  # noqa: E402
    CONTROL_PROOF_SHA256,
    CONTROL_PUBLIC_INPUTS,
    CONTROL_STATEMENT_DIGEST,
    CONTROL_TRANSCRIPT_EVENTS_COUNT,
    CONTROL_TRANSCRIPT_SHA256,
    CONTROL_VK_ID_SHA256,
    PINNED_UPSTREAM_REVS,
    load_pinned_control_vector,
)
from protocols.whir_verifier.whir import (  # noqa: E402
    WhirIoppProofBundle,
    WhirVerificationResult,
    build_whir_iopp_spec,
    prove_whir_iopp,
    verify_spartan_whir_lvsw,
    verify_whir_iopp,
    whir_soundness_summary,
)
from shrincvm.bitvm.chunked_protocol import ChunkRecord, WotsKeypair, WotsPublicKey, WotsSignature  # noqa: E402
from shrincvm.bitvm.native_bitvm import CSV_CHALLENGE_BLOCKS  # noqa: E402
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    PrevOut,
    TapLeaf,
    TapTreeOutput,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    CompiledTapscript,
    compile_assert_wots_script,
    wots_witness_items,
)
from state.profiles import (  # noqa: E402
    CONTRACT_BITVM_600,
    WALLET_SINGLE_UTXO_600,
    audit_configuration_safety,
)

from .domain import DomainTag, ProtocolId
from .errors import ConcurrencyFenceError, DomainSeparationError, PolicyViolationError, RollbackDetectedError
from .lifecycle import (
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedKeyHandle,
    UnifiedSignReceipt,
    UnifiedSignRequest,
    UnifiedStateTransition,
)

ORDERED_WHIR_WOTS_LABELS: tuple[str, ...] = (
    "WHIR_SC:claimed",
    "WHIR_SC:h0",
    "WHIR_SC:h1",
    "WHIR_SHA:left16",
    "WHIR_SHA:right16",
    "WHIR_SHA:parent16",
)

_TAG_UNSIGNED_GRAPH = b"UTXOREF_BITVM_ASSERTION_GRAPH_UNSIGNED_V2\x00"


def _canonical_payload(tag: str, body: Mapping[str, Any]) -> bytes:
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return tag.encode("ascii") + b"\x00" + raw


def _derive_synth_ecc(label: str) -> tuple[bytes, bytes]:
    """Deterministic synthetic secp256k1 test keypair (zero real custody value)."""
    sec = hashlib.sha256(f"SHRINCVM08/SYNTH-ECC/{label}".encode("ascii")).digest()
    return sec, xonly_pubkey(sec)


def _sign_2of2_ordered(
    sighash: bytes,
    long_sec: bytes,
    long_xonly: bytes,
    short_sec: bytes,
    short_xonly: bytes,
) -> tuple[bytes, bytes]:
    """Return `(sig_pk1, sig_pk0)` bottom-to-top for `<pk0> CHECKSIGVERIFY <pk1> CHECKSIG`."""
    pk0, _ = sorted_party_keys(long_xonly, short_xonly)
    if pk0 == long_xonly:
        return schnorr_sign(sighash, short_sec), schnorr_sign(sighash, long_sec)
    return schnorr_sign(sighash, long_sec), schnorr_sign(sighash, short_sec)


@dataclass(frozen=True)
class AdapterTransitionResult:
    """Typed receipt tying a protocol operation to `UnifiedAuthority` and `StateTransitionInvariantChecker`."""

    protocol: ProtocolId
    operation: str
    domain: DomainTag
    receipt: UnifiedSignReceipt
    transition: UnifiedStateTransition | None
    apply_result: dict[str, Any] | None
    artifacts: dict[str, Any] = field(default_factory=dict)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol.value,
            "operation": self.operation,
            "domain": self.domain.to_str(),
            "key_id": self.receipt.key_id,
            "profile_name": self.receipt.profile_name,
            "slot": self.receipt.slot,
            "tier": self.receipt.tier,
            "leaf_height": self.receipt.leaf_height,
            "leaf_index": self.receipt.leaf_index,
            "signature_bytes": self.receipt.signature_bytes,
            "under_600_bytes": self.receipt.signature_bytes < 600,
            "upstream_verified": self.receipt.upstream_verified,
            "epoch": self.transition.epoch if self.transition is not None else None,
            "head_root_hex": self.apply_result["head_root_hex"] if self.apply_result is not None else None,
            "invariants_passed": self.apply_result["invariants_passed"] if self.apply_result is not None else [],
        }


# ---------------------------------------------------------------------------
# 1. Ark Unified Adapter (`ProtocolId.ARK`)
# ---------------------------------------------------------------------------


class ArkUnifiedAdapter:
    """Connects Ark rounds, OOR spends, atomic Connector+Forfeit, and CSV exits to `UnifiedAuthority`."""

    def __init__(
        self,
        authority: UnifiedAuthority,
        checker: StateTransitionInvariantChecker | None,
        wal_dir: Path,
        *,
        session_id: str = "journey-01",
        network: str = "regtest",
        user_names: Sequence[str] = ("alice", "bob"),
        config: ArkRoundConfig | None = None,
        quorum_sites: int = 3,
    ) -> None:
        self.authority = authority
        self.checker = checker
        self.session_id = session_id
        self.network = network
        self.config = config or ArkRoundConfig(
            network=network,
            exit_delta_blocks=6,
            round_expiry_offset=30,
            fee_per_hop_sat=500,
            connector_sat=10_000,
            vtxo_health_threshold_blocks=4,
        )
        self.engine = ArkProtocolEngine(
            Path(wal_dir) / f"ark_engine_{session_id}",
            config=self.config,
            user_names=tuple(user_names),
            reference_module=authority.reference_module,
        )

        # Register ASP (`CONTRACT_BITVM_600`) and users (`WALLET_SINGLE_UTXO_600`) under `UnifiedAuthority`
        self.asp_domain = DomainTag(
            protocol=ProtocolId.ARK,
            role="asp",
            network=network,
            contract_id=f"ark-asp-{session_id}",
        )
        self.asp_handle: UnifiedKeyHandle = authority.register_contract(
            domain=self.asp_domain,
            funding_txid=hashlib.sha256(f"SHRINCVM08/ARK/ASP/{session_id}".encode("ascii")).hexdigest(),
            funding_vout=0,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=quorum_sites,
        )
        self.user_domains: dict[str, DomainTag] = {}
        self.user_handles: dict[str, UnifiedKeyHandle] = {}
        for idx, uname in enumerate(user_names):
            udom = DomainTag(
                protocol=ProtocolId.ARK,
                role="user",
                network=network,
                contract_id=f"ark-user-{uname}-{session_id}",
            )
            uhandle = authority.register_contract(
                domain=udom,
                funding_txid=hashlib.sha256(f"SHRINCVM08/ARK/USER/{session_id}/{uname}".encode("ascii")).hexdigest(),
                funding_vout=idx + 1,
                profile=WALLET_SINGLE_UTXO_600,
                component_policy="stateful_only",
                quorum_sites=quorum_sites,
            )
            self.user_domains[uname] = udom
            self.user_handles[uname] = uhandle

    def board_user(
        self,
        user_name: str,
        *,
        amount_sat: int,
        funding_txid: str,
        funding_vout: int,
        target_round_id: str,
        record_transition: bool = True,
    ) -> AdapterTransitionResult:
        """Authorize an Ark boarding intent via `UnifiedAuthority` (`WALLET_SINGLE_UTXO_600`, `< 600 B`)."""
        udom = self.user_domains[user_name]
        uhandle = self.user_handles[user_name]
        user_part = self.engine.participant(user_name)
        payload = _canonical_payload(
            "SHRINCVM08/ARK/BOARD-INTENT/v8",
            {
                "network": self.network,
                "user": user_name,
                "amount_sat": amount_sat,
                "funding_txid": funding_txid,
                "funding_vout": funding_vout,
                "target_round_id": target_round_id,
                "owner_xonly": user_part.ecc_xonly.hex(),
                "asp_unified_key_id": self.asp_handle.key_id,
            },
        )
        fencing_epoch = self.authority.current_fencing_epoch(uhandle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                uhandle.contract_key,
                udom,
                payload,
                inputs_sat=(amount_sat,),
                outputs_sat=(amount_sat,),
                fee_sat=0,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "ark_board", "user": user_name, "round_id": target_round_id},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=uhandle.contract_key,
                    domain=udom,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(receipt, require_upstream=self.authority.upstream_available, expected_domain=udom)
        return AdapterTransitionResult(
            protocol=ProtocolId.ARK,
            operation="ark_board_user",
            domain=udom,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "user": user_name,
                "amount_sat": amount_sat,
                "target_round_id": target_round_id,
                "funding_outpoint": f"{funding_txid}:{funding_vout}",
            },
        )

    def prepare_round(
        self,
        round_id: str,
        allocations: Sequence[tuple[str, int]],
        *,
        expiry_height: int,
        connector_count: int = 1,
        internal_key: bytes = BIP341_NUMS_X,
    ) -> dict[str, Any]:
        return self.engine.prepare_round_funding_outputs(
            round_id,
            allocations,
            expiry_height=expiry_height,
            connector_count=connector_count,
            internal_key=internal_key,
        )

    def finalize_round(
        self,
        prepared: dict[str, Any],
        *,
        round_txid: str,
        tree_vout: int,
        conn_vout: int,
        record_transition: bool = False,
    ) -> tuple[ArkRound, AdapterTransitionResult]:
        """Finalize Ark binary VTXO tree + Connector chain and sign ASP commitment via `UnifiedAuthority`."""
        rnd = self.engine.finalize_round_from_anchor(
            prepared,
            round_txid=round_txid,
            tree_vout=tree_vout,
            conn_vout=conn_vout,
        )
        alloc_total = sum(amt for _, amt in prepared["allocations"])
        payload = _canonical_payload(
            "SHRINCVM08/ARK/ROUND-FINALIZE/v8",
            {
                "round_id": rnd.round_id,
                "round_txid": rnd.round_txid,
                "tree_vout": rnd.tree_vout,
                "conn_vout": rnd.conn_vout,
                "expiry_height": rnd.expiry_height,
                "round_commitment_hex": rnd.round_commitment_hex,
                "leaf_vtxo_ids": list(rnd.leaf_vtxo_ids),
            },
        )
        fencing_epoch = self.authority.current_fencing_epoch(self.asp_handle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                self.asp_handle.contract_key,
                self.asp_domain,
                payload,
                inputs_sat=(alloc_total,),
                outputs_sat=tuple(amt for _, amt in prepared["allocations"]),
                fee_sat=0,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "ark_round_finalize", "round_id": rnd.round_id},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=self.asp_handle.contract_key,
                    domain=self.asp_domain,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.asp_domain,
        )
        return rnd, AdapterTransitionResult(
            protocol=ProtocolId.ARK,
            operation="ark_round_finalize",
            domain=self.asp_domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "round_id": rnd.round_id,
                "round_txid": rnd.round_txid,
                "leaf_vtxo_ids": list(rnd.leaf_vtxo_ids),
                "connector_count": len(rnd.connectors),
                "root_resource_cert_status": rnd.root_resource_cert["status"],
            },
        )

    def create_atomic_refresh_forfeit(
        self,
        old_vtxo_id: str,
        new_round_id: str,
        *,
        connector_index: int = 0,
        asp_reclaim_spk: bytes,
        record_transition: bool = True,
    ) -> tuple[ForfeitBundle, dict[str, Any], AdapterTransitionResult]:
        """Build 2-input atomic Connector+Forfeit tx + stripped forgery + `UnifiedAuthority` transition."""
        old_vtxo = self.engine.vtxos[old_vtxo_id]
        owner = old_vtxo.owner_name
        bundle = self.engine.create_atomic_forfeit(
            old_vtxo_id,
            new_round_id,
            connector_index=connector_index,
            asp_reclaim_spk=asp_reclaim_spk,
        )
        atomicity = self.engine.verify_forfeit_atomicity(bundle)
        if not atomicity["ok"]:
            raise PolicyViolationError("ARK_FORFEIT_ATOMICITY_FAILED", str(atomicity))
        stripped_forgery = self.engine.build_connector_stripped_forfeit_forgery(bundle)

        udom = self.user_domains[owner]
        uhandle = self.user_handles[owner]
        payload = _canonical_payload(
            "SHRINCVM08/ARK/ATOMIC-FORFEIT/v8",
            {
                "old_vtxo_id": bundle.old_vtxo_id,
                "old_round_id": bundle.old_round_id,
                "new_round_id": bundle.new_round_id,
                "connector_outpoint": f"{bundle.connector_txid}:{bundle.connector_vout}",
                "forfeit_txid": bundle.forfeit_txid,
                "vtxo_amount_sat": old_vtxo.amount_sat,
                "connector_amount_sat": bundle.connector_amount_sat,
                "payout_sat": bundle.payout_sat,
            },
        )
        fee_sat = old_vtxo.amount_sat + bundle.connector_amount_sat - bundle.payout_sat
        fencing_epoch = self.authority.current_fencing_epoch(uhandle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                uhandle.contract_key,
                udom,
                payload,
                inputs_sat=(old_vtxo.amount_sat, bundle.connector_amount_sat),
                outputs_sat=(bundle.payout_sat,),
                fee_sat=fee_sat,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "ark_atomic_forfeit", "new_round_id": new_round_id},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=uhandle.contract_key,
                    domain=udom,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(receipt, require_upstream=self.authority.upstream_available, expected_domain=udom)
        parsed = parse_raw_tx(bundle.forfeit_raw_hex)
        forfeit_metrics = {
            "txid": bundle.forfeit_txid,
            "wtxid": bundle.forfeit_wtxid,
            "weight": int(parsed["weight"]),
            "vsize": bundle.forfeit_vsize,
            "total_bytes": int(parsed["total_bytes"]),
            "raw_hex": bundle.forfeit_raw_hex,
        }
        return bundle, {"forfeit_metrics": forfeit_metrics, "stripped_forgery": stripped_forgery}, AdapterTransitionResult(
            protocol=ProtocolId.ARK,
            operation="ark_atomic_connector_forfeit",
            domain=udom,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "old_vtxo_id": bundle.old_vtxo_id,
                "new_round_id": bundle.new_round_id,
                "forfeit_txid": bundle.forfeit_txid,
                "forfeit_vsize": bundle.forfeit_vsize,
                "atomicity_verified": atomicity["ok"],
            },
        )

    def execute_oor_spend(
        self,
        parent_vtxo_id: str,
        recipient_name: str,
        send_amount_sat: int,
        *,
        record_transition: bool = False,
    ) -> tuple[OorSpendRecord, AdapterTransitionResult]:
        """Execute an Out-of-Round spend authorized through `UnifiedAuthority`."""
        parent = self.engine.vtxos[parent_vtxo_id]
        sender_name = parent.owner_name
        rec = self.engine.spend_oor(parent_vtxo_id, recipient_name, send_amount_sat)
        udom = self.user_domains[sender_name]
        uhandle = self.user_handles[sender_name]
        outputs = (rec.amount_sat, parent.amount_sat - rec.amount_sat - rec.fee_sat) if rec.change_vtxo_id else (rec.amount_sat,)
        payload = _canonical_payload(
            "SHRINCVM08/ARK/OOR/v8",
            {
                "parent_vtxo_id": rec.parent_vtxo_id,
                "child_vtxo_id": rec.child_vtxo_id,
                "oor_txid": rec.oor_txid,
                "send_amount_sat": rec.amount_sat,
                "fee_sat": rec.fee_sat,
            },
        )
        fencing_epoch = self.authority.current_fencing_epoch(uhandle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                uhandle.contract_key,
                udom,
                payload,
                inputs_sat=(parent.amount_sat,),
                outputs_sat=outputs,
                fee_sat=rec.fee_sat,
                fencing_epoch=fencing_epoch,
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=uhandle.contract_key,
                    domain=udom,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None
        return rec, AdapterTransitionResult(
            protocol=ProtocolId.ARK,
            operation="ark_oor_spend",
            domain=udom,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={"oor_txid": rec.oor_txid, "child_vtxo_id": rec.child_vtxo_id},
        )

    def build_unilateral_exit(self, vtxo_id: str, dest_spk: bytes) -> dict[str, Any]:
        """Export & verify the unilateral exit proof, claim manifest, and CSV-delayed claim tx."""
        exit_chain = self.engine.export_exit_chain(vtxo_id)
        chain_check = verify_exit_chain(exit_chain)
        if not chain_check["ok"]:
            raise PolicyViolationError("ARK_EXIT_CHAIN_INVALID", str(chain_check))
        manifest = self.engine.export_claim_manifest(vtxo_id)
        if not manifest.merkle_root_reconstructed_ok:
            raise PolicyViolationError("ARK_CLAIM_MANIFEST_INVALID", "merkle root reconstruction failed")
        claim_tx = self.engine.build_unilateral_exit_claim_tx(vtxo_id, dest_spk)
        vtxo = self.engine.vtxos[vtxo_id]
        unroll_nodes = [self.engine.tree_nodes[nid] for nid in vtxo.exit_path_node_ids]
        return {
            "vtxo_id": vtxo_id,
            "exit_delta": vtxo.exit_delta,
            "exit_chain_check": chain_check,
            "claim_manifest_id": manifest.manifest_id_hex,
            "unroll_nodes": unroll_nodes,
            "claim_tx": claim_tx,
        }


# ---------------------------------------------------------------------------
# 2. Rubin State Scripts Unified Adapter (`ProtocolId.RUBIN_STATE`)
# ---------------------------------------------------------------------------


class RubinStateUnifiedAdapter:
    """Bridges Ark/user state into Jeremy Rubin's Taproot state machine under `UnifiedAuthority`."""

    def __init__(
        self,
        authority: UnifiedAuthority,
        checker: StateTransitionInvariantChecker | None,
        *,
        session_id: str = "journey-01",
        network: str = "regtest",
        capacity_sat: int = 1_200_000,
        initial_bal_a_sat: int = 300_000,
        initial_bal_b_sat: int = 900_000,
        max_state: int = 1024,
        csv_blocks: int = CSV_CHALLENGE_BLOCKS,
        quorum_sites: int = 3,
    ) -> None:
        self.authority = authority
        self.checker = checker
        self.session_id = session_id
        self.network = network
        self.capacity_sat = capacity_sat
        self.max_state = max_state
        self.csv_blocks = csv_blocks

        self.op_sec, self.op_xonly = _derive_synth_ecc(f"rubin-op-{session_id}")
        self.settle_sec, self.settle_xonly = _derive_synth_ecc(f"rubin-settle-{session_id}")

        self.domain = DomainTag(
            protocol=ProtocolId.RUBIN_STATE,
            role="state_operator",
            network=network,
            contract_id=f"rubin-state-{session_id}",
        )
        self.handle: UnifiedKeyHandle = authority.register_contract(
            domain=self.domain,
            funding_txid=hashlib.sha256(f"SHRINCVM08/RUBIN/FUND/{session_id}".encode("ascii")).hexdigest(),
            funding_vout=0,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=quorum_sites,
        )
        self.current_state: TaprootStateRecord = make_genesis_state(
            f"rubin-{session_id}",
            capacity_sat,
            initial_bal_a_sat,
            initial_bal_b_sat,
            state_num=1,
        )

    def compile_state_taptree(
        self,
        label: str,
        *,
        state: TaprootStateRecord | None = None,
        internal_key32: bytes = BIP341_NUMS_X,
    ) -> tuple[LamportStateKeypair, WotsStateTransitionSigner, RubinTaprootStateTreeBundle, dict[str, Any]]:
        """Compile skewed Rubin-SHRINCS TapTree with Lamport, WOTS, CSV settle, and equivocation leaves."""
        st = state or self.current_state
        lam_kp = LamportStateKeypair(
            hashlib.sha256(f"SHRINCVM08/RUBIN/LAMPORT/{self.session_id}/{label}".encode("ascii")).digest(),
            f"lam_{label}",
            n_bits=16,
        )
        wots_signer = WotsStateTransitionSigner(
            hashlib.sha256(f"SHRINCVM08/RUBIN/WOTS/{self.session_id}/{label}".encode("ascii")).digest(),
            f"wots_{label}",
        )
        bundle = build_rubin_shrincs_state_taptree(
            current_state=st,
            max_state=self.max_state,
            lamport_pk=lam_kp.public_key,
            wots_keys=wots_signer.public_keys,
            settle_xonly=self.settle_xonly,
            update_auth_xonly=self.op_xonly,
            csv_blocks=self.csv_blocks,
            internal_key32=internal_key32,
        )
        if bundle.resource_certificate["status"] != "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS":
            raise PolicyViolationError("RUBIN_TAPTREE_RESOURCE_CERT_FAILED", str(bundle.resource_certificate))
        lmetrics = lamport_script_metrics(lam_kp.public_key, bundle.compiled_leaves["UPDATE_RUBIN_LAMPORT_STATE"])
        return lam_kp, wots_signer, bundle, lmetrics

    def authorize_lamport_transition(
        self,
        *,
        next_state_num: int,
        new_bal_a_sat: int,
        new_bal_b_sat: int,
        lam_kp: LamportStateKeypair,
        bundle: RubinTaprootStateTreeBundle,
        funding_txid: str,
        funding_vout: int,
        funding_prevout: PrevOut,
        next_state_spk: bytes,
        onchain_fee_sat: int = 20_000,
        bridge_parent_root_hex: str = "",
        record_transition: bool = True,
    ) -> tuple[TaprootStateRecord, LamportStateSignature, dict[str, Any], AdapterTransitionResult]:
        """Authorize a bitwise `OP_SHA256` Lamport state transition via `UnifiedAuthority` and build spend tx."""
        prev = self.current_state
        nxt = prev.derive_next_state(next_state_num, new_bal_a_sat, new_bal_b_sat)
        payload = _canonical_payload(
            "SHRINCVM08/RUBIN/LAMPORT-UPDATE/v8",
            {
                "contract_id": nxt.contract_id,
                "prev_state_num": prev.state_num,
                "next_state_num": nxt.state_num,
                "bal_a_sat": nxt.balance_a_sat,
                "bal_b_sat": nxt.balance_b_sat,
                "prev_state_digest": prev.state_digest.hex(),
                "next_state_digest": nxt.state_digest.hex(),
                "bridge_parent_root_hex": bridge_parent_root_hex,
            },
        )
        fencing_epoch = self.authority.current_fencing_epoch(self.handle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                self.handle.contract_key,
                self.domain,
                payload,
                inputs_sat=(prev.balance_a_sat, prev.balance_b_sat),
                outputs_sat=(nxt.balance_a_sat, nxt.balance_b_sat),
                fee_sat=0,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "rubin_lamport_update", "state_num": nxt.state_num},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=self.handle.contract_key,
                    domain=self.domain,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.domain,
        )
        lam_sig = lam_kp.sign(nxt.state_num)
        lf = bundle.skewed_tree.leaves["UPDATE_RUBIN_LAMPORT_STATE"]
        cb = bundle.skewed_tree.control_block("UPDATE_RUBIN_LAMPORT_STATE")
        vin = [TxIn(funding_txid, funding_vout, sequence=0xFFFFFFFD)]
        vout = [TxOut(funding_prevout.value_sat - onchain_fee_sat, next_state_spk)]
        sh = taproot_sighash(2, vin, vout, [funding_prevout], 0, leaf_hash=lf.leaf_hash)
        op_sig = schnorr_sign(sh, self.op_sec)
        tx_m = tx_metrics(2, vin, vout, [lam_sig.witness_items() + [op_sig, lf.script, cb]])

        # Also build a stale-rollback negative-control tx for Core 31.1 mempool verification
        stale_sig = lam_kp.sign(prev.state_num)
        stale_tx_m = tx_metrics(2, vin, vout, [stale_sig.witness_items() + [op_sig, lf.script, cb]])

        self.current_state = nxt
        return nxt, lam_sig, {"valid_tx": tx_m, "stale_rollback_tx": stale_tx_m}, AdapterTransitionResult(
            protocol=ProtocolId.RUBIN_STATE,
            operation="rubin_lamport_state_transition",
            domain=self.domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "prev_state_num": prev.state_num,
                "next_state_num": nxt.state_num,
                "lamport_txid": tx_m["txid"],
                "lamport_vsize": tx_m["vsize"],
            },
        )

    def authorize_wots_transition(
        self,
        *,
        next_state_num: int,
        new_bal_a_sat: int,
        new_bal_b_sat: int,
        wots_signer: WotsStateTransitionSigner,
        bundle: RubinTaprootStateTreeBundle,
        funding_txid: str,
        funding_vout: int,
        funding_prevout: PrevOut,
        next_state_spk: bytes,
        onchain_fee_sat: int = 50_000,
        record_transition: bool = True,
    ) -> tuple[TaprootStateRecord, WotsStateTransitionSignatures, dict[str, Any], AdapterTransitionResult]:
        """Authorize a monotonic laddered WOTS state update via `UnifiedAuthority` and build spend tx."""
        prev = self.current_state
        nxt = prev.derive_next_state(next_state_num, new_bal_a_sat, new_bal_b_sat)
        payload = _canonical_payload(
            "SHRINCVM08/RUBIN/WOTS-UPDATE/v8",
            {
                "contract_id": nxt.contract_id,
                "prev_state_num": prev.state_num,
                "next_state_num": nxt.state_num,
                "bal_a_sat": nxt.balance_a_sat,
                "bal_b_sat": nxt.balance_b_sat,
                "update_tag_hex": nxt.update_tag.hex(),
                "settle_tag_hex": nxt.settle_tag.hex(),
                "next_state_digest": nxt.state_digest.hex(),
            },
        )
        fencing_epoch = self.authority.current_fencing_epoch(self.handle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                self.handle.contract_key,
                self.domain,
                payload,
                inputs_sat=(prev.balance_a_sat, prev.balance_b_sat),
                outputs_sat=(nxt.balance_a_sat, nxt.balance_b_sat),
                fee_sat=0,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "rubin_wots_update", "state_num": nxt.state_num},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=self.handle.contract_key,
                    domain=self.domain,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.domain,
        )
        w_sigs = wots_signer.sign_transition(
            prev_state_num=prev.state_num,
            next_state_num=nxt.state_num,
            bal_a_sat=nxt.balance_a_sat,
            bal_b_sat=nxt.balance_b_sat,
            update_tag=nxt.update_tag,
            settle_tag=nxt.settle_tag,
        )
        if not verify_wots_transition_signatures(wots_signer.public_keys, w_sigs):
            raise PolicyViolationError("RUBIN_WOTS_VERIFY_FAILED", "WOTS transition signatures failed verification")

        lf = bundle.skewed_tree.leaves["UPDATE_WOTS_MONOTONIC_STATE"]
        cb = bundle.skewed_tree.control_block("UPDATE_WOTS_MONOTONIC_STATE")
        vin = [TxIn(funding_txid, funding_vout, sequence=0xFFFFFFFD)]
        vout = [TxOut(funding_prevout.value_sat - onchain_fee_sat, next_state_spk)]
        sh = taproot_sighash(2, vin, vout, [funding_prevout], 0, leaf_hash=lf.leaf_hash)
        op_sig = schnorr_sign(sh, self.op_sec)
        tx_m = tx_metrics(2, vin, vout, [[op_sig] + w_sigs.witness_items() + [lf.script, cb]])

        # Negative control: balance inflation (bal_a + 10_000 + bal_b != capacity_sat)
        w_inflated = wots_signer.sign_transition(
            prev_state_num=prev.state_num,
            next_state_num=nxt.state_num,
            bal_a_sat=nxt.balance_a_sat + 10_000,
            bal_b_sat=nxt.balance_b_sat,
            update_tag=nxt.update_tag,
            settle_tag=nxt.settle_tag,
        )
        inflated_tx_m = tx_metrics(2, vin, vout, [[op_sig] + w_inflated.witness_items() + [lf.script, cb]])

        self.current_state = nxt
        return nxt, w_sigs, {"valid_tx": tx_m, "balance_inflation_tx": inflated_tx_m}, AdapterTransitionResult(
            protocol=ProtocolId.RUBIN_STATE,
            operation="rubin_wots_monotonic_transition",
            domain=self.domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "prev_state_num": prev.state_num,
                "next_state_num": nxt.state_num,
                "bal_a_sat": nxt.balance_a_sat,
                "bal_b_sat": nxt.balance_b_sat,
                "wots_txid": tx_m["txid"],
                "wots_vsize": tx_m["vsize"],
            },
        )


# ---------------------------------------------------------------------------
# 3. SatsHedgeZero LN-DLC Unified Adapter (`ProtocolId.LN_DLC`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnifiedOracleVote:
    """Single 3-of-5 PQ oracle member vote signed via `UnifiedAuthority` (`ProtocolId.LN_DLC`)."""

    member_index: int
    member_id_hex: str
    statement: PqOracleStatement
    receipt: UnifiedSignReceipt


@dataclass(frozen=True)
class UnifiedOracleAttestation:
    """Verified 3-of-5 PQ oracle attestation + winning-CET SHA-256 hashlock preimages."""

    event_id_hex: str
    price_usd: int
    cet_index: int
    statement: PqOracleStatement
    votes: tuple[UnifiedOracleVote, ...]
    releases: tuple[HashRelease, ...]

    def openings_for_script(self, policy: PqOraclePolicy) -> list[bytes]:
        by_member = {r.member_id: r.secret for r in self.releases}
        return [by_member.get(m.member_id, b"") for m in reversed(policy.members)]


class LnDlcUnifiedAdapter:
    """SatsHedgeZero synthetic-USD LN-DLC channel + 3-of-5 PQ oracle backed by `UnifiedAuthority`."""

    def __init__(
        self,
        authority: UnifiedAuthority,
        checker: StateTransitionInvariantChecker | None,
        *,
        session_id: str = "journey-01",
        network: str = "regtest",
        quorum_sites: int = 3,
    ) -> None:
        self.authority = authority
        self.checker = checker
        self.session_id = session_id
        self.network = network

        self.long_sec, self.long_xonly = _derive_synth_ecc(f"lndlc-long-{session_id}")
        self.short_sec, self.short_xonly = _derive_synth_ecc(f"lndlc-short-{session_id}")
        self.channel_id = hashlib.sha256(f"SHRINCVM08/LNDLC/CHAN/{session_id}".encode("ascii")).digest()
        self.long_rev_seed = hashlib.sha256(f"SHRINCVM08/LNDLC/REV-LONG/{session_id}".encode("ascii")).digest()
        self.short_rev_seed = hashlib.sha256(f"SHRINCVM08/LNDLC/REV-SHORT/{session_id}".encode("ascii")).digest()

        self.long_domain = DomainTag(
            protocol=ProtocolId.LN_DLC,
            role="channel_long",
            network=network,
            contract_id=f"lndlc-long-{session_id}",
        )
        self.short_domain = DomainTag(
            protocol=ProtocolId.LN_DLC,
            role="channel_short",
            network=network,
            contract_id=f"lndlc-short-{session_id}",
        )
        self.long_handle = authority.register_contract(
            domain=self.long_domain,
            funding_txid=hashlib.sha256(f"SHRINCVM08/LNDLC/FUND-L/{session_id}".encode("ascii")).hexdigest(),
            funding_vout=0,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=quorum_sites,
        )
        self.short_handle = authority.register_contract(
            domain=self.short_domain,
            funding_txid=hashlib.sha256(f"SHRINCVM08/LNDLC/FUND-S/{session_id}".encode("ascii")).hexdigest(),
            funding_vout=1,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=quorum_sites,
        )

        # Register 5-member PQ SHRINCS oracle confederation directly under `UnifiedAuthority`
        self.oracle_domains: list[DomainTag] = []
        self.oracle_handles: list[UnifiedKeyHandle] = []
        self._oracle_hashlock_seeds: dict[bytes, bytes] = {}
        self._oracle_member_ids: list[bytes] = []
        oracle_members_pub: list[Any] = []

        from protocols.ln_dlc.oracle import PqOracleMemberPublic

        for idx in range(ORACLE_MEMBERS):
            odom = DomainTag(
                protocol=ProtocolId.LN_DLC,
                role="oracle_member",
                network=network,
                contract_id=f"lndlc-oracle-{idx}-{session_id}",
            )
            ohandle = authority.register_contract(
                domain=odom,
                funding_txid=hashlib.sha256(f"SHRINCVM08/LNDLC/ORACLE/{session_id}/{idx}".encode("ascii")).hexdigest(),
                funding_vout=idx,
                profile=CONTRACT_BITVM_600,
                component_policy="stateful_only",
                quorum_sites=quorum_sites,
            )
            mid = hashlib.sha256(f"SHRINCVM08/LNDLC/ORACLE-MID/{session_id}/{idx}".encode("ascii")).digest()
            hseed = hashlib.sha256(f"SHRINCVM08/LNDLC/ORACLE-HLOCK/{session_id}/{idx}".encode("ascii")).digest()
            self.oracle_domains.append(odom)
            self.oracle_handles.append(ohandle)
            self._oracle_member_ids.append(mid)
            self._oracle_hashlock_seeds[mid] = hseed
            oracle_members_pub.append(
                PqOracleMemberPublic(
                    member_id=mid,
                    shrincs_pubkey=ohandle.public_key,
                    profile_name=CONTRACT_BITVM_600.name,
                )
            )

        # Sort oracle arrays in exact `PqOraclePolicy.members` order (by member_id)
        order = sorted(range(ORACLE_MEMBERS), key=lambda i: self._oracle_member_ids[i])
        self.oracle_domains = [self.oracle_domains[i] for i in order]
        self.oracle_handles = [self.oracle_handles[i] for i in order]
        self._oracle_member_ids = [self._oracle_member_ids[i] for i in order]
        self.oracle_policy = PqOraclePolicy.create(
            chain_id=hashlib.sha256(f"SHRINCVM08/LNDLC/CHAIN/{network}".encode("ascii")).digest(),
            deployment_id=hashlib.sha256(f"SHRINCVM08/LNDLC/DEPLOY/{session_id}".encode("ascii")).digest(),
            epoch=1,
            members=[oracle_members_pub[i] for i in order],
        )

        self.funding_tree: TapTreeOutput = build_channel_funding_taptree(self.long_xonly, self.short_xonly)
        self.spec: InverseContractSpec = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
        self.cets: tuple[CompressedCetRange, ...] = tuple(compress_cet_ranges(self.spec, 20, 2_500))
        self.states: list[ChannelCommitmentState] = []
        self.short_watchtower_revocations: dict[int, bytes] = {}
        self.long_watchtower_revocations: dict[int, bytes] = {}

    def announce_oracle_event(
        self,
        event_label: str,
        *,
        maturity_height: int,
        refund_height: int,
        price_bits: int = 20,
    ) -> PqOracleAnnouncement:
        """Build 3-of-5 PQ oracle announcement & per-CET SHA-256 hashlock matrix."""
        event_id = hashlib.sha256(
            b"SHRINCVM08/LNDLC/EVENT/" + event_label.encode("ascii") + self.channel_id
        ).digest()
        ctx_enc = bytearray(b"SHZ/HDC/Context/v1\x00")
        ctx_enc.extend(self.oracle_policy.chain_id)
        ctx_enc.extend(self.oracle_policy.deployment_id)
        ctx_enc.extend(self.channel_id)
        ctx_enc.extend(event_id)
        ctx_enc.extend(self.oracle_policy.policy_hash)
        ctx_enc.extend(
            struct.pack("<QIIBB", self.oracle_policy.epoch, maturity_height, refund_height, ORACLE_QUORUM, price_bits)
        )
        ctx_enc.extend(
            struct.pack(
                "<QQQQI",
                self.spec.usd_notional,
                self.spec.entry_price_usd,
                self.spec.long_margin_sats,
                self.spec.short_margin_sats,
                len(self.cets),
            )
        )
        for r in self.cets:
            ctx_enc.extend(
                struct.pack("<QQQQ", r.min_price_usd, r.max_price_usd, r.payout.long_sats, r.payout.short_sats)
            )
        context_hash = hashlib.sha256(bytes(ctx_enc)).digest()

        rows: list[tuple[HashlockCommitment, ...]] = []
        plan_enc = bytearray(b"SHZ/HDC/Plan/v1\x00" + context_hash)
        for cet_idx in range(len(self.cets)):
            row_items: list[HashlockCommitment] = []
            for m in self.oracle_policy.members:
                sec = derive_release_secret(self._oracle_hashlock_seeds[m.member_id], context_hash, m.member_id, cet_idx)
                comm = HashlockCommitment(cet_index=cet_idx, member_id=m.member_id, digest=release_commitment(sec))
                plan_enc.extend(struct.pack("<I", comm.cet_index) + comm.member_id + comm.digest)
                row_items.append(comm)
            rows.append(tuple(row_items))

        ann = PqOracleAnnouncement(
            event_id=event_id,
            event_label=event_label,
            policy=self.oracle_policy,
            price_bits=price_bits,
            maturity_height=maturity_height,
            refund_height=refund_height,
            context_hash=context_hash,
            cet_ranges=self.cets,
            commitments_by_cet=tuple(rows),
            plan_hash=hashlib.sha256(bytes(plan_enc)).digest(),
        )
        ann.verify_matrix()
        return ann

    def attest_price_unified(
        self,
        announcement: PqOracleAnnouncement,
        price_usd: int,
        signer_indices: Sequence[int] = (0, 2, 4),
        *,
        valid_from: int = 1_800_000_000,
        expires_at: int = 1_800_003_600,
    ) -> UnifiedOracleAttestation:
        """Sign 3-of-5 PQ oracle votes via `UnifiedAuthority` (`ProtocolId.LN_DLC`) + release winning preimages."""
        if not (ORACLE_QUORUM <= len(signer_indices) <= ORACLE_MEMBERS):
            raise PolicyViolationError("BAD_ORACLE_QUORUM", f"need {ORACLE_QUORUM}..{ORACLE_MEMBERS} signers")
        cet_idx, _ = lookup_cet_for_price(announcement.cet_ranges, price_usd, announcement.price_bits)
        stmt = PqOracleStatement.for_price(self.oracle_policy, announcement.event_id, price_usd, valid_from, expires_at)

        votes: list[UnifiedOracleVote] = []
        releases: list[HashRelease] = []
        for idx in sorted(set(signer_indices)):
            member = self.oracle_policy.members[idx]
            odom = self.oracle_domains[idx]
            ohandle = self.oracle_handles[idx]
            vote_payload = b"SHRINCVM08/LNDLC/ORACLE-VOTE/v8\x00" + member.member_id + stmt.canonical_bytes()
            rec = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=ohandle.contract_key,
                    domain=odom,
                    payload=vote_payload,
                    fencing_epoch=self.authority.current_fencing_epoch(ohandle.contract_key),
                )
            )
            assert self.authority.verify(
                rec,
                require_upstream=self.authority.upstream_available,
                expected_domain=odom,
                expected_payload=vote_payload,
            )
            votes.append(
                UnifiedOracleVote(
                    member_index=idx,
                    member_id_hex=member.member_id.hex(),
                    statement=stmt,
                    receipt=rec,
                )
            )
            sec = derive_release_secret(
                self._oracle_hashlock_seeds[member.member_id],
                announcement.context_hash,
                member.member_id,
                cet_idx,
            )
            assert release_commitment(sec) == announcement.commitments_by_cet[cet_idx][idx].digest
            releases.append(HashRelease(cet_index=cet_idx, member_id=member.member_id, secret=sec))

        return UnifiedOracleAttestation(
            event_id_hex=announcement.event_id.hex(),
            price_usd=price_usd,
            cet_index=cet_idx,
            statement=stmt,
            votes=tuple(votes),
            releases=tuple(releases),
        )

    def open_synthetic_usd_dlc(
        self,
        announcement: PqOracleAnnouncement,
        *,
        dlc_id: str = "shz-usd-1000",
        record_transition: bool = True,
    ) -> tuple[ChannelCommitmentState, AdapterTransitionResult]:
        """Commit channel funding & embedded `$1,000` synthetic-USD DLC open under `UnifiedAuthority`."""
        rev0_l = derive_revocation_pair(self.long_rev_seed, self.channel_id, 0)
        rev0_s = derive_revocation_pair(self.short_rev_seed, self.channel_id, 0)
        st0 = ChannelCommitmentState(
            channel_id_hex=self.channel_id.hex(),
            state_num=0,
            predecessor_hex="00" * 32,
            operation="fund",
            capacity_sats=self.spec.total_collateral_sats,
            long_free_sats=self.spec.long_margin_sats,
            short_free_sats=self.spec.short_margin_sats,
            dlc_locked_sats=0,
            fee_reserve_sats=0,
            active_dlc_id=None,
            active_dlc_plan_hash_hex=None,
            buffer_txid_hex=None,
            revocation_hash_long_hex=rev0_l.digest.hex(),
            revocation_hash_short_hex=rev0_s.digest.hex(),
        )
        st0.validate_conservation()
        self.states.append(st0)

        rev1_l = derive_revocation_pair(self.long_rev_seed, self.channel_id, 1)
        rev1_s = derive_revocation_pair(self.short_rev_seed, self.channel_id, 1)
        buf_txid = hashlib.sha256(b"SHRINCVM08/LNDLC/BUF/" + self.channel_id + dlc_id.encode("ascii")).hexdigest()
        st1 = ChannelCommitmentState(
            channel_id_hex=self.channel_id.hex(),
            state_num=1,
            predecessor_hex=st0.digest_hex,
            operation="dlc_open",
            capacity_sats=self.spec.total_collateral_sats,
            long_free_sats=0,
            short_free_sats=0,
            dlc_locked_sats=self.spec.total_collateral_sats,
            fee_reserve_sats=0,
            active_dlc_id=dlc_id,
            active_dlc_plan_hash_hex=announcement.plan_hash.hex(),
            buffer_txid_hex=buf_txid,
            revocation_hash_long_hex=rev1_l.digest.hex(),
            revocation_hash_short_hex=rev1_s.digest.hex(),
            mark_price_usd=self.spec.entry_price_usd,
        )
        st1.validate_conservation()

        # Exchange state-0 revocation secrets when moving to state 1
        self.short_watchtower_revocations[0] = rev0_l.secret
        self.long_watchtower_revocations[0] = rev0_s.secret

        payload = st1.canonical_bytes()
        # Sign with short counterparty first (keeps long's primary slots [0, 1] ready for crash-after-reserve drill!)
        fencing_s = self.authority.current_fencing_epoch(self.short_handle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                self.short_handle.contract_key,
                self.short_domain,
                payload,
                inputs_sat=(self.spec.long_margin_sats, self.spec.short_margin_sats),
                outputs_sat=(self.spec.total_collateral_sats,),
                fee_sat=0,
                fencing_epoch=fencing_s,
                metadata={"operation": "ln_dlc_open", "dlc_id": dlc_id},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=self.short_handle.contract_key,
                    domain=self.short_domain,
                    payload=payload,
                    fencing_epoch=fencing_s,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.short_domain,
        )
        self.states.append(st1)
        return st1, AdapterTransitionResult(
            protocol=ProtocolId.LN_DLC,
            operation="ln_dlc_open_embedded_dlc",
            domain=self.short_domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "dlc_id": dlc_id,
                "usd_notional": self.spec.usd_notional,
                "entry_price_usd": self.spec.entry_price_usd,
                "long_margin_sats": self.spec.long_margin_sats,
                "short_margin_sats": self.spec.short_margin_sats,
                "total_collateral_sats": self.spec.total_collateral_sats,
                "compressed_cet_count": len(self.cets),
            },
        )

    def inject_crash_after_reserve_and_recover(self) -> dict[str, Any]:
        """Strand primary slots `[0, 1]` on Long channel contract, verify guards, and escalate to reserve slot `2`."""
        ck = self.long_handle.contract_key
        pre_epoch = self.authority.current_fencing_epoch(ck)
        crash_0 = self.authority.simulate_crash_after_reserve(
            ck, payload=f"lndlc-crash-0-{self.session_id}".encode("ascii")
        )
        # Signing before recover() MUST fail closed
        pre_recovery_blocked = False
        try:
            self.authority.sign(UnifiedSignRequest(ck, self.long_domain, b"pre-recovery-attempt"))
        except RollbackDetectedError:
            pre_recovery_blocked = True
        assert pre_recovery_blocked

        rec_0 = self.authority.recover(ck)
        # Stale checkpoint rollback MUST fail closed
        stale_ckpt_rejected = False
        try:
            self.authority.recover(ck, checkpoint_seq=0)
        except RollbackDetectedError:
            stale_ckpt_rejected = True
        assert stale_ckpt_rejected

        crash_1 = self.authority.simulate_crash_after_reserve(
            ck, payload=f"lndlc-crash-1-{self.session_id}".encode("ascii")
        )
        rec_1 = self.authority.recover(ck)

        # Stale pre-crash fencing epoch MUST fail closed
        stale_fence_rejected = False
        try:
            self.authority.sign(
                UnifiedSignRequest(ck, self.long_domain, b"zombie-signer-msg", fencing_epoch=pre_epoch)
            )
        except ConcurrencyFenceError:
            stale_fence_rejected = True
        assert stale_fence_rejected

        assert rec_1["stranded_slots"] == [0, 1]
        assert rec_1["next_free_slot"] == 2
        assert rec_1["next_tier"] == "reserve"
        assert rec_1["next_signature_bytes"] == 596
        assert rec_1["escalated_to_reserve"] is True
        assert rec_1["stateless_avoided"] is True

        return {
            "contract_key": ck,
            "profile": CONTRACT_BITVM_600.name,
            "stranded_primary_slots": list(rec_1["stranded_slots"]),
            "next_free_slot": rec_1["next_free_slot"],
            "next_tier": rec_1["next_tier"],
            "next_signature_bytes": rec_1["next_signature_bytes"],
            "escalated_to_reserve": rec_1["escalated_to_reserve"],
            "stateless_avoided": rec_1["stateless_avoided"],
            "pre_recovery_sign_blocked": pre_recovery_blocked,
            "stale_checkpoint_rollback_rejected": stale_ckpt_rejected,
            "stale_fencing_epoch_rejected": stale_fence_rejected,
            "pre_crash_fencing_epoch": pre_epoch,
            "post_recovery_fencing_epoch": rec_1["fencing_epoch"],
            "crash_0_wal_seq": crash_0["wal_sequence"],
            "crash_1_wal_seq": crash_1["wal_sequence"],
            "recovery_0_epoch": rec_0["fencing_epoch"],
        }

    def settle_cooperative_close(
        self,
        *,
        mark_price_usd: int,
        funding_txid: str,
        funding_vout: int,
        funding_prevout: PrevOut,
        long_spk: bytes,
        short_spk: bytes,
        record_transition: bool = True,
    ) -> tuple[PayoutSplit, dict[str, Any], AdapterTransitionResult]:
        """Settle synthetic-USD LN-DLC cooperatively on reserve slot `2` (`596 B < 600 B`) + build mutual close tx."""
        payout = self.spec.payout_at_price(mark_price_usd)
        prev = self.states[-1]
        next_num = prev.state_num + 1
        # Reveal state-1 revocation secrets when advancing to state 2!
        rev_prev_l = derive_revocation_pair(self.long_rev_seed, self.channel_id, prev.state_num)
        rev_prev_s = derive_revocation_pair(self.short_rev_seed, self.channel_id, prev.state_num)
        self.short_watchtower_revocations[prev.state_num] = rev_prev_l.secret
        self.long_watchtower_revocations[prev.state_num] = rev_prev_s.secret

        rev_l = derive_revocation_pair(self.long_rev_seed, self.channel_id, next_num)
        rev_s = derive_revocation_pair(self.short_rev_seed, self.channel_id, next_num)
        st_close = ChannelCommitmentState(
            channel_id_hex=self.channel_id.hex(),
            state_num=next_num,
            predecessor_hex=prev.digest_hex,
            operation="coop_close",
            capacity_sats=self.spec.total_collateral_sats,
            long_free_sats=payout.long_sats,
            short_free_sats=payout.short_sats,
            dlc_locked_sats=0,
            fee_reserve_sats=0,
            active_dlc_id=None,
            active_dlc_plan_hash_hex=None,
            buffer_txid_hex=None,
            revocation_hash_long_hex=rev_l.digest.hex(),
            revocation_hash_short_hex=rev_s.digest.hex(),
            mark_price_usd=mark_price_usd,
        )
        st_close.validate_conservation()
        payload = st_close.canonical_bytes()

        ck = self.long_handle.contract_key
        fencing_l = self.authority.current_fencing_epoch(ck)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                ck,
                self.long_domain,
                payload,
                inputs_sat=(self.spec.total_collateral_sats,),
                outputs_sat=(payout.long_sats, payout.short_sats),
                fee_sat=0,
                fencing_epoch=fencing_l,
                metadata={"operation": "ln_dlc_cooperative_close", "mark_price_usd": mark_price_usd},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=ck,
                    domain=self.long_domain,
                    payload=payload,
                    fencing_epoch=fencing_l,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.long_domain,
        )
        self.states.append(st_close)

        # Build live 2-of-2 mutual close Tapscript transaction paying exact `payout.long_sats` / `payout.short_sats`
        lf = self.funding_tree.leaves["CHANNEL_2OF2"]
        vin = [TxIn(funding_txid, funding_vout, sequence=0xFFFFFFFD)]
        vout = [TxOut(payout.long_sats, long_spk), TxOut(payout.short_sats, short_spk)]
        sh = taproot_sighash(2, vin, vout, [funding_prevout], 0, leaf_hash=lf.leaf_hash)
        s1, s0 = _sign_2of2_ordered(sh, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
        tx_m = tx_metrics(2, vin, vout, [[s1, s0, lf.script, self.funding_tree.control_block("CHANNEL_2OF2")]])

        return payout, tx_m, AdapterTransitionResult(
            protocol=ProtocolId.LN_DLC,
            operation="ln_dlc_cooperative_close",
            domain=self.long_domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "mark_price_usd": mark_price_usd,
                "long_sats": payout.long_sats,
                "short_sats": payout.short_sats,
                "coop_close_txid": tx_m["txid"],
                "coop_close_vsize": tx_m["vsize"],
                "settled_slot": receipt.slot,
                "settled_tier": receipt.tier,
                "settled_signature_bytes": receipt.signature_bytes,
            },
        )

    def build_force_close_cet_bundle(
        self,
        *,
        announcement: PqOracleAnnouncement,
        attestation: UnifiedOracleAttestation,
        funding_txid: str,
        funding_vout: int,
        funding_prevout: PrevOut,
        long_spk: bytes,
        short_spk: bytes,
        cet_fee_reserve_sats: int = 5_000,
    ) -> dict[str, Any]:
        """Build Split/Buffer tx, winning 3-of-5 PQ CET tx, wrong-CET & 2-of-5 negative controls."""
        buffer_tree, buffer_compiled = build_dlc_buffer_taptree(
            announcement.maturity_height,
            announcement.refund_height,
            [announcement.digests_for_cet(i) for i in range(len(announcement.cet_ranges))],
            self.long_xonly,
            self.short_xonly,
            quorum=ORACLE_QUORUM,
        )
        rev_hash_l = bytes.fromhex(self.states[1].revocation_hash_long_hex)
        local_tree, _ = build_commitment_local_taptree(
            rev_hash_l, self.short_xonly, self.long_xonly, csv_blocks=CSV_CHALLENGE_BLOCKS
        )
        buf_sat = self.spec.total_collateral_sats + cet_fee_reserve_sats
        local_sat = funding_prevout.value_sat - buf_sat - 10_000
        assert local_sat >= 1_000

        lf_fund = self.funding_tree.leaves["CHANNEL_2OF2"]
        vin_split = [TxIn(funding_txid, funding_vout, sequence=0xFFFFFFFD)]
        vout_split = [TxOut(buf_sat, buffer_tree.script_pubkey), TxOut(local_sat, local_tree.script_pubkey)]
        sh_split = taproot_sighash(2, vin_split, vout_split, [funding_prevout], 0, leaf_hash=lf_fund.leaf_hash)
        sp1, sp0 = _sign_2of2_ordered(sh_split, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
        split_tx = tx_metrics(
            2, vin_split, vout_split, [[sp1, sp0, lf_fund.script, self.funding_tree.control_block("CHANNEL_2OF2")]]
        )
        buf_prev = PrevOut(buf_sat, buffer_tree.script_pubkey)

        win_idx = attestation.cet_index
        win_name = f"CET_{win_idx:04d}"
        win_leaf = buffer_tree.leaves[win_name]
        win_out = apply_dust_and_fee_reserve(
            announcement.cet_ranges[win_idx].payout,
            fee_reserve_sats=cet_fee_reserve_sats,
            reserve_funded_separately=True,
        )
        vin_cet = [TxIn(str(split_tx["txid"]), 0, sequence=0xFFFFFFFE)]
        vout_cet = [TxOut(win_out.long_output_sats, long_spk), TxOut(win_out.short_output_sats, short_spk)]
        sh_cet = taproot_sighash(
            2, vin_cet, vout_cet, [buf_prev], 0, locktime=announcement.maturity_height, leaf_hash=win_leaf.leaf_hash
        )
        cs1, cs0 = _sign_2of2_ordered(sh_cet, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
        openings_win = attestation.openings_for_script(announcement.policy)
        winning_cet_tx = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[cs1, cs0] + openings_win + [win_leaf.script, buffer_tree.control_block(win_name)]],
            locktime=announcement.maturity_height,
        )

        # Negative control 1: wrong CET branch with winning openings
        wrong_idx = 0 if win_idx != 0 else 1
        wrong_name = f"CET_{wrong_idx:04d}"
        wrong_leaf = buffer_tree.leaves[wrong_name]
        sh_wrong = taproot_sighash(
            2, vin_cet, vout_cet, [buf_prev], 0, locktime=announcement.maturity_height, leaf_hash=wrong_leaf.leaf_hash
        )
        ws1, ws0 = _sign_2of2_ordered(sh_wrong, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
        wrong_cet_tx = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[ws1, ws0] + openings_win + [wrong_leaf.script, buffer_tree.control_block(wrong_name)]],
            locktime=announcement.maturity_height,
        )

        # Negative control 2: insufficient 2-of-5 quorum
        open_2of5 = list(openings_win)
        for i, item in enumerate(open_2of5):
            if item:
                open_2of5[i] = b""
                break
        quorum_2of5_tx = tx_metrics(
            2,
            vin_cet,
            vout_cet,
            [[cs1, cs0] + open_2of5 + [win_leaf.script, buffer_tree.control_block(win_name)]],
            locktime=announcement.maturity_height,
        )

        return {
            "split_tx": split_tx,
            "winning_cet_tx": winning_cet_tx,
            "wrong_cet_tx": wrong_cet_tx,
            "quorum_2of5_tx": quorum_2of5_tx,
            "winning_cet_index": win_idx,
            "winning_cet_leaf_bytes": buffer_compiled[win_name].size_bytes,
            "winning_cet_cb_bytes": len(buffer_tree.control_block(win_name)),
            "buffer_taptree_leaves": len(buffer_tree.leaves),
            "payout": {"long_sats": win_out.long_output_sats, "short_sats": win_out.short_output_sats},
            "oracle_vote_sig_bytes": [v.receipt.signature_bytes for v in attestation.votes],
        }

    def build_revocation_penalty_bundle(
        self,
        *,
        revoked_state_num: int,
        funding_txid: str,
        funding_vout: int,
        funding_prevout: PrevOut,
        long_spk: bytes,
        short_spk: bytes,
    ) -> dict[str, Any]:
        """Build cheater's revoked commitment tx + 0-delay revocation penalty sweep + negative controls."""
        rev_secret = self.short_watchtower_revocations.get(revoked_state_num)
        if rev_secret is None:
            raise PolicyViolationError("REVOCATION_SECRET_NOT_AVAILABLE", f"state {revoked_state_num} not revoked")
        rev_hash = bytes.fromhex(self.states[revoked_state_num].revocation_hash_long_hex)
        assert hashlib.sha256(rev_secret).digest() == rev_hash

        rev_tree, _ = build_commitment_local_taptree(
            rev_hash, self.short_xonly, self.long_xonly, csv_blocks=CSV_CHALLENGE_BLOCKS
        )
        commit_sat = funding_prevout.value_sat - 10_000
        lf_fund = self.funding_tree.leaves["CHANNEL_2OF2"]
        vin_c = [TxIn(funding_txid, funding_vout, sequence=0xFFFFFFFD)]
        vout_c = [TxOut(commit_sat, rev_tree.script_pubkey)]
        sh_c = taproot_sighash(2, vin_c, vout_c, [funding_prevout], 0, leaf_hash=lf_fund.leaf_hash)
        c1, c0 = _sign_2of2_ordered(sh_c, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
        revoked_commit_tx = tx_metrics(
            2, vin_c, vout_c, [[c1, c0, lf_fund.script, self.funding_tree.control_block("CHANNEL_2OF2")]]
        )
        rev_prev = PrevOut(commit_sat, rev_tree.script_pubkey)

        # Honest Short sweeps 100% immediately (0-delay!) via REVOCATION_PENALTY
        lf_pen = rev_tree.leaves["REVOCATION_PENALTY"]
        vin_p = [TxIn(str(revoked_commit_tx["txid"]), 0, sequence=0xFFFFFFFD)]
        vout_p = [TxOut(commit_sat - 5_000, short_spk)]
        sh_p = taproot_sighash(2, vin_p, vout_p, [rev_prev], 0, leaf_hash=lf_pen.leaf_hash)
        short_pen_sig = schnorr_sign(sh_p, self.short_sec)
        penalty_sweep_tx = tx_metrics(
            2, vin_p, vout_p, [[short_pen_sig, rev_secret, lf_pen.script, rev_tree.control_block("REVOCATION_PENALTY")]]
        )
        wrong_preimage_tx = tx_metrics(
            2, vin_p, vout_p, [[short_pen_sig, bytes(32), lf_pen.script, rev_tree.control_block("REVOCATION_PENALTY")]]
        )

        # Cheater premature delayed self-claim control
        lf_del = rev_tree.leaves["DELAYED_TO_LOCAL"]
        vin_d = [TxIn(str(revoked_commit_tx["txid"]), 0, sequence=CSV_CHALLENGE_BLOCKS)]
        vout_d = [TxOut(commit_sat - 5_000, long_spk)]
        sh_d = taproot_sighash(2, vin_d, vout_d, [rev_prev], 0, leaf_hash=lf_del.leaf_hash)
        premature_cheater_tx = tx_metrics(
            2,
            vin_d,
            vout_d,
            [[schnorr_sign(sh_d, self.long_sec), lf_del.script, rev_tree.control_block("DELAYED_TO_LOCAL")]],
        )

        return {
            "revoked_state_num": revoked_state_num,
            "revoked_commit_tx": revoked_commit_tx,
            "penalty_sweep_tx": penalty_sweep_tx,
            "wrong_preimage_tx": wrong_preimage_tx,
            "premature_cheater_tx": premature_cheater_tx,
            "swept_sats": commit_sat - 5_000,
        }


# ---------------------------------------------------------------------------
# 4. WHIR IOPP Verifier Unified Adapter (`ProtocolId.WHIR`)
# ---------------------------------------------------------------------------


class WhirUnifiedAdapter:
    """WHIR IOPP proof verification, fresh state-root proving, and BitVM2/SHRINCS bridge under `UnifiedAuthority`."""

    def __init__(
        self,
        authority: UnifiedAuthority,
        checker: StateTransitionInvariantChecker | None,
        *,
        session_id: str = "journey-01",
        network: str = "regtest",
        quorum_sites: int = 3,
    ) -> None:
        self.authority = authority
        self.checker = checker
        self.session_id = session_id
        self.network = network

        self.op_sec, self.op_xonly = _derive_synth_ecc(f"whir-op-{session_id}")
        self.comm_sec, self.comm_xonly = _derive_synth_ecc(f"whir-comm-{session_id}")

        self.domain = DomainTag(
            protocol=ProtocolId.WHIR,
            role="prover_operator",
            network=network,
            contract_id=f"whir-iopp-{session_id}",
        )
        self.handle: UnifiedKeyHandle = authority.register_contract(
            domain=self.domain,
            funding_txid=hashlib.sha256(f"SHRINCVM08/WHIR/FUND/{session_id}".encode("ascii")).hexdigest(),
            funding_vout=0,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=quorum_sites,
        )
        self.watcher = WhirBitVMWatcher()

    def verify_pinned_control_proof(self) -> tuple[WhirVerificationResult, dict[str, Any]]:
        """Verify pinned `ethereum/spartan-whir@14d6da42` + `Plonky3@458ef546` control proof."""
        ctrl_spec, ctrl_words, ctrl_raw = load_pinned_control_vector()
        ctrl_res = verify_spartan_whir_lvsw(
            ctrl_spec,
            ctrl_words,
            CONTROL_PUBLIC_INPUTS,
            CONTROL_STATEMENT_DIGEST,
            record_transcript=True,
        )
        if not ctrl_res.accepted:
            raise PolicyViolationError("WHIR_CONTROL_PROOF_FAILED", str(ctrl_res.failures))
        assert len(ctrl_res.transcript_events) == CONTROL_TRANSCRIPT_EVENTS_COUNT
        canon_tr = json.dumps(list(ctrl_res.transcript_events), sort_keys=True, separators=(",", ":")).encode("utf-8")
        tr_sha = hashlib.sha256(canon_tr).hexdigest()
        assert tr_sha == CONTROL_TRANSCRIPT_SHA256
        meta = {
            "upstream_pins": dict(PINNED_UPSTREAM_REVS),
            "vk_id_sha256": CONTROL_VK_ID_SHA256,
            "proof_sha256": CONTROL_PROOF_SHA256,
            "proof_bytes": len(ctrl_raw),
            "transcript_events": len(ctrl_res.transcript_events),
            "transcript_sha256": tr_sha,
            "checks_passed": ctrl_res.checks_passed,
            "accepted": ctrl_res.accepted,
        }
        return ctrl_res, meta

    def prove_and_verify_state_root(
        self,
        state_root_hex: str,
        *,
        num_variables: int = 6,
        folding_schedule: tuple[int, ...] = (2, 2),
        pow_bits: int = 8,
        folding_pow_bits: int = 6,
    ) -> tuple[WhirIoppProofBundle, WhirVerificationResult, dict[str, Any]]:
        """Generate & verify a fresh multi-round PoW-grinding WHIR IOPP proof attesting `state_root_hex`."""
        root_bytes = bytes.fromhex(state_root_hex)
        if len(root_bytes) != 32:
            raise PolicyViolationError("BAD_STATE_ROOT", "state_root_hex must be 32 bytes")

        spec = build_whir_iopp_spec(
            num_variables=num_variables,
            folding_schedule=folding_schedule,
            starting_log_inv_rate=2,
            ood_samples=1,
            num_queries=6,
            pow_bits=pow_bits,
            folding_pow_bits=folding_pow_bits,
        )
        # Deterministically bind polynomial coefficients & evaluation point directly to `state_root_hex`
        n_coeffs = 1 << num_variables
        poly = [
            int.from_bytes(hashlib.sha256(b"SHRINCVM08/WHIR/POLY/" + root_bytes + struct.pack(">I", i)).digest()[:4], "big")
            % KOALABEAR_P
            for i in range(n_coeffs)
        ]
        eval_pt = []
        for k in range(num_variables):
            coords = tuple(
                int.from_bytes(
                    hashlib.sha256(b"SHRINCVM08/WHIR/PT/" + root_bytes + struct.pack(">II", k, c)).digest()[:4], "big"
                )
                % KOALABEAR_P
                for c in range(5)
            )
            eval_pt.append(Quintic(coords))

        iopp_bundle = prove_whir_iopp(spec, poly, eval_pt)
        iopp_res = verify_whir_iopp(iopp_bundle)
        if not iopp_res.accepted:
            raise PolicyViolationError("WHIR_FRESH_IOPP_VERIFY_FAILED", str(iopp_res.failures))

        meta = {
            "attested_state_root_hex": state_root_hex,
            "bundle_sha256": iopp_bundle.digest_sha256(),
            "accepted": iopp_res.accepted,
            "checks_passed": iopp_res.checks_passed,
            "sumcheck_rounds": len(iopp_res.trace.sumcheck_rounds),
            "pow_checks": len(iopp_res.trace.pow_checks),
            "merkle_multiproofs": len(iopp_res.trace.merkle_checks),
            "horner_checks": len(iopp_res.trace.horner_checks),
            "soundness_model": whir_soundness_summary(spec, assumption="JohnsonBound"),
        }
        return iopp_bundle, iopp_res, meta

    def build_unified_bitvm_assert(
        self,
        vres: WhirVerificationResult,
        *,
        state_root_hex: str,
        control_proof_sha256: str,
        fresh_bundle_sha256: str,
        attested_payouts_sat: tuple[int, ...],
        wots_label_salt: str = "honest",
        target_coord: int = 1,
        corrupt_sumcheck_delta: int = 0,
        corrupt_sha_parent: bool = False,
        internal_key_assert: bytes = BIP341_NUMS_X,
        csv_blocks: int = CSV_CHALLENGE_BLOCKS,
        record_transition: bool = True,
    ) -> tuple[WhirBitVMAssertBundle, TapTreeOutput, TapTreeOutput, list[WotsPublicKey], dict[str, Any], AdapterTransitionResult]:
        """Authorize WHIR state attestation via `UnifiedAuthority` and compile BitVM2 WOTS+Tapscript trees."""
        payload = _canonical_payload(
            "SHRINCVM08/WHIR/STATE-ATTESTATION/v8",
            {
                "state_root_hex": state_root_hex,
                "control_proof_sha256": control_proof_sha256,
                "fresh_bundle_sha256": fresh_bundle_sha256,
                "attested_payouts_sat": list(attested_payouts_sat),
                "wots_label_salt": wots_label_salt,
            },
        )
        fencing_epoch = self.authority.current_fencing_epoch(self.handle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                self.handle.contract_key,
                self.domain,
                payload,
                inputs_sat=attested_payouts_sat,
                outputs_sat=attested_payouts_sat,
                fee_sat=0,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "whir_state_attestation", "fresh_bundle_sha256": fresh_bundle_sha256},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=self.handle.contract_key,
                    domain=self.domain,
                    payload=payload,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.domain,
        )

        # Build WHIR BitVM2 chunks binding the EXACT v8 `DomainTag` SHRINCS signature & scoped digest!
        chunks, sha_root = build_whir_bitvm_chunks(
            vres,
            claim_message=receipt.signing_message,
            shrincs_pubkey=receipt.public_key,
            shrincs_signature=receipt.signature,
            shrincs_ctx=receipt.context_bytes,
        )
        sc_chunks = [c for c in chunks if c.kind == "WHIR_SUMCHECK_ROUND"]
        sc_target = next((c for c in sc_chunks if c.inputs["stage"].startswith("whir_")), sc_chunks[0])
        sha_target = next(c for c in chunks if c.chunk_id == "WHIR_MERKLE_SHA256_00")

        claimed_val = int(sc_target.inputs["claimed_sum"][target_coord])
        h0_val = int(sc_target.inputs["h0"][target_coord])
        h1_val = int(sc_target.inputs["h1"][target_coord])
        if corrupt_sumcheck_delta != 0:
            claimed_val = (claimed_val + corrupt_sumcheck_delta) % KOALABEAR_P

        left16 = bytes.fromhex(sha_target.inputs["left16_hex"])
        right16 = bytes.fromhex(sha_target.inputs["right16_hex"])
        parent16 = bytes.fromhex(sha_target.claimed_output["parent16_hex"])
        if corrupt_sha_parent:
            parent16 = bytes([parent16[0] ^ 0x01]) + parent16[1:]

        patched_chunks: list[ChunkRecord] = []
        for ch in chunks:
            if ch.chunk_id == sc_target.chunk_id and corrupt_sumcheck_delta != 0:
                new_in = dict(ch.inputs)
                c_list = list(new_in["claimed_sum"])
                c_list[target_coord] = claimed_val
                new_in["claimed_sum"] = c_list
                patched_chunks.append(ChunkRecord(ch.chunk_id, ch.kind, new_in, ch.claimed_output))
            elif ch.chunk_id == sha_target.chunk_id and corrupt_sha_parent:
                patched_chunks.append(ChunkRecord(ch.chunk_id, ch.kind, ch.inputs, {"parent16_hex": parent16.hex()}))
            else:
                patched_chunks.append(ch)

        wots_seed = hashlib.sha256(
            f"SHRINCVM08/WHIR/WOTS/{self.session_id}/{wots_label_salt}".encode("ascii")
        ).digest()
        wots_pks: dict[str, WotsPublicKey] = {}
        wots_sigs: dict[str, WotsSignature] = {}
        for lbl, raw in (
            ("WHIR_SC:claimed", struct.pack(">I", claimed_val)),
            ("WHIR_SC:h0", struct.pack(">I", h0_val)),
            ("WHIR_SC:h1", struct.pack(">I", h1_val)),
            ("WHIR_SHA:left16", left16),
            ("WHIR_SHA:right16", right16),
            ("WHIR_SHA:parent16", parent16),
        ):
            kp = WotsKeypair(wots_seed, lbl, len(raw))
            wots_pks[lbl] = kp.public_key
            wots_sigs[lbl] = kp.sign(raw)

        total_links = sum(len(pk.pub_hashes) * 15 for pk in wots_pks.values())
        safety = audit_configuration_safety(wots_chain_bytes=32, wots_is_tweaked=False, total_chain_links=total_links)

        assert_bundle = WhirBitVMAssertBundle(
            claim_message_hex=receipt.signing_message_hex,
            shrincs_profile=receipt.profile_name,
            shrincs_pubkey_hex=receipt.public_key_hex,
            shrincs_slot=receipt.slot,
            shrincs_signature_hex=receipt.signature_hex,
            shrincs_sig_bytes=receipt.signature_bytes,
            sha256_merkle_root_hex=sha_root.hex(),
            chunks=tuple(patched_chunks),
            wots_pubkeys=wots_pks,
            wots_openings=wots_sigs,
            wots_safety_audit=safety,
        )

        # Verify zero-secret watcher parity
        watcher_report: WhirBitVMDisproveReport | None = self.watcher.audit(
            assert_bundle, reference_module=self.authority.reference_module
        )
        if corrupt_sumcheck_delta == 0 and not corrupt_sha_parent:
            assert watcher_report is None, f"honest WHIR bundle failed watcher audit: {watcher_report}"
        else:
            assert watcher_report is not None, "corrupted WHIR bundle escaped watcher audit"

        ordered_pks = [wots_pks[lbl] for lbl in ORDERED_WHIR_WOTS_LABELS]
        assert_c = compile_assert_wots_script(ordered_pks, self.op_xonly)
        funding_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_c.script)])
        assert_tree, compiled, cert = build_whir_skewed_taptree(
            wots_pks,
            self.comm_xonly,
            csv_blocks=csv_blocks,
            internal_key=internal_key_assert,
        )
        assert cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"

        garbled_demo = run_garbled_whir_sumcheck_demo(
            int(sc_target.inputs["claimed_sum"][target_coord]),
            int(sc_target.inputs["h0"][target_coord]),
            int(sc_target.inputs["h1"][target_coord]),
        )

        tree_meta = {
            "take_depth": len(assert_tree.merkle_paths["TAKE_TIMELOCK"]),
            "take_control_block_bytes": len(assert_tree.control_block("TAKE_TIMELOCK")),
            "total_leaves": len(assert_tree.leaves),
            "sumcheck_script_bytes": compiled["DISPROVE_WHIR_SUMCHECK_ADD"].size_bytes,
            "merkle_sha256_script_bytes": compiled["DISPROVE_WHIR_MERKLE_SHA256"].size_bytes,
            "resource_certificate_status": cert["status"],
            "bitvm_chunk_count": len(assert_bundle.chunks),
            "watcher_disprove_reason": watcher_report.reason if watcher_report is not None else None,
            "garbled_demo_ok": bool(
                garbled_demo["honest_valid_bit"] == 1
                and garbled_demo["forged_valid_bit"] == 0
                and garbled_demo["recovered_delta_matches"]
            ),
        }
        tr_res = AdapterTransitionResult(
            protocol=ProtocolId.WHIR,
            operation="whir_bitvm_assert_attestation",
            domain=self.domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts=tree_meta,
        )
        return assert_bundle, funding_tree, assert_tree, ordered_pks, tree_meta, tr_res


# ---------------------------------------------------------------------------
# 5. UTXORef V2 Unified Adapter (`ProtocolId.UTXOREF`)
# ---------------------------------------------------------------------------


class UtxoRefUnifiedAdapter:
    """UTXORef V2 freshness-bounded checkpointing, skewed assertion TapTree & Reserve Vault under `UnifiedAuthority`."""

    def __init__(
        self,
        authority: UnifiedAuthority,
        checker: StateTransitionInvariantChecker | None,
        *,
        session_id: str = "journey-01",
        network: str = "regtest",
        challenge_csv_blocks: int = 6,
        recovery_csv_blocks: int = 20,
        reserve_recovery_csv: int = 200,
        reserve_risk_margin: int = 20,
        quorum_sites: int = 3,
    ) -> None:
        self.authority = authority
        self.checker = checker
        self.session_id = session_id
        self.network = network
        self.utxoref_network = "bitcoin-regtest" if network == "regtest" else f"bitcoin-{network}"
        self.challenge_csv_blocks = challenge_csv_blocks
        self.recovery_csv_blocks = recovery_csv_blocks
        self.reserve_recovery_csv = reserve_recovery_csv
        self.reserve_risk_margin = reserve_risk_margin

        self.op_sec, self.op_xonly = _derive_synth_ecc(f"utxoref-op-{session_id}")
        self.ch_sec, self.ch_xonly = _derive_synth_ecc(f"utxoref-ch-{session_id}")
        self.gu_sec, self.gu_xonly = _derive_synth_ecc(f"utxoref-gu-{session_id}")
        self.contract_id_hex = hashlib.sha256(f"SHRINCVM08/UTXOREF/CONTRACT/{session_id}".encode("ascii")).hexdigest()

        self.domain = DomainTag(
            protocol=ProtocolId.UTXOREF,
            role="checkpoint_signer",
            network=network,
            contract_id=f"utxoref-v2-{session_id}",
        )
        self.handle: UnifiedKeyHandle = authority.register_contract(
            domain=self.domain,
            funding_txid=hashlib.sha256(f"SHRINCVM08/UTXOREF/FUND/{session_id}".encode("ascii")).hexdigest(),
            funding_vout=0,
            profile=CONTRACT_BITVM_600,
            component_policy="stateful_only",
            quorum_sites=quorum_sites,
        )

    def build_whir_attested_state_body(
        self,
        *,
        chain_genesis_hash: str,
        epoch_id: int,
        anchor_txid: str,
        anchor_vout: int,
        snapshot_height: int,
        snapshot_block_hash: str,
        long_payout_sats: int,
        short_payout_sats: int,
        long_addr: str,
        long_spk_hex: str,
        short_addr: str,
        short_spk_hex: str,
        clearing_addr: str,
        clearing_spk_hex: str,
        whir_control_sha256: str,
        whir_fresh_bundle_sha256: str,
        upstream_state_root_hex: str,
    ) -> dict[str, Any]:
        """Construct canonical UTXORef V2 state body committing WHIR-attested payouts `(long, short)`."""
        return {
            "network": self.utxoref_network,
            "chainGenesisHash": chain_genesis_hash,
            "contractId": self.contract_id_hex,
            "epochId": epoch_id,
            "snapshotHeight": snapshot_height,
            "snapshotBlockHash": snapshot_block_hash,
            "anchorOutpoint": {"txid": anchor_txid, "vout": anchor_vout},
            "marks": {
                "SHRINCVM08-USD-HEDGE": {
                    "price": 150_000,
                    "whirControlProofSha256": whir_control_sha256,
                    "whirFreshBundleSha256": whir_fresh_bundle_sha256,
                    "upstreamStateRootHex": upstream_state_root_hex,
                }
            },
            "pnlRows": [
                {
                    "rowId": f"row-long-e{epoch_id}",
                    "contractId": "SHRINCVM08-USD-HEDGE",
                    "longAddress": "acct_long",
                    "shortAddress": "acct_clearing",
                    "entryPrice": 0,
                    "closePrice": long_payout_sats,
                    "quantityUnits": 1,
                    "priceScale": 1,
                    "collateralSats": long_payout_sats,
                },
                {
                    "rowId": f"row-short-e{epoch_id}",
                    "contractId": "SHRINCVM08-USD-HEDGE",
                    "longAddress": "acct_short",
                    "shortAddress": "acct_clearing",
                    "entryPrice": 0,
                    "closePrice": short_payout_sats,
                    "quantityUnits": 1,
                    "priceScale": 1,
                    "collateralSats": short_payout_sats,
                },
            ],
            "settlementAddressMap": {
                "acct_long": {"address": long_addr, "scriptPubKeyHex": long_spk_hex},
                "acct_short": {"address": short_addr, "scriptPubKeyHex": short_spk_hex},
                "acct_clearing": {"address": clearing_addr, "scriptPubKeyHex": clearing_spk_hex},
            },
        }

    def sign_checkpoint_v2(
        self,
        state_body: Mapping[str, Any],
        *,
        settlement_fee_sat: int = 5_000,
        record_transition: bool = True,
    ) -> tuple[SignedStateCheckpointV2, AdapterTransitionResult]:
        """Sign canonical UTXORef V2 checkpoint via `UnifiedAuthority` (`ProtocolId.UTXOREF`, v8 `DomainTag`)."""
        norm = normalize_state_body_v2(state_body)
        msg_bytes = state_checkpoint_signing_bytes(norm)
        body_hash = utxoref_sha256_hex(msg_bytes)
        derived = derive_pnl_payouts_v2(norm)
        payout_amounts = tuple(int(p["amountSats"]) for p in derived["payouts"])

        fencing_epoch = self.authority.current_fencing_epoch(self.handle.contract_key)
        if record_transition and self.checker is not None:
            tr = self.checker.propose_transition(
                self.handle.contract_key,
                self.domain,
                msg_bytes,
                inputs_sat=(*payout_amounts, settlement_fee_sat),
                outputs_sat=payout_amounts,
                fee_sat=settlement_fee_sat,
                fencing_epoch=fencing_epoch,
                metadata={"operation": "utxoref_v2_checkpoint", "body_hash": body_hash},
            )
            apply_res = self.checker.apply_transition(tr)
            receipt = tr.receipt
        else:
            receipt = self.authority.sign(
                UnifiedSignRequest(
                    contract_key=self.handle.contract_key,
                    domain=self.domain,
                    payload=msg_bytes,
                    fencing_epoch=fencing_epoch,
                )
            )
            tr = None
            apply_res = None

        assert self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.domain,
            expected_payload=msg_bytes,
        )
        envelope = SignedStateCheckpointV2(
            signer_key_id=receipt.key_id,
            signer_pubkey_hex=receipt.public_key_hex,
            signer_profile=receipt.profile_name,
            signature_hex=receipt.signature_hex,
            signature_bytes=receipt.signature_bytes,
            leaf_height=receipt.leaf_height,
            leaf_index=receipt.leaf_index,
            slot=receipt.slot,
            tier=receipt.tier,
            scope_digest=receipt.scope_digest,
            body_hash=body_hash,
            body=norm,
        )
        return envelope, AdapterTransitionResult(
            protocol=ProtocolId.UTXOREF,
            operation="utxoref_v2_checkpoint_sign",
            domain=self.domain,
            receipt=receipt,
            transition=tr,
            apply_result=apply_res,
            artifacts={
                "body_hash": body_hash,
                "payout_total_sats": sum(payout_amounts),
                "fee_sat": settlement_fee_sat,
            },
        )

    def verify_unified_checkpoint(
        self,
        envelope: SignedStateCheckpointV2,
        receipt: UnifiedSignReceipt,
        *,
        expected_genesis_hash: str,
        current_height: int,
        max_age_blocks: int = DEFAULT_MAX_STATE_AGE_BLOCKS,
    ) -> dict[str, Any]:
        """Verify canonical v8 `DomainTag` SHRINCS checkpoint signature + freshness window."""
        body = normalize_state_body_v2(envelope.body)
        if body["network"] != utxoref_normalize_network(self.utxoref_network):
            return {"ok": False, "reason": "CHECKPOINT_NETWORK_MISMATCH"}
        if body["chainGenesisHash"] != assert_hex(expected_genesis_hash, 32, "expected_genesis_hash"):
            return {"ok": False, "reason": "CHECKPOINT_GENESIS_MISMATCH"}
        msg_bytes = state_checkpoint_signing_bytes(body)
        if utxoref_sha256_hex(msg_bytes) != envelope.body_hash:
            return {"ok": False, "reason": "STATE_BODY_HASH_MISMATCH"}
        if not self.authority.verify(
            receipt,
            require_upstream=self.authority.upstream_available,
            expected_domain=self.domain,
            expected_payload=msg_bytes,
        ):
            return {"ok": False, "reason": "UNIFIED_SHRINCS_VERIFY_FAILED"}
        age_blocks = int(current_height) - int(body["snapshotHeight"])
        if age_blocks < 0 or age_blocks > int(max_age_blocks):
            return {"ok": False, "reason": "STALE_OR_FUTURE_CHECKPOINT", "ageBlocks": age_blocks}
        return {
            "ok": True,
            "body": body,
            "bodyHash": envelope.body_hash,
            "ageBlocks": age_blocks,
            "signatureBytes": receipt.signature_bytes,
            "upstreamVerified": receipt.upstream_verified,
        }

    def build_assertion_template(
        self,
        envelope: SignedStateCheckpointV2,
        *,
        fee_sats: int = 5_000,
        use_skewed_taptree: bool = True,
    ) -> tuple[AssertionTemplateV2, dict[str, Any], dict[str, Any]]:
        """Build UTXORef V2 bound-predicate BitVM trace + skewed NUMS Assertion Template."""
        binding = build_settlement_trace_binding_v2(envelope, fee_sats)
        _, public_trace = build_standard_referee_circuit_v2(
            binding,
            wire_seed=hashlib.sha256(f"SHRINCVM08/UTXOREF/WIRES/{self.session_id}".encode("ascii")).digest(),
        )
        tmpl = build_bitvm_assertion_template_v2(
            network=self.utxoref_network,
            public_trace=public_trace,
            operator_xonly=self.op_xonly.hex(),
            challenger_xonly=self.ch_xonly.hex(),
            challenge_csv_blocks=self.challenge_csv_blocks,
            recovery_csv_blocks=self.recovery_csv_blocks,
            use_skewed_taptree=use_skewed_taptree,
        )
        return tmpl, public_trace, binding

    def finalize_unified_assertion_graph(
        self,
        *,
        template: AssertionTemplateV2,
        public_trace: Mapping[str, Any],
        envelope: SignedStateCheckpointV2,
        receipt: UnifiedSignReceipt,
        expected_genesis_hash: str,
        assertion_txid: str,
        assertion_vout: int,
        assertion_amount_sats: int,
        fee_sats: int,
        recovery_spk_hex: str,
        current_height: int,
        max_age_blocks: int = DEFAULT_MAX_STATE_AGE_BLOCKS,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Verify v8 checkpoint via `UnifiedAuthority`, then run 3-step BVM-4 ceremony & encode statement V0."""
        chk = self.verify_unified_checkpoint(
            envelope,
            receipt,
            expected_genesis_hash=expected_genesis_hash,
            current_height=current_height,
            max_age_blocks=max_age_blocks,
        )
        if not chk["ok"]:
            raise UtxoRefError(f"UNIFIED_UTXOREF_CHECKPOINT_INVALID:{chk['reason']}")

        binding = build_settlement_trace_binding_v2(envelope, fee_sats)
        if utxoref_canonical_json(public_trace["binding"]) != utxoref_canonical_json(binding):
            raise UtxoRefError("TRACE_BINDING_MISMATCH")

        atxid = assert_hex(assertion_txid, 32, "assertion_txid")
        avout = utxoref_to_u32(assertion_vout, "assertion_vout")
        aamt = utxoref_to_u64(assertion_amount_sats, "assertion_amount_sats")
        if str(aamt) != binding["assertionAmountSats"]:
            raise UtxoRefError(f"ASSERTION_AMOUNT_MISMATCH:{aamt}!={binding['assertionAmountSats']}")

        derived = derive_pnl_payouts_v2(chk["body"])
        outpoint_rec = {
            "txid": atxid,
            "vout": avout,
            "amountSats": str(aamt),
            "scriptPubKeyHex": template.p2tr_script_pubkey_hex,
        }
        commitment = build_utxoref_commitment_v2(
            network=template.network,
            chain_genesis_hash=chk["body"]["chainGenesisHash"],
            contract_id=chk["body"]["contractId"],
            epoch_id=chk["body"]["epochId"],
            funding_outpoints=[outpoint_rec],
            payouts=derived["payouts"],
            fee_sats=fee_sats,
            state_checkpoint_hash=chk["bodyHash"],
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

        rec_val = aamt - fee_sats
        if rec_val < MIN_PAYOUT_SATS:
            raise UtxoRefError("RECOVERY_BELOW_DUST")
        rec_spk = assert_hex_any(recovery_spk_hex, "recovery_spk_hex")
        rec_outputs = [{"valueSats": str(rec_val), "scriptPubKeyHex": rec_spk}]
        rec_unsigned_hex, rec_txid = build_unsigned_settlement_tx_hex(
            atxid, avout, template.recovery_csv_blocks, rec_outputs
        )
        rec_vin = [TxIn(atxid, avout, sequence=template.recovery_csv_blocks)]
        rec_vout = [TxOut(rec_val, bytes.fromhex(rec_spk))]
        rec_leaf = template.taptree.leaves["recovery"]
        rec_sighash = taproot_sighash(2, rec_vin, rec_vout, [prevout], 0, leaf_hash=rec_leaf.leaf_hash)

        ubody = {
            "kind": "utxoref_bitvm_assertion_graph_unsigned_v2",
            "version": UTXOREF_VERSION,
            "templateHash": template.template_hash,
            "assertionOutpoint": outpoint_rec,
            "commitment": commitment,
            "settlementTxid": settle_txid,
            "settlementUnsignedTxHex": settle_unsigned_hex,
            "settlementSighash": settle_sighash.hex(),
            "recoveryTxid": rec_txid,
            "recoveryUnsignedTxHex": rec_unsigned_hex,
            "recoverySighash": rec_sighash.hex(),
            "recoveryFeeSats": str(fee_sats),
            "recoveryScriptPubKeyHex": rec_spk,
        }
        unsigned_graph = {
            **ubody,
            "unsignedGraphHash": utxoref_sha256_hex(_TAG_UNSIGNED_GRAPH + utxoref_canonical_json(ubody).encode("utf-8")),
        }

        ch_sig_pkg = challenger_sign_assertion_graph_v2(
            unsigned_graph, template, public_trace, challenger_secret=self.ch_sec
        )
        graph = operator_finalize_assertion_graph_v2(
            unsigned_graph, ch_sig_pkg, template, operator_secret=self.op_sec
        )
        stmt_v0 = encode_settlement_statement_v0(
            network=template.network,
            chain_genesis_hash=expected_genesis_hash,
            contract_id=self.contract_id_hex,
            commitment_hash=graph["commitment"]["commitmentHash"],
            assertion_txid=atxid,
            assertion_vout=avout,
            settlement_txid=graph["settlementPath"]["txMetrics"]["txid"],
            epoch_id=int(chk["body"]["epochId"]),
            program_hash=hashlib.sha256(b"SHRINCVM08-UNIFIED-UTXOREF-PROGRAM-V8").hexdigest(),
            verifying_key_hash=hashlib.sha256(self.handle.public_key).hexdigest(),
            policy_hash=hashlib.sha256(template.template_hash.encode("ascii")).hexdigest(),
        )
        return graph, stmt_v0

    def build_reserve_vault(self, binding_hash: str) -> dict[str, Any]:
        """Build deterministic NUMS-keyed `TaprootReserveVault` bound to `binding_hash`."""
        return build_reserve_vault_template(
            network=self.utxoref_network,
            operator_xonly=self.op_xonly.hex(),
            guardian_xonly=self.gu_xonly.hex(),
            recovery_csv_delay=self.reserve_recovery_csv,
            binding_hash=binding_hash,
        )

    def build_reserve_vault_guardian_spend(
        self,
        vault_template: Mapping[str, Any],
        *,
        vault_txid: str,
        vault_vout: int,
        vault_prevout: PrevOut,
        dest_spk: bytes,
        fee_sats: int = 2_000,
    ) -> dict[str, Any]:
        """Build immediate operator + guardian spend of the NUMS `TaprootReserveVault`."""
        v_tree: TapTreeOutput = vault_template["taptree"]
        lf = v_tree.leaves["immediate-operator-guardian"]
        vin = [TxIn(vault_txid, vault_vout, sequence=0xFFFFFFFD)]
        vout = [TxOut(vault_prevout.value_sat - fee_sats, dest_spk)]
        sh = taproot_sighash(2, vin, vout, [vault_prevout], 0, leaf_hash=lf.leaf_hash)
        op_sig = schnorr_sign(sh, self.op_sec)
        gu_sig = schnorr_sign(sh, self.gu_sec)
        return tx_metrics(
            2, vin, vout, [[gu_sig, op_sig, lf.script, v_tree.control_block("immediate-operator-guardian")]]
        )

    def audit_reserve_vault(
        self,
        vault_template: Mapping[str, Any],
        *,
        vault_txid: str,
        vault_vout: int,
        expected_amount_sats: int,
        observed_at_height: int,
        current_height: int,
        txout_info: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        return verify_reserve_vault_on_chain(
            template=vault_template,
            funding_txid=vault_txid,
            funding_vout=vault_vout,
            expected_amount_sats=expected_amount_sats,
            observed_at_height=observed_at_height,
            current_height=current_height,
            txout_info=txout_info,
            recovery_risk_margin_blocks=self.reserve_risk_margin,
        )


__all__ = [
    "AdapterTransitionResult",
    "ArkUnifiedAdapter",
    "LnDlcUnifiedAdapter",
    "ORDERED_WHIR_WOTS_LABELS",
    "RubinStateUnifiedAdapter",
    "UnifiedOracleAttestation",
    "UnifiedOracleVote",
    "UtxoRefUnifiedAdapter",
    "WhirUnifiedAdapter",
]
