"""Domain types, enums, and immutable structures for Ark on SHRINCVM.

Incorporates protocol conventions from Bark/Arke, vtxo-exit-proof, vtxo-claim-export,
and ark-lightning-boundary into a zero-dependency SHRINCVM Python model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any

from shrincvm.bitvm.taproot import TapTreeOutput
from state.profiles import AsymmetricKeypair, FxmssProfile


class ArkError(ValueError):
    """Base error raised on invalid Ark protocol transitions or verification failures."""


class ClaimRole(IntEnum):
    """VTXO Taproot leaf-role codes aligned with vtxo-claim-export v1 ABI."""

    COOPERATIVE_ROUND = 1
    OWNER_CSV_EXIT = 2
    ASP_FORFEIT_GUARD = 3
    DLC_VIRTUAL_CET_SETTLEMENT = 4
    UTXOREF_CHALLENGE_PUBLICATION = 5


class SiblingSide(IntEnum):
    """Taproot Merkle sibling side codes (leaf-to-root: 0=right, 1=left)."""

    RIGHT = 0
    LEFT = 1


class ExitState(str, Enum):
    """Unilateral exit lifecycle states aligned with Bark/Arke exit tracking."""

    START = "start"
    PROCESSING = "processing"
    AWAITING_DELTA = "awaiting_delta"
    CLAIMABLE = "claimable"
    CLAIMED = "claimed"
    VTXO_ALREADY_SPENT = "vtxo_already_spent"


class VtxoStatus(str, Enum):
    """Spend status of a Virtual Transaction Output (VTXO)."""

    SPENDABLE = "spendable"
    FORFEITED = "forfeited"
    OOR_SPENT = "oor_spent"
    EXITED = "exited"
    EXPIRED_SWEPT = "expired_swept"


class VtxoHealthPriority(str, Enum):
    """VTXO expiration health urgency aligned with Arke VTXOHealth."""

    NORMAL = "normal"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ArkRoundConfig:
    """Protocol parameters governing an Ark round and its VTXO tree."""

    network: str = "regtest"
    exit_delta_blocks: int = 6
    round_expiry_offset: int = 12
    fee_per_hop_sat: int = 500
    connector_sat: int = 10_000
    vtxo_health_threshold_blocks: int = 4
    max_money_sat: int = 2_100_000_000_000_000

    def __post_init__(self) -> None:
        if self.network not in ("mainnet", "testnet", "signet", "regtest"):
            raise ArkError(f"INVALID_NETWORK:{self.network}")
        if self.exit_delta_blocks < 1 or self.exit_delta_blocks > 0xFFFF:
            raise ArkError(f"INVALID_EXIT_DELTA:{self.exit_delta_blocks}")
        if self.round_expiry_offset <= self.exit_delta_blocks:
            raise ArkError("ROUND_EXPIRY_MUST_EXCEED_EXIT_DELTA")
        if self.fee_per_hop_sat < 0 or self.connector_sat < 546:
            raise ArkError("INVALID_FEE_OR_CONNECTOR_SAT")


@dataclass(frozen=True)
class ArkParticipant:
    """An Ark participant (ASP or user) holding a SHRINCS PQ keypair and synthetic Taproot key."""

    name: str
    role: str  # "asp" or "user"
    profile: FxmssProfile
    shrincs_keypair: AsymmetricKeypair
    ecc_seckey: bytes  # 32B synthetic secp256k1 scalar (for BIP-341 Tapscript compatibility)
    ecc_xonly: bytes   # 32B x-only pubkey

    @property
    def shrincs_pubkey(self) -> bytes:
        return self.shrincs_keypair.public_key

    @property
    def key_id(self) -> str:
        return self.shrincs_keypair.key_id


@dataclass(frozen=True)
class BoardingIntent:
    """Signed user request to board funds into an Ark round pool."""

    participant_name: str
    amount_sat: int
    funding_txid: str
    funding_vout: int
    owner_shrincs_pubkey_hex: str
    owner_xonly_hex: str
    shrincs_signature_hex: str
    shrincs_slot: int
    shrincs_tier: str
    shrincs_sig_bytes: int
    scope_digest: str
    transcript_sha256: str


@dataclass(frozen=True)
class TreeTxNode:
    """One pre-signed off-chain transaction in the binary VTXO transaction tree or OOR chain."""

    node_id: str
    level: int  # 0 = root split, 1 = branch, 2+ = OOR hops
    parent_txid: str
    parent_vout: int
    parent_amount_sat: int
    parent_script_pubkey_hex: str
    txid: str
    wtxid: str
    raw_hex: str
    vsize: int
    weight: int
    outputs: tuple[tuple[int, str], ...]  # tuple of (value_sat, script_pubkey_hex)
    cosigner_names: tuple[str, ...]
    shrincs_attestation_hex: str
    shrincs_slot: int


@dataclass(frozen=True)
class ConnectorOutput:
    """One output in an ASP's round-bound Connector Output Chain."""

    round_id: str
    index: int
    txid: str
    vout: int
    amount_sat: int
    script_pubkey_hex: str
    raw_tx_hex: str
    tx_vsize: int
    taptree: TapTreeOutput


@dataclass
class VtxoRecord:
    """Mutable ledger view of a single Ark Virtual Transaction Output (VTXO)."""

    vtxo_id: str  # canonical "txid:vout" outpoint
    round_id: str
    owner_name: str
    owner_shrincs_pubkey_hex: str
    owner_xonly_hex: str
    asp_xonly_hex: str
    txid: str
    vout: int
    amount_sat: int
    script_pubkey_hex: str
    exit_delta: int
    expiry_height: int
    is_oor: bool
    parent_vtxo_id: str | None
    taptree: TapTreeOutput
    taptree_resource_cert: dict[str, Any]
    anchor_txid: str
    anchor_vout: int
    anchor_amount_sat: int
    anchor_script_pubkey_hex: str
    exit_path_node_ids: tuple[str, ...]
    exit_path_output_indices: tuple[int, ...]
    status: VtxoStatus = VtxoStatus.SPENDABLE
    exit_state: ExitState = ExitState.START
    forfeit_txid: str | None = None
    oor_child_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ForfeitBundle:
    """Atomic 2-input Forfeit transaction tying an old VTXO to a new round's Connector output."""

    old_vtxo_id: str
    old_round_id: str
    new_round_id: str
    connector_txid: str
    connector_vout: int
    connector_amount_sat: int
    forfeit_txid: str
    forfeit_wtxid: str
    forfeit_raw_hex: str
    forfeit_vsize: int
    payout_sat: int
    asp_reclaim_spk_hex: str
    user_forfeit_sig_hex: str
    asp_forfeit_sig_hex: str
    user_shrincs_sig_hex: str
    user_shrincs_slot: int
    user_shrincs_tier: str
    user_shrincs_sig_bytes: int
    forfeit_transcript_sha256: str


@dataclass(frozen=True)
class OorSpendRecord:
    """Out-of-Round (Arkoor) instant virtual transfer record."""

    oor_id: str
    parent_vtxo_id: str
    child_vtxo_id: str
    sender_name: str
    recipient_name: str
    amount_sat: int
    fee_sat: int
    change_vtxo_id: str | None
    oor_txid: str
    oor_raw_hex: str
    oor_vsize: int
    sender_shrincs_sig_hex: str
    sender_shrincs_slot: int
    sender_shrincs_tier: str
    sender_shrincs_sig_bytes: int
    asp_shrincs_sig_hex: str
    asp_shrincs_slot: int
    state_epoch: int
    state_root_before_hex: str
    state_root_after_hex: str


@dataclass(frozen=True)
class ExitChainOutput:
    """Transaction output descriptor matching vtxo-exit-proof's Output struct."""

    txid: str
    vout: int
    amount_sat: int
    script_pubkey_hex: str


@dataclass(frozen=True)
class ExitChainHop:
    """One signed transaction in a VTXO's unilateral exit chain."""

    raw_hex: str
    output_index: int
    txid: str
    vsize: int


@dataclass(frozen=True)
class ExitChainProof:
    """Exported unilateral exit chain from confirmed round anchor to leaf VTXO."""

    vtxo_id: str
    round_id: str
    anchor: ExitChainOutput
    transactions: tuple[ExitChainHop, ...]
    vtxo: ExitChainOutput
    exit_delta: int
    expiry_height: int


@dataclass(frozen=True)
class VtxoClaimManifest:
    """Deterministic Taproot claim commitment aligned with vtxo-claim-export v1."""

    vtxo_id: str
    manifest_id_hex: str
    taproot_root_hex: str
    selected_leaf_hash_hex: str
    selected_leaf_role: ClaimRole
    path_commitment_hex: str
    siblings: tuple[tuple[str, int], ...]  # (sibling_hash_hex, side_code) leaf-to-root
    settlement_hash_hex: str
    amount_sat: int
    exit_delta: int
    merkle_root_reconstructed_ok: bool


@dataclass(frozen=True)
class VtxoHealthReport:
    """Expiration health summary for a wallet's VTXOs aligned with Arke VTXOHealth."""

    current_height: int
    threshold_blocks: int
    expired_vtxo_ids: tuple[str, ...]
    expiring_soon_vtxo_ids: tuple[str, ...]
    healthy_vtxo_ids: tuple[str, ...]
    total_expired_sat: int
    total_expiring_soon_sat: int
    priority: VtxoHealthPriority


@dataclass(frozen=True)
class VhtlcTerms:
    """Direction-neutral Arkade-Lightning VHTLC terms aligned with ark-lightning-boundary."""

    direction: str  # "send" or "receive"
    swap_id: str
    payment_hash_hex: str
    invoice_sats: int
    htlc_sats: int
    fee_sats: int
    refund_locktime: int
    arm_by: int
    htlc_sender: str    # "wallet" or "counterparty"
    htlc_receiver: str  # "wallet" or "counterparty"
    htlc_spk_hex: str
    htlc_address: str


@dataclass(frozen=True)
class VhtlcBoundaryView:
    """Direction-neutral swap phase/move/wallet-effect projection."""

    direction: str
    swap_id: str
    payment_hash_hex: str
    phase: str  # in_flight | claimable | claim_submitted | blocked | completed | reverted | failed
    terminal: bool
    move: str   # none | wait | claim | refund
    wallet_effect: str | None  # debited | credited | none | unknown (terminal only)
    deadline_at: int | None
    deadline_then: str | None
    ended_by: tuple[str, ...]
    reason: str | None = None
