"""Lightning Channel + Embedded DLC Sub-Channel natively powered by SHRINCS stateful keys.

Combines SatsHedgeZero's `shz-dlc::LnDlcSubchannel` and `shz-pq-channel::LabChannel` with
SHRINCVM's stateful PQ infrastructure:
- `CONTRACT_BITVM_600` (2 primary 564 B + 8 crash-reserve 596 B -> ALL 10 leaves < 600 B!)
  for per-contract/subchannel state commitments, plus `WALLET_SINGLE_UTXO_600` (548..596 B hot)
  for channel funding/settlement addresses.
- `DurableStateWAL` per-channel/DLC `ContractScope` enforcing strict Store-then-Sign and
  automatic asymmetric crash-reserve escalation (zero fallback to 5,777 B stateless on crashes!).
- Monotonic commitment state numbers with predecessor SHA-256 chaining (`shz-pq-channel`),
  revocation hashlock exchange on every state transition, cooperative close / mutual rollover
  (0 L1 CETs, 0 protocol fee), unilateral force-close -> Split/Buffer tx -> PQ oracle-unlocked
  CET settlement, revoked-state cheat penalty detection, and SHRINCS leaf-reuse equivocation
  proof extraction!
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from state.bitvm_bridge import extract_equivocation_preimage_from_sigs
from state.profiles import (
    AsymmetricKeypair,
    CONTRACT_BITVM_600,
    FxmssProfile,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
)
from state.storage import ContractScope, DurableStateWAL
from state.wallet import ShrincsEquivocationProof, detect_shrincs_equivocation

from .oracle import PqOracleAnnouncement, PqOracleAttestation, verify_pq_oracle_attestation
from .payoff import (
    CompressedCetRange,
    InverseContractSpec,
    PayoutSplit,
    compress_cet_ranges,
    lookup_cet_for_price,
)

CHANNEL_SHRINCS_CTX = b"SHZ/SHRINCVM/LnDlcChannel/v1"


class ChannelError(ValueError):
    """Raised when an LN-DLC channel transition, revocation, or SHRINCS invariant is violated."""


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class RevocationKeyPair:
    """Per-commitment-state revocation preimage (`secret`) and on-chain `OP_SHA256` lock (`digest`)."""

    state_num: int
    secret: bytes  # 32B
    digest: bytes  # 32B SHA-256(secret)


def derive_revocation_pair(peer_rev_seed32: bytes, channel_id32: bytes, state_num: int) -> RevocationKeyPair:
    secret = hmac.new(
        peer_rev_seed32,
        b"SHZ/SHRINCVM/Revocation/v1\x00" + channel_id32 + struct.pack("<Q", state_num),
        hashlib.sha256,
    ).digest()
    return RevocationKeyPair(state_num=state_num, secret=secret, digest=_sha256(secret))


@dataclass(frozen=True)
class PeerChannelSigner:
    """One counterparty's SHRINCS stateful signer + `DurableStateWAL` + revocation seed."""

    role: str  # "long" or "short"
    keypair: AsymmetricKeypair
    funding_keypair: AsymmetricKeypair
    wal: DurableStateWAL
    scope: ContractScope
    revocation_seed: bytes  # 32B
    reference_module: Any = None

    @classmethod
    def create(
        cls,
        role: str,
        seed_label: bytes,
        wal_dir: Path,
        funding_txid_hex: str,
        funding_vout: int,
        contract_id: str,
        *,
        profile: FxmssProfile = CONTRACT_BITVM_600,
        funding_profile: FxmssProfile = WALLET_SINGLE_UTXO_600,
        network: str = "regtest",
        reference_module: Any = None,
    ) -> "PeerChannelSigner":
        if role not in ("long", "short"):
            raise ChannelError(f"BAD_ROLE:{role}")
        seed48 = _sha256(b"SHZ/PEER/SK1/" + seed_label) + _sha256(b"SHZ/PEER/SK2/" + seed_label)[:16]
        f_seed48 = _sha256(b"SHZ/PEER/FSK1/" + seed_label) + _sha256(b"SHZ/PEER/FSK2/" + seed_label)[:16]
        rev_seed = _sha256(b"SHZ/PEER/REV/" + seed_label)
        kp = fxmss_profile_keygen(seed48, profile, reference_module=reference_module, enable_stateless=False)
        f_kp = fxmss_profile_keygen(f_seed48, funding_profile, reference_module=reference_module, enable_stateless=False)
        scope = ContractScope(
            network=network,
            funding_txid=funding_txid_hex,
            funding_vout=funding_vout,
            contract_id=f"{contract_id}:{role}",
            component_policy="stateful_only",
        )
        wal = DurableStateWAL(wal_dir / role, kp.key_id, profile, scope)
        return cls(
            role=role,
            keypair=kp,
            funding_keypair=f_kp,
            wal=wal,
            scope=scope,
            revocation_seed=rev_seed,
            reference_module=reference_module,
        )

    def sign_state_message(
        self,
        message: bytes,
        *,
        simulate_crash_after_reserve: bool = False,
        prefer_reserve_tier: bool = False,
    ) -> tuple[bytes, int, str]:
        """Store-then-Sign via `DurableStateWAL` (verifying against upstream `shrincs_verify`)."""
        lease = self.wal.reserve_for_sign(
            message,
            CHANNEL_SHRINCS_CTX,
            self.scope,
            allow_stateless_fallback=False,
            prefer_reserve_tier=prefer_reserve_tier,
        )
        if simulate_crash_after_reserve:
            raise ChannelError("SIMULATED_CRASH_AFTER_WAL_RESERVE")
        if lease.reused_cached_signature is not None:
            sig = lease.reused_cached_signature
        else:
            sig = fxmss_profile_sign_stateful(self.keypair, lease.slot, message, CHANNEL_SHRINCS_CTX)
            self.wal.commit_release(lease, sig)
        assert fxmss_profile_verify_stateful(message, sig, CHANNEL_SHRINCS_CTX, self.keypair.public_key)
        if self.reference_module is not None:
            assert self.reference_module.shrincs_verify(message, sig, CHANNEL_SHRINCS_CTX, self.keypair.public_key)
        return sig, lease.slot, lease.tier

    def sign_malicious_reuse_leaf(self, message: bytes, forced_slot: int) -> bytes:
        """Adversarial test helper: bypasses WAL to double-sign using `forced_slot`."""
        sig = fxmss_profile_sign_stateful(self.keypair, forced_slot, message, CHANNEL_SHRINCS_CTX)
        if self.reference_module is not None:
            assert self.reference_module.shrincs_verify(message, sig, CHANNEL_SHRINCS_CTX, self.keypair.public_key)
        return sig


@dataclass(frozen=True)
class ChannelCommitmentState:
    """Monotonic, predecessor-chained Lightning commitment state with optional embedded DLC."""

    channel_id_hex: str
    state_num: int
    predecessor_hex: str
    operation: str  # "fund", "dlc_open", "dlc_rollover", "coop_close", "force_close"
    capacity_sats: int
    long_free_sats: int
    short_free_sats: int
    dlc_locked_sats: int
    fee_reserve_sats: int
    active_dlc_id: str | None
    active_dlc_plan_hash_hex: str | None
    buffer_txid_hex: str | None
    revocation_hash_long_hex: str
    revocation_hash_short_hex: str
    mark_price_usd: int | None = None

    def validate_conservation(self) -> None:
        total = self.long_free_sats + self.short_free_sats + self.dlc_locked_sats + self.fee_reserve_sats
        if total != self.capacity_sats:
            raise ChannelError(f"BALANCE_CONSERVATION_VIOLATION:{total}!={self.capacity_sats}")
        if min(self.long_free_sats, self.short_free_sats, self.dlc_locked_sats, self.fee_reserve_sats) < 0:
            raise ChannelError("NEGATIVE_BALANCE_COMPONENT")

    def canonical_bytes(self) -> bytes:
        return b"SHZ/SHRINCVM/CommitmentState/v1\x00" + _canonical_json(
            {
                "channel_id": self.channel_id_hex,
                "state_num": self.state_num,
                "predecessor": self.predecessor_hex,
                "operation": self.operation,
                "capacity_sats": self.capacity_sats,
                "long_free_sats": self.long_free_sats,
                "short_free_sats": self.short_free_sats,
                "dlc_locked_sats": self.dlc_locked_sats,
                "fee_reserve_sats": self.fee_reserve_sats,
                "active_dlc_id": self.active_dlc_id,
                "active_dlc_plan_hash": self.active_dlc_plan_hash_hex,
                "buffer_txid": self.buffer_txid_hex,
                "revocation_hash_long": self.revocation_hash_long_hex,
                "revocation_hash_short": self.revocation_hash_short_hex,
                "mark_price_usd": self.mark_price_usd,
            }
        )

    @property
    def digest_hex(self) -> str:
        return _sha256(self.canonical_bytes()).hex()


@dataclass(frozen=True)
class SignedCommitmentState:
    state: ChannelCommitmentState
    long_sig: bytes
    short_sig: bytes
    long_slot: int
    short_slot: int
    long_tier: str
    short_tier: str

    @property
    def sig_bytes(self) -> tuple[int, int]:
        return len(self.long_sig), len(self.short_sig)


@dataclass(frozen=True)
class EmbeddedDlcSubchannel:
    """Active DLC subchannel carved out of a Lightning commitment's Buffer/Split transaction."""

    dlc_id: str
    spec: InverseContractSpec
    announcement: PqOracleAnnouncement
    cet_ranges: tuple[CompressedCetRange, ...]
    buffer_txid_hex: str
    buffer_vout: int
    opened_at_state_num: int
    status: str = "active"  # "active", "cooperatively_closed", "rolled_over", "settled_on_chain_cet", "refunded"


@dataclass(frozen=True)
class PenaltySweepVerdict:
    """Result of catching a cheater broadcasting a revoked Lightning commitment state."""

    cheater_role: str
    revoked_state_num: int
    latest_state_num: int
    revocation_secret_hex: str
    revocation_hash_hex: str
    preimage_matches_onchain_lock: bool
    slashed_cheater_sats: int
    honest_total_recovered_sats: int


class LnDlcChannel:
    """Complete 2-party SatsHedgeZero LN-DLC channel running natively on SHRINCS stateful keys."""

    def __init__(
        self,
        channel_id: bytes,
        funding_txid_hex: str,
        funding_vout: int,
        capacity_sats: int,
        fee_reserve_sats: int,
        long_signer: PeerChannelSigner,
        short_signer: PeerChannelSigner,
        *,
        csv_delay_blocks: int = 10,
        reference_module: Any = None,
    ) -> None:
        if len(channel_id) != 32:
            raise ChannelError("channel_id must be 32 bytes")
        if capacity_sats <= fee_reserve_sats or fee_reserve_sats < 0:
            raise ChannelError("invalid capacity_sats or fee_reserve_sats")
        self.channel_id = channel_id
        self.channel_id_hex = channel_id.hex()
        self.funding_txid_hex = funding_txid_hex
        self.funding_vout = funding_vout
        self.capacity_sats = capacity_sats
        self.fee_reserve_sats = fee_reserve_sats
        self.csv_delay_blocks = csv_delay_blocks
        self.long_signer = long_signer
        self.short_signer = short_signer
        self.reference_module = reference_module

        self.history: list[SignedCommitmentState] = []
        self.active_dlc: EmbeddedDlcSubchannel | None = None
        self.closed: bool = False
        self.close_mode: str | None = None
        # Watchtower revocation stores: state_num -> revealed revocation secret of the counterparty!
        self.long_watchtower_revocations: dict[int, bytes] = {}   # secrets to punish Short
        self.short_watchtower_revocations: dict[int, bytes] = {}  # secrets to punish Long

    @property
    def latest(self) -> SignedCommitmentState:
        if not self.history:
            raise ChannelError("CHANNEL_NOT_FUNDED")
        return self.history[-1]

    def _verify_signed_commitment(self, signed: SignedCommitmentState) -> None:
        signed.state.validate_conservation()
        msg = signed.state.canonical_bytes()
        if not fxmss_profile_verify_stateful(msg, signed.long_sig, CHANNEL_SHRINCS_CTX, self.long_signer.keypair.public_key):
            raise ChannelError("INVALID_LONG_SHRINCS_SIGNATURE")
        if not fxmss_profile_verify_stateful(msg, signed.short_sig, CHANNEL_SHRINCS_CTX, self.short_signer.keypair.public_key):
            raise ChannelError("INVALID_SHORT_SHRINCS_SIGNATURE")
        if self.reference_module is not None:
            if not self.reference_module.shrincs_verify(
                msg, signed.long_sig, CHANNEL_SHRINCS_CTX, self.long_signer.keypair.public_key
            ):
                raise ChannelError("UPSTREAM_VERIFY_FAILED_LONG")
            if not self.reference_module.shrincs_verify(
                msg, signed.short_sig, CHANNEL_SHRINCS_CTX, self.short_signer.keypair.public_key
            ):
                raise ChannelError("UPSTREAM_VERIFY_FAILED_SHORT")

    def _advance_state(
        self,
        state: ChannelCommitmentState,
        *,
        revoke_previous: bool = True,
    ) -> SignedCommitmentState:
        if self.closed:
            raise ChannelError("CHANNEL_ALREADY_CLOSED")
        state.validate_conservation()
        if not self.history:
            if state.state_num != 0 or state.predecessor_hex != "00" * 32:
                raise ChannelError("GENESIS_STATE_MUST_BE_NUM_0")
        else:
            prev = self.latest.state
            if state.state_num != prev.state_num + 1 or state.predecessor_hex != prev.digest_hex:
                raise ChannelError("NON_MONOTONIC_OR_BROKEN_PREDECESSOR")

        msg = state.canonical_bytes()
        l_sig, l_slot, l_tier = self.long_signer.sign_state_message(msg)
        s_sig, s_slot, s_tier = self.short_signer.sign_state_message(msg)
        signed = SignedCommitmentState(
            state=state,
            long_sig=l_sig,
            short_sig=s_sig,
            long_slot=l_slot,
            short_slot=s_slot,
            long_tier=l_tier,
            short_tier=s_tier,
        )
        self._verify_signed_commitment(signed)

        # Exchange revocation preimages for previous state before committing new state!
        if revoke_previous and self.history:
            prev_num = self.latest.state.state_num
            prev_l_rev = derive_revocation_pair(self.long_signer.revocation_seed, self.channel_id, prev_num)
            prev_s_rev = derive_revocation_pair(self.short_signer.revocation_seed, self.channel_id, prev_num)
            assert prev_l_rev.digest.hex() == self.latest.state.revocation_hash_long_hex
            assert prev_s_rev.digest.hex() == self.latest.state.revocation_hash_short_hex
            self.short_watchtower_revocations[prev_num] = prev_l_rev.secret
            self.long_watchtower_revocations[prev_num] = prev_s_rev.secret

        self.history.append(signed)
        return signed

    def fund(self, initial_long_sats: int, initial_short_sats: int) -> SignedCommitmentState:
        """Commit state 0 (channel funding commitment)."""
        if self.history:
            raise ChannelError("CHANNEL_ALREADY_FUNDED")
        rev_l = derive_revocation_pair(self.long_signer.revocation_seed, self.channel_id, 0)
        rev_s = derive_revocation_pair(self.short_signer.revocation_seed, self.channel_id, 0)
        st = ChannelCommitmentState(
            channel_id_hex=self.channel_id_hex,
            state_num=0,
            predecessor_hex="00" * 32,
            operation="fund",
            capacity_sats=self.capacity_sats,
            long_free_sats=initial_long_sats,
            short_free_sats=initial_short_sats,
            dlc_locked_sats=0,
            fee_reserve_sats=self.fee_reserve_sats,
            active_dlc_id=None,
            active_dlc_plan_hash_hex=None,
            buffer_txid_hex=None,
            revocation_hash_long_hex=rev_l.digest.hex(),
            revocation_hash_short_hex=rev_s.digest.hex(),
        )
        return self._advance_state(st, revoke_previous=False)

    def open_embedded_dlc(
        self,
        dlc_id: str,
        spec: InverseContractSpec,
        announcement: PqOracleAnnouncement,
    ) -> tuple[SignedCommitmentState, EmbeddedDlcSubchannel]:
        """Carve `spec.long_margin_sats + spec.short_margin_sats` into an embedded DLC subchannel."""
        if self.active_dlc is not None and self.active_dlc.status == "active":
            raise ChannelError("ACTIVE_DLC_ALREADY_OPEN")
        spec.validate_v0()
        announcement.verify_matrix()
        prev = self.latest.state
        if spec.long_margin_sats > prev.long_free_sats or spec.short_margin_sats > prev.short_free_sats:
            raise ChannelError("INSUFFICIENT_CHANNEL_BALANCE_FOR_DLC_MARGIN")

        next_num = prev.state_num + 1
        buffer_txid = _sha256(
            b"SatsHedgeZero/BufferTxid/v1\x00"
            + self.channel_id
            + dlc_id.encode("ascii")
            + struct.pack("<Q", next_num)
        ).hex()
        rev_l = derive_revocation_pair(self.long_signer.revocation_seed, self.channel_id, next_num)
        rev_s = derive_revocation_pair(self.short_signer.revocation_seed, self.channel_id, next_num)

        st = ChannelCommitmentState(
            channel_id_hex=self.channel_id_hex,
            state_num=next_num,
            predecessor_hex=prev.digest_hex,
            operation="dlc_open",
            capacity_sats=self.capacity_sats,
            long_free_sats=prev.long_free_sats - spec.long_margin_sats,
            short_free_sats=prev.short_free_sats - spec.short_margin_sats,
            dlc_locked_sats=spec.total_collateral_sats,
            fee_reserve_sats=self.fee_reserve_sats,
            active_dlc_id=dlc_id,
            active_dlc_plan_hash_hex=announcement.plan_hash.hex(),
            buffer_txid_hex=buffer_txid,
            revocation_hash_long_hex=rev_l.digest.hex(),
            revocation_hash_short_hex=rev_s.digest.hex(),
            mark_price_usd=spec.entry_price_usd,
        )
        signed = self._advance_state(st, revoke_previous=True)
        sub = EmbeddedDlcSubchannel(
            dlc_id=dlc_id,
            spec=spec,
            announcement=announcement,
            cet_ranges=announcement.cet_ranges,
            buffer_txid_hex=buffer_txid,
            buffer_vout=0,
            opened_at_state_num=next_num,
            status="active",
        )
        self.active_dlc = sub
        return signed, sub

    def cooperative_rollover_dlc(
        self,
        agreed_mark_price_usd: int,
        new_dlc_id: str,
        new_spec: InverseContractSpec,
        new_announcement: PqOracleAnnouncement,
    ) -> tuple[PayoutSplit, SignedCommitmentState, EmbeddedDlcSubchannel]:
        """0-fee, 0-L1-tx cooperative settlement of active DLC + atomic rollover into a new epoch."""
        if self.active_dlc is None or self.active_dlc.status != "active":
            raise ChannelError("NO_ACTIVE_DLC_TO_ROLLOVER")
        new_spec.validate_v0()
        new_announcement.verify_matrix()
        settled = self.active_dlc.spec.payout_at_price(agreed_mark_price_usd)
        prev = self.latest.state

        post_long = prev.long_free_sats + settled.long_sats
        post_short = prev.short_free_sats + settled.short_sats
        if new_spec.long_margin_sats > post_long or new_spec.short_margin_sats > post_short:
            raise ChannelError("INSUFFICIENT_POST_SETTLEMENT_BALANCE_FOR_ROLLOVER")

        next_num = prev.state_num + 1
        buffer_txid = _sha256(
            b"SatsHedgeZero/BufferTxid/v1\x00"
            + self.channel_id
            + new_dlc_id.encode("ascii")
            + struct.pack("<Q", next_num)
        ).hex()
        rev_l = derive_revocation_pair(self.long_signer.revocation_seed, self.channel_id, next_num)
        rev_s = derive_revocation_pair(self.short_signer.revocation_seed, self.channel_id, next_num)

        st = ChannelCommitmentState(
            channel_id_hex=self.channel_id_hex,
            state_num=next_num,
            predecessor_hex=prev.digest_hex,
            operation="dlc_rollover",
            capacity_sats=self.capacity_sats,
            long_free_sats=post_long - new_spec.long_margin_sats,
            short_free_sats=post_short - new_spec.short_margin_sats,
            dlc_locked_sats=new_spec.total_collateral_sats,
            fee_reserve_sats=self.fee_reserve_sats,
            active_dlc_id=new_dlc_id,
            active_dlc_plan_hash_hex=new_announcement.plan_hash.hex(),
            buffer_txid_hex=buffer_txid,
            revocation_hash_long_hex=rev_l.digest.hex(),
            revocation_hash_short_hex=rev_s.digest.hex(),
            mark_price_usd=agreed_mark_price_usd,
        )
        signed = self._advance_state(st, revoke_previous=True)
        sub = EmbeddedDlcSubchannel(
            dlc_id=new_dlc_id,
            spec=new_spec,
            announcement=new_announcement,
            cet_ranges=new_announcement.cet_ranges,
            buffer_txid_hex=buffer_txid,
            buffer_vout=0,
            opened_at_state_num=next_num,
            status="active",
        )
        self.active_dlc = sub
        return settled, signed, sub

    def cooperative_close_off_chain(self, agreed_mark_price_usd: int) -> tuple[PayoutSplit, SignedCommitmentState]:
        """Mutual 0-protocol-fee settlement collapsing the embedded DLC back into channel balances."""
        if self.active_dlc is None or self.active_dlc.status != "active":
            raise ChannelError("NO_ACTIVE_DLC_TO_CLOSE")
        settled = self.active_dlc.spec.payout_at_price(agreed_mark_price_usd)
        prev = self.latest.state
        next_num = prev.state_num + 1
        rev_l = derive_revocation_pair(self.long_signer.revocation_seed, self.channel_id, next_num)
        rev_s = derive_revocation_pair(self.short_signer.revocation_seed, self.channel_id, next_num)
        st = ChannelCommitmentState(
            channel_id_hex=self.channel_id_hex,
            state_num=next_num,
            predecessor_hex=prev.digest_hex,
            operation="coop_close",
            capacity_sats=self.capacity_sats,
            long_free_sats=prev.long_free_sats + settled.long_sats,
            short_free_sats=prev.short_free_sats + settled.short_sats,
            dlc_locked_sats=0,
            fee_reserve_sats=self.fee_reserve_sats,
            active_dlc_id=None,
            active_dlc_plan_hash_hex=None,
            buffer_txid_hex=None,
            revocation_hash_long_hex=rev_l.digest.hex(),
            revocation_hash_short_hex=rev_s.digest.hex(),
            mark_price_usd=agreed_mark_price_usd,
        )
        signed = self._advance_state(st, revoke_previous=True)
        self.active_dlc = EmbeddedDlcSubchannel(
            dlc_id=self.active_dlc.dlc_id,
            spec=self.active_dlc.spec,
            announcement=self.active_dlc.announcement,
            cet_ranges=self.active_dlc.cet_ranges,
            buffer_txid_hex=self.active_dlc.buffer_txid_hex,
            buffer_vout=self.active_dlc.buffer_vout,
            opened_at_state_num=self.active_dlc.opened_at_state_num,
            status="cooperatively_closed",
        )
        self.closed = True
        self.close_mode = "cooperative_close"
        return settled, signed

    def unilateral_force_close_and_settle_cet(
        self,
        attestation: PqOracleAttestation,
        *,
        now_unix: int,
    ) -> dict[str, Any]:
        """Unilateral Force-Close -> Buffer/Split Tx -> PQ 3-of-5 Hash-Quorum CET settlement."""
        if self.closed:
            raise ChannelError("CHANNEL_ALREADY_CLOSED")
        if self.active_dlc is None or self.active_dlc.status != "active":
            raise ChannelError("NO_ACTIVE_DLC_FOR_UNILATERAL_CET")
        ann = self.active_dlc.announcement
        verify_info = verify_pq_oracle_attestation(
            ann,
            attestation,
            now_unix=now_unix,
            reference_module=self.reference_module,
        )
        cet_idx, cet_range = lookup_cet_for_price(ann.cet_ranges, attestation.price_usd, ann.price_bits)
        assert cet_idx == attestation.cet_index

        # Verify non-matching CET rejection explicitly in-protocol:
        other_idx = next((i for i in range(len(ann.cet_ranges)) if i != cet_idx), None)
        non_matching_rejected = False
        if other_idx is not None:
            other_digests = ann.digests_for_cet(other_idx)
            openings = attestation.openings_for_script(ann.policy)
            # Openings are ordered reversed(policy.members), so compare reversed against digests
            matches = sum(
                1
                for pre, dig in zip(reversed(openings), other_digests)
                if pre and _sha256(pre) == dig
            )
            non_matching_rejected = matches < 3

        cur = self.latest.state
        final_long = cur.long_free_sats + cet_range.payout.long_sats
        final_short = cur.short_free_sats + cet_range.payout.short_sats
        assert final_long + final_short + cur.fee_reserve_sats == self.capacity_sats

        self.active_dlc = EmbeddedDlcSubchannel(
            dlc_id=self.active_dlc.dlc_id,
            spec=self.active_dlc.spec,
            announcement=ann,
            cet_ranges=self.active_dlc.cet_ranges,
            buffer_txid_hex=self.active_dlc.buffer_txid_hex,
            buffer_vout=self.active_dlc.buffer_vout,
            opened_at_state_num=self.active_dlc.opened_at_state_num,
            status="settled_on_chain_cet",
        )
        self.closed = True
        self.close_mode = "unilateral_force_close_cet"
        return {
            "channel_id_hex": self.channel_id_hex,
            "force_closed_state_num": cur.state_num,
            "buffer_txid_hex": self.active_dlc.buffer_txid_hex,
            "winning_cet_index": cet_idx,
            "winning_cet_range": cet_range.to_dict(),
            "attested_price_usd": attestation.price_usd,
            "exact_payout": self.active_dlc.spec.payout_at_price(attestation.price_usd).to_dict(),
            "cet_payout": cet_range.payout.to_dict(),
            "cet_error_sats": abs(
                cet_range.payout.long_sats - self.active_dlc.spec.payout_at_price(attestation.price_usd).long_sats
            ),
            "final_channel_balances_sats": {
                "long_sats": final_long,
                "short_sats": final_short,
                "fee_reserve_sats": cur.fee_reserve_sats,
            },
            "non_matching_cet_rejected": non_matching_rejected,
            "oracle_verification": verify_info,
        }

    def catch_revoked_broadcast(self, cheater_role: str, broadcast_state_num: int) -> PenaltySweepVerdict:
        """Detect a cheater broadcasting a revoked commitment state and compute the penalty sweep."""
        if cheater_role not in ("long", "short"):
            raise ChannelError(f"BAD_CHEATER_ROLE:{cheater_role}")
        latest_num = self.latest.state.state_num
        if broadcast_state_num >= latest_num or broadcast_state_num < 0:
            raise ChannelError("STATE_IS_NOT_REVOKED")
        revoked = self.history[broadcast_state_num].state
        if cheater_role == "long":
            secret = self.short_watchtower_revocations.get(broadcast_state_num)
            expected_hash = revoked.revocation_hash_long_hex
            cheater_sats = revoked.long_free_sats + revoked.dlc_locked_sats
            honest_total = revoked.long_free_sats + revoked.short_free_sats + revoked.dlc_locked_sats
        else:
            secret = self.long_watchtower_revocations.get(broadcast_state_num)
            expected_hash = revoked.revocation_hash_short_hex
            cheater_sats = revoked.short_free_sats + revoked.dlc_locked_sats
            honest_total = revoked.long_free_sats + revoked.short_free_sats + revoked.dlc_locked_sats

        if secret is None:
            raise ChannelError("REVOCATION_SECRET_MISSING")
        matched = _sha256(secret).hex() == expected_hash
        if not matched:
            raise ChannelError("REVOCATION_PREIMAGE_MISMATCH")
        return PenaltySweepVerdict(
            cheater_role=cheater_role,
            revoked_state_num=broadcast_state_num,
            latest_state_num=latest_num,
            revocation_secret_hex=secret.hex(),
            revocation_hash_hex=expected_hash,
            preimage_matches_onchain_lock=matched,
            slashed_cheater_sats=cheater_sats,
            honest_total_recovered_sats=honest_total,
        )


def detect_channel_shrincs_equivocation(
    peer_pubkey48: bytes,
    state_a: ChannelCommitmentState,
    sig_a: bytes,
    state_b: ChannelCommitmentState,
    sig_b: bytes,
) -> tuple[ShrincsEquivocationProof, dict[str, Any]]:
    """Prove a channel peer reused a SHRINCS stateful leaf on conflicting states & extract BitVM2 slash witness."""
    msg_a = state_a.canonical_bytes()
    msg_b = state_b.canonical_bytes()
    proof = detect_shrincs_equivocation(peer_pubkey48, CHANNEL_SHRINCS_CTX, msg_a, sig_a, msg_b, sig_b)
    if proof is None:
        raise ChannelError("NOT_A_VALID_SHRINCS_LEAF_REUSE_EQUIVOCATION")
    slash_wit = extract_equivocation_preimage_from_sigs(
        peer_pubkey48, CHANNEL_SHRINCS_CTX, msg_a, sig_a, msg_b, sig_b
    )
    return proof, slash_wit
