"""Post-Quantum SHRINCS 3-of-5 DLC Oracle Confederation & Hash-Quorum Preimage Engine.

Replaces SatsHedgeZero's classical Schnorr adaptor oracle (`shz-dlc` / `shz-oracle`) with:
1. A 3-of-5 enrolled oracle committee (`shz-pq/src/oracle.rs` & `shz-hdc/src/lib.rs` schema)
   signing canonical `OracleStatement` envelopes with **SHRINCS stateful FXMSS keys**
   (`CONTRACT_BITVM_600`: 564 B primary / 596 B crash-reserve, ALL leaves < 600 B!), verified
   against unmodified upstream `shrincs_verify` and persisted via `DurableStateWAL`.
2. A per-CET, per-member SHA-256 hashlock preimage matrix (`HMAC-SHA256` derived per
   `shz-hdc::derive_release_secret`) so winning compressed CETs unlock natively on Bitcoin
   Core 31.1 via `OP_SHA256 <digest> OP_EQUAL` 3-of-5 Tapscript quorum checks, while all
   non-matching CET branches remain cryptographically locked!
3. Permissionless **Oracle Equivocation & SHRINCS Leaf-Reuse Slashing**: detects both
   conflicting price votes for the same `(event_id, epoch)` AND stateful SHRINCS leaf reuse
   (`(sf_root, leaf_height, leaf_index)`), extracting the exact 1-step WOTS+C preimage witness
   consumable by `state.bitvm_bridge.compile_disprove_shrincs_equivocation`.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from state.bitvm_bridge import extract_equivocation_preimage_from_sigs
from state.profiles import (
    AsymmetricKeypair,
    CONTRACT_BITVM_600,
    FxmssProfile,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
)
from state.storage import ContractScope, DurableStateWAL
from state.wallet import ShrincsEquivocationProof, detect_shrincs_equivocation

from .payoff import CompressedCetRange, InverseContractSpec

ORACLE_MEMBERS = 5
ORACLE_QUORUM = 3
ORACLE_PROTOCOL_VERSION = 1
ORACLE_SHRINCS_CTX = b"SHZ/SHRINCVM/OracleVote/v1"
STATEMENT_DOMAIN = b"SHZ/PQ/OracleStatement/v1\x00"
VOTE_DOMAIN = b"SHZ/PQ/OracleVote/v1\x00"
EMPTY_SHA256 = hashlib.sha256(b"").digest()


class PqOracleError(ValueError):
    """Raised when PQ oracle policy, quorum, hash release, or equivocation checks fail."""


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def outcome_digest(event_id: bytes, epoch: int, price_usd: int) -> bytes:
    """Canonical full-price outcome digest matching `shz_hdc::outcome_digest`."""
    if len(event_id) != 32:
        raise PqOracleError("event_id must be 32 bytes")
    return _sha256(b"SHZ/HDC/Outcome/v1\x00" + event_id + struct.pack("<QQ", epoch, price_usd))


def derive_release_secret(
    member_hashlock_seed32: bytes,
    context_hash32: bytes,
    member_id32: bytes,
    cet_index: int,
) -> bytes:
    """Derive one member's 32-byte CET hashlock opening (`shz_hdc::derive_release_secret`)."""
    if len(member_hashlock_seed32) != 32 or len(context_hash32) != 32 or len(member_id32) != 32:
        raise PqOracleError("seed, context_hash, and member_id must be 32 bytes")
    return hmac.new(
        member_hashlock_seed32,
        b"SHZ/HDC/Opening/v1\x00" + context_hash32 + member_id32 + struct.pack("<I", cet_index),
        hashlib.sha256,
    ).digest()


def release_commitment(secret32: bytes) -> bytes:
    """32-byte SHA-256 commitment matching Bitcoin `OP_SHA256`."""
    if len(secret32) != 32:
        raise PqOracleError("release secret must be 32 bytes")
    return _sha256(secret32)


@dataclass(frozen=True)
class PqOracleMemberPublic:
    """Enrolled PQ oracle member public identity (48B SHRINCS pubkey + 32B member ID)."""

    member_id: bytes  # 32B
    shrincs_pubkey: bytes  # 48B (pk_seed || sl_root || sf_root)
    profile_name: str

    def __post_init__(self) -> None:
        if len(self.member_id) != 32 or self.member_id == bytes(32):
            raise PqOracleError("member_id must be non-zero 32 bytes")
        if len(self.shrincs_pubkey) != 48:
            raise PqOracleError("shrincs_pubkey must be 48 bytes")

    @property
    def fingerprint(self) -> bytes:
        return _sha256(b"SHZ/PQ/SHRINCS-PK/v1\x00" + self.shrincs_pubkey)


@dataclass(frozen=True)
class PqOraclePolicy:
    """Pinned 3-of-5 PQ oracle committee policy matching `shz_pq::oracle::OraclePolicy`."""

    chain_id: bytes
    deployment_id: bytes
    epoch: int
    members: tuple[PqOracleMemberPublic, ...]  # strictly sorted by member_id
    policy_hash: bytes

    @classmethod
    def create(
        cls,
        chain_id: bytes,
        deployment_id: bytes,
        epoch: int,
        members: Sequence[PqOracleMemberPublic],
    ) -> "PqOraclePolicy":
        if len(chain_id) != 32 or len(deployment_id) != 32:
            raise PqOracleError("chain_id and deployment_id must be 32 bytes")
        if len(members) != ORACLE_MEMBERS:
            raise PqOracleError(f"expected {ORACLE_MEMBERS} oracle members")
        sorted_members = tuple(sorted(members, key=lambda m: m.member_id))
        if len({m.member_id for m in sorted_members}) != ORACLE_MEMBERS:
            raise PqOracleError("DUPLICATE_ORACLE_MEMBER_ID")
        if len({m.shrincs_pubkey for m in sorted_members}) != ORACLE_MEMBERS:
            raise PqOracleError("DUPLICATE_ORACLE_SHRINCS_PUBKEY")
        enc = bytearray(b"SHZ/PQ/OraclePolicy/v1\x00")
        enc.extend(struct.pack("<HH", ORACLE_PROTOCOL_VERSION, 0x0363))  # 0x0363 = BIP-363 SHRINCS
        enc.extend(chain_id)
        enc.extend(deployment_id)
        enc.extend(struct.pack("<QHH", epoch, ORACLE_MEMBERS, ORACLE_QUORUM))
        for m in sorted_members:
            enc.extend(m.member_id)
            enc.extend(m.fingerprint)
        return cls(
            chain_id=chain_id,
            deployment_id=deployment_id,
            epoch=epoch,
            members=sorted_members,
            policy_hash=_sha256(bytes(enc)),
        )

    def member_index(self, member_id: bytes) -> int:
        for idx, m in enumerate(self.members):
            if m.member_id == member_id:
                return idx
        raise PqOracleError("UNTRUSTED_ORACLE_SIGNER")

    def member_by_id(self, member_id: bytes) -> PqOracleMemberPublic:
        return self.members[self.member_index(member_id)]


@dataclass(frozen=True)
class PqOracleStatement:
    """Canonical domain-separated price outcome signed by each SHRINCS oracle member."""

    version: int
    chain_id: bytes
    deployment_id: bytes
    event_id: bytes
    epoch: int
    policy_hash: bytes
    price_usd: int
    outcome_digest: bytes
    valid_from: int
    expires_at: int

    @classmethod
    def for_price(
        cls,
        policy: PqOraclePolicy,
        event_id: bytes,
        price_usd: int,
        valid_from: int,
        expires_at: int,
    ) -> "PqOracleStatement":
        if valid_from >= expires_at:
            raise PqOracleError("INVALID_VALIDITY_INTERVAL")
        return cls(
            version=ORACLE_PROTOCOL_VERSION,
            chain_id=policy.chain_id,
            deployment_id=policy.deployment_id,
            event_id=event_id,
            epoch=policy.epoch,
            policy_hash=policy.policy_hash,
            price_usd=price_usd,
            outcome_digest=outcome_digest(event_id, policy.epoch, price_usd),
            valid_from=valid_from,
            expires_at=expires_at,
        )

    def canonical_bytes(self) -> bytes:
        if self.version != ORACLE_PROTOCOL_VERSION or self.valid_from >= self.expires_at:
            raise PqOracleError("INVALID_STATEMENT_SHAPE")
        return (
            STATEMENT_DOMAIN
            + struct.pack("<H", self.version)
            + self.chain_id
            + self.deployment_id
            + self.event_id
            + struct.pack("<Q", self.epoch)
            + self.policy_hash
            + struct.pack("<Q", self.price_usd)
            + self.outcome_digest
            + struct.pack("<QQ", self.valid_from, self.expires_at)
        )

    @property
    def statement_hash(self) -> bytes:
        return _sha256(self.canonical_bytes())


def _vote_signing_message(statement: PqOracleStatement, member: PqOracleMemberPublic) -> bytes:
    return VOTE_DOMAIN + member.member_id + member.fingerprint + statement.canonical_bytes()


@dataclass(frozen=True)
class PqOracleVote:
    """Single oracle member's SHRINCS stateful vote on a price statement."""

    member_id: bytes
    statement: PqOracleStatement
    shrincs_signature: bytes
    leaf_slot: int
    leaf_tier: str

    @property
    def signature_bytes(self) -> int:
        return len(self.shrincs_signature)


@dataclass(frozen=True)
class HashlockCommitment:
    cet_index: int
    member_id: bytes
    digest: bytes  # 32B SHA-256


@dataclass(frozen=True)
class HashRelease:
    cet_index: int
    member_id: bytes
    secret: bytes  # 32B preimage


@dataclass(frozen=True)
class PqOracleAnnouncement:
    """Frozen pre-funding announcement binding contract context + per-CET 5-member hashlock matrix."""

    event_id: bytes
    event_label: str
    policy: PqOraclePolicy
    price_bits: int
    maturity_height: int
    refund_height: int
    context_hash: bytes
    cet_ranges: tuple[CompressedCetRange, ...]
    # commitments[cet_index] = tuple of 5 HashlockCommitment in policy.members order
    commitments_by_cet: tuple[tuple[HashlockCommitment, ...], ...]
    plan_hash: bytes

    def digests_for_cet(self, cet_index: int) -> tuple[bytes, ...]:
        return tuple(c.digest for c in self.commitments_by_cet[cet_index])

    def verify_matrix(self) -> None:
        seen: set[bytes] = set()
        if len(self.commitments_by_cet) != len(self.cet_ranges):
            raise PqOracleError("COMMITMENT_MATRIX_SIZE_MISMATCH")
        for cet_idx, row in enumerate(self.commitments_by_cet):
            if len(row) != ORACLE_MEMBERS:
                raise PqOracleError("COMMITMENT_ROW_SIZE_MISMATCH")
            for m_idx, comm in enumerate(row):
                if comm.cet_index != cet_idx or comm.member_id != self.policy.members[m_idx].member_id:
                    raise PqOracleError("NONCANONICAL_COMMITMENT_ORDER")
                if len(comm.digest) != 32 or comm.digest == EMPTY_SHA256 or comm.digest in seen:
                    raise PqOracleError("REUSED_OR_EMPTY_HASHLOCK_COMMITMENT")
                seen.add(comm.digest)


@dataclass(frozen=True)
class PqOracleAttestation:
    """Verified 3-of-5 PQ SHRINCS certificate + winning CET hash preimage openings."""

    event_id: bytes
    price_usd: int
    cet_index: int
    statement: PqOracleStatement
    votes: tuple[PqOracleVote, ...]
    releases: tuple[HashRelease, ...]

    def openings_for_script(self, policy: PqOraclePolicy) -> list[bytes]:
        """Return 5 witness items (32B preimage or b'') ordered for `compile_cet_hash_quorum_leaf`."""
        by_member = {r.member_id: r.secret for r in self.releases}
        # Top of stack pops member 0 first -> bottom-to-top order is member 4 down to member 0!
        return [by_member.get(m.member_id, b"") for m in reversed(policy.members)]


@dataclass(frozen=True)
class OracleEquivocationVerdict:
    """Self-contained proof of an oracle member signing conflicting outcomes (with optional SHRINCS leaf reuse)."""

    member_id_hex: str
    event_id_hex: str
    price_a_usd: int
    price_b_usd: int
    statement_a_hash: str
    statement_b_hash: str
    shrincs_leaf_reuse_proof: ShrincsEquivocationProof | None
    bitvm_slash_witness: dict[str, Any] | None


class PqOracleMemberNode:
    """Stateful SHRINCS oracle member enforcing Store-then-Sign via `DurableStateWAL`."""

    def __init__(
        self,
        member_id: bytes,
        shrincs_seed48: bytes,
        hashlock_seed32: bytes,
        wal_root: Path,
        *,
        profile: FxmssProfile = CONTRACT_BITVM_600,
        network: str = "regtest",
        reference_module: Any = None,
    ) -> None:
        if len(member_id) != 32 or len(shrincs_seed48) != 48 or len(hashlock_seed32) != 32:
            raise PqOracleError("BAD_ORACLE_MEMBER_SEEDS")
        self.member_id = member_id
        self._hashlock_seed = hashlock_seed32
        self.profile = profile
        self.network = network
        self.reference_module = reference_module
        self.keypair: AsymmetricKeypair = fxmss_profile_keygen(
            shrincs_seed48,
            profile,
            reference_module=reference_module,
            enable_stateless=False,
        )
        self.public = PqOracleMemberPublic(
            member_id=member_id,
            shrincs_pubkey=self.keypair.public_key,
            profile_name=profile.name,
        )
        scope = ContractScope(
            network=network,
            funding_txid=hashlib.sha256(b"SHZ/ORACLE/BOND/" + member_id).hexdigest(),
            funding_vout=0,
            contract_id=f"oracle-member-{member_id[:6].hex()}",
            component_policy="stateful_only",
        )
        self.scope = scope
        self.wal = DurableStateWAL(wal_root / member_id[:8].hex(), self.keypair.key_id, profile, scope)
        self._attested_events: dict[bytes, int] = {}

    def commitment_for_cet(self, context_hash: bytes, cet_index: int) -> HashlockCommitment:
        secret = derive_release_secret(self._hashlock_seed, context_hash, self.member_id, cet_index)
        return HashlockCommitment(cet_index=cet_index, member_id=self.member_id, digest=release_commitment(secret))

    def release_for_cet(self, context_hash: bytes, cet_index: int) -> HashRelease:
        secret = derive_release_secret(self._hashlock_seed, context_hash, self.member_id, cet_index)
        return HashRelease(cet_index=cet_index, member_id=self.member_id, secret=secret)

    def sign_vote_honest(
        self,
        statement: PqOracleStatement,
        *,
        prefer_reserve_tier: bool = False,
    ) -> PqOracleVote:
        """Honest Store-then-Sign SHRINCS vote (blocks double-signing a conflicting outcome)."""
        prev_price = self._attested_events.get(statement.event_id)
        if prev_price is not None and prev_price != statement.price_usd:
            raise PqOracleError("ORACLE_REFUSES_CONFLICTING_OUTCOME")
        msg = _vote_signing_message(statement, self.public)
        lease = self.wal.reserve_for_sign(
            msg,
            ORACLE_SHRINCS_CTX,
            self.scope,
            allow_stateless_fallback=False,
            prefer_reserve_tier=prefer_reserve_tier,
        )
        if lease.reused_cached_signature is not None:
            sig = lease.reused_cached_signature
        else:
            sig = fxmss_profile_sign_stateful(self.keypair, lease.slot, msg, ORACLE_SHRINCS_CTX)
            self.wal.commit_release(lease, sig)
        self._attested_events[statement.event_id] = statement.price_usd
        return PqOracleVote(
            member_id=self.member_id,
            statement=statement,
            shrincs_signature=sig,
            leaf_slot=lease.slot,
            leaf_tier=lease.tier,
        )

    def sign_vote_malicious_reuse_leaf(self, statement: PqOracleStatement, forced_slot: int) -> PqOracleVote:
        """Adversarial test helper: bypasses WAL to reuse `forced_slot` on a conflicting statement!"""
        msg = _vote_signing_message(statement, self.public)
        sig = fxmss_profile_sign_stateful(self.keypair, forced_slot, msg, ORACLE_SHRINCS_CTX)
        leaf = self.profile.leaves[forced_slot]
        return PqOracleVote(
            member_id=self.member_id,
            statement=statement,
            shrincs_signature=sig,
            leaf_slot=forced_slot,
            leaf_tier=leaf.tier,
        )


class PqOracleConfederation:
    """3-of-5 Post-Quantum SHRINCS DLC Oracle Confederation."""

    def __init__(
        self,
        chain_id: bytes,
        deployment_id: bytes,
        epoch: int,
        members: Sequence[PqOracleMemberNode],
        *,
        reference_module: Any = None,
    ) -> None:
        if len(members) != ORACLE_MEMBERS:
            raise PqOracleError(f"expected {ORACLE_MEMBERS} member nodes")
        sorted_nodes = tuple(sorted(members, key=lambda n: n.member_id))
        self.nodes = sorted_nodes
        self.policy = PqOraclePolicy.create(
            chain_id,
            deployment_id,
            epoch,
            [n.public for n in sorted_nodes],
        )
        self.reference_module = reference_module

    @classmethod
    def create_deterministic(
        cls,
        seed_label: bytes,
        wal_root: Path,
        *,
        epoch: int = 1,
        profile: FxmssProfile = CONTRACT_BITVM_600,
        reference_module: Any = None,
    ) -> "PqOracleConfederation":
        chain_id = _sha256(b"SHZ/CHAIN/REGTEST/" + seed_label)
        deployment_id = _sha256(b"SHZ/DEPLOY/SHRINCVM07/" + seed_label)
        nodes: list[PqOracleMemberNode] = []
        for idx in range(ORACLE_MEMBERS):
            tag = seed_label + struct.pack(">I", idx)
            mid = _sha256(b"SHZ/ORACLE/MEMBER-ID/" + tag)
            s_seed = _sha256(b"SHZ/ORACLE/SK-A/" + tag) + _sha256(b"SHZ/ORACLE/SK-B/" + tag)[:16]
            h_seed = _sha256(b"SHZ/ORACLE/HLOCK/" + tag)
            nodes.append(
                PqOracleMemberNode(
                    mid,
                    s_seed,
                    h_seed,
                    wal_root,
                    profile=profile,
                    reference_module=reference_module,
                )
            )
        return cls(chain_id, deployment_id, epoch, nodes, reference_module=reference_module)

    def announce_contract_event(
        self,
        event_label: str,
        spec: InverseContractSpec,
        cet_ranges: Sequence[CompressedCetRange],
        *,
        price_bits: int,
        maturity_height: int,
        refund_height: int,
        contract_id: bytes,
    ) -> PqOracleAnnouncement:
        if maturity_height <= 0 or maturity_height >= refund_height:
            raise PqOracleError("BAD_MATURITY_OR_REFUND_HEIGHT")
        event_id = _sha256(b"SHZ/PQ/EVENT/" + event_label.encode("ascii") + contract_id)
        ctx_enc = bytearray(b"SHZ/HDC/Context/v1\x00")
        ctx_enc.extend(self.policy.chain_id)
        ctx_enc.extend(self.policy.deployment_id)
        ctx_enc.extend(contract_id)
        ctx_enc.extend(event_id)
        ctx_enc.extend(self.policy.policy_hash)
        ctx_enc.extend(struct.pack("<QIIBB", self.policy.epoch, maturity_height, refund_height, ORACLE_QUORUM, price_bits))
        ctx_enc.extend(
            struct.pack(
                "<QQQQI",
                spec.usd_notional,
                spec.entry_price_usd,
                spec.long_margin_sats,
                spec.short_margin_sats,
                len(cet_ranges),
            )
        )
        for r in cet_ranges:
            ctx_enc.extend(struct.pack("<QQQQ", r.min_price_usd, r.max_price_usd, r.payout.long_sats, r.payout.short_sats))
        context_hash = _sha256(bytes(ctx_enc))

        rows: list[tuple[HashlockCommitment, ...]] = []
        plan_enc = bytearray(b"SHZ/HDC/Plan/v1\x00" + context_hash)
        for cet_idx in range(len(cet_ranges)):
            row = tuple(node.commitment_for_cet(context_hash, cet_idx) for node in self.nodes)
            for c in row:
                plan_enc.extend(struct.pack("<I", c.cet_index) + c.member_id + c.digest)
            rows.append(row)

        ann = PqOracleAnnouncement(
            event_id=event_id,
            event_label=event_label,
            policy=self.policy,
            price_bits=price_bits,
            maturity_height=maturity_height,
            refund_height=refund_height,
            context_hash=context_hash,
            cet_ranges=tuple(cet_ranges),
            commitments_by_cet=tuple(rows),
            plan_hash=_sha256(bytes(plan_enc)),
        )
        ann.verify_matrix()
        return ann

    def attest_price(
        self,
        announcement: PqOracleAnnouncement,
        price_usd: int,
        signer_indices: Sequence[int],
        *,
        valid_from: int = 1_800_000_000,
        expires_at: int = 1_800_003_600,
    ) -> PqOracleAttestation:
        """Produce a 3-of-5 PQ SHRINCS attestation + exact winning-CET hash releases."""
        if not (ORACLE_QUORUM <= len(signer_indices) <= ORACLE_MEMBERS):
            raise PqOracleError(f"QUORUM_REQUIRED:{ORACLE_QUORUM}..{ORACLE_MEMBERS}")
        if len(set(signer_indices)) != len(signer_indices):
            raise PqOracleError("DUPLICATE_SIGNER_INDEX")

        from .payoff import lookup_cet_for_price

        cet_idx, _ = lookup_cet_for_price(announcement.cet_ranges, price_usd, announcement.price_bits)
        stmt = PqOracleStatement.for_price(self.policy, announcement.event_id, price_usd, valid_from, expires_at)
        votes: list[PqOracleVote] = []
        releases: list[HashRelease] = []
        for idx in sorted(signer_indices):
            node = self.nodes[idx]
            votes.append(node.sign_vote_honest(stmt))
            releases.append(node.release_for_cet(announcement.context_hash, cet_idx))

        att = PqOracleAttestation(
            event_id=announcement.event_id,
            price_usd=price_usd,
            cet_index=cet_idx,
            statement=stmt,
            votes=tuple(votes),
            releases=tuple(releases),
        )
        verify_pq_oracle_attestation(announcement, att, now_unix=valid_from, reference_module=self.reference_module)
        return att


def verify_pq_oracle_vote(
    policy: PqOraclePolicy,
    vote: PqOracleVote,
    *,
    reference_module: Any = None,
) -> None:
    """Verify a single oracle member's SHRINCS stateful vote against pinned policy & upstream verifier."""
    s = vote.statement
    if (
        s.chain_id != policy.chain_id
        or s.deployment_id != policy.deployment_id
        or s.epoch != policy.epoch
        or s.policy_hash != policy.policy_hash
    ):
        raise PqOracleError("STATEMENT_POLICY_MISMATCH")
    if s.outcome_digest != outcome_digest(s.event_id, s.epoch, s.price_usd):
        raise PqOracleError("STATEMENT_OUTCOME_DIGEST_MISMATCH")
    member = policy.member_by_id(vote.member_id)
    msg = _vote_signing_message(s, member)
    if not fxmss_profile_verify_stateful(msg, vote.shrincs_signature, ORACLE_SHRINCS_CTX, member.shrincs_pubkey):
        raise PqOracleError("INVALID_SHRINCS_ORACLE_VOTE_SIGNATURE")
    if reference_module is not None:
        if not reference_module.shrincs_verify(msg, vote.shrincs_signature, ORACLE_SHRINCS_CTX, member.shrincs_pubkey):
            raise PqOracleError("UPSTREAM_SHRINCS_VERIFY_REJECTED_ORACLE_VOTE")


def verify_pq_oracle_attestation(
    announcement: PqOracleAnnouncement,
    attestation: PqOracleAttestation,
    *,
    now_unix: int,
    reference_module: Any = None,
) -> dict[str, Any]:
    """Verify 3-of-5 SHRINCS votes + matching hashlock preimages for the winning CET."""
    policy = announcement.policy
    s = attestation.statement
    if attestation.event_id != announcement.event_id or s.event_id != announcement.event_id:
        raise PqOracleError("EVENT_ID_MISMATCH")
    if not (s.valid_from <= now_unix < s.expires_at):
        raise PqOracleError("ATTESTATION_OUTSIDE_VALIDITY_WINDOW")
    if s.price_usd != attestation.price_usd:
        raise PqOracleError("PRICE_MISMATCH")
    if not (ORACLE_QUORUM <= len(attestation.votes) <= ORACLE_MEMBERS):
        raise PqOracleError("INSUFFICIENT_OR_EXCESS_VOTES")
    if not (ORACLE_QUORUM <= len(attestation.releases) <= ORACLE_MEMBERS):
        raise PqOracleError("INSUFFICIENT_OR_EXCESS_RELEASES")

    from .payoff import lookup_cet_for_price

    expected_cet_idx, _ = lookup_cet_for_price(announcement.cet_ranges, attestation.price_usd, announcement.price_bits)
    if attestation.cet_index != expected_cet_idx:
        raise PqOracleError("ATTESTATION_CET_INDEX_MISMATCH")

    vote_signers: set[bytes] = set()
    for v in attestation.votes:
        if v.statement != s:
            raise PqOracleError("VOTE_STATEMENT_MISMATCH")
        if v.member_id in vote_signers:
            raise PqOracleError("DUPLICATE_VOTE_SIGNER")
        verify_pq_oracle_vote(policy, v, reference_module=reference_module)
        vote_signers.add(v.member_id)

    release_signers: set[bytes] = set()
    row = announcement.commitments_by_cet[attestation.cet_index]
    for rel in attestation.releases:
        if rel.cet_index != attestation.cet_index:
            raise PqOracleError("RELEASE_CET_INDEX_MISMATCH")
        if rel.member_id not in vote_signers:
            raise PqOracleError("RELEASE_FROM_NON_VOTING_MEMBER")
        if rel.member_id in release_signers:
            raise PqOracleError("DUPLICATE_HASH_RELEASE")
        m_idx = policy.member_index(rel.member_id)
        if release_commitment(rel.secret) != row[m_idx].digest:
            raise PqOracleError("HASH_RELEASE_PREIMAGE_MISMATCH")
        release_signers.add(rel.member_id)

    return {
        "verified": True,
        "quorum_count": len(vote_signers),
        "cet_index": attestation.cet_index,
        "price_usd": attestation.price_usd,
        "vote_sig_bytes": [v.signature_bytes for v in attestation.votes],
        "max_vote_sig_bytes": max(v.signature_bytes for v in attestation.votes),
    }


def verify_oracle_equivocation(
    policy: PqOraclePolicy,
    vote_a: PqOracleVote,
    vote_b: PqOracleVote,
    *,
    reference_module: Any = None,
) -> OracleEquivocationVerdict:
    """Verify two conflicting SHRINCS votes by one oracle member & extract BitVM2 slash witness if leaf reused."""
    verify_pq_oracle_vote(policy, vote_a, reference_module=reference_module)
    verify_pq_oracle_vote(policy, vote_b, reference_module=reference_module)
    if vote_a.member_id != vote_b.member_id:
        raise PqOracleError("DIFFERENT_MEMBERS_NOT_EQUIVOCATION")
    if vote_a.statement.event_id != vote_b.statement.event_id:
        raise PqOracleError("DIFFERENT_EVENTS_NOT_EQUIVOCATION")
    if vote_a.statement.price_usd == vote_b.statement.price_usd:
        raise PqOracleError("IDENTICAL_OUTCOME_NOT_EQUIVOCATION")

    member = policy.member_by_id(vote_a.member_id)
    msg_a = _vote_signing_message(vote_a.statement, member)
    msg_b = _vote_signing_message(vote_b.statement, member)

    leaf_proof = detect_shrincs_equivocation(
        member.shrincs_pubkey,
        ORACLE_SHRINCS_CTX,
        msg_a,
        vote_a.shrincs_signature,
        msg_b,
        vote_b.shrincs_signature,
    )
    slash_wit: dict[str, Any] | None = None
    if leaf_proof is not None:
        slash_wit = extract_equivocation_preimage_from_sigs(
            member.shrincs_pubkey,
            ORACLE_SHRINCS_CTX,
            msg_a,
            vote_a.shrincs_signature,
            msg_b,
            vote_b.shrincs_signature,
        )

    return OracleEquivocationVerdict(
        member_id_hex=vote_a.member_id.hex(),
        event_id_hex=vote_a.statement.event_id.hex(),
        price_a_usd=vote_a.statement.price_usd,
        price_b_usd=vote_b.statement.price_usd,
        statement_a_hash=vote_a.statement.statement_hash.hex(),
        statement_b_hash=vote_b.statement.statement_hash.hex(),
        shrincs_leaf_reuse_proof=leaf_proof,
        bitvm_slash_witness=slash_wit,
    )
