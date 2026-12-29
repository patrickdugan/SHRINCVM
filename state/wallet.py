"""Turnkey general-purpose wallet state manager for ~600-byte SHRINCS signatures.

Brings together every layer from the Delving Bitcoin / Blockstream / Yukon / BitVM synthesis:
- `ShrincsWalletStateManager`:
  - Genesis wallet creation (`GENESIS_SUBACCOUNT_ID`) and safe static-seed restore
    (fresh 256-bit random signer subaccount, stateless fallback for legacy subaccounts,
    seed-masked & authenticated `OP_RETURN` announcement, 6-confirmation receive gate).
  - Asymmetric ~600 B FXMSS profiles (`WALLET_SINGLE_UTXO_600`, `CONTRACT_BITVM_600`, etc.)
    with automatic primary -> crash-reserve leaf escalation (zero stateless cliff on crash).
  - Fsync'd `DurableStateWAL` Store-then-Sign + optional `StreamingHardwareStateAnchor`
    packed sparse Merkle offloading + optional `RedundantStateQuorum` (`n`-site HMAC sync).
  - Exact-message idempotent retry cache and `O(1)` `pk_seed` reverse lookup.
- `PsbtAllOrNoneCoordinator` (Delving #3864): atomic multi-method / multi-input signing
  preventing partial stateful burns in hybrid ECC + SHRINCS transactions.
- `shrimps_tier_advisor` (Delving #2355): multi-device SHRINCS + SHRIMPS tier sizing &
  exact security degradation table beyond `q_s = n_dev * n_dsig`.
- `detect_shrincs_equivocation`: extracts a self-contained `ShrincsEquivocationProof`
  whenever two distinct messages share `(sf_root, leaf_height, leaf_index)`.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .caching import FxmsTreeCache
from .derivation import (
    DEFAULT_CONFIRMATION_THRESHOLD,
    DeterministicKeyDeriver,
    GENESIS_SUBACCOUNT_ID,
    KeyOrigin,
    SubaccountPolicyState,
)
from .merkle_offload import (
    COUNTER_EXHAUSTED,
    PackedSparseMerkleState,
    StreamingHardwareStateAnchor,
)
from .profiles import (
    AsymmetricKeypair,
    FxmssProfile,
    PROFILE_REGISTRY,
    SHRINCS_SL_SIG_SIZE,
    WALLET_SINGLE_UTXO_600,
    WOTS_C_CHAIN_COUNT,
    WOTS_C_CONSTANT_SUM,
    _h_grind,
    _h_msg_sf,
    _midstate_hasher,
    _nibbles,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_sign_stateless,
    fxmss_profile_verify_stateful,
    parse_stateful_signature_header,
)
from .storage import (
    ContractScope,
    DurableStateWAL,
    RedundantStateQuorum,
    SigningLease,
    StorageError,
    WalCheckpoint,
)


class WalletStateError(ValueError):
    """Raised when a wallet state-management rule is violated."""


@dataclass(frozen=True)
class ManagedAddress:
    """Wallet-tracked SHRINCS address with deterministic origin, keypair, and state slot index."""

    key_index: int
    origin: KeyOrigin
    profile: FxmssProfile
    public_key: bytes
    key_id: str
    subaccount_id: bytes
    signing_mode: str  # "stateful" or "stateless_fallback"


@dataclass(frozen=True)
class SignOutcome:
    """Audit receipt returned by `ShrincsWalletStateManager.sign_spend`."""

    key_id: str
    signature: bytes
    signature_bytes: int
    component: str  # "stateful" or "stateless"
    tier: str       # "primary", "reserve", or "stateless"
    slot: int       # -1 for stateless
    reused_cache: bool
    wal_checkpoint: WalCheckpoint
    merkle_root_hex: str | None
    op_return_announcement: bytes | None = None


class ShrincsWalletStateManager:
    """High-level wallet state manager enabling general adoption of ~600-byte SHRINCS signatures."""

    def __init__(
        self,
        master_seed: bytes,
        state_dir: Path,
        *,
        network: str = "regtest",
        default_profile: FxmssProfile = WALLET_SINGLE_UTXO_600,
        subaccount_state: SubaccountPolicyState | None = None,
        reference_module: Any = None,
        enable_merkle_offload: bool = True,
        merkle_height: int = 12,
        merkle_pack_size: int = 32,
        quorum: RedundantStateQuorum | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.network = network
        self.default_profile = default_profile
        self.reference_module = reference_module
        self.deriver = DeterministicKeyDeriver(master_seed, network=network)
        self.subaccount = subaccount_state or SubaccountPolicyState.new_genesis()
        self.quorum = quorum

        self.host_merkle: PackedSparseMerkleState | None = (
            PackedSparseMerkleState(height=merkle_height, pack_size=merkle_pack_size)
            if enable_merkle_offload
            else None
        )
        self.hw_anchor: StreamingHardwareStateAnchor | None = (
            StreamingHardwareStateAnchor(height=merkle_height, pack_size=merkle_pack_size)
            if enable_merkle_offload
            else None
        )

        self._addresses: dict[str, ManagedAddress] = {}
        self._keypairs: dict[str, AsymmetricKeypair] = {}
        self._caches: dict[str, FxmsTreeCache] = {}
        self._wals: dict[str, DurableStateWAL] = {}
        self._checkpoints: dict[str, WalCheckpoint] = {}
        self._next_child: dict[tuple[int, int], int] = {}
        self._next_key_index = 0

    @classmethod
    def restore_from_seed(
        cls,
        master_seed: bytes,
        state_dir: Path,
        *,
        discovered_subaccounts: Sequence[bytes] = (),
        entropy32: bytes | None = None,
        network: str = "regtest",
        default_profile: FxmssProfile = WALLET_SINGLE_UTXO_600,
        reference_module: Any = None,
        required_confirmations: int = DEFAULT_CONFIRMATION_THRESHOLD,
    ) -> "ShrincsWalletStateManager":
        """Restore a wallet from a static seed phrase without risking stateful leaf reuse (Delving #3666).

        1. Never restores counters.
        2. Generates a fresh 256-bit signer-local subaccount ID disjoint from `GENESIS` and any
           discovered prior announcements.
        3. Signs coins from legacy/foreign subaccounts STATELESSLY while routing change into the
           new subaccount and emitting a masked + authenticated `OP_RETURN` announcement.
        4. Blocks fresh stateful receive addresses until `announcement_confirmations >= 6`.
        """
        sub = SubaccountPolicyState.new_restored(
            discovered_prior_subaccounts=list(discovered_subaccounts),
            entropy32=entropy32,
            required_confirmations=required_confirmations,
        )
        return cls(
            master_seed,
            state_dir,
            network=network,
            default_profile=default_profile,
            subaccount_state=sub,
            reference_module=reference_module,
        )

    def _register_origin(
        self,
        origin: KeyOrigin,
        profile: FxmssProfile,
        *,
        enable_stateless: bool = True,
    ) -> ManagedAddress:
        seed48 = self.deriver.derive_seed48(origin)
        kp = fxmss_profile_keygen(
            seed48,
            profile,
            reference_module=self.reference_module,
            enable_stateless=enable_stateless and (self.reference_module is not None),
        )
        mode = self.subaccount.signing_mode_for_subaccount(origin.subaccount_id)
        if kp.key_id in self._addresses:
            return self._addresses[kp.key_id]
        key_idx = self._next_key_index
        self._next_key_index += 1
        addr = ManagedAddress(
            key_index=key_idx,
            origin=origin,
            profile=profile,
            public_key=kp.public_key,
            key_id=kp.key_id,
            subaccount_id=origin.subaccount_id,
            signing_mode=mode,
        )
        self._addresses[kp.key_id] = addr
        self._keypairs[kp.key_id] = kp
        self._caches[kp.key_id] = FxmsTreeCache(profile, kp.pk_seed, kp.node_cache)
        return addr

    def derive_receive_address(
        self,
        *,
        account: int = 0,
        change: int = 0,
        profile: FxmssProfile | None = None,
        enable_stateless: bool = True,
        allow_unconfirmed_change: bool = True,
    ) -> ManagedAddress:
        """Derive a fresh ~600 B stateful address in this device's own subaccount."""
        if change == 0 and not self.subaccount.can_vend_stateful_receive_address():
            raise WalletStateError(
                f"RESTORED_SUBACCOUNT_AWAITING_CONFIRMATIONS:"
                f"{self.subaccount.announcement_confirmations}/{self.subaccount.required_confirmations}"
            )
        if change == 1 and not allow_unconfirmed_change and not self.subaccount.can_vend_stateful_receive_address():
            raise WalletStateError("RESTORED_CHANGE_AWAITING_CONFIRMATIONS")
        prof = profile or self.default_profile
        child = self._next_child.get((account, change), 0)
        self._next_child[(account, change)] = child + 1
        origin = KeyOrigin(
            network=self.network,
            subaccount_id=self.subaccount.own_subaccount_id,
            account=account,
            change=change,
            child_index=child,
            shape_byte=prof.shape_byte,
            param_byte=prof.param_byte,
        )
        return self._register_origin(origin, prof, enable_stateless=enable_stateless)

    def track_legacy_address(
        self,
        *,
        subaccount_id: bytes = GENESIS_SUBACCOUNT_ID,
        account: int = 0,
        change: int = 0,
        child_index: int = 0,
        profile: FxmssProfile | None = None,
    ) -> ManagedAddress:
        """Derive a keypair from a foreign/genesis subaccount (automatically forced to stateless fallback)."""
        prof = profile or self.default_profile
        origin = KeyOrigin(
            network=self.network,
            subaccount_id=subaccount_id,
            account=account,
            change=change,
            child_index=child_index,
            shape_byte=prof.shape_byte,
            param_byte=prof.param_byte,
        )
        return self._register_origin(origin, prof, enable_stateless=True)

    def reverse_lookup_pubkey(self, pubkey48: bytes) -> tuple[KeyOrigin, FxmssProfile] | None:
        """O(1) reverse lookup of origin & profile from `pubkey48[:16]` (Delving #3810)."""
        if len(pubkey48) != 48:
            return None
        candidates = [self.subaccount.own_subaccount_id] + sorted(self.subaccount.known_foreign_subaccounts)
        return self.deriver.reverse_lookup_pk_seed(pubkey48[:16], candidates)

    def _get_or_open_wal(self, key_id: str, scope: ContractScope) -> DurableStateWAL:
        wal = self._wals.get(key_id)
        if wal is not None:
            if wal.scope.scope_digest != scope.scope_digest:
                raise WalletStateError("CROSS_CONTRACT_KEY_REUSE_BLOCKED")
            return wal
        addr = self._addresses[key_id]
        wal = DurableStateWAL(
            self.state_dir / "wal",
            key_id,
            addr.profile,
            scope,
            trusted_checkpoint=self._checkpoints.get(key_id),
        )
        self._wals[key_id] = wal
        return wal

    def simulate_process_restart(self, key_id: str) -> None:
        """Drop in-memory WAL handle while retaining external trusted checkpoint (crash-recovery test)."""
        wal = self._wals.pop(key_id, None)
        if wal is not None:
            self._checkpoints[key_id] = wal.checkpoint

    def sign_spend(
        self,
        key_id: str,
        message: bytes,
        ctx: bytes,
        scope: ContractScope,
        *,
        stop_at: str | None = None,
        prefer_reserve_tier: bool = False,
        anchor_outpoint_for_announcement: tuple[str, int] | None = None,
    ) -> SignOutcome:
        """Execute a full Store-then-Sign SHRINCS spend with subaccount & crash-reserve enforcement."""
        if key_id not in self._addresses:
            raise WalletStateError(f"UNKNOWN_KEY_ID:{key_id}")
        if stop_at not in (None, "after_reserve", "after_sign"):
            raise WalletStateError(f"BAD_STOP_AT:{stop_at}")

        addr = self._addresses[key_id]
        kp = self._keypairs[key_id]
        wal = self._get_or_open_wal(key_id, scope)

        # Foreign / restored legacy subaccount MUST NEVER sign statefully (Delving #3666)!
        force_stateless = addr.signing_mode != "stateful"
        if self.quorum is not None:
            q_state = self.quorum.resolve_state(key_id)
            if q_state["force_stateless"]:
                force_stateless = True

        if force_stateless:
            if scope.component_policy == "stateful_only":
                raise WalletStateError("FOREIGN_OR_UNCERTAIN_STATE_BLOCKS_STATEFUL_ONLY")
            if self.reference_module is None or not kp.stateless_enabled:
                raise WalletStateError("STATELESS_REFERENCE_REQUIRED_FOR_FALLBACK")
            wal.mark_exhausted_durable("foreign_subaccount_or_quorum_stateless")
            lease = wal.reserve_for_sign(message, ctx, scope, allow_stateless_fallback=True)
            sig = fxmss_profile_sign_stateless(kp, message, ctx, self.reference_module)
            if not self.reference_module.shrincs_verify(message, sig, ctx, kp.public_key):
                raise WalletStateError("UPSTREAM_SHRINCS_VERIFY_FAILED")
            ann: bytes | None = None
            if self.subaccount.is_restored_device:
                outpoint = anchor_outpoint_for_announcement or (scope.funding_txid, scope.funding_vout)
                ann = self.deriver.encode_subaccount_announcement(self.subaccount.own_subaccount_id, outpoint)
            self._checkpoints[key_id] = wal.checkpoint
            return SignOutcome(
                key_id=key_id,
                signature=sig,
                signature_bytes=len(sig),
                component="stateless",
                tier="stateless",
                slot=-1,
                reused_cache=False,
                wal_checkpoint=wal.checkpoint,
                merkle_root_hex=self.hw_anchor.root.hex() if self.hw_anchor else None,
                op_return_announcement=ann,
            )

        # Stateful path (~600 B): Store-then-Sign!
        allow_sl = scope.component_policy == "stateful_or_stateless" and kp.stateless_enabled and (self.reference_module is not None)
        lease: SigningLease = wal.reserve_for_sign(
            message,
            ctx,
            scope,
            allow_stateless_fallback=allow_sl,
            prefer_reserve_tier=prefer_reserve_tier,
        )
        self._checkpoints[key_id] = lease.checkpoint

        if lease.reused_cached_signature is not None:
            return SignOutcome(
                key_id=key_id,
                signature=lease.reused_cached_signature,
                signature_bytes=len(lease.reused_cached_signature),
                component="stateful",
                tier=lease.tier,
                slot=lease.slot,
                reused_cache=True,
                wal_checkpoint=lease.checkpoint,
                merkle_root_hex=self.hw_anchor.root.hex() if self.hw_anchor else None,
            )

        # Update hardware sparse Merkle anchor & n-site quorum BEFORE secret signing!
        merkle_root_hex: str | None = None
        if lease.slot >= 0:
            if self.host_merkle is not None and self.hw_anchor is not None:
                proof = self.host_merkle.open_key(addr.key_index)
                receipt = self.hw_anchor.verify_and_advance_stream(
                    addr.key_index,
                    proof.packet_before,
                    proof.steps,
                    max_stateful_leaves=addr.profile.total_leaves,
                )
                self.host_merkle.set_counter(addr.key_index, receipt.new_counter)
                assert self.host_merkle.root == self.hw_anchor.root
                merkle_root_hex = receipt.new_root_hex
            if self.quorum is not None:
                next_ctr = COUNTER_EXHAUSTED if lease.slot + 1 >= addr.profile.total_leaves else (lease.slot + 1)
                self.quorum.commit_all_sites(key_id, next_ctr)

        if stop_at == "after_reserve":
            raise WalletStateError("INJECTED_CRASH_AFTER_RESERVE")

        if lease.slot >= 0:
            sig = fxmss_profile_sign_stateful(kp, lease.slot, message, ctx)
            if not fxmss_profile_verify_stateful(message, sig, ctx, kp.public_key):
                raise WalletStateError("STATEFUL_SHRINCS_SELF_VERIFY_FAILED")
            component = "stateful"
        else:
            sig = fxmss_profile_sign_stateless(kp, message, ctx, self.reference_module)
            if not self.reference_module.shrincs_verify(message, sig, ctx, kp.public_key):
                raise WalletStateError("UPSTREAM_SHRINCS_VERIFY_FAILED")
            component = "stateless"

        if stop_at == "after_sign":
            raise WalletStateError("INJECTED_CRASH_AFTER_SIGN")

        ckpt = wal.commit_release(lease, sig)
        self._checkpoints[key_id] = ckpt
        return SignOutcome(
            key_id=key_id,
            signature=sig,
            signature_bytes=len(sig),
            component=component,
            tier=lease.tier,
            slot=lease.slot,
            reused_cache=False,
            wal_checkpoint=ckpt,
            merkle_root_hex=merkle_root_hex,
        )


# ---------------------------------------------------------------------------
# Delving #3864: PSBT Sign-All-Methods-or-None Atomic Coordinator
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PsbtMethodRequest:
    device_fingerprint: str
    input_index: int
    method: str  # "shrincs", "bip340_schnorr", "p521_schnorr"
    key_id: str
    message: bytes
    ctx: bytes
    scope: ContractScope | None = None


class PsbtAllOrNoneCoordinator:
    """Enforces `PSBT_GLOBAL_SIGN_ALL_METHODS_OR_NONE` (Delving #3864).

    Validates that EVERY requested signature method for a listed device fingerprint is
    satisfiable (including checking stateful slot availability and cross-input key reuse!)
    BEFORE burning a single stateful SHRINCS leaf. Rejects partially signed PSBTs.
    """

    def __init__(self, all_or_none_fingerprints: Sequence[str]) -> None:
        self.enforced_fingerprints = frozenset(all_or_none_fingerprints)

    def preflight_validate(
        self,
        wallet: ShrincsWalletStateManager,
        requests: Sequence[PsbtMethodRequest],
        *,
        supported_methods: frozenset[str] = frozenset({"shrincs", "bip340_schnorr"}),
    ) -> dict[str, Any]:
        """Dry-run validation BEFORE touching any stateful leaf."""
        errors: list[str] = []
        shrincs_slots_needed: dict[str, int] = {}
        seen_method_slots: set[tuple[int, str]] = set()
        seen_scopes: dict[str, str] = {}
        inspected_wals: dict[str, DurableStateWAL | None] = {}

        for req in requests:
            if (req.input_index, req.method) in seen_method_slots:
                errors.append(f"DUPLICATE_METHOD_REQUEST:in={req.input_index}:{req.method}")
            seen_method_slots.add((req.input_index, req.method))
            if req.device_fingerprint in self.enforced_fingerprints and req.method not in supported_methods:
                errors.append(f"UNSUPPORTED_METHOD_ALL_OR_NONE:{req.device_fingerprint}:{req.method}")
            if req.method == "shrincs":
                if req.key_id not in wallet._addresses:
                    errors.append(f"UNKNOWN_SHRINCS_KEY:{req.key_id}")
                else:
                    shrincs_slots_needed[req.key_id] = shrincs_slots_needed.get(req.key_id, 0) + 1
                    addr = wallet._addresses[req.key_id]
                    if req.scope is None:
                        errors.append(f"MISSING_SCOPE:in={req.input_index}")
                        continue
                    prev_scope_digest = seen_scopes.get(req.key_id)
                    if prev_scope_digest is not None and prev_scope_digest != req.scope.scope_digest:
                        errors.append(f"CROSS_CONTRACT_SCOPE_CONFLICT:{req.key_id}")
                    else:
                        seen_scopes[req.key_id] = req.scope.scope_digest

                    wal = wallet._wals.get(req.key_id)
                    if wal is not None and wal.scope.scope_digest != req.scope.scope_digest:
                        errors.append(f"CROSS_CONTRACT_SCOPE_CONFLICT:{req.key_id}")
                    if wal is None:
                        if req.key_id not in inspected_wals:
                            wal_file = (wallet.state_dir / "wal") / f"{req.key_id[:24]}.wal.jsonl"
                            if wal_file.exists():
                                try:
                                    inspected_wals[req.key_id] = DurableStateWAL(
                                        wallet.state_dir / "wal",
                                        req.key_id,
                                        addr.profile,
                                        req.scope,
                                        trusted_checkpoint=wallet._checkpoints.get(req.key_id),
                                    )
                                except StorageError as exc:
                                    errors.append(f"WAL_PREFLIGHT_ERROR:{req.key_id}:{exc}")
                                    inspected_wals[req.key_id] = None
                            else:
                                inspected_wals[req.key_id] = None
                        wal = inspected_wals[req.key_id]

                    if req.scope.component_policy == "stateful_only":
                        if addr.signing_mode != "stateful":
                            errors.append(f"FOREIGN_OR_NON_STATEFUL_KEY:{req.key_id}")
                        if wal is not None and wal._exhausted:
                            errors.append(f"STATEFUL_KEY_EXHAUSTED:{req.key_id}")
                        used = len(wal._slots) if wal is not None else 0
                        if used + shrincs_slots_needed[req.key_id] > addr.profile.total_leaves:
                            errors.append(f"INSUFFICIENT_STATEFUL_LEAVES:{req.key_id}")

        return {
            "ok": len(errors) == 0,
            "errors": errors,
            "shrincs_keys_touched": len(shrincs_slots_needed),
            "cross_input_key_reuse_detected": any(cnt > 1 for cnt in shrincs_slots_needed.values()),
        }

    def verify_psbt_completeness(
        self,
        requests: Sequence[PsbtMethodRequest],
        produced_signatures: dict[tuple[int, str], bytes],
    ) -> bool:
        """Wallet-side check: reject any PSBT missing a signature from an enforced fingerprint."""
        for req in requests:
            if req.device_fingerprint in self.enforced_fingerprints:
                if (req.input_index, req.method) not in produced_signatures:
                    return False
        return True


# ---------------------------------------------------------------------------
# Delving #2355: SHRIMPS Multi-Device Tier Advisor
# ---------------------------------------------------------------------------

SHRIMPS_PARAMETER_TABLE: tuple[dict[str, Any], ...] = (
    {"q_s_log2": 5,  "k": 10, "a": 12, "h": 12, "d": 1, "sig_bytes": 2324, "sign_comps_m": 2.5, "ver_cb": 0.19},
    {"q_s_log2": 10, "k": 8,  "a": 17, "h": 12, "d": 1, "sig_bytes": 2564, "sign_comps_m": 6.8, "ver_cb": 0.19},
    {"q_s_log2": 10, "k": 12, "a": 12, "h": 12, "d": 1, "sig_bytes": 2708, "sign_comps_m": 2.4, "ver_cb": 0.19},
    {"q_s_log2": 12, "k": 10, "a": 14, "h": 14, "d": 1, "sig_bytes": 2628, "sign_comps_m": 9.9, "ver_cb": 0.19},
    {"q_s_log2": 12, "k": 12, "a": 13, "h": 12, "d": 1, "sig_bytes": 2884, "sign_comps_m": 2.7, "ver_cb": 0.19},
    {"q_s_log2": 14, "k": 10, "a": 15, "h": 14, "d": 1, "sig_bytes": 2772, "sign_comps_m": 10.9, "ver_cb": 0.19},
    {"q_s_log2": 14, "k": 10, "a": 12, "h": 22, "d": 2, "sig_bytes": 3000, "sign_comps_m": 2.5, "ver_cb": 0.25},
)

SHRIMPS_Q10_DEGRADATION: dict[int, float] = {
    10: 128.0,
    11: 128.0,
    12: 125.1,
    13: 120.4,
    14: 115.0,
    15: 108.9,
}


def shrimps_tier_advisor(n_devices: int, sigs_per_device: int = 1, *, low_sign_latency: bool = True) -> dict[str, Any]:
    """Recommend a 3-tier SHRINCS + SHRIMPS + Stateless multi-device policy (Delving #2355)."""
    if n_devices < 1 or sigs_per_device < 1:
        raise WalletStateError("BAD_SHRIMPS_BUDGET")
    q_s = n_devices * sigs_per_device
    q_log2 = (q_s - 1).bit_length()
    candidates = [row for row in SHRIMPS_PARAMETER_TABLE if row["q_s_log2"] >= q_log2]
    if not candidates:
        return {
            "recommended": "stateless_only_fallback",
            "reason": f"q_s={q_s} exceeds SHRIMPS compact table max 2^14",
            "fallback_sig_bytes": SHRINCS_SL_SIG_SIZE,
        }
    chosen = min(candidates, key=lambda r: (r["sign_comps_m"], r["sig_bytes"]) if low_sign_latency else (r["sig_bytes"], r["sign_comps_m"]))
    state_bits_per_key = max(1, (sigs_per_device).bit_length())
    return {
        "evidence_class": "derived",
        "source": "Delving Bitcoin #2355 / Blockstream SHRIMPS (2026-03-27)",
        "tier1_primary_device": {"scheme": "SHRINCS stateful (WALLET_SINGLE_UTXO_600)", "sig_bytes_range": [548, 596]},
        "tier2_backup_devices": {
            "scheme": "SHRIMPS compact path",
            "n_dev": n_devices,
            "n_dsig": sigs_per_device,
            "q_s_budget": 1 << chosen["q_s_log2"],
            "sig_bytes": chosen["sig_bytes"],
            "sign_compressions_millions": chosen["sign_comps_m"],
            "per_key_state_bits_per_device": state_bits_per_key,
            "q10_overrun_security_bits": SHRIMPS_Q10_DEGRADATION if chosen["q_s_log2"] == 10 else {},
        },
        "tier3_emergency_fallback": {"scheme": "SHRINCS stateless SLH-DSA (2^40)", "sig_bytes": SHRINCS_SL_SIG_SIZE},
    }


# ---------------------------------------------------------------------------
# SHRINCS Leaf-Reuse Equivocation Detector (Feeds BitVM2 Slashing Leaf!)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ShrincsEquivocationProof:
    """Self-contained proof that two distinct messages reused the same `(sf_root, leaf_height, leaf_index)`.

    Contains the exact conflicting WOTS+C chain index `chain_c` and preimage openings
    (`node_a` at `digit_a`, `node_b` at `digit_b`) plus both valid `H_msg_sf` digests,
    directly consumable by BitVM2's on-chain `Disprove_SHRINCS_EQUIVOCATION` Tapscript leaf!
    """

    pubkey_hex: str
    sf_root_hex: str
    leaf_height: int
    leaf_index: int
    msg_a_sha256: str
    msg_b_sha256: str
    msg_digest_a_hex: str
    msg_digest_b_hex: str
    grind_counter_a: int
    grind_counter_b: int
    digits_a: tuple[int, ...]
    digits_b: tuple[int, ...]
    conflict_chain: int
    conflict_digit_a: int
    conflict_digit_b: int
    conflict_node_a_hex: str
    conflict_node_b_hex: str


def detect_shrincs_equivocation(
    pubkey48: bytes,
    ctx: bytes,
    msg_a: bytes,
    sig_a: bytes,
    msg_b: bytes,
    sig_b: bytes,
) -> ShrincsEquivocationProof | None:
    """Verify two stateful SHRINCS signatures and return an equivocation proof iff they reuse one leaf on distinct messages."""
    if msg_a == msg_b:
        return None
    if not (fxmss_profile_verify_stateful(msg_a, sig_a, ctx, pubkey48) and fxmss_profile_verify_stateful(msg_b, sig_b, ctx, pubkey48)):
        return None
    ha = parse_stateful_signature_header(sig_a)
    hb = parse_stateful_signature_header(sig_b)
    if ha["component"] != "stateful" or hb["component"] != "stateful":
        return None
    if ha["leaf_height"] != hb["leaf_height"] or ha["leaf_index"] != hb["leaf_index"]:
        return None

    pk_seed, sl_root, sf_root = pubkey48[0:16], pubkey48[16:32], pubkey48[32:48]
    mid = _midstate_hasher(pk_seed)
    bound_a = bytes([0, len(ctx)]) + ctx + sl_root + msg_a
    bound_b = bytes([0, len(ctx)]) + ctx + sl_root + msg_b
    dig_a = _h_msg_sf(ha["R"], pk_seed, sf_root, ha["leaf_height"], ha["leaf_index"], bound_a)
    dig_b = _h_msg_sf(hb["R"], pk_seed, sf_root, hb["leaf_height"], hb["leaf_index"], bound_b)
    digits_a = tuple(_nibbles(_h_grind(mid, ha["leaf_height"], ha["leaf_index"], dig_a, ha["grind_counter"])))
    digits_b = tuple(_nibbles(_h_grind(mid, hb["leaf_height"], hb["leaf_index"], dig_b, hb["grind_counter"])))
    assert sum(digits_a) == WOTS_C_CONSTANT_SUM and sum(digits_b) == WOTS_C_CONSTANT_SUM

    # Because digits_a and digits_b come from distinct digests (barring 128-bit collision), find first differing chain
    conflict_c = next(
        (c for c in range(WOTS_C_CHAIN_COUNT) if digits_a[c] != digits_b[c] or ha["wots_nodes"][c] != hb["wots_nodes"][c]),
        0,
    )
    return ShrincsEquivocationProof(
        pubkey_hex=pubkey48.hex(),
        sf_root_hex=sf_root.hex(),
        leaf_height=ha["leaf_height"],
        leaf_index=ha["leaf_index"],
        msg_a_sha256=hashlib.sha256(msg_a).hexdigest(),
        msg_b_sha256=hashlib.sha256(msg_b).hexdigest(),
        msg_digest_a_hex=dig_a.hex(),
        msg_digest_b_hex=dig_b.hex(),
        grind_counter_a=ha["grind_counter"],
        grind_counter_b=hb["grind_counter"],
        digits_a=digits_a,
        digits_b=digits_b,
        conflict_chain=conflict_c,
        conflict_digit_a=digits_a[conflict_c],
        conflict_digit_b=digits_b[conflict_c],
        conflict_node_a_hex=ha["wots_nodes"][conflict_c].hex(),
        conflict_node_b_hex=hb["wots_nodes"][conflict_c].hex(),
    )
