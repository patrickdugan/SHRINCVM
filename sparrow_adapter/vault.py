"""Sparrow Wallet Stateful SHRINCS Vault: atomic persistence, RBF, crash-reserve, recovery & dual-mode state.

Adapts Sparrow Wallet's vault workflow (`PqsbLock` / `PqsbVaultFile`) from one-time P2WSH locks
to **Stateful ~600-byte SHRINCS** backed by:
- Asymmetric ~600 B FXMSS profiles (`WALLET_SINGLE_UTXO_600` 548-596 B + 16 crash-reserve 660 B,
  `CONTRACT_BITVM_600` 564-596 B, `WALLET_ACTIVE_600`, `BXMSS_4_PROFILE` 92 B BDS), verified
  against pinned upstream `shrincs_verify` (`.deps/shrincs-bip @ 9a04e765`).
- Fsync'd Store-then-Sign `DurableStateWAL` + 3-site `RedundantStateQuorum` + height-27
  `PackedSparseMerkleState` `32 B` hardware NV anchor (`StreamingHardwareStateAnchor`).
- Delving #3583/#3666/#3810 deterministic seed derivation (`sf_structure`-bound seed, 44 B
  masked & HMAC-authenticated `OP_RETURN` recovery announcement, 6-conf receive gate, `O(1)`
  Feistel `pk_seed` reverse lookup).
- Delving #3864 all-or-none PSBT preflight (0 leaves burned on rejected/partial PSBTs) + safe
  **RBF fee-bump** progression across primary slots (`548 B -> 564 B -> 580 B -> 596 B`) and
  crash-reserve escalation (`596 B / 660 B`, never falling off the `5,777 B` stateless cliff!).
- Dual-mode state management (`FSM_ONLY`, `ZK_BOUND`, `HYBRID_ESCALATING`) bound directly into
  vault journals, watch-only exports, and BIP-174 proprietary `"SHRN"` PSBTs.

Zero third-party dependencies (Python 3.11+ stdlib + first-party SHRINCVM imports).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from shrincvm.reference import load_reference  # noqa: E402
from shrincvm.bitvm.taproot import BIP341_NUMS_X, TapLeaf, build_taptree, xonly_pubkey  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import compile_take_timelock_script  # noqa: E402
from state.derivation import DEFAULT_CONFIRMATION_THRESHOLD, GENESIS_SUBACCOUNT_ID  # noqa: E402
from state.profiles import (  # noqa: E402
    BXMSS_4_PROFILE,
    CONTRACT_BITVM_600,
    PROFILE_REGISTRY,
    WALLET_ACTIVE_600,
    WALLET_SINGLE_UTXO_600,
    FxmssProfile,
    fxmss_profile_verify_stateful,
)
from state.storage import (  # noqa: E402
    AuthenticatedReplicaSite,
    ContractScope,
    RedundantStateQuorum,
    StorageError,
)
from state.wallet import (  # noqa: E402
    ManagedAddress,
    ShrincsWalletStateManager,
    SignOutcome,
    WalletStateError,
)
from sdk.types import DEFAULT_BOUNDARY_FLAGS, canonical_json_bytes, canonical_sha256  # noqa: E402

from .psbt import (
    DEFAULT_MAX_FEE_SAT,
    PreflightResult,
    SparrowPsbtError,
    SparrowPsbtInputMetadata,
    SparrowPsbtInputSpec,
    SparrowPsbtOutputSpec,
    build_sparrow_shrincs_psbt,
    parse_sparrow_shrincs_psbt,
    preflight_sparrow_psbt,
)
from .state_modes import (
    DEFAULT_SPARROW_FSM_SPEC,
    DualModeStateController,
    StateAdvanceArtifact,
    StateEnforcementMode,
    StateRollbackError,
    TransitionPredicateKind,
    WatchOnlyVerificationResult,
    compute_genesis_state_root,
)

VAULT_SCHEMA_VERSION = "sparrow-shrincs-vault-v1"
SPARROW_SHRINCS_CTX = b"SPARROW-SHRINCVM10:TX-SIGN:v1"

SPARROW_PROFILES: dict[str, FxmssProfile] = {
    "wallet_single_utxo_600": WALLET_SINGLE_UTXO_600,
    "contract_bitvm_600": CONTRACT_BITVM_600,
    "wallet_active_600": WALLET_ACTIVE_600,
    "bxmss_4": BXMSS_4_PROFILE,
}


def resolve_sparrow_profile(name: str) -> FxmssProfile:
    if name in SPARROW_PROFILES:
        return SPARROW_PROFILES[name]
    if name in PROFILE_REGISTRY:
        return PROFILE_REGISTRY[name]
    raise ValueError(f"UNKNOWN_SPARROW_SHRINCS_PROFILE:{name}")


def _atomic_write_json(target: Path, payload: Mapping[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    tmp = target.parent / f".{target.name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
    fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except BaseException:
        try:
            os.close(fd)
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
        raise
    else:
        os.close(fd)
    os.replace(str(tmp), str(target))


def _load_upstream_ref() -> Any | None:
    try:
        mod, _ = load_reference(_REPO_ROOT / ".deps" / "shrincs-bip")
        return mod
    except Exception:
        return None


@dataclass(frozen=True)
class SparrowSpendReceipt:
    """Complete signed receipt for a Sparrow Stateful SHRINCS spend, RBF bump, or app tx."""

    vault_id: str
    tx_purpose: str
    funding_outpoint: str
    preflight: PreflightResult
    sign_outcome: SignOutcome
    state_artifact: StateAdvanceArtifact
    psbt_bytes: bytes
    psbt_b64: str
    psbt_sha256: str
    upstream_shrincs_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "vault_id": self.vault_id,
            "tx_purpose": self.tx_purpose,
            "funding_outpoint": self.funding_outpoint,
            "fee_sat": self.preflight.fee_sat,
            "total_input_sat": self.preflight.total_input_sat,
            "total_output_sat": self.preflight.total_output_sat,
            "rbf_signaled": self.preflight.rbf_signaled,
            "key_id": self.sign_outcome.key_id,
            "component": self.sign_outcome.component,
            "tier": self.sign_outcome.tier,
            "leaf_slot": self.sign_outcome.slot,
            "signature_bytes": self.sign_outcome.signature_bytes,
            "signature_hex": self.sign_outcome.signature.hex(),
            "merkle_nv_anchor_hex": self.sign_outcome.merkle_root_hex,
            "upstream_shrincs_verified": self.upstream_shrincs_verified,
            "psbt_bytes_len": len(self.psbt_bytes),
            "psbt_sha256": self.psbt_sha256,
            "psbt_b64": self.psbt_b64,
            "state_artifact": self.state_artifact.to_summary_dict(),
        }


class SparrowShrincsVault:
    """Stateful ~600 B SHRINCS Vault tailored for Sparrow Wallet & SHRINCVM app integration."""

    def __init__(
        self,
        *,
        vault_id: str,
        vault_dir: Path | str,
        master_seed: bytes,
        network: str = "regtest",
        profile_name: str = "wallet_single_utxo_600",
        state_mode: StateEnforcementMode = StateEnforcementMode.HYBRID_ESCALATING,
        include_bitvm3_state_increment: bool = False,
        zk_escalation_threshold_sat: int = 500_000,
        quorum_sites: int = 3,
        merkle_height: int = 12,
        reference_module: Any = None,
    ) -> None:
        if network not in ("regtest", "signet", "testnet"):
            raise ValueError(f"UNSUPPORTED_OR_BLOCKED_NETWORK:{network} (mainnet_allowed=False)")
        if (
            type(vault_id) is not str
            or not vault_id
            or len(vault_id) > 128
            or "/" in vault_id
            or "\\" in vault_id
            or ".." in vault_id
            or ":" in vault_id
            or "\x00" in vault_id
            or vault_id.startswith(".")
            or not all(c.isalnum() or c in "._-" for c in vault_id)
        ):
            raise ValueError(f"UNSAFE_VAULT_ID:{vault_id!r}")
        self.vault_id = vault_id
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.vault_file = self.vault_dir / f"{self.vault_id}.shrincs.json"
        if self.vault_file.resolve().parent != self.vault_dir.resolve():
            raise ValueError(f"VAULT_FILE_PATH_ESCAPE:{vault_id!r}")
        self.network = network
        self.master_seed = bytes(master_seed)
        self.profile_name = profile_name
        self.profile = resolve_sparrow_profile(profile_name)
        self.reference_module = reference_module if reference_module is not None else _load_upstream_ref()

        sites = [
            AuthenticatedReplicaSite(f"sparrow_site_{i}", durable_hardware=(i == 0))
            for i in range(quorum_sites)
        ]
        self.quorum = RedundantStateQuorum(
            hashlib.sha256(b"SPARROW-SHRINCS-QUORUM/v1\x00" + self.master_seed).digest(),
            sites,
        )
        self.wallet_mgr = ShrincsWalletStateManager(
            self.master_seed,
            self.vault_dir / "wallet_state",
            network=self.network,
            default_profile=self.profile,
            reference_module=self.reference_module,
            enable_merkle_offload=True,
            merkle_height=merkle_height,
            merkle_pack_size=32,
            quorum=self.quorum,
        )
        self.controller = DualModeStateController(
            mode=state_mode,
            zk_escalation_threshold_sat=zk_escalation_threshold_sat,
            include_bitvm3_state_increment=include_bitvm3_state_increment,
        )

        # Derive primary vault receive address & skewed TapTree descriptor summary
        self.address: ManagedAddress = self.wallet_mgr.derive_receive_address(
            account=0,
            change=0,
            profile=self.profile,
            enable_stateless=(self.reference_module is not None),
        )
        # Deterministic NUMS Taproot scriptPubKey with depth-1 CSV Take + SHRINCS commitment leaf
        self._take_sk = hashlib.sha256(b"SPARROW-SHRINCS-TAKE-SK/v1\x00" + self.master_seed).digest()
        self._take_xonly = xonly_pubkey(self._take_sk)
        self._taptree = build_taptree(
            BIP341_NUMS_X,
            [
                TapLeaf("TAKE_TIMELOCK_D1", compile_take_timelock_script(self._take_xonly, 6).script),
                TapLeaf(
                    "SHRINCS_STATE_ANCHOR",
                    b"\x20" + hashlib.sha256(self.address.public_key).digest() + b"\x75\x51",
                ),
            ],
        )

        self.seq: int = 0
        self.fsm_state: str = "GENESIS"
        self.state_root: str = compute_genesis_state_root(self.vault_id, self.address.public_key.hex())
        self.initial_merkle_root_hex: str = self.wallet_mgr.hw_anchor.root.hex() if self.wallet_mgr.hw_anchor else ("00" * 32)
        self.merkle_root_hex: str = self.initial_merkle_root_hex
        self.history: list[StateAdvanceArtifact] = []
        self.spend_receipts: list[SparrowSpendReceipt] = []
        self.primary_funding_outpoint: str | None = None
        self.primary_scope: ContractScope | None = None

        self.persist_vault_file()

    @property
    def output_script_pubkey(self) -> bytes:
        """34-byte BIP-341 P2TR output scriptPubKey (`OP_1 <32B tweaked_x>`)."""
        return self._taptree.script_pubkey

    @property
    def output_descriptor_summary(self) -> str:
        """Sparrow-style Taproot descriptor summary binding NUMS internal key + SHRINCS profile."""
        return (
            f"tr({BIP341_NUMS_X.hex()},"
            f"{{take_csv6_d1({self._take_xonly.hex()}),"
            f"shrincs_{self.profile.name}({self.address.public_key[:16].hex()}...)}})"
            f"#mode={self.controller.mode.value}"
        )

    def persist_vault_file(self) -> Path:
        """Atomically persist Sparrow-compatible `.shrincs.json` vault state (Store-then-Display)."""
        doc = {
            "schema": VAULT_SCHEMA_VERSION,
            "vault_id": self.vault_id,
            "network": self.network,
            "state_mode": self.controller.mode.value,
            "include_bitvm3_state_increment": self.controller.include_bitvm3_state_increment,
            "zk_escalation_threshold_sat": self.controller.zk_escalation_threshold_sat,
            "profile": {
                "name": self.profile.name,
                "shape_byte": self.profile.shape_byte,
                "param_byte": self.profile.param_byte,
                "primary_leaves": len(self.profile.primary_leaves),
                "reserve_leaves": len(self.profile.reserve_leaves),
                "total_leaves": self.profile.total_leaves,
                "min_signature_bytes": self.profile.min_signature_bytes,
                "max_signature_bytes": self.profile.max_signature_bytes,
            },
            "key": {
                "key_id": self.address.key_id,
                "pubkey48_hex": self.address.public_key.hex(),
                "origin_path": self.address.origin.display_path,
                "subaccount_id_hex": self.address.subaccount_id.hex(),
                "signing_mode": self.address.signing_mode,
            },
            "taproot": {
                "script_pubkey_hex": self.output_script_pubkey.hex(),
                "merkle_root_hex": self._taptree.merkle_root.hex(),
                "take_depth": len(self._taptree.merkle_paths["TAKE_TIMELOCK_D1"]),
                "take_control_block_bytes": len(self._taptree.control_block("TAKE_TIMELOCK_D1")),
                "descriptor_summary": self.output_descriptor_summary,
            },
            "state": {
                "seq": self.seq,
                "fsm_state": self.fsm_state,
                "state_root_hex": self.state_root,
                "merkle_nv_anchor_hex": self.merkle_root_hex,
                "funding_outpoint": self.primary_funding_outpoint,
                "history_len": len(self.history),
                "history_summaries": [a.to_summary_dict() for a in self.history],
            },
            "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
        }
        _atomic_write_json(self.vault_file, doc)
        return self.vault_file

    def export_watch_only(self) -> dict[str, Any]:
        """Export zero-secret Sparrow Watch-Only vault JSON for auditing & gap verification."""
        return {
            "schema": "sparrow-shrincs-watch-only-v1",
            "vault_id": self.vault_id,
            "network": self.network,
            "state_mode": self.controller.mode.value,
            "profile_name": self.profile.name,
            "pubkey48_hex": self.address.public_key.hex(),
            "origin_path": self.address.origin.display_path,
            "script_pubkey_hex": self.output_script_pubkey.hex(),
            "descriptor_summary": self.output_descriptor_summary,
            "anchor_seq": self.seq,
            "anchor_fsm_state": self.fsm_state,
            "anchor_state_root_hex": self.state_root,
            "anchor_merkle_nv_hex": self.merkle_root_hex,
            "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
        }

    def check_anti_rollback_against_file(self, candidate_vault_json: Mapping[str, Any]) -> None:
        """Fail closed if a restored/imported Sparrow vault JSON regresses behind durable seq."""
        if not isinstance(candidate_vault_json, Mapping):
            raise StateRollbackError(
                "SPARROW_VAULT_BACKUP_MALFORMED",
                "imported vault backup must be a mapping object",
            )
        cand_vault_id = candidate_vault_json.get("vault_id")
        if cand_vault_id is not None and cand_vault_id != self.vault_id:
            raise StateRollbackError(
                "SPARROW_VAULT_IDENTITY_MISMATCH",
                f"imported backup vault_id={cand_vault_id!r} != durable vault_id={self.vault_id!r}",
            )
        cand_key = candidate_vault_json.get("key")
        if isinstance(cand_key, Mapping):
            cand_pk = cand_key.get("pubkey48_hex")
            if cand_pk is not None and cand_pk != self.address.public_key.hex():
                raise StateRollbackError(
                    "SPARROW_VAULT_PUBKEY_MISMATCH",
                    "imported backup pubkey48_hex does not match durable vault key",
                )
        state_obj = candidate_vault_json.get("state")
        if not isinstance(state_obj, Mapping):
            raise StateRollbackError(
                "SPARROW_VAULT_BACKUP_MALFORMED",
                "imported vault backup missing state object",
            )
        raw_seq = state_obj.get("seq")
        if type(raw_seq) is not int or raw_seq < 0:
            raise StateRollbackError(
                "SPARROW_VAULT_BACKUP_MALFORMED",
                f"imported vault backup has invalid seq={raw_seq!r}",
            )
        cand_seq = raw_seq
        if cand_seq < self.seq:
            raise StateRollbackError(
                "SPARROW_VAULT_BACKUP_ROLLBACK_REJECTED",
                f"imported backup seq={cand_seq} < durable vault seq={self.seq}; "
                "refusing to reopen stale stateful SHRINCS counters (would risk leaf reuse!)",
                details={"backup_seq": cand_seq, "durable_seq": self.seq},
            )
        cand_root = state_obj.get("state_root_hex", "")
        cand_merkle = state_obj.get("merkle_nv_anchor_hex")
        if cand_seq == self.seq and (
            cand_root != self.state_root
            or (cand_merkle is not None and cand_merkle != self.merkle_root_hex)
        ):
            raise StateRollbackError(
                "SPARROW_VAULT_STATE_FORK_REJECTED",
                "imported vault state_root or merkle_nv_anchor diverges from durable vault at equal seq",
            )

    def register_funding_utxo(
        self,
        *,
        funding_txid: str,
        funding_vout: int,
        amount_sat: int,
        component_policy: str = "stateful_only",
    ) -> StateAdvanceArtifact:
        """Bind vault to a funded UTXO (`GENESIS -> FUNDED`) and advance dual-mode state."""
        self.primary_funding_outpoint = f"{funding_txid}:{funding_vout}"
        self.primary_scope = ContractScope(
            contract_id=f"sparrow:{self.vault_id}",
            funding_txid=funding_txid,
            funding_vout=funding_vout,
            network=self.network,
            component_policy=component_policy,
        )
        art = self.controller.advance_state(
            vault_id=self.vault_id,
            app_id="sparrow_wallet",
            prev_seq=self.seq,
            next_seq=self.seq + 1,
            prev_fsm_state=self.fsm_state,
            next_fsm_state="FUNDED",
            prev_state_root=self.state_root,
            prev_merkle_root_hex=self.merkle_root_hex,
            next_merkle_root_hex=self.merkle_root_hex,
            payload={
                "event": "fund_utxo",
                "funding_outpoint": self.primary_funding_outpoint,
                "amount_sat": int(amount_sat),
                "script_pubkey_hex": self.output_script_pubkey.hex(),
            },
            amount_sat=0,  # funding registration itself is a 1-step FSM anchor unless mode==ZK_BOUND
        )
        self.seq = art.next_seq
        self.fsm_state = art.next_fsm_state
        self.state_root = art.next_state_root
        self.history.append(art)
        self.persist_vault_file()
        return art

    def sign_psbt_spend(
        self,
        *,
        inputs: Sequence[SparrowPsbtInputSpec],
        outputs: Sequence[SparrowPsbtOutputSpec],
        tx_purpose: str = "spend",
        next_fsm_state: str = "ACTIVE_SPEND",
        app_id: str = "sparrow_wallet",
        predicate_kind: TransitionPredicateKind = TransitionPredicateKind.ENUMERATED_FSM,
        vm_envelope_sha256: str = "",
        max_fee_sat: int = DEFAULT_MAX_FEE_SAT,
        require_rbf: bool = False,
        prefer_reserve_tier: bool = False,
        force_zk_checkpoint: bool = False,
        stop_at: str | None = None,
    ) -> SparrowSpendReceipt:
        """All-or-none PSBT preflight -> Store-then-Sign `< 600 B` SHRINCS -> Dual-mode state advance."""
        if self.primary_scope is None or self.primary_funding_outpoint is None:
            raise SparrowPsbtError("VAULT_NOT_FUNDED", "register_funding_utxo must be called before signing")

        # Step 1: Delving #3864 all-or-none preflight BEFORE burning any stateful leaf!
        pre = preflight_sparrow_psbt(
            inputs,
            outputs,
            max_fee_sat=max_fee_sat,
            require_rbf=require_rbf,
        )
        if not pre.ok:
            raise SparrowPsbtError(pre.failure_code or "PREFLIGHT_REJECTED", pre.failure_reason or "preflight failed")

        # Validate FSM/ZK mode feasibility BEFORE burning a stateful SHRINCS leaf (all modes)!
        eff_mode, _ = self.controller.resolve_effective_mode(
            step_delta=1,
            predicate_kind=predicate_kind,
            amount_sat=pre.total_output_sat,
            force_zk_checkpoint=force_zk_checkpoint,
        )
        if eff_mode == StateEnforcementMode.FSM_ONLY:
            if predicate_kind != TransitionPredicateKind.ENUMERATED_FSM:
                # Fail closed with zero leaves burned!
                self.controller.advance_state(
                    vault_id=self.vault_id,
                    app_id=app_id,
                    prev_seq=self.seq,
                    next_seq=self.seq + 1,
                    prev_fsm_state=self.fsm_state,
                    next_fsm_state=next_fsm_state,
                    prev_state_root=self.state_root,
                    prev_merkle_root_hex=self.merkle_root_hex,
                    next_merkle_root_hex=self.merkle_root_hex,
                    payload={"preflight_check": True},
                    predicate_kind=predicate_kind,
                )
            self.controller.fsm_spec.validate_edge(self.fsm_state, next_fsm_state)
        else:
            if self.fsm_state in self.controller.fsm_spec.terminal_states:
                raise StateRollbackError(
                    "TERMINAL_STATE_IMMUTABLE",
                    f"cannot advance beyond terminal state {self.fsm_state!r}",
                )

        # Step 2: Canonical PSBT signing message digest
        sign_msg = canonical_json_bytes(
            {
                "app_id": app_id,
                "fee_sat": pre.fee_sat,
                "inputs": [
                    {"outpoint": i.outpoint_str(), "amount_sat": i.amount_sat, "seq": i.sequence}
                    for i in inputs
                ],
                "next_fsm_state": next_fsm_state,
                "outputs": [
                    {"amount_sat": o.amount_sat, "spk": o.script_pubkey.hex()}
                    for o in outputs
                ],
                "prev_state_root": self.state_root,
                "seq": self.seq + 1,
                "tx_purpose": tx_purpose,
                "vault_id": self.vault_id,
                "vm_envelope_sha256": vm_envelope_sha256,
            }
        )
        sign_digest = hashlib.sha256(b"SPARROW-SHRINCS-PSBT-SIGHASH/v1\x00" + sign_msg).digest()

        # Step 3: Store-then-Sign `< 600 B` Stateful SHRINCS (primary or crash-reserve tier!)
        prev_merkle = self.merkle_root_hex
        outcome = self.wallet_mgr.sign_spend(
            self.address.key_id,
            sign_digest,
            SPARROW_SHRINCS_CTX,
            self.primary_scope,
            stop_at=stop_at,
            prefer_reserve_tier=prefer_reserve_tier,
        )
        next_merkle = outcome.merkle_root_hex or prev_merkle

        # Verify against both local FXMSS verifier AND pinned upstream shrincs_verify when available
        local_ok = fxmss_profile_verify_stateful(
            sign_digest, outcome.signature, SPARROW_SHRINCS_CTX, self.address.public_key
        )
        if not local_ok:
            raise WalletStateError("SHRINCS_SIGNATURE_SELF_VERIFY_FAILED")
        if self.reference_module is not None:
            upstream_ok = bool(
                self.reference_module.shrincs_verify(
                    sign_digest, outcome.signature, SPARROW_SHRINCS_CTX, self.address.public_key
                )
            )
            if not upstream_ok:
                raise WalletStateError("UPSTREAM_SHRINCS_VERIFY_FAILED")
        else:
            upstream_ok = False

        # Step 4: Dual-mode state advance (FSM_ONLY or ZK_BOUND)
        state_art = self.controller.advance_state(
            vault_id=self.vault_id,
            app_id=app_id,
            prev_seq=self.seq,
            next_seq=self.seq + 1,
            prev_fsm_state=self.fsm_state,
            next_fsm_state=next_fsm_state,
            prev_state_root=self.state_root,
            prev_merkle_root_hex=prev_merkle,
            next_merkle_root_hex=next_merkle,
            payload={
                "tx_purpose": tx_purpose,
                "sign_digest_hex": sign_digest.hex(),
                "leaf_slot": outcome.slot,
                "tier": outcome.tier,
                "sig_bytes": outcome.signature_bytes,
                "fee_sat": pre.fee_sat,
                "vm_envelope_sha256": vm_envelope_sha256,
            },
            predicate_kind=predicate_kind,
            amount_sat=pre.total_output_sat,
            force_zk_checkpoint=force_zk_checkpoint,
        )

        # Step 5: Assemble real BIP-174 binary PSBT with proprietary "SHRN" fields
        in_meta = [
            SparrowPsbtInputMetadata(
                profile_name=self.profile.name,
                pubkey48=self.address.public_key,
                leaf_slot=outcome.slot,
                tier=outcome.tier,
                signature=outcome.signature,
                state_root_hex=state_art.next_state_root,
                merkle_nv_anchor_hex=next_merkle,
                fsm_edge_digest_hex=state_art.fsm_edge_digest_hex,
                vm_envelope_sha256=vm_envelope_sha256,
                zk_receipt_sha256=state_art.zk_receipt.content_sha256 if state_art.zk_receipt else "",
                origin_path=self.address.origin.display_path,
            )
            for _ in inputs
        ]
        psbt_bytes = build_sparrow_shrincs_psbt(
            inputs=inputs,
            outputs=outputs,
            input_metadata=in_meta,
            mode=state_art.effective_mode.value,
            app_session={
                "app_id": app_id,
                "contract_id": self.primary_scope.contract_id,
                "network": self.network,
                "vault_id": self.vault_id,
            },
        )
        # Round-trip self-check
        parsed = parse_sparrow_shrincs_psbt(psbt_bytes)
        assert parsed["mode"] == state_art.effective_mode.value

        self.seq = state_art.next_seq
        self.fsm_state = state_art.next_fsm_state
        self.state_root = state_art.next_state_root
        self.merkle_root_hex = next_merkle
        self.history.append(state_art)
        self.persist_vault_file()

        receipt = SparrowSpendReceipt(
            vault_id=self.vault_id,
            tx_purpose=tx_purpose,
            funding_outpoint=self.primary_funding_outpoint,
            preflight=pre,
            sign_outcome=outcome,
            state_artifact=state_art,
            psbt_bytes=psbt_bytes,
            psbt_b64=base64.b64encode(psbt_bytes).decode("ascii"),
            psbt_sha256=hashlib.sha256(psbt_bytes).hexdigest(),
            upstream_shrincs_verified=upstream_ok,
        )
        self.spend_receipts.append(receipt)
        return receipt

    def build_zk_gap_checkpoint(
        self,
        *,
        from_anchor_seq: int,
        from_anchor_state_root: str,
        from_anchor_fsm_state: str,
        from_anchor_merkle_root_hex: str,
        include_bitvm3: bool = False,
    ) -> StateAdvanceArtifact:
        """Emit a succinct ZK catch-up checkpoint bridging a missed-state gap `anchor_seq -> self.seq`."""
        covered = [a for a in self.history if from_anchor_seq < a.next_seq <= self.seq]
        if not covered:
            raise ValueError("NO_INTERMEDIATE_TRANSITIONS_FOR_GAP_CHECKPOINT")
        zk_ctrl = DualModeStateController(
            mode=StateEnforcementMode.ZK_BOUND,
            include_bitvm3_state_increment=include_bitvm3,
        )
        slot_digests = [a.fsm_edge_digest_hex for a in covered[:4]]
        return zk_ctrl.advance_state(
            vault_id=self.vault_id,
            app_id="sparrow_watch_only_gap_checkpoint",
            prev_seq=from_anchor_seq,
            next_seq=self.seq,
            prev_fsm_state=from_anchor_fsm_state,
            next_fsm_state=self.fsm_state,
            prev_state_root=from_anchor_state_root,
            prev_merkle_root_hex=from_anchor_merkle_root_hex,
            next_merkle_root_hex=self.merkle_root_hex,
            payload={
                "event": "watch_only_missed_state_gap_checkpoint",
                "covered_steps": len(covered),
                "from_seq": from_anchor_seq,
                "to_seq": self.seq,
            },
            predicate_kind=TransitionPredicateKind.MISSED_STATE_GAP_BATCH,
            batch_slot_digests=slot_digests,
        )

    def simulate_abrupt_crash_after_reserve(
        self,
        *,
        inputs: Sequence[SparrowPsbtInputSpec],
        outputs: Sequence[SparrowPsbtOutputSpec],
    ) -> dict[str, Any]:
        """Inject an abrupt crash AFTER WAL+NV reserve (before signature release) & restart cleanly."""
        crashed_error: str | None = None
        try:
            self.sign_psbt_spend(
                inputs=inputs,
                outputs=outputs,
                tx_purpose="crashed_after_reserve",
                stop_at="after_reserve",
            )
        except WalletStateError as exc:
            crashed_error = str(exc)

        assert crashed_error == "INJECTED_CRASH_AFTER_RESERVE"
        self.wallet_mgr.simulate_process_restart(self.address.key_id)
        if self.wallet_mgr.hw_anchor is not None:
            self.merkle_root_hex = self.wallet_mgr.hw_anchor.root.hex()

        # Next spend escalates cleanly onto crash-reserve tier (< 600 B / 660 B; ZERO 5,777 B cliff!)
        recovered_receipt = self.sign_psbt_spend(
            inputs=inputs,
            outputs=outputs,
            tx_purpose="post_crash_reserve_spend",
            next_fsm_state="CRASH_RESERVE",
            prefer_reserve_tier=True,
        )
        return {
            "injected_crash": crashed_error,
            "recovered_tier": recovered_receipt.sign_outcome.tier,
            "recovered_leaf_slot": recovered_receipt.sign_outcome.slot,
            "recovered_sig_bytes": recovered_receipt.sign_outcome.signature_bytes,
            "avoided_5777b_stateless_cliff": recovered_receipt.sign_outcome.signature_bytes < 1000,
            "merkle_nv_anchor_hex": recovered_receipt.sign_outcome.merkle_root_hex,
            "receipt": recovered_receipt.to_dict(),
        }

    def restore_seed_and_check_6conf_gate(
        self,
        *,
        restore_dir: Path | str,
        anchor_outpoint: tuple[str, int],
    ) -> dict[str, Any]:
        """Execute Delving #3666 static-seed restore: 44 B masked HMAC OP_RETURN + 6-conf receive gate."""
        restored = ShrincsWalletStateManager.restore_from_seed(
            self.master_seed,
            Path(restore_dir),
            discovered_subaccounts=[GENESIS_SUBACCOUNT_ID],
            entropy32=hashlib.sha256(b"SPARROW-RESTORE-ENTROPY/v1\x00" + self.master_seed).digest(),
            network=self.network,
            default_profile=self.profile,
            reference_module=self.reference_module,
            required_confirmations=DEFAULT_CONFIRMATION_THRESHOLD,
        )
        announcement = restored.deriver.encode_subaccount_announcement(
            restored.subaccount.own_subaccount_id, anchor_outpoint
        )
        decoded = restored.deriver.decode_subaccount_announcement(announcement, anchor_outpoint)
        assert decoded is not None and decoded["subaccount_id"] == restored.subaccount.own_subaccount_id
        decoded_sub = decoded["subaccount_id"]

        # Check 5-conf gate blocks fresh stateful receive
        restored.subaccount.record_announcement_confirmations(5)
        blocked_at_5: str | None = None
        try:
            restored.derive_receive_address(account=0, change=0)
        except WalletStateError as exc:
            blocked_at_5 = str(exc)

        # Check 6-conf gate unlocks fresh stateful receive!
        restored.subaccount.record_announcement_confirmations(6)
        fresh_addr = restored.derive_receive_address(account=0, change=0)
        return {
            "announcement_bytes": len(announcement),
            "announcement_hex": announcement.hex(),
            "op_return_script_hex": (bytes([0x6A, len(announcement)]) + announcement).hex(),
            "decoded_subaccount_matches": decoded_sub == restored.subaccount.own_subaccount_id,
            "blocked_at_5_confs": blocked_at_5 is not None,
            "blocked_at_5_error": blocked_at_5,
            "unlocked_at_6_confs": fresh_addr.signing_mode == "stateful",
            "restored_origin_path": fresh_addr.origin.display_path,
            "restored_pubkey48_hex": fresh_addr.public_key.hex(),
        }
