"""Sparrow Wallet <-> SHRINCVM Unified Application Host across all 5 SDK apps & dual state modes.

Integrates Sparrow's Stateful SHRINCS Vault (`sparrow_adapter.vault.SparrowShrincsVault`)
directly with SHRINCVM-09's Core VM runtime (`sdk.runtime.ShrincsAppVm`, `AppWal`,
`DurableDaStore`, `INV-1`..`INV-9`, `ProofAdmissionGate`) and ALL FIVE migrated applications:
  1. `rubin_state` (`RubinStateApp`)
  2. `ark` (`ArkApp`)
  3. `utxoref` (`UtxoRefApp`)
  4. `ln_settlement` (`LnSettlementApp`)
  5. `lightninger_beta` (`LightningerBetaApp`)

Every app transition is authorized inside `ShrincsAppVm` (`< 600 B` SHRINCS stateful leaf,
upstream `shrincs_verify=True`), bound into Sparrow's dual-mode state engine (`FSM_ONLY`,
`ZK_BOUND`, or `HYBRID_ESCALATING`), and packaged into a real BIP-174 binary PSBT with
proprietary `"SHRN"` fields carrying `vm_envelope_sha256` + `fsm_edge_digest` + optional
`zk_receipt_sha256`!

Zero third-party dependencies (Python 3.11+ stdlib + first-party SHRINCVM imports).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from state.profiles import CONTRACT_BITVM_600  # noqa: E402
from sdk.apps.ark_app import ArkApp  # noqa: E402
from sdk.apps.lightninger_beta import LightningerBetaApp  # noqa: E402
from sdk.apps.ln_settlement_app import LnSettlementApp  # noqa: E402
from sdk.apps.rubin_app import RubinStateApp  # noqa: E402
from sdk.apps.utxoref_app import UtxoRefApp  # noqa: E402
from sdk.proofs.bitvm_backend import create_default_admission_gate  # noqa: E402
from sdk.runtime import ShrincsAppVm, TransitionHandler  # noqa: E402
from sdk.types import (  # noqa: E402
    DEFAULT_BOUNDARY_FLAGS,
    AppAuthorizationPolicy,
    AppId,
    AssetFlow,
    TransitionResult,
    canonical_sha256,
)

from .psbt import SparrowPsbtInputSpec, SparrowPsbtOutputSpec
from .state_modes import (
    StateEnforcementMode,
    TransitionPredicateKind,
)
from .vault import SparrowShrincsVault, SparrowSpendReceipt

ALL_SUPPORTED_APP_IDS: tuple[AppId, ...] = (
    AppId.RUBIN_STATE,
    AppId.ARK,
    AppId.UTXOREF,
    AppId.LN_SETTLEMENT,
    AppId.LIGHTNINGER_BETA,
)

APP_NAME_TO_ID: dict[str, AppId] = {
    "rubin": AppId.RUBIN_STATE,
    "rubin_state": AppId.RUBIN_STATE,
    "ark": AppId.ARK,
    "utxoref": AppId.UTXOREF,
    "ln_settlement": AppId.LN_SETTLEMENT,
    "lightninger_beta": AppId.LIGHTNINGER_BETA,
}


def resolve_app_id(name: str) -> AppId:
    key = name.strip().lower()
    if key in APP_NAME_TO_ID:
        return APP_NAME_TO_ID[key]
    raise ValueError(f"UNKNOWN_SHRINCVM_APP:{name}")


def build_default_app_state(app_id: AppId, *, seq: int, amount_sat: int, tag: str) -> tuple[str, dict[str, Any]]:
    """Build a valid schema-conformant `(action, state_input)` pair for any of the 5 SDK apps."""
    h_prev = canonical_sha256({"app": app_id.value, "seq": seq - 1, "tag": tag, "k": "prev"})
    h_a = canonical_sha256({"app": app_id.value, "seq": seq, "tag": tag, "k": "a"})
    h_b = canonical_sha256({"app": app_id.value, "seq": seq, "tag": tag, "k": "b"})
    h_c = canonical_sha256({"app": app_id.value, "seq": seq, "tag": tag, "k": "c"})
    half = amount_sat // 2
    other = amount_sat - half

    if app_id == AppId.RUBIN_STATE:
        return (
            "wots_laddered_update",
            {
                "prev_state_num": seq - 1,
                "next_state_num": seq,
                "max_state": 255,
                "capacity_sat": amount_sat,
                "bal_a_sat": half,
                "bal_b_sat": other,
                "state_digest_hex": h_a,
                "update_tag_hex": h_b,
                "settle_tag_hex": h_c,
            },
        )
    if app_id == AppId.ARK:
        return (
            "board_user",
            {
                "round_id": f"sparrow-ark-r{seq}",
                "vtxo_id": f"vtxo-{tag}-{seq}",
                "owner": "sparrow_alice",
                "amount_sat": amount_sat,
                "commitment_hex": h_a,
            },
        )
    if app_id == AppId.UTXOREF:
        return (
            "sign_checkpoint_v2",
            {
                "epoch_id": seq,
                "body_hash_hex": h_a,
                "payout_total_sat": amount_sat,
                "freshness_age_blocks": 2,
                "max_age_blocks": 20,
            },
        )
    if app_id == AppId.LN_SETTLEMENT:
        return (
            "coop_rollover",
            {
                "channel_seq": seq,
                "capacity_sat": amount_sat,
                "long_sats": half,
                "short_sats": other,
                "dlc_locked_sats": 0,
                "protocol_fee_bps": 0,
            },
        )
    if app_id == AppId.LIGHTNINGER_BETA:
        return (
            "channel_update",
            {
                "channel_label": f"CH_SPARROW_BETA_{tag}",
                "old_seq": seq - 1,
                "new_seq": seq,
                "old_state_root_hex": h_prev,
                "new_state_root_hex": h_a,
                "old_nullifier_root_hex": h_b,
                "new_nullifier_root_hex": h_c,
                "long_sats": half,
                "short_sats": other,
                "mark_price_usd": 100_000,
                "whir_profile": "r1_f6_4_p16",
            },
        )
    raise ValueError(f"NO_DEFAULT_STATE_FOR_APP:{app_id.value}")


@dataclass(frozen=True)
class SparrowAppDispatchReceipt:
    """Combined SHRINCVM Core VM envelope + Sparrow PSBT + dual-mode state transition receipt."""

    app_id: str
    contract_id: str
    action: str
    vm_envelope_sha256: str
    vm_sig_bytes: int
    vm_sig_tier: str
    vm_sig_slot: int
    sparrow_receipt: SparrowSpendReceipt

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "contract_id": self.contract_id,
            "action": self.action,
            "vm_envelope_sha256": self.vm_envelope_sha256,
            "vm_sig_bytes": self.vm_sig_bytes,
            "vm_sig_tier": self.vm_sig_tier,
            "vm_sig_slot": self.vm_sig_slot,
            "sparrow_receipt": self.sparrow_receipt.to_dict(),
        }


class SparrowShrincsAppHost:
    """Hosts Sparrow Stateful SHRINCS Vault + SHRINCVM-09 Core VM (`ShrincsAppVm`) for all 5 apps."""

    def __init__(
        self,
        *,
        host_id: str,
        work_dir: Path | str,
        master_seed: bytes,
        network: str = "regtest",
        profile_name: str = "contract_bitvm_600",
        state_mode: StateEnforcementMode = StateEnforcementMode.HYBRID_ESCALATING,
        include_bitvm3_state_increment: bool = False,
        zk_escalation_threshold_sat: int = 500_000,
    ) -> None:
        self.host_id = str(host_id)
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.network = network

        self.vault = SparrowShrincsVault(
            vault_id=f"{self.host_id}-vault",
            vault_dir=self.work_dir / "sparrow_vault",
            master_seed=master_seed,
            network=network,
            profile_name=profile_name,
            state_mode=state_mode,
            include_bitvm3_state_increment=include_bitvm3_state_increment,
            zk_escalation_threshold_sat=zk_escalation_threshold_sat,
        )

        self.policy = AppAuthorizationPolicy(
            allowed_networks=("regtest", "signet"),
            max_value_sat=10_000_000,
            max_fee_sat=250_000,
            max_hot_sig_bytes=599,
            quorum_sites=3,
            component_policy="stateful_only",
            require_upstream_verify=(self.vault.reference_module is not None),
        )
        self.gate = create_default_admission_gate()
        self._handlers: dict[AppId, TransitionHandler] = {
            AppId.RUBIN_STATE: RubinStateApp(),
            AppId.ARK: ArkApp(),
            AppId.UTXOREF: UtxoRefApp(),
            AppId.LN_SETTLEMENT: LnSettlementApp(),
            AppId.LIGHTNINGER_BETA: LightningerBetaApp(),
        }
        self.vm = ShrincsAppVm(
            self.work_dir / "shrincvm_core",
            policy=self.policy,
            handlers=self._handlers,
            authority_id=f"sparrow-vm-{self.host_id}",
            chain_id=f"sparrow-chain-{self.host_id}",
            reference_module=self.vault.reference_module,
        )
        self._registered_apps: dict[AppId, tuple[str, str]] = {}
        self._app_seq: dict[AppId, int] = {aid: 0 for aid in ALL_SUPPORTED_APP_IDS}
        self.dispatches: list[SparrowAppDispatchReceipt] = []

    def bind_funding_utxo(
        self,
        *,
        funding_txid: str,
        funding_vout: int,
        amount_sat: int,
    ) -> dict[str, Any]:
        """Bind both the Sparrow Vault and all 5 SHRINCVM app contracts to funded outpoint lanes."""
        vault_fund_art = self.vault.register_funding_utxo(
            funding_txid=funding_txid,
            funding_vout=funding_vout,
            amount_sat=amount_sat,
        )
        registered: dict[str, str] = {}
        for idx, aid in enumerate(ALL_SUPPORTED_APP_IDS):
            # Each app receives its own deterministic vout lane off the funding tx
            outpoint = f"{funding_txid}:{funding_vout + idx}"
            cid = f"sparrow-{aid.value}-{self.host_id}"
            self.vm.register_contract(
                aid,
                cid,
                outpoint,
                role="sparrow_host",
                network=self.network,
                profile=CONTRACT_BITVM_600,
            )
            self._registered_apps[aid] = (cid, outpoint)
            registered[aid.value] = outpoint
        return {
            "vault_funding_outpoint": self.vault.primary_funding_outpoint,
            "vault_state_root": vault_fund_art.next_state_root,
            "registered_app_lanes": registered,
        }

    def dispatch_app_transition(
        self,
        app_name: str,
        *,
        amount_sat: int = 200_000,
        fee_sat: int = 1_000,
        destination_spk: bytes | None = None,
        action: str | None = None,
        state_input: Mapping[str, Any] | None = None,
        predicate_kind: TransitionPredicateKind = TransitionPredicateKind.ENUMERATED_FSM,
        force_zk_checkpoint: bool = False,
        tag: str = "sparrow",
    ) -> SparrowAppDispatchReceipt:
        """Execute a typed transition on `ShrincsAppVm` and bind it to Sparrow's dual-mode PSBT."""
        aid = resolve_app_id(app_name)
        if aid not in self._registered_apps:
            raise ValueError(f"APP_LANE_NOT_BOUND:{aid.value}; call bind_funding_utxo first")

        cid, outpoint = self._registered_apps[aid]
        next_app_seq = self._app_seq[aid] + 1
        default_action, default_state = build_default_app_state(
            aid, seq=next_app_seq, amount_sat=amount_sat, tag=tag
        )
        resolved_action = action or default_action
        resolved_state = dict(state_input) if state_input is not None else default_state

        session = self.vm.open_session(aid, cid)
        lane_seq, tip_root = self.vm.lane_tip(outpoint)
        handler = self._handlers[aid]
        flow = AssetFlow(
            inputs_sat=(amount_sat + fee_sat,),
            outputs_sat=(amount_sat,),
            fee_sat=fee_sat,
        )
        tx = handler.prepare_transition(
            contract_id=cid,
            funding_outpoint=outpoint,
            epoch=self.vm.next_epoch,
            action=resolved_action,
            prev_state_root=tip_root,
            state_input=resolved_state,
            asset_flow=flow,
            replay_nonce=f"sparrow:{self.host_id}:{aid.value}:{next_app_seq}:{tag}",
            metadata={"sparrow_vault_id": self.vault.vault_id, "mode": self.vault.controller.mode.value},
            require_proof=False,
        )
        vm_res: TransitionResult = self.vm.execute_transition(tx)
        assert vm_res.envelope is not None and vm_res.envelope.sign_receipt is not None
        env_sha = vm_res.envelope.da_blob_sha256
        vm_sign_rec = vm_res.envelope.sign_receipt

        # Build matching Sparrow PSBT spending the vault lane and committing `vm_envelope_sha256`
        txid_hex, vout_str = outpoint.split(":")
        dest_spk = destination_spk or self.vault.output_script_pubkey
        psbt_in = SparrowPsbtInputSpec(
            txid_hex=txid_hex,
            vout=int(vout_str),
            amount_sat=amount_sat + fee_sat,
            script_pubkey=self.vault.output_script_pubkey,
        )
        psbt_out = SparrowPsbtOutputSpec(
            amount_sat=amount_sat,
            script_pubkey=dest_spk,
            label=f"shrincvm:{aid.value}:{resolved_action}",
        )

        # Avoid exhausting single-UTXO primary slots during 5-app sweeps by allowing reserve tier
        # when primary slots are consumed (preserving < 600 B on CONTRACT_BITVM_600!).
        sparrow_rec = self.vault.sign_psbt_spend(
            inputs=[psbt_in],
            outputs=[psbt_out],
            tx_purpose=f"app:{aid.value}:{resolved_action}",
            next_fsm_state="APP_STEP",
            app_id=aid.value,
            predicate_kind=predicate_kind,
            vm_envelope_sha256=env_sha,
            force_zk_checkpoint=force_zk_checkpoint,
        )

        self._app_seq[aid] = next_app_seq
        dispatch_rec = SparrowAppDispatchReceipt(
            app_id=aid.value,
            contract_id=cid,
            action=resolved_action,
            vm_envelope_sha256=env_sha,
            vm_sig_bytes=vm_sign_rec.signature_bytes,
            vm_sig_tier=vm_sign_rec.tier,
            vm_sig_slot=vm_sign_rec.slot,
            sparrow_receipt=sparrow_rec,
        )
        self.dispatches.append(dispatch_rec)
        return dispatch_rec

    def summary(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "network": self.network,
            "configured_mode": self.vault.controller.mode.value,
            "vault_id": self.vault.vault_id,
            "vault_seq": self.vault.seq,
            "vault_fsm_state": self.vault.fsm_state,
            "vault_state_root": self.vault.state_root,
            "vault_merkle_nv_anchor": self.vault.merkle_root_hex,
            "vm_committed_envelopes": len(self.vm.committed_envelopes),
            "vm_current_epoch": self.vm.current_epoch,
            "apps_registered": sorted(a.value for a in self._registered_apps),
            "dispatch_count": len(self.dispatches),
            "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
        }
