"""Rubin Taproot State-Script application migrated onto the SHRINCVM-09 SDK.

Implements `RubinStateApp` (`TransitionHandler`, `AppId.RUBIN_STATE`) running strictly on
`ShrincsAppVm` + `VmSession` + `ProofAdmissionGate` (`BitVmProofBackend` + `WhirProofBackend`),
covering all Rubin Taproot state-script mechanisms without raw glue bypasses:
1. Bitwise `OP_SHA256` 16-bit Lamport state update (`UPDATE_RUBIN_LAMPORT_STATE`) with
   stale-rollback, forged-preimage, and unauthorized-spend negative controls.
2. Monotonic laddered WOTS state update (`UPDATE_WOTS_MONOTONIC_STATE`) enforcing exact
   prior-state continuity, forward monotonicity, balance conservation, and Rubin's
   2024-12-02 anti-replay tag inequality (`update_tag != settle_tag`), with rollback,
   balance-inflation, and tag-collision negative controls.
3. Huffman-skewed depth-1 `SETTLE_STATE_CSV` settlement (`65 B` control block) with
   premature CSV rejection and mature settlement mining.
4. Permissionless equivocation bond slashing across Lamport (`4` & `2` -> forge `6`),
   WOTS conflicting `next_state`, and bonded SHRINCS leaf-reuse equivocation
   (`ShrincsAppVm.detect_and_build_slash` -> live 64-round `u4` SHA-256 Tapscript `< 100 kvB`).

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
import struct
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Mapping

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.rubin_state.lamport_state import (  # noqa: E402
    LamportStateKeypair,
    extract_lamport_equivocation,
    forge_reused_lamport_combination,
    lamport_script_metrics,
)
from protocols.rubin_state.taproot_state_machine import (  # noqa: E402
    RubinTaprootStateTreeBundle,
    TaprootStateRecord,
    WotsStateTransitionSigner,
    build_rubin_shrincs_state_taptree,
    make_genesis_state,
    verify_wots_transition_signatures,
)
from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CSV_CHALLENGE_BLOCKS,
    DISPROVE_SAT,
    FUNDING_SAT,
    TAKE_SAT,
    _parse_assert_witness_back_to_wots,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    PrevOut,
    TapLeaf,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_assert_wots_script,
    encode_script_num,
    wots_witness_items,
)
from state.profiles import CONTRACT_BITVM_600, WALLET_SINGLE_UTXO_600  # noqa: E402

from sdk.proofs.bitvm_backend import BitVmProofBackend, create_default_admission_gate  # noqa: E402
from sdk.proofs.contract import (  # noqa: E402
    BITVM2_COMPACTED_240_PROFILE,
    WHIR_POW_MULTIROUND_PROFILE,
    ProofAdmissionGate,
    ProofArtifact,
    ProofBackendId,
    ProofRequest,
    VerificationReceipt,
)
from sdk.proofs.whir_backend import WhirProofBackend  # noqa: E402
from sdk.runtime import ShrincsAppVm, TransitionHandler  # noqa: E402
from sdk.types import (  # noqa: E402
    CANONICAL_SENTINEL_ACTION,
    DEFAULT_BOUNDARY_FLAGS,
    INV_8_TYPED_SCHEMA_CONFORMANCE,
    SDK_INVARIANT_IDS,
    AppAuthorizationPolicy,
    AppId,
    AppTransition,
    AssetFlow,
    SchemaViolationError,
    TransitionResult,
    TypedStateSchema,
    canonical_sha256,
)

RUBIN_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "lamport_update",
        "wots_laddered_update",
        "settle_csv",
        "lamport_equivocation_slash",
        "wots_equivocation_slash",
        "shrincs_equivocation_slash",
        CANONICAL_SENTINEL_ACTION,
    }
)

RUBIN_STATE_SCHEMA = TypedStateSchema(
    app_id=AppId.RUBIN_STATE,
    schema_version=1,
    required_fields={
        "prev_state_num": int,
        "next_state_num": int,
        "max_state": int,
        "capacity_sat": int,
        "bal_a_sat": int,
        "bal_b_sat": int,
        "state_digest_hex": str,
        "update_tag_hex": str,
        "settle_tag_hex": str,
    },
    optional_fields={
        "taptree_merkle_root_hex": str,
        "slash_kind": str,
        "proof_backend": str,
        "csv_blocks": int,
    },
)


def _derive_synth_ecc(label: str) -> tuple[bytes, bytes]:
    sec = hashlib.sha256(f"SHRINCVM09/RUBIN/SYNTH-ECC/{label}".encode("ascii")).digest()
    return sec, xonly_pubkey(sec)


class RubinStateApp:
    """Migrated Rubin Taproot state-script application implementing `TransitionHandler`."""

    def __init__(
        self,
        *,
        gate: ProofAdmissionGate | None = None,
        session_id: str = "rubin09",
        capacity_sat: int = 1_000_000,
        max_state: int = 1024,
        csv_blocks: int = CSV_CHALLENGE_BLOCKS,
    ) -> None:
        self._schema = RUBIN_STATE_SCHEMA
        self.gate: ProofAdmissionGate = gate if gate is not None else create_default_admission_gate()
        self.session_id = session_id
        self.capacity_sat = int(capacity_sat)
        self.max_state = int(max_state)
        self.csv_blocks = int(csv_blocks)

        self.op_sec, self.op_xonly = _derive_synth_ecc(f"op-{session_id}")
        self.settle_sec, self.settle_xonly = _derive_synth_ecc(f"settle-{session_id}")
        self.rogue_sec, _ = _derive_synth_ecc(f"rogue-{session_id}")

    @property
    def app_id(self) -> AppId:
        return AppId.RUBIN_STATE

    @property
    def schema(self) -> TypedStateSchema:
        return self._schema

    def prepare_transition(
        self,
        *,
        contract_id: str,
        funding_outpoint: str,
        epoch: int,
        action: str,
        prev_state_root: str,
        state_input: Mapping[str, Any],
        asset_flow: AssetFlow,
        replay_nonce: str,
        metadata: Mapping[str, Any] | None = None,
        require_proof: bool = False,
        delayed_recovery: bool = False,
        is_sentinel_pad: bool = False,
    ) -> AppTransition:
        next_state = (
            self._schema.expected_sentinel_state
            if is_sentinel_pad and not state_input
            else dict(state_input)
        )
        return AppTransition(
            app_id=AppId.RUBIN_STATE,
            contract_id=contract_id,
            funding_outpoint=funding_outpoint,
            epoch=epoch,
            action=CANONICAL_SENTINEL_ACTION if is_sentinel_pad and not action else action,
            prev_state_root=prev_state_root,
            next_state=next_state,
            asset_flow=asset_flow,
            replay_nonce=replay_nonce,
            metadata=dict(metadata) if metadata else {},
            require_proof=require_proof,
            delayed_recovery=delayed_recovery,
            is_sentinel_pad=is_sentinel_pad,
        )

    def validate_domain_rules(
        self,
        transition: AppTransition,
        *,
        prior_state: Mapping[str, Any] | None = None,
    ) -> None:
        if transition.action not in RUBIN_ALLOWED_ACTIONS:
            raise SchemaViolationError(
                "RUBIN_UNKNOWN_ACTION",
                f"unsupported Rubin action: {transition.action!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.is_sentinel_pad:
            return

        st = transition.next_state
        prev_n = int(st["prev_state_num"])
        next_n = int(st["next_state_num"])
        max_n = int(st["max_state"])
        cap = int(st["capacity_sat"])
        bal_a = int(st["bal_a_sat"])
        bal_b = int(st["bal_b_sat"])
        u_tag = str(st["update_tag_hex"])
        s_tag = str(st["settle_tag_hex"])

        if bal_a < 0 or bal_b < 0 or bal_a + bal_b != cap:
            raise SchemaViolationError(
                "RUBIN_BALANCE_CONSERVATION_VIOLATION",
                f"bal_a ({bal_a}) + bal_b ({bal_b}) != capacity_sat ({cap})",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if not u_tag or not s_tag or u_tag == s_tag:
            raise SchemaViolationError(
                "RUBIN_ANTI_REPLAY_TAG_COLLISION",
                "Rubin 2024-12-02 anti-replay requires update_tag_hex != settle_tag_hex",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.action in ("lamport_update", "wots_laddered_update"):
            if not (0 <= prev_n < next_n <= max_n):
                raise SchemaViolationError(
                    "RUBIN_NON_MONOTONIC_STATE",
                    f"expected 0 <= prev_state_num ({prev_n}) < next_state_num ({next_n}) <= max_state ({max_n})",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        elif transition.action == "settle_csv":
            if not (0 <= prev_n <= next_n <= max_n):
                raise SchemaViolationError(
                    "RUBIN_INVALID_SETTLE_STATE",
                    f"invalid settle state range {prev_n}..{next_n} (max {max_n})",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )
        if prior_state is not None and transition.action in ("lamport_update", "wots_laddered_update"):
            prior_next = int(prior_state["next_state_num"])
            if prev_n < prior_next:
                raise SchemaViolationError(
                    "RUBIN_PRIOR_STATE_DISCONTINUITY",
                    f"prev_state_num {prev_n} regressed behind prior committed state {prior_next}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )

    def prove_transition_statement(
        self,
        statement_body: Mapping[str, Any],
        *,
        backend_mode: ProofBackendId = ProofBackendId.WHIR_MULTIROUND_POW,
        dag_mode: str = "compacted_240",
    ) -> tuple[ProofArtifact, VerificationReceipt, float]:
        """Prove, admit, and cold-replay verify a Rubin transition statement via `ProofAdmissionGate`."""
        stmt_hex = canonical_sha256(statement_body, domain_prefix="SHRINCVM09/RUBIN-STMT/v1")
        t0 = time.perf_counter()
        if backend_mode == ProofBackendId.BITVM2_DISPUTE_DAG:
            req = ProofRequest(
                app_id=AppId.RUBIN_STATE.value,
                statement_digest_hex=stmt_hex,
                payload={"dag_mode": dag_mode},
            )
            art, rec = self.gate.prove_and_admit(req, BITVM2_COMPACTED_240_PROFILE)
            assert art is not None and rec.admitted, f"BitVM2 proof rejected: {rec.failure_reason}"
            cold_ok, cold_rec = BitVmProofBackend.cold_replay_verify(art, rec)
            assert cold_ok and cold_rec == rec
        else:
            req = ProofRequest(
                app_id=AppId.RUBIN_STATE.value,
                statement_digest_hex=stmt_hex,
            )
            art, rec = self.gate.prove_and_admit(req, WHIR_POW_MULTIROUND_PROFILE)
            assert art is not None and rec.admitted, f"WHIR proof rejected: {rec.failure_reason}"
            cold_ok, cold_rec = WhirProofBackend.cold_replay_verify(art, rec)
            assert cold_ok and cold_rec == rec
        verify_ms = (time.perf_counter() - t0) * 1000.0
        return art, rec, verify_ms

    def compile_state_bundle(
        self,
        label: str,
        current_state: TaprootStateRecord,
        *,
        shrincs_equiv_spec: dict[str, Any] | None = None,
    ) -> tuple[LamportStateKeypair, WotsStateTransitionSigner, RubinTaprootStateTreeBundle, dict[str, Any]]:
        lam_kp = LamportStateKeypair(
            hashlib.sha256(f"SHRINCVM09/RUBIN/LAM/{self.session_id}/{label}".encode("ascii")).digest(),
            f"lam_{label}",
            n_bits=16,
        )
        wots_signer = WotsStateTransitionSigner(
            hashlib.sha256(f"SHRINCVM09/RUBIN/WOTS/{self.session_id}/{label}".encode("ascii")).digest(),
            f"wots_{label}",
        )
        bundle = build_rubin_shrincs_state_taptree(
            current_state=current_state,
            max_state=self.max_state,
            lamport_pk=lam_kp.public_key,
            wots_keys=wots_signer.public_keys,
            settle_xonly=self.settle_xonly,
            update_auth_xonly=self.op_xonly,
            csv_blocks=self.csv_blocks,
            internal_key32=BIP341_NUMS_X,
            shrincs_equiv_spec=shrincs_equiv_spec,
        )
        assert bundle.resource_certificate["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
        lmetrics = lamport_script_metrics(lam_kp.public_key, bundle.compiled_leaves["UPDATE_RUBIN_LAMPORT_STATE"])
        return lam_kp, wots_signer, bundle, lmetrics

    def run_live_regtest(
        self,
        ctx: Any,
        work_dir: Path,
        *,
        reference_path: Path | None = None,
    ) -> dict[str, Any]:
        """Execute all migrated Rubin scenarios live on Bitcoin Core 31.1 via `ShrincsAppVm` + `ProofAdmissionGate`."""
        assert isinstance(self, TransitionHandler)
        t_start = time.perf_counter()
        from sdk.types import get_peak_traced_bytes, reset_peak_traced_bytes

        already_tracing = tracemalloc.is_tracing()
        if not already_tracing:
            tracemalloc.start()
        reset_peak_traced_bytes()

        try:
            policy = AppAuthorizationPolicy(
                allowed_networks=("regtest",),
                max_value_sat=10_000_000,
                max_fee_sat=250_000,
                max_queue_depth=16,
                max_hot_sig_bytes=599,
                component_policy="stateful_only",
                quorum_sites=3,
                require_upstream_verify=True,
                reject_mainnet=True,
            )
            vm_dir = Path(work_dir) / "rubin_vm"
            vm = ShrincsAppVm(
                vm_dir,
                policy=policy,
                handlers=(self,),
                authority_id=f"shrincvm09-rubin-{self.session_id}",
                chain_id=f"shrincvm09-rubin-chain-{self.session_id}",
                reference_path=reference_path,
            )

            _, next_state_spk = ctx.new_bech32m_address()
            _, settle_spk = ctx.new_bech32m_address()
            _, watcher_spk = ctx.new_bech32m_address()
            _, attacker_spk = ctx.new_bech32m_address()

            sig_sizes: list[int] = []
            upstream_flags: list[bool] = []
            proof_modes_used: list[str] = []
            total_proof_bytes = 0
            total_proof_verify_ms = 0.0
            txs: list[dict[str, Any]] = []
            sdk_negatives_rejected = 0

            def _record_tr(res: TransitionResult) -> None:
                assert res.accepted and res.envelope is not None
                sr = res.envelope.sign_receipt
                assert sr.signature_bytes < 600 and sr.upstream_verified
                sig_sizes.append(sr.signature_bytes)
                upstream_flags.append(sr.upstream_verified)

            def _record_proof(art: ProofArtifact, rec: VerificationReceipt, ms: float) -> str:
                nonlocal total_proof_bytes, total_proof_verify_ms
                assert rec.admitted
                vm.da_store.put_json(
                    {
                        "kind": "proof_artifact_da_v9",
                        "proof_bytes_hex": art.proof_bytes.hex(),
                        "summary": art.to_summary_dict(),
                        "receipt": rec.to_dict(),
                    }
                )
                mode = art.backend_id.value
                if mode not in proof_modes_used:
                    proof_modes_used.append(mode)
                total_proof_bytes += len(art.proof_bytes)
                total_proof_verify_ms += ms
                return rec.content_sha256

            genesis = make_genesis_state(
                f"rubin-{self.session_id}", self.capacity_sat, 700_000, 300_000, state_num=1
            )

            # ------------------------------------------------------------------
            # Scenario 1: Bitwise OP_SHA256 16-bit Lamport update + 3 L1 controls + SDK controls
            # ------------------------------------------------------------------
            lam_kp1, _, bundle1, lam_metrics = self.compile_state_bundle("s1_lamport", genesis)
            f1_txid, f1_vout, f1_prev, _ = ctx.fund_taptree(bundle1.skewed_tree, FUNDING_SAT)
            op_lam = f"{f1_txid}:{f1_vout}"
            vm.register_contract(
                AppId.RUBIN_STATE,
                "rubin-lamport-01",
                op_lam,
                role="state_operator",
                network="regtest",
                profile=WALLET_SINGLE_UTXO_600,
            )

            st_lam = genesis.derive_next_state(5, 600_000, 400_000)

            # SDK negative control 1: anti-replay tag collision rejected by RubinStateApp domain rules (INV-8)
            with vm.open_session(AppId.RUBIN_STATE, "rubin-lamport-01") as lsess:
                try:
                    lsess.submit(
                        action="lamport_update",
                        state_input={
                            "prev_state_num": 1,
                            "next_state_num": 5,
                            "max_state": self.max_state,
                            "capacity_sat": self.capacity_sat,
                            "bal_a_sat": 600_000,
                            "bal_b_sat": 400_000,
                            "state_digest_hex": st_lam.state_digest.hex(),
                            "update_tag_hex": st_lam.update_tag.hex(),
                            "settle_tag_hex": st_lam.update_tag.hex(),  # collision!
                        },
                        asset_flow=AssetFlow(inputs_sat=(700_000, 300_000), outputs_sat=(600_000, 400_000)),
                        replay_nonce="rubin-neg-tag-collision",
                    )
                    raise AssertionError("tag collision must fail")
                except SchemaViolationError:
                    sdk_negatives_rejected += 1

                # SDK negative control 2: rollback state rejected by RubinStateApp domain rules (INV-8)
                try:
                    lsess.submit(
                        action="lamport_update",
                        state_input={
                            "prev_state_num": 5,
                            "next_state_num": 4,
                            "max_state": self.max_state,
                            "capacity_sat": self.capacity_sat,
                            "bal_a_sat": 600_000,
                            "bal_b_sat": 400_000,
                            "state_digest_hex": st_lam.state_digest.hex(),
                            "update_tag_hex": st_lam.update_tag.hex(),
                            "settle_tag_hex": st_lam.settle_tag.hex(),
                        },
                        asset_flow=AssetFlow(inputs_sat=(700_000, 300_000), outputs_sat=(600_000, 400_000)),
                        replay_nonce="rubin-neg-rollback",
                    )
                    raise AssertionError("rollback must fail")
                except SchemaViolationError:
                    sdk_negatives_rejected += 1

                # Positive Lamport update gated by WHIR multi-round PoW proof
                art_lam, rec_lam, ms_lam = self.prove_transition_statement(
                    {
                        "action": "lamport_update",
                        "funding_outpoint": op_lam,
                        "prev_state_num": 1,
                        "next_state_num": 5,
                        "state_digest_hex": st_lam.state_digest.hex(),
                    },
                    backend_mode=ProofBackendId.WHIR_MULTIROUND_POW,
                )
                lam_proof_dig = _record_proof(art_lam, rec_lam, ms_lam)
                res_lam = lsess.submit(
                    action="lamport_update",
                    state_input={
                        "prev_state_num": 1,
                        "next_state_num": 5,
                        "max_state": self.max_state,
                        "capacity_sat": self.capacity_sat,
                        "bal_a_sat": 600_000,
                        "bal_b_sat": 400_000,
                        "state_digest_hex": st_lam.state_digest.hex(),
                        "update_tag_hex": st_lam.update_tag.hex(),
                        "settle_tag_hex": st_lam.settle_tag.hex(),
                        "taptree_merkle_root_hex": bundle1.skewed_tree.merkle_root.hex(),
                        "proof_backend": ProofBackendId.WHIR_MULTIROUND_POW.value,
                    },
                    asset_flow=AssetFlow(inputs_sat=(700_000, 300_000), outputs_sat=(600_000, 400_000)),
                    replay_nonce="rubin-lamport-1-to-5",
                    require_proof=True,
                    proof_receipt_digest=lam_proof_dig,
                )
                _record_tr(res_lam)
                assert res_lam.envelope is not None and res_lam.envelope.sign_receipt.signature_bytes == 548

            lf_lam1 = bundle1.skewed_tree.leaves["UPDATE_RUBIN_LAMPORT_STATE"]
            cb_lam1 = bundle1.skewed_tree.control_block("UPDATE_RUBIN_LAMPORT_STATE")
            vin_s1 = [TxIn(f1_txid, f1_vout, sequence=0xFFFFFFFD)]
            vout_s1 = [TxOut(980_000, next_state_spk)]
            sh_lam1 = taproot_sighash(2, vin_s1, vout_s1, [f1_prev], 0, leaf_hash=lf_lam1.leaf_hash)
            op_sig_lam1 = schnorr_sign(sh_lam1, self.op_sec)

            # L1 Control 1a: stale rollback (1 <= 1)
            m_lam_stale = tx_metrics(
                2, vin_s1, vout_s1, [lam_kp1.sign(1).witness_items() + [op_sig_lam1, lf_lam1.script, cb_lam1]]
            )
            r_lam_stale = ctx.submit_tx("RUBIN_CTRL_LAMPORT_STALE_ROLLBACK", str(m_lam_stale["raw_hex"]), m_lam_stale, mine=False)
            assert not r_lam_stale["mempool_allowed"]
            txs.append(r_lam_stale)

            # L1 Control 1b: forged preimage
            sig_lam_ok = lam_kp1.sign(5)
            bad_lam_wit = list(sig_lam_ok.witness_items())
            bad_lam_wit[-1] = bytes([bad_lam_wit[-1][0] ^ 0xFF]) + bad_lam_wit[-1][1:]
            m_lam_forged = tx_metrics(2, vin_s1, vout_s1, [bad_lam_wit + [op_sig_lam1, lf_lam1.script, cb_lam1]])
            r_lam_forged = ctx.submit_tx("RUBIN_CTRL_LAMPORT_FORGED_PREIMAGE", str(m_lam_forged["raw_hex"]), m_lam_forged, mine=False)
            assert not r_lam_forged["mempool_allowed"]
            txs.append(r_lam_forged)

            # L1 Control 1c: unauthorized Schnorr signer
            vout_atk = [TxOut(980_000, attacker_spk)]
            sh_atk = taproot_sighash(2, vin_s1, vout_atk, [f1_prev], 0, leaf_hash=lf_lam1.leaf_hash)
            m_lam_unauth = tx_metrics(
                2, vin_s1, vout_atk, [sig_lam_ok.witness_items() + [schnorr_sign(sh_atk, self.rogue_sec), lf_lam1.script, cb_lam1]]
            )
            r_lam_unauth = ctx.submit_tx("RUBIN_CTRL_LAMPORT_UNAUTHORIZED_SPEND", str(m_lam_unauth["raw_hex"]), m_lam_unauth, mine=False)
            assert not r_lam_unauth["mempool_allowed"]
            txs.append(r_lam_unauth)

            # L1 Positive 1d: valid bitwise OP_SHA256 Lamport update mined
            m_lam_ok = tx_metrics(2, vin_s1, vout_s1, [sig_lam_ok.witness_items() + [op_sig_lam1, lf_lam1.script, cb_lam1]])
            r_lam_ok = ctx.submit_tx("RUBIN_LAMPORT_UPDATE_MINED", str(m_lam_ok["raw_hex"]), m_lam_ok, mine=True)
            assert r_lam_ok["mempool_allowed"] and r_lam_ok["block_accepted"]
            txs.append(r_lam_ok)

            # ------------------------------------------------------------------
            # Scenario 2: Monotonic laddered WOTS state update (conservation + anti-replay) + 3 L1 controls
            # ------------------------------------------------------------------
            _, wots_s2, bundle2, _ = self.compile_state_bundle("s2_wots", st_lam)
            f2_txid, f2_vout, f2_prev, _ = ctx.fund_taptree(bundle2.skewed_tree, FUNDING_SAT)
            op_wots = f"{f2_txid}:{f2_vout}"
            vm.register_contract(
                AppId.RUBIN_STATE,
                "rubin-wots-01",
                op_wots,
                role="state_operator",
                network="regtest",
                profile=CONTRACT_BITVM_600,
            )
            st_wots = st_lam.derive_next_state(9, 450_000, 550_000)

            art_bvm2, rec_bvm2, ms_bvm2 = self.prove_transition_statement(
                {
                    "action": "wots_laddered_update",
                    "funding_outpoint": op_wots,
                    "prev_state_num": st_lam.state_num,
                    "next_state_num": st_wots.state_num,
                    "state_digest_hex": st_wots.state_digest.hex(),
                },
                backend_mode=ProofBackendId.BITVM2_DISPUTE_DAG,
                dag_mode="compacted_240",
            )
            bvm2_proof_dig = _record_proof(art_bvm2, rec_bvm2, ms_bvm2)
            with vm.open_session(AppId.RUBIN_STATE, "rubin-wots-01") as wsess:
                res_wots = wsess.submit(
                    action="wots_laddered_update",
                    state_input={
                        "prev_state_num": st_lam.state_num,
                        "next_state_num": st_wots.state_num,
                        "max_state": self.max_state,
                        "capacity_sat": self.capacity_sat,
                        "bal_a_sat": st_wots.balance_a_sat,
                        "bal_b_sat": st_wots.balance_b_sat,
                        "state_digest_hex": st_wots.state_digest.hex(),
                        "update_tag_hex": st_wots.update_tag.hex(),
                        "settle_tag_hex": st_wots.settle_tag.hex(),
                        "taptree_merkle_root_hex": bundle2.skewed_tree.merkle_root.hex(),
                        "proof_backend": ProofBackendId.BITVM2_DISPUTE_DAG.value,
                    },
                    asset_flow=AssetFlow(
                        inputs_sat=(st_lam.balance_a_sat, st_lam.balance_b_sat),
                        outputs_sat=(st_wots.balance_a_sat, st_wots.balance_b_sat),
                    ),
                    replay_nonce="rubin-wots-5-to-9",
                    require_proof=True,
                    proof_receipt_digest=bvm2_proof_dig,
                )
                _record_tr(res_wots)

            lf_wots2 = bundle2.skewed_tree.leaves["UPDATE_WOTS_MONOTONIC_STATE"]
            cb_wots2 = bundle2.skewed_tree.control_block("UPDATE_WOTS_MONOTONIC_STATE")
            vin_s2 = [TxIn(f2_txid, f2_vout, sequence=0xFFFFFFFD)]
            vout_s2 = [TxOut(950_000, next_state_spk)]
            sh_wots2 = taproot_sighash(2, vin_s2, vout_s2, [f2_prev], 0, leaf_hash=lf_wots2.leaf_hash)
            op_sig_w2 = schnorr_sign(sh_wots2, self.op_sec)

            # L1 Control 2a: rollback (next=5 <= prev=5)
            w_rb = wots_s2.sign_transition(
                prev_state_num=5, next_state_num=5, bal_a_sat=450_000, bal_b_sat=550_000,
                update_tag=st_wots.update_tag, settle_tag=st_wots.settle_tag,
            )
            m_w_rb = tx_metrics(2, vin_s2, vout_s2, [[op_sig_w2] + w_rb.witness_items() + [lf_wots2.script, cb_wots2]])
            r_w_rb = ctx.submit_tx("RUBIN_CTRL_WOTS_ROLLBACK", str(m_w_rb["raw_hex"]), m_w_rb, mine=False)
            assert not r_w_rb["mempool_allowed"]
            txs.append(r_w_rb)

            # L1 Control 2b: balance inflation
            w_inf = wots_s2.sign_transition(
                prev_state_num=5, next_state_num=9, bal_a_sat=500_000, bal_b_sat=550_000,
                update_tag=st_wots.update_tag, settle_tag=st_wots.settle_tag,
            )
            m_w_inf = tx_metrics(2, vin_s2, vout_s2, [[op_sig_w2] + w_inf.witness_items() + [lf_wots2.script, cb_wots2]])
            r_w_inf = ctx.submit_tx("RUBIN_CTRL_WOTS_BALANCE_INFLATION", str(m_w_inf["raw_hex"]), m_w_inf, mine=False)
            assert not r_w_inf["mempool_allowed"]
            txs.append(r_w_inf)

            # L1 Control 2c: anti-replay tag collision
            w_tag = wots_s2.sign_transition(
                prev_state_num=5, next_state_num=9, bal_a_sat=450_000, bal_b_sat=550_000,
                update_tag=st_wots.update_tag, settle_tag=st_wots.update_tag,
            )
            m_w_tag = tx_metrics(2, vin_s2, vout_s2, [[op_sig_w2] + w_tag.witness_items() + [lf_wots2.script, cb_wots2]])
            r_w_tag = ctx.submit_tx("RUBIN_CTRL_WOTS_ANTI_REPLAY_COLLISION", str(m_w_tag["raw_hex"]), m_w_tag, mine=False)
            assert not r_w_tag["mempool_allowed"]
            txs.append(r_w_tag)

            # L1 Positive 2d: valid monotonic laddered WOTS transition mined
            w_ok = wots_s2.sign_transition(
                prev_state_num=5, next_state_num=9, bal_a_sat=450_000, bal_b_sat=550_000,
                update_tag=st_wots.update_tag, settle_tag=st_wots.settle_tag,
            )
            assert verify_wots_transition_signatures(wots_s2.public_keys, w_ok)
            m_w_ok = tx_metrics(2, vin_s2, vout_s2, [[op_sig_w2] + w_ok.witness_items() + [lf_wots2.script, cb_wots2]])
            r_w_ok = ctx.submit_tx("RUBIN_WOTS_LADDERED_UPDATE_MINED", str(m_w_ok["raw_hex"]), m_w_ok, mine=True)
            assert r_w_ok["mempool_allowed"] and r_w_ok["block_accepted"]
            txs.append(r_w_ok)

            # ------------------------------------------------------------------
            # Scenario 3: Skewed depth-1 SETTLE_STATE_CSV (premature rejected + mature mined)
            # ------------------------------------------------------------------
            _, _, bundle3, _ = self.compile_state_bundle("s3_settle", st_wots)
            assert bundle3.depth_comparison["skewed_settle_depth"] == 1
            assert bundle3.depth_comparison["skewed_settle_cb_bytes"] == 65
            f3_txid, f3_vout, f3_prev, _ = ctx.fund_taptree(bundle3.skewed_tree, FUNDING_SAT)
            op_settle = f"{f3_txid}:{f3_vout}"
            vm.register_contract(
                AppId.RUBIN_STATE,
                "rubin-settle-01",
                op_settle,
                role="state_settler",
                network="regtest",
                profile=CONTRACT_BITVM_600,
            )
            with vm.open_session(AppId.RUBIN_STATE, "rubin-settle-01") as ssess:
                res_settle = ssess.submit(
                    action="settle_csv",
                    state_input={
                        "prev_state_num": st_wots.state_num,
                        "next_state_num": st_wots.state_num,
                        "max_state": self.max_state,
                        "capacity_sat": self.capacity_sat,
                        "bal_a_sat": st_wots.balance_a_sat,
                        "bal_b_sat": st_wots.balance_b_sat,
                        "state_digest_hex": st_wots.state_digest.hex(),
                        "update_tag_hex": st_wots.update_tag.hex(),
                        "settle_tag_hex": st_wots.settle_tag.hex(),
                        "taptree_merkle_root_hex": bundle3.skewed_tree.merkle_root.hex(),
                        "csv_blocks": self.csv_blocks,
                    },
                    asset_flow=AssetFlow(inputs_sat=(FUNDING_SAT,), outputs_sat=(TAKE_SAT,), fee_sat=FUNDING_SAT - TAKE_SAT),
                    replay_nonce="rubin-settle-csv-01",
                )
                _record_tr(res_settle)

            lf_set3 = bundle3.skewed_tree.leaves["SETTLE_STATE_CSV"]
            cb_set3 = bundle3.skewed_tree.control_block("SETTLE_STATE_CSV")
            vin_s3 = [TxIn(f3_txid, f3_vout, sequence=self.csv_blocks)]
            vout_s3 = [TxOut(TAKE_SAT, settle_spk)]
            sh_s3 = taproot_sighash(2, vin_s3, vout_s3, [f3_prev], 0, leaf_hash=lf_set3.leaf_hash)
            m_set3 = tx_metrics(2, vin_s3, vout_s3, [[schnorr_sign(sh_s3, self.settle_sec), lf_set3.script, cb_set3]])

            ctx.mine_blocks(5)
            r_prem3 = ctx.submit_tx("RUBIN_CTRL_PREMATURE_SETTLE_CSV", str(m_set3["raw_hex"]), m_set3, mine=False)
            assert not r_prem3["mempool_allowed"]
            txs.append(r_prem3)

            ctx.mine_blocks(self.csv_blocks - 5)
            r_set3 = ctx.submit_tx("RUBIN_DEPTH1_SETTLE_CSV_MINED", str(m_set3["raw_hex"]), m_set3, mine=True)
            assert r_set3["mempool_allowed"] and r_set3["block_accepted"]
            txs.append(r_set3)

            # ------------------------------------------------------------------
            # Scenario 4: Lamport, WOTS, and SHRINCS Equivocation Bond Slashes
            # ------------------------------------------------------------------
            # 4a. Lamport reuse (4 & 2 -> forge 6) + permissionless bond slash
            lam_kp4, wots_s4, bundle4, _ = self.compile_state_bundle("s4_lam_eq", genesis)
            lam_sig4 = lam_kp4.sign(4)
            lam_sig2 = lam_kp4.sign(2)
            forged_6 = forge_reused_lamport_combination(lam_kp4.public_key, lam_sig4, lam_sig2, 6)
            assert forged_6.value == 6
            lam_eq = extract_lamport_equivocation(lam_kp4.public_key, lam_sig4, lam_sig2)
            assert lam_eq is not None and lam_eq.bit_index == 1
            f4_txid, f4_vout, _, _ = ctx.fund_taptree(bundle4.skewed_tree, FUNDING_SAT)
            eq_leaf_name = f"SLASH_LAMPORT_BIT_{lam_eq.bit_index:02d}"
            lf_lam_eq = bundle4.skewed_tree.leaves[eq_leaf_name]
            cb_lam_eq = bundle4.skewed_tree.control_block(eq_leaf_name)
            vin_s4 = [TxIn(f4_txid, f4_vout, sequence=0xFFFFFFFD)]
            vout_s4 = [TxOut(985_000, watcher_spk)]

            bad_lam_eq = [bytes([lam_eq.preimage_1[0] ^ 0x55]) + lam_eq.preimage_1[1:], lam_eq.preimage_0]
            m_lam_eq_bad = tx_metrics(2, vin_s4, vout_s4, [bad_lam_eq + [lf_lam_eq.script, cb_lam_eq]])
            r_lam_eq_bad = ctx.submit_tx("RUBIN_CTRL_FALSE_LAMPORT_SLASH", str(m_lam_eq_bad["raw_hex"]), m_lam_eq_bad, mine=False)
            assert not r_lam_eq_bad["mempool_allowed"]
            txs.append(r_lam_eq_bad)

            m_lam_eq_ok = tx_metrics(2, vin_s4, vout_s4, [lam_eq.witness_items() + [lf_lam_eq.script, cb_lam_eq]])
            r_lam_eq_ok = ctx.submit_tx("RUBIN_LAMPORT_EQUIVOCATION_SLASH_MINED", str(m_lam_eq_ok["raw_hex"]), m_lam_eq_ok, mine=True)
            assert r_lam_eq_ok["mempool_allowed"] and r_lam_eq_ok["block_accepted"]
            txs.append(r_lam_eq_ok)

            # 4b. WOTS conflicting next_state slash
            f4w_txid, f4w_vout, _, _ = ctx.fund_taptree(bundle4.skewed_tree, FUNDING_SAT)
            lf_weq = bundle4.skewed_tree.leaves["SLASH_WOTS_EQUIVOCATION"]
            cb_weq = bundle4.skewed_tree.control_block("SLASH_WOTS_EQUIVOCATION")
            sig_n2 = wots_s4.kp_next.sign(struct.pack(">H", 2))
            sig_n3 = wots_s4.kp_next.sign(struct.pack(">H", 3))
            m_weq = tx_metrics(
                2,
                [TxIn(f4w_txid, f4w_vout, sequence=0xFFFFFFFD)],
                [TxOut(970_000, watcher_spk)],
                [wots_witness_items(sig_n3) + wots_witness_items(sig_n2) + [lf_weq.script, cb_weq]],
            )
            r_weq = ctx.submit_tx("RUBIN_WOTS_EQUIVOCATION_SLASH_MINED", str(m_weq["raw_hex"]), m_weq, mine=True)
            assert r_weq["mempool_allowed"] and r_weq["block_accepted"]
            txs.append(r_weq)

            # 4c. SHRINCS equivocation bond slash via `ShrincsAppVm.detect_and_build_slash`!
            eq_op = f"{'4e' * 32}:0"
            h_eq = vm.register_contract(
                AppId.RUBIN_STATE,
                "rubin-bond-eq-01",
                eq_op,
                role="bonded_operator",
                network="regtest",
                profile=CONTRACT_BITVM_600,
            )
            rec_eq_a = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_eq.contract_key, h_eq.domain, b"RUBIN09-EQUIV-CLAIM-A", forced_slot=0
            )
            rec_eq_b = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_eq.contract_key, h_eq.domain, b"RUBIN09-EQUIV-CLAIM-B", forced_slot=0
            )
            slash_info = vm.detect_and_build_slash(rec_eq_a, rec_eq_b, evaluate_tapscript=True)
            assert slash_info["equivocation_detected"] is True
            assert slash_info["eval_tapscript_positive_ok"] is True
            assert slash_info["eval_tapscript_forged_preimage_ok"] is False

            sw = slash_info["slash_witness"]
            wots_node_a = WotsKeypair(
                hashlib.sha256(b"SHRINCVM09/RUBIN/EQ-WOTS").digest(), "RUBIN09_EQ:node_a", 16
            )
            assert_eq_c = compile_assert_wots_script([wots_node_a.public_key], self.op_xonly)
            f_eq_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_eq_c.script)])
            _, _, bundle_eq, _ = self.compile_state_bundle(
                "s4_shrincs_eq",
                genesis,
                shrincs_equiv_spec={
                    "pk_seed_mid": pk_seed_midstate(rec_eq_a.public_key[:16]),
                    "leaf_height": sw["leaf_height"],
                    "leaf_index": sw["leaf_index"],
                    "chain_index": sw["chain_index"],
                    "step_prev": sw["step_prev"],
                    "wots_pk_node_a": wots_node_a.public_key,
                },
            )
            feq_txid, feq_vout, feq_prev, _ = ctx.fund_taptree(f_eq_tree, FUNDING_SAT)
            vin_aeq = [TxIn(feq_txid, feq_vout, sequence=0xFFFFFFFD)]
            vout_aeq = [TxOut(ASSERT_SAT, bundle_eq.skewed_tree.script_pubkey)]
            lf_aeq = f_eq_tree.leaves["ASSERT_WOTS"]
            sh_aeq = taproot_sighash(2, vin_aeq, vout_aeq, [feq_prev], 0, leaf_hash=lf_aeq.leaf_hash)
            wit_aeq = (
                [schnorr_sign(sh_aeq, self.op_sec)]
                + wots_witness_items(wots_node_a.sign(bytes.fromhex(sw["node_a_hex"])))
                + [lf_aeq.script, f_eq_tree.control_block("ASSERT_WOTS")]
            )
            m_aeq = tx_metrics(2, vin_aeq, vout_aeq, [wit_aeq])
            r_aeq = ctx.submit_tx("RUBIN_SHRINCS_BOND_ASSERT_MINED", str(m_aeq["raw_hex"]), m_aeq, mine=True)
            assert r_aeq["mempool_allowed"] and r_aeq["block_accepted"]
            txs.append(r_aeq)

            onchain_wit_eq = ctx.get_tx_witness(r_aeq["txid"], 0)
            ext_eq = _parse_assert_witness_back_to_wots(onchain_wit_eq, [wots_node_a.public_key])[wots_node_a.public_key.label]
            lf_seq = bundle_eq.skewed_tree.leaves["SLASH_SHRINCS_EQUIVOCATION"]
            cb_seq = bundle_eq.skewed_tree.control_block("SLASH_SHRINCS_EQUIVOCATION")

            forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
            m_seq_bad = tx_metrics(
                2,
                [TxIn(r_aeq["txid"], 0, sequence=0xFFFFFFFD)],
                [TxOut(DISPROVE_SAT, watcher_spk)],
                [forged_pre + ext_eq + [lf_seq.script, cb_seq]],
            )
            r_seq_bad = ctx.submit_tx("RUBIN_CTRL_FALSE_SHRINCS_SLASH", str(m_seq_bad["raw_hex"]), m_seq_bad, mine=False)
            assert not r_seq_bad["mempool_allowed"]
            txs.append(r_seq_bad)

            m_seq_ok = tx_metrics(
                2,
                [TxIn(r_aeq["txid"], 0, sequence=0xFFFFFFFD)],
                [TxOut(DISPROVE_SAT, watcher_spk)],
                [sw["preimage_witness_items"] + ext_eq + [lf_seq.script, cb_seq]],
            )
            r_seq_ok = ctx.submit_tx("RUBIN_SHRINCS_EQUIVOCATION_SLASH_MINED", str(m_seq_ok["raw_hex"]), m_seq_ok, mine=True)
            assert r_seq_ok["mempool_allowed"] and r_seq_ok["block_accepted"]
            assert r_seq_ok["vsize"] < 100_000
            txs.append(r_seq_ok)

            # Record audited slash transition on VM
            with vm.open_session(AppId.RUBIN_STATE, "rubin-bond-eq-01") as eq_sess:
                res_slash_rec = eq_sess.submit(
                    action="shrincs_equivocation_slash",
                    state_input={
                        "prev_state_num": 1,
                        "next_state_num": 1,
                        "max_state": self.max_state,
                        "capacity_sat": self.capacity_sat,
                        "bal_a_sat": 0,
                        "bal_b_sat": self.capacity_sat,
                        "state_digest_hex": hashlib.sha256(bytes.fromhex(sw["node_a_hex"])).hexdigest(),
                        "update_tag_hex": "00000001",
                        "settle_tag_hex": "00000002",
                        "slash_kind": "shrincs_leaf_reuse_equivocation",
                    },
                    asset_flow=AssetFlow(inputs_sat=(ASSERT_SAT,), outputs_sat=(DISPROVE_SAT,), fee_sat=ASSERT_SAT - DISPROVE_SAT),
                    replay_nonce="rubin-shrincs-slash-01",
                    require_proof=True,
                    proof_receipt_digest=bvm2_proof_dig,
                )
                _record_tr(res_slash_rec)

            batch = vm.export_batch_receipt()
            assert batch.batch_receipt.audit_result["ok"] is True
            disk = vm.disk_usage_bytes()
            cur_b, _ = tracemalloc.get_traced_memory()
            peak_b = get_peak_traced_bytes()
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            vm_snap = vm.snapshot_resources(
                label="rubin_state_regtest",
                signature_bytes=sum(sig_sizes),
                latency_ms=elapsed_ms,
                peak_memory_kib=peak_b / 1024.0,
                current_memory_kib=cur_b / 1024.0,
            )

            pos_txs = [t for t in txs if "_CTRL_" not in t["id"] and t.get("block_accepted")]
            neg_l1_txs = [t for t in txs if "_CTRL_" in t["id"] and not t["mempool_allowed"]]
            pos_vsizes = [int(t["vsize"]) for t in pos_txs]

            return {
                "app_id": AppId.RUBIN_STATE.value,
                "status": "PASS",
                "vm_invariants_enforced": list(SDK_INVARIANT_IDS),
                "batch_merkle_root_hex": batch.batch_merkle_root_hex,
                "batch_committed_count": batch.committed_count,
                "comparable_resources": {
                    "shrinx_sig_bytes_range": {
                        "min": min(sig_sizes),
                        "max": max(sig_sizes),
                        "count": len(sig_sizes),
                        "all_under_600_bytes": all(s < 600 for s in sig_sizes),
                        "all_upstream_verified": all(upstream_flags),
                    },
                    "l1_tx_count": len(pos_txs),
                    "l1_min_vsize": min(pos_vsizes),
                    "l1_max_vsize": max(pos_vsizes),
                    "l1_total_vsize": sum(pos_vsizes),
                    "l1_total_weight_wu": sum(int(t["weight"]) for t in pos_txs),
                    "negative_controls_rejected": len(neg_l1_txs) + sdk_negatives_rejected,
                    "l1_negative_controls_rejected": len(neg_l1_txs),
                    "sdk_proof_negative_controls_rejected": sdk_negatives_rejected,
                    "proof_backend_modes_used": proof_modes_used,
                    "proof_bytes": total_proof_bytes,
                    "proof_verify_ms": round(total_proof_verify_ms, 3),
                    "peak_ram_kib": round(peak_b / 1024.0, 3),
                    "durable_storage_bytes": disk["total_disk_bytes"],
                    "durable_storage_breakdown": disk,
                    "settlement_wall_ms": round(elapsed_ms, 3),
                    "boundary_flags": DEFAULT_BOUNDARY_FLAGS.to_dict(),
                },
                "vm_resource_snapshot": vm_snap.to_dict(),
                "transactions": txs,
                "app_details": {
                    "lamport_script_bytes": lam_metrics["script_bytes"],
                    "lamport_update_vsize": r_lam_ok["vsize"],
                    "wots_laddered_update_vsize": r_w_ok["vsize"],
                    "skewed_depth1_settle_csv_vsize": r_set3["vsize"],
                    "skewed_settle_depth": bundle3.depth_comparison["skewed_settle_depth"],
                    "skewed_settle_cb_bytes": bundle3.depth_comparison["skewed_settle_cb_bytes"],
                    "lamport_equivocation_slash_vsize": r_lam_eq_ok["vsize"],
                    "wots_equivocation_slash_vsize": r_weq["vsize"],
                    "shrincs_equivocation_slash_vsize": r_seq_ok["vsize"],
                    "shrincs_equivocation_under_100kvb": r_seq_ok["vsize"] < 100_000,
                },
            }
        finally:
            if not already_tracing:
                tracemalloc.stop()


__all__ = [
    "RUBIN_ALLOWED_ACTIONS",
    "RUBIN_STATE_SCHEMA",
    "RubinStateApp",
]
