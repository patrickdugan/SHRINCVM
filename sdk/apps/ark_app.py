"""Ark VTXO / Connector / OOR / VHTLC application migrated onto the SHRINCVM-09 SDK.

Implements `ArkApp` (`TransitionHandler`, `AppId.ARK`) running strictly on
`ShrincsAppVm` + `VmSession` + `ProofAdmissionGate` (`WhirProofBackend` + `BitVmProofBackend`):
1. Boarding intents authorized on `ShrincsAppVm` (`WALLET_SINGLE_UTXO_600`, `548 B < 600 B`).
2. Round pool funding & binary VTXO tree split (`CONTRACT_BITVM_600`, `564 B < 600 B`,
   universal Core 31.1 skewed TapTree resource certification).
3. Cooperative atomic 2-input Connector+Forfeit refresh (negative controls: forfeit
   before connector confirms & connector-stripped 1-input forgery rejected; post-connector
   2-input atomic Forfeit mined).
4. Out-of-Round (OOR / Arkoor) lineage transition with verified 3-hop `ExitChainProof`.
5. Unilateral CSV exit (premature CSV & destination-substitution controls rejected;
   post-CSV Alice & Erin OOR exits mined).
6. Depth-1 `ASP_EXPIRY_SWEEP` CLTV expiry sweep (premature & early-locktime controls rejected;
   post-expiry sweep mined).
7. Arkade-Lightning VHTLC claim (wrong preimage rejected; valid preimage mined).
8. Double-forfeit SHRINCS equivocation bond slashing via `ShrincsAppVm.detect_and_build_slash`
   (`DISPROVE_SHRINCS_EQUIVOCATION` `~65–67 kvB < 100 kvB`, forged preimage rejected).

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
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

from protocols.ark.engine import ArkProtocolEngine, parse_raw_tx, verify_exit_chain  # noqa: E402
from protocols.ark.types import ArkRoundConfig  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CSV_CHALLENGE_BLOCKS,
    DISPROVE_SAT,
    FUNDING_SAT,
    _parse_assert_witness_back_to_wots,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    TapLeaf,
    TxIn,
    TxOut,
    build_taptree,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    compile_assert_wots_script,
    compile_take_timelock_script,
    encode_script_num,
    wots_witness_items,
)
from state.bitvm_bridge import (  # noqa: E402
    build_asymmetric_taptree,
    certify_taptree_resources,
    worst_case_wots_witness_bytes,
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

ARK_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "board_user",
        "finalize_round",
        "atomic_forfeit",
        "oor_spend",
        "unilateral_exit",
        "expiry_sweep",
        "vhtlc_claim",
        "double_forfeit_slash",
        CANONICAL_SENTINEL_ACTION,
    }
)

ARK_STATE_SCHEMA = TypedStateSchema(
    app_id=AppId.ARK,
    schema_version=1,
    required_fields={
        "round_id": str,
        "vtxo_id": str,
        "owner": str,
        "amount_sat": int,
        "commitment_hex": str,
    },
    optional_fields={
        "connector_outpoint": str,
        "expiry_height": int,
        "exit_hops": int,
        "vhtlc_swap_id": str,
        "proof_backend": str,
    },
)


class ArkApp:
    """Migrated Ark application implementing `TransitionHandler` on `ShrincsAppVm`."""

    def __init__(
        self,
        *,
        gate: ProofAdmissionGate | None = None,
        session_id: str = "ark09",
        config: ArkRoundConfig | None = None,
    ) -> None:
        self._schema = ARK_STATE_SCHEMA
        self.gate: ProofAdmissionGate = gate if gate is not None else create_default_admission_gate()
        self.session_id = session_id
        self.config = config or ArkRoundConfig(
            network="regtest",
            exit_delta_blocks=6,
            round_expiry_offset=20,
            fee_per_hop_sat=500,
            connector_sat=10_000,
            vtxo_health_threshold_blocks=4,
        )

    @property
    def app_id(self) -> AppId:
        return AppId.ARK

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
            app_id=AppId.ARK,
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
        if transition.action not in ARK_ALLOWED_ACTIONS:
            raise SchemaViolationError(
                "ARK_UNKNOWN_ACTION",
                f"unsupported Ark action: {transition.action!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.is_sentinel_pad:
            return
        st = transition.next_state
        if not str(st["round_id"]) or not str(st["vtxo_id"]) or not str(st["owner"]):
            raise SchemaViolationError(
                "ARK_EMPTY_IDENTIFIERS",
                "round_id, vtxo_id, and owner must be non-empty",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if int(st["amount_sat"]) <= 0:
            raise SchemaViolationError(
                "ARK_NON_POSITIVE_AMOUNT",
                f"amount_sat must be > 0, got {st['amount_sat']}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.action == "atomic_forfeit" and not st.get("connector_outpoint"):
            raise SchemaViolationError(
                "ARK_FORFEIT_MISSING_CONNECTOR_BINDING",
                "atomic_forfeit requires connector_outpoint",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )

    def _prove_and_cold_verify(
        self,
        statement_body: Mapping[str, Any],
        *,
        backend_mode: ProofBackendId = ProofBackendId.WHIR_MULTIROUND_POW,
    ) -> tuple[ProofArtifact, VerificationReceipt, float]:
        stmt_hex = canonical_sha256(statement_body, domain_prefix="SHRINCVM09/ARK-STMT/v1")
        t0 = time.perf_counter()
        if backend_mode == ProofBackendId.BITVM2_DISPUTE_DAG:
            req = ProofRequest(
                app_id=AppId.ARK.value,
                statement_digest_hex=stmt_hex,
                payload={"dag_mode": "compacted_240"},
            )
            art, rec = self.gate.prove_and_admit(req, BITVM2_COMPACTED_240_PROFILE)
            assert art is not None and rec.admitted, rec.failure_reason
            cold_ok, cold_rec = BitVmProofBackend.cold_replay_verify(art, rec)
            assert cold_ok and cold_rec == rec
        else:
            req = ProofRequest(app_id=AppId.ARK.value, statement_digest_hex=stmt_hex)
            art, rec = self.gate.prove_and_admit(req, WHIR_POW_MULTIROUND_PROFILE)
            assert art is not None and rec.admitted, rec.failure_reason
            cold_ok, cold_rec = WhirProofBackend.cold_replay_verify(art, rec)
            assert cold_ok and cold_rec == rec
        return art, rec, (time.perf_counter() - t0) * 1000.0

    def run_live_regtest(
        self,
        ctx: Any,
        work_dir: Path,
        *,
        reference_path: Path | None = None,
    ) -> dict[str, Any]:
        """Execute all migrated Ark scenarios live on Bitcoin Core 31.1 via `ShrincsAppVm` + `ProofAdmissionGate`."""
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
            vm = ShrincsAppVm(
                Path(work_dir) / "ark_vm",
                policy=policy,
                handlers=(self,),
                authority_id=f"shrincvm09-ark-{self.session_id}",
                chain_id=f"shrincvm09-ark-chain-{self.session_id}",
                reference_path=reference_path,
            )
            engine = ArkProtocolEngine(
                Path(work_dir) / "ark_engine",
                config=self.config,
                user_names=("alice", "bob", "carol", "dave", "erin"),
                reference_module=vm.authority.reference_module,
            )

            _, alice_dest_spk = ctx.new_bech32m_address()
            _, erin_dest_spk = ctx.new_bech32m_address()
            _, asp_reclaim_spk = ctx.new_bech32m_address()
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
                vm.da_store.put_json(
                    {
                        "kind": "proof_artifact_da_v9",
                        "proof_bytes_hex": art.proof_bytes.hex(),
                        "summary": art.to_summary_dict(),
                        "receipt": rec.to_dict(),
                    }
                )
                if art.backend_id.value not in proof_modes_used:
                    proof_modes_used.append(art.backend_id.value)
                total_proof_bytes += len(art.proof_bytes)
                total_proof_verify_ms += ms
                return rec.content_sha256

            # Register ASP + user contracts on ShrincsAppVm
            asp_op = f"{'a0' * 32}:0"
            h_asp = vm.register_contract(
                AppId.ARK, "ark-asp-01", asp_op, role="asp", network="regtest", profile=CONTRACT_BITVM_600
            )
            alice_op = f"{'a1' * 32}:0"
            vm.register_contract(
                AppId.ARK, "ark-user-alice", alice_op, role="user", network="regtest", profile=WALLET_SINGLE_UTXO_600
            )
            bob_op = f"{'a2' * 32}:0"
            vm.register_contract(
                AppId.ARK, "ark-user-bob", bob_op, role="user", network="regtest", profile=WALLET_SINGLE_UTXO_600
            )
            carol_op = f"{'a3' * 32}:0"
            vm.register_contract(
                AppId.ARK, "ark-user-carol", carol_op, role="user", network="regtest", profile=WALLET_SINGLE_UTXO_600
            )

            # ------------------------------------------------------------------
            # 1. Boarding on ShrincsAppVm (`WALLET_SINGLE_UTXO_600`, 548 B!)
            # ------------------------------------------------------------------
            with vm.open_session(AppId.ARK, "ark-user-alice") as asess:
                res_board = asess.submit(
                    action="board_user",
                    state_input={
                        "round_id": "round-01",
                        "vtxo_id": "board-alice-01",
                        "owner": "alice",
                        "amount_sat": 100_000,
                        "commitment_hex": hashlib.sha256(b"ark09:board:alice").hexdigest(),
                    },
                    asset_flow=AssetFlow(inputs_sat=(100_000,), outputs_sat=(100_000,)),
                    replay_nonce="ark-board-alice-01",
                )
                _record_tr(res_board)
                assert res_board.envelope is not None and res_board.envelope.sign_receipt.signature_bytes == 548

            # ------------------------------------------------------------------
            # 2. Round 1 pool funding + binary VTXO split + OOR (Bob->Erin) + Unilateral CSV Exits
            # ------------------------------------------------------------------
            h0 = ctx.get_height()
            r1_prep = engine.prepare_round_funding_outputs(
                "round-01",
                [("alice", 100_000), ("bob", 100_000), ("carol", 100_000), ("dave", 100_000)],
                expiry_height=h0 + 40,
                connector_count=2,
            )
            r1_raw, r1_txid, r1_tvout, r1_cvout, r1_met = ctx.build_signed_ark_round_tx(r1_prep)
            r1_res = ctx.submit_tx("ARK_ROUND1_FUNDING_MINED", r1_raw, r1_met, mine=True)
            assert r1_res["mempool_allowed"] and r1_res["block_accepted"]
            txs.append(r1_res)

            round1 = engine.finalize_round_from_anchor(r1_prep, round_txid=r1_txid, tree_vout=r1_tvout, conn_vout=r1_cvout)
            alice_vtxo = next(vid for vid in round1.leaf_vtxo_ids if engine.vtxos[vid].owner_name == "alice")
            bob_vtxo = next(vid for vid in round1.leaf_vtxo_ids if engine.vtxos[vid].owner_name == "bob")
            carol_vtxo = next(vid for vid in round1.leaf_vtxo_ids if engine.vtxos[vid].owner_name == "carol")

            art_r1, rec_r1, ms_r1 = self._prove_and_cold_verify(
                {"action": "finalize_round", "round_id": "round-01", "round_txid": r1_txid, "root_comm": round1.round_commitment_hex},
                backend_mode=ProofBackendId.WHIR_MULTIROUND_POW,
            )
            r1_proof_dig = _record_proof(art_r1, rec_r1, ms_r1)
            with vm.open_session(AppId.ARK, "ark-asp-01") as asp_sess:
                res_r1 = asp_sess.submit(
                    action="finalize_round",
                    state_input={
                        "round_id": "round-01",
                        "vtxo_id": alice_vtxo,
                        "owner": "asp",
                        "amount_sat": 400_000,
                        "commitment_hex": round1.round_commitment_hex,
                        "expiry_height": round1.expiry_height,
                        "proof_backend": ProofBackendId.WHIR_MULTIROUND_POW.value,
                    },
                    asset_flow=AssetFlow(inputs_sat=(400_000,), outputs_sat=(100_000, 100_000, 100_000, 100_000)),
                    replay_nonce="ark-round1-finalize",
                    require_proof=True,
                    proof_receipt_digest=r1_proof_dig,
                )
                _record_tr(res_r1)

            # OOR lineage spend: Bob -> Erin (60,000 sat + 39,500 sat change + 500 sat fee)
            oor_rec = engine.spend_oor(bob_vtxo, "erin", 60_000)
            erin_vtxo = oor_rec.child_vtxo_id
            alice_exit_chain = verify_exit_chain(engine.export_exit_chain(alice_vtxo))
            erin_exit_chain = verify_exit_chain(engine.export_exit_chain(erin_vtxo))
            assert alice_exit_chain["ok"] and alice_exit_chain["hops_verified"] == 2
            assert erin_exit_chain["ok"] and erin_exit_chain["hops_verified"] == 3

            with vm.open_session(AppId.ARK, "ark-user-bob") as bsess:
                res_oor = bsess.submit(
                    action="oor_spend",
                    state_input={
                        "round_id": "round-01",
                        "vtxo_id": erin_vtxo,
                        "owner": "erin",
                        "amount_sat": 60_000,
                        "commitment_hex": oor_rec.oor_txid,
                        "exit_hops": 3,
                    },
                    asset_flow=AssetFlow(inputs_sat=(100_000,), outputs_sat=(60_000, 39_500), fee_sat=500),
                    replay_nonce="ark-oor-bob-erin",
                )
                _record_tr(res_oor)

            # Unroll left subtree + OOR hop on-chain
            for tag, nid in (
                ("ARK_UNROLL_T1_ROOT_SPLIT", engine.vtxos[alice_vtxo].exit_path_node_ids[0]),
                ("ARK_UNROLL_T2_LEFT_BRANCH", engine.vtxos[alice_vtxo].exit_path_node_ids[1]),
                ("ARK_UNROLL_T3_OOR_BOB_ERIN", engine.vtxos[erin_vtxo].exit_path_node_ids[2]),
            ):
                node = engine.tree_nodes[nid]
                rec_tx = ctx.submit_tx(
                    tag,
                    node.raw_hex,
                    {
                        "txid": node.txid,
                        "wtxid": node.wtxid,
                        "weight": node.weight,
                        "vsize": node.vsize,
                        "total_bytes": len(bytes.fromhex(node.raw_hex)),
                    },
                    mine=True,
                )
                assert rec_tx["mempool_allowed"] and rec_tx["block_accepted"]
                txs.append(rec_tx)

            # Premature unilateral CSV exit rejected
            ctx.mine_blocks(2)
            alice_claim = engine.build_unilateral_exit_claim_tx(alice_vtxo, alice_dest_spk)
            r_prem_exit = ctx.submit_tx("ARK_CTRL_PREMATURE_CSV_EXIT", str(alice_claim["raw_hex"]), alice_claim, mine=False)
            assert not r_prem_exit["mempool_allowed"]
            txs.append(r_prem_exit)

            ctx.mine_blocks(4)
            alice_claim_sub = engine.build_unilateral_exit_claim_tx(
                alice_vtxo, alice_dest_spk, override_dest_after_sign=attacker_spk
            )
            r_sub_exit = ctx.submit_tx("ARK_CTRL_EXIT_DEST_SUBSTITUTION", str(alice_claim_sub["raw_hex"]), alice_claim_sub, mine=False)
            assert not r_sub_exit["mempool_allowed"]
            txs.append(r_sub_exit)

            r_alice_exit = ctx.submit_tx("ARK_ALICE_UNILATERAL_CSV_EXIT_MINED", str(alice_claim["raw_hex"]), alice_claim, mine=True)
            assert r_alice_exit["mempool_allowed"] and r_alice_exit["block_accepted"]
            txs.append(r_alice_exit)

            erin_claim = engine.build_unilateral_exit_claim_tx(erin_vtxo, erin_dest_spk)
            r_erin_exit = ctx.submit_tx("ARK_ERIN_OOR_CSV_EXIT_MINED", str(erin_claim["raw_hex"]), erin_claim, mine=True)
            assert r_erin_exit["mempool_allowed"] and r_erin_exit["block_accepted"]
            txs.append(r_erin_exit)

            with vm.open_session(AppId.ARK, "ark-user-alice") as asess:
                res_exit = asess.submit(
                    action="unilateral_exit",
                    state_input={
                        "round_id": "round-01",
                        "vtxo_id": alice_vtxo,
                        "owner": "alice",
                        "amount_sat": 99_500,
                        "commitment_hex": r_alice_exit["txid"],
                        "exit_hops": 2,
                    },
                    asset_flow=AssetFlow(inputs_sat=(100_000,), outputs_sat=(99_500,), fee_sat=500),
                    replay_nonce="ark-exit-alice-01",
                )
                _record_tr(res_exit)

            # ------------------------------------------------------------------
            # 3. Cooperative Atomic 2-Input Connector+Forfeit Refresh
            # ------------------------------------------------------------------
            t2r_node = engine.tree_nodes[engine.vtxos[carol_vtxo].exit_path_node_ids[1]]
            r_t2r = ctx.submit_tx(
                "ARK_UNROLL_T2_RIGHT_CAROL",
                t2r_node.raw_hex,
                {
                    "txid": t2r_node.txid,
                    "wtxid": t2r_node.wtxid,
                    "weight": t2r_node.weight,
                    "vsize": t2r_node.vsize,
                    "total_bytes": len(bytes.fromhex(t2r_node.raw_hex)),
                },
                mine=True,
            )
            assert r_t2r["mempool_allowed"] and r_t2r["block_accepted"]
            txs.append(r_t2r)

            h_r2 = ctx.get_height()
            r2_prep = engine.prepare_round_funding_outputs(
                "round-02", [("carol", 100_000), ("dave", 100_000)], expiry_height=h_r2 + 30, connector_count=1
            )
            r2_raw, r2_txid, r2_tvout, r2_cvout, r2_met = ctx.build_signed_ark_round_tx(r2_prep)
            round2 = engine.finalize_round_from_anchor(r2_prep, round_txid=r2_txid, tree_vout=r2_tvout, conn_vout=r2_cvout)
            forfeit_bundle = engine.create_atomic_forfeit(
                carol_vtxo, "round-02", connector_index=0, asp_reclaim_spk=asp_reclaim_spk
            )
            assert engine.verify_forfeit_atomicity(forfeit_bundle)["ok"]

            # SDK negative control: forfeit missing connector_outpoint rejected by ArkApp domain rules
            with vm.open_session(AppId.ARK, "ark-user-carol") as csess:
                try:
                    csess.submit(
                        action="atomic_forfeit",
                        state_input={
                            "round_id": "round-02",
                            "vtxo_id": carol_vtxo,
                            "owner": "carol",
                            "amount_sat": forfeit_bundle.payout_sat,
                            "commitment_hex": forfeit_bundle.forfeit_txid,
                        },
                        asset_flow=AssetFlow(
                            inputs_sat=(100_000, forfeit_bundle.connector_amount_sat),
                            outputs_sat=(forfeit_bundle.payout_sat,),
                            fee_sat=100_000 + forfeit_bundle.connector_amount_sat - forfeit_bundle.payout_sat,
                        ),
                        replay_nonce="ark-neg-forfeit-no-conn",
                    )
                    raise AssertionError("forfeit missing connector_outpoint must fail")
                except SchemaViolationError:
                    sdk_negatives_rejected += 1

                res_forf = csess.submit(
                    action="atomic_forfeit",
                    state_input={
                        "round_id": "round-02",
                        "vtxo_id": carol_vtxo,
                        "owner": "carol",
                        "amount_sat": forfeit_bundle.payout_sat,
                        "commitment_hex": forfeit_bundle.forfeit_txid,
                        "connector_outpoint": f"{forfeit_bundle.connector_txid}:{forfeit_bundle.connector_vout}",
                    },
                    asset_flow=AssetFlow(
                        inputs_sat=(100_000, forfeit_bundle.connector_amount_sat),
                        outputs_sat=(forfeit_bundle.payout_sat,),
                        fee_sat=100_000 + forfeit_bundle.connector_amount_sat - forfeit_bundle.payout_sat,
                    ),
                    replay_nonce="ark-atomic-forfeit-carol",
                )
                _record_tr(res_forf)

            forf_parsed = parse_raw_tx(forfeit_bundle.forfeit_raw_hex)
            forf_met = {
                "txid": forfeit_bundle.forfeit_txid,
                "wtxid": forfeit_bundle.forfeit_wtxid,
                "weight": int(forf_parsed["weight"]),
                "vsize": forfeit_bundle.forfeit_vsize,
                "total_bytes": int(forf_parsed["total_bytes"]),
            }
            r_forf_noconn = ctx.submit_tx("ARK_CTRL_FORFEIT_WITHOUT_CONNECTOR", forfeit_bundle.forfeit_raw_hex, forf_met, mine=False)
            assert not r_forf_noconn["mempool_allowed"]
            txs.append(r_forf_noconn)

            stripped_m = engine.build_connector_stripped_forfeit_forgery(forfeit_bundle)
            r_forf_strip = ctx.submit_tx("ARK_CTRL_FORFEIT_CONNECTOR_STRIPPED", str(stripped_m["raw_hex"]), stripped_m, mine=False)
            assert not r_forf_strip["mempool_allowed"]
            txs.append(r_forf_strip)

            r2_mined = ctx.submit_tx("ARK_ROUND2_FUNDING_MINED", r2_raw, r2_met, mine=True)
            assert r2_mined["mempool_allowed"] and r2_mined["block_accepted"]
            txs.append(r2_mined)

            conn0 = round2.connectors[0]
            conn0_p = parse_raw_tx(conn0.raw_tx_hex)
            r_conn = ctx.submit_tx(
                "ARK_ROUND2_CONNECTOR_MINED",
                conn0.raw_tx_hex,
                {
                    "txid": conn0.txid,
                    "wtxid": conn0_p["wtxid"],
                    "weight": int(conn0_p["weight"]),
                    "vsize": conn0.tx_vsize,
                    "total_bytes": int(conn0_p["total_bytes"]),
                },
                mine=True,
            )
            assert r_conn["mempool_allowed"] and r_conn["block_accepted"]
            txs.append(r_conn)

            r_forf_ok = ctx.submit_tx("ARK_ATOMIC_CONNECTOR_FORFEIT_MINED", forfeit_bundle.forfeit_raw_hex, forf_met, mine=True)
            assert r_forf_ok["mempool_allowed"] and r_forf_ok["block_accepted"]
            txs.append(r_forf_ok)

            # ------------------------------------------------------------------
            # 4. Depth-1 ASP Expiry Sweep (CLTV)
            # ------------------------------------------------------------------
            h_r3 = ctx.get_height()
            r3_expiry = h_r3 + 8
            r3_prep = engine.prepare_round_funding_outputs(
                "round-03-sweep", [("alice", 50_000), ("dave", 50_000)], expiry_height=r3_expiry, connector_count=1
            )
            r3_raw, r3_txid, r3_tvout, r3_cvout, r3_met = ctx.build_signed_ark_round_tx(r3_prep)
            r3_mined = ctx.submit_tx("ARK_ROUND3_FUNDING_MINED", r3_raw, r3_met, mine=True)
            assert r3_mined["mempool_allowed"] and r3_mined["block_accepted"]
            txs.append(r3_mined)
            round3 = engine.finalize_round_from_anchor(r3_prep, round_txid=r3_txid, tree_vout=r3_tvout, conn_vout=r3_cvout)

            sweep_valid = engine.build_expiry_sweep_tx(
                target_txid=round3.round_txid,
                target_vout=round3.tree_vout,
                target_amount_sat=round3.root_amount_sat,
                taptree=round3.root_taptree,
                expiry_height=r3_expiry,
                dest_spk=asp_reclaim_spk,
            )
            r_sw_prem = ctx.submit_tx("ARK_CTRL_PREMATURE_EXPIRY_SWEEP", str(sweep_valid["raw_hex"]), sweep_valid, mine=False)
            assert not r_sw_prem["mempool_allowed"]
            txs.append(r_sw_prem)

            sweep_early = engine.build_expiry_sweep_tx(
                target_txid=round3.round_txid,
                target_vout=round3.tree_vout,
                target_amount_sat=round3.root_amount_sat,
                taptree=round3.root_taptree,
                expiry_height=r3_expiry,
                dest_spk=asp_reclaim_spk,
                locktime_override=ctx.get_height(),
            )
            r_sw_cltv = ctx.submit_tx("ARK_CTRL_EARLY_CLTV_EXPIRY_SWEEP", str(sweep_early["raw_hex"]), sweep_early, mine=False)
            assert not r_sw_cltv["mempool_allowed"]
            txs.append(r_sw_cltv)

            ctx.mine_to(r3_expiry)
            r_sw_ok = ctx.submit_tx("ARK_DEPTH1_EXPIRY_SWEEP_MINED", str(sweep_valid["raw_hex"]), sweep_valid, mine=True)
            assert r_sw_ok["mempool_allowed"] and r_sw_ok["block_accepted"]
            txs.append(r_sw_ok)

            # ------------------------------------------------------------------
            # 5. VHTLC Claim (wrong preimage rejected + valid preimage mined)
            # ------------------------------------------------------------------
            preimage = hashlib.sha256(b"SHRINCVM09-ARK-VHTLC-PREIMAGE").digest()
            pay_hash = hashlib.sha256(preimage).digest()
            vhtlc_terms, vhtlc_tree, vhtlc_cert = engine.build_vhtlc_terms(
                direction="receive",
                swap_id="rfq-ark09-01",
                wallet_user_name="alice",
                counterparty_name="dave",
                payment_hash32=pay_hash,
                invoice_sats=51_000,
                htlc_sats=50_000,
                refund_locktime=ctx.get_height() + 20,
                arm_by=1_800_000_000,
            )
            assert vhtlc_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"
            vh_txid, vh_vout, _, _ = ctx.fund_taptree(vhtlc_tree, 50_000)

            wrong_pre = bytes([preimage[0] ^ 0xFF]) + preimage[1:]
            m_vh_bad = engine.build_vhtlc_claim_tx(
                funding_txid=vh_txid, funding_vout=vh_vout, funding_sat=50_000,
                vhtlc_tree=vhtlc_tree, receiver_name="alice", preimage32=wrong_pre, dest_spk=alice_dest_spk,
            )
            r_vh_bad = ctx.submit_tx("ARK_CTRL_VHTLC_WRONG_PREIMAGE", str(m_vh_bad["raw_hex"]), m_vh_bad, mine=False)
            assert not r_vh_bad["mempool_allowed"]
            txs.append(r_vh_bad)

            m_vh_ok = engine.build_vhtlc_claim_tx(
                funding_txid=vh_txid, funding_vout=vh_vout, funding_sat=50_000,
                vhtlc_tree=vhtlc_tree, receiver_name="alice", preimage32=preimage, dest_spk=alice_dest_spk,
            )
            r_vh_ok = ctx.submit_tx("ARK_VHTLC_CLAIM_MINED", str(m_vh_ok["raw_hex"]), m_vh_ok, mine=True)
            assert r_vh_ok["mempool_allowed"] and r_vh_ok["block_accepted"]
            txs.append(r_vh_ok)

            with vm.open_session(AppId.ARK, "ark-user-alice") as asess:
                res_vh = asess.submit(
                    action="vhtlc_claim",
                    state_input={
                        "round_id": "round-03-sweep",
                        "vtxo_id": f"{vh_txid}:{vh_vout}",
                        "owner": "alice",
                        "amount_sat": 49_500,
                        "commitment_hex": pay_hash.hex(),
                        "vhtlc_swap_id": vhtlc_terms.swap_id,
                    },
                    asset_flow=AssetFlow(inputs_sat=(50_000,), outputs_sat=(49_500,), fee_sat=500),
                    replay_nonce="ark-vhtlc-claim-01",
                )
                _record_tr(res_vh)

            # ------------------------------------------------------------------
            # 6. Double-Forfeit SHRINCS Equivocation Slash via `ShrincsAppVm.detect_and_build_slash`
            # ------------------------------------------------------------------
            rec_forf_a = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_asp.contract_key, h_asp.domain, b"ARK09-DOUBLE-FORFEIT-A", forced_slot=0
            )
            rec_forf_b = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_asp.contract_key, h_asp.domain, b"ARK09-DOUBLE-FORFEIT-B", forced_slot=0
            )
            slash_info = vm.detect_and_build_slash(rec_forf_a, rec_forf_b, evaluate_tapscript=True)
            assert slash_info["equivocation_detected"] is True
            assert slash_info["eval_tapscript_positive_ok"] is True
            assert slash_info["eval_tapscript_forged_preimage_ok"] is False

            sw = slash_info["slash_witness"]
            wkp_eq: WotsKeypair = WotsKeypair(
                hashlib.sha256(b"SHRINCVM09/ARK/EQ-WOTS").digest(), "ARK09_EQ:node_a", 16
            )
            from state.bitvm_bridge import compile_disprove_shrincs_equivocation
            from shrincvm.bitvm.bool_verifier import pk_seed_midstate

            eq_leaf = compile_disprove_shrincs_equivocation(
                pk_seed_midstate(rec_forf_a.public_key[:16]),
                sw["leaf_height"],
                sw["leaf_index"],
                sw["chain_index"],
                sw["step_prev"],
                wkp_eq.public_key,
            )
            take_c = compile_take_timelock_script(engine.asp.ecc_xonly, CSV_CHALLENGE_BLOCKS)
            bond_tree = build_asymmetric_taptree(
                BIP341_NUMS_X,
                [(TapLeaf("TAKE_TIMELOCK", take_c.script), 10_000_000), (TapLeaf("DISPROVE_SHRINCS_EQUIVOCATION", eq_leaf.script), 100_000)],
            )
            eq_wots_items, eq_wots_bytes = worst_case_wots_witness_bytes([wkp_eq.public_key])
            bond_cert = certify_taptree_resources(
                bond_tree,
                {
                    "TAKE_TIMELOCK": {"peak_stack": take_c.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
                    "DISPROVE_SHRINCS_EQUIVOCATION": {
                        "peak_stack": eq_leaf.peak_stack,
                        "worst_case_witness_items": 32 + eq_wots_items,
                        "worst_case_witness_body_bytes": 64 + eq_wots_bytes,
                    },
                },
            )
            assert bond_cert["status"] == "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS"

            assert_c = compile_assert_wots_script([wkp_eq.public_key], engine.asp.ecc_xonly)
            f_eq_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", assert_c.script)])
            feq_txid, feq_vout, feq_prev, _ = ctx.fund_taptree(f_eq_tree, FUNDING_SAT)
            vin_a = [TxIn(feq_txid, feq_vout, sequence=0xFFFFFFFD)]
            vout_a = [TxOut(ASSERT_SAT, bond_tree.script_pubkey)]
            lf_a = f_eq_tree.leaves["ASSERT_WOTS"]
            sh_a = taproot_sighash(2, vin_a, vout_a, [feq_prev], 0, leaf_hash=lf_a.leaf_hash)
            wit_a = (
                [schnorr_sign(sh_a, engine.asp.ecc_seckey)]
                + wots_witness_items(wkp_eq.sign(bytes.fromhex(sw["node_a_hex"])))
                + [lf_a.script, f_eq_tree.control_block("ASSERT_WOTS")]
            )
            m_assert = tx_metrics(2, vin_a, vout_a, [wit_a])
            r_assert = ctx.submit_tx("ARK_BONDED_ASP_EQUIV_ASSERT_MINED", str(m_assert["raw_hex"]), m_assert, mine=True)
            assert r_assert["mempool_allowed"] and r_assert["block_accepted"]
            txs.append(r_assert)

            onchain_wit = ctx.get_tx_witness(r_assert["txid"], 0)
            ext_wots = _parse_assert_witness_back_to_wots(onchain_wit, [wkp_eq.public_key])[wkp_eq.public_key.label]
            lf_eq = bond_tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
            cb_eq = bond_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")

            forged_pre = [encode_script_num((i * 7 + 3) & 0xF) for i in range(32)]
            m_bad_eq = tx_metrics(
                2,
                [TxIn(r_assert["txid"], 0, sequence=0xFFFFFFFD)],
                [TxOut(DISPROVE_SAT, watcher_spk)],
                [forged_pre + ext_wots + [lf_eq.script, cb_eq]],
            )
            r_bad_eq = ctx.submit_tx("ARK_CTRL_FALSE_EQUIV_PREIMAGE", str(m_bad_eq["raw_hex"]), m_bad_eq, mine=False)
            assert not r_bad_eq["mempool_allowed"]
            txs.append(r_bad_eq)

            m_slash = tx_metrics(
                2,
                [TxIn(r_assert["txid"], 0, sequence=0xFFFFFFFD)],
                [TxOut(DISPROVE_SAT, watcher_spk)],
                [sw["preimage_witness_items"] + ext_wots + [lf_eq.script, cb_eq]],
            )
            r_slash = ctx.submit_tx("ARK_DOUBLE_FORFEIT_SHRINCS_SLASH_MINED", str(m_slash["raw_hex"]), m_slash, mine=True)
            assert r_slash["mempool_allowed"] and r_slash["block_accepted"] and r_slash["vsize"] < 100_000
            txs.append(r_slash)

            art_eq, rec_eq, ms_eq = self._prove_and_cold_verify(
                {"action": "double_forfeit_slash", "slash_txid": r_slash["txid"], "node_a": sw["node_a_hex"]},
                backend_mode=ProofBackendId.BITVM2_DISPUTE_DAG,
            )
            eq_proof_dig = _record_proof(art_eq, rec_eq, ms_eq)
            with vm.open_session(AppId.ARK, "ark-asp-01") as asp_sess:
                res_sl = asp_sess.submit(
                    action="double_forfeit_slash",
                    state_input={
                        "round_id": "round-02",
                        "vtxo_id": carol_vtxo,
                        "owner": "watcher",
                        "amount_sat": DISPROVE_SAT,
                        "commitment_hex": r_slash["txid"],
                        "proof_backend": ProofBackendId.BITVM2_DISPUTE_DAG.value,
                    },
                    asset_flow=AssetFlow(inputs_sat=(ASSERT_SAT,), outputs_sat=(DISPROVE_SAT,), fee_sat=ASSERT_SAT - DISPROVE_SAT),
                    replay_nonce="ark-double-forfeit-slash-01",
                    require_proof=True,
                    proof_receipt_digest=eq_proof_dig,
                )
                _record_tr(res_sl)

            batch = vm.export_batch_receipt()
            assert batch.batch_receipt.audit_result["ok"] is True
            disk = vm.disk_usage_bytes()
            cur_b, _ = tracemalloc.get_traced_memory()
            peak_b = get_peak_traced_bytes()
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            vm_snap = vm.snapshot_resources(
                label="ark_regtest",
                signature_bytes=sum(sig_sizes),
                latency_ms=elapsed_ms,
                peak_memory_kib=peak_b / 1024.0,
                current_memory_kib=cur_b / 1024.0,
            )

            pos_txs = [t for t in txs if "_CTRL_" not in t["id"] and t.get("block_accepted")]
            neg_l1_txs = [t for t in txs if "_CTRL_" in t["id"] and not t["mempool_allowed"]]
            pos_vsizes = [int(t["vsize"]) for t in pos_txs]

            return {
                "app_id": AppId.ARK.value,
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
                    "boarding_sig_bytes": 548,
                    "atomic_forfeit_vsize": r_forf_ok["vsize"],
                    "unilateral_csv_exit_vsize": r_alice_exit["vsize"],
                    "oor_3hop_csv_exit_vsize": r_erin_exit["vsize"],
                    "depth1_expiry_sweep_vsize": r_sw_ok["vsize"],
                    "vhtlc_claim_vsize": r_vh_ok["vsize"],
                    "double_forfeit_shrincs_slash_vsize": r_slash["vsize"],
                    "double_forfeit_under_100kvb": r_slash["vsize"] < 100_000,
                    "alice_exit_chain_hops": alice_exit_chain["hops_verified"],
                    "erin_oor_exit_chain_hops": erin_exit_chain["hops_verified"],
                },
            }
        finally:
            if not already_tracing:
                tracemalloc.stop()


__all__ = [
    "ARK_ALLOWED_ACTIONS",
    "ARK_STATE_SCHEMA",
    "ArkApp",
]
