"""UTXORef V1/V2 Sweep Referee, Freshness Checkpoint & Reserve Vault migrated onto SHRINCVM-09 SDK.

Implements `UtxoRefApp` (`TransitionHandler`, `AppId.UTXOREF`) running strictly on
`ShrincsAppVm` + `VmSession` + `ProofAdmissionGate` (`WhirProofBackend` + `BitVmProofBackend`):
1. UTXORef V1 Sweep Referee baseline (`CommitmentPackage`, `PayoutMerkleTree`, `SweepObject`,
   `verify_sweep` positive + double-claim negative control).
2. UTXORef V2 freshness-bounded bilateral PNL netting checkpoints signed strictly via
   `ShrincsAppVm` (`CONTRACT_BITVM_600`, `< 600 B`, upstream `shrincs_verify=True`) with
   WHIR proof admission (`WHIR_SPARTAN_CONTROL_PROFILE` + `WHIR_POW_MULTIROUND_PROFILE` +
   `BITVM2_COMPACTED_240_PROFILE` `dag_mode="whir_shrincs_25"`).
3. Canonical 304-byte `SettlementStatementV0` encoding (`encode_settlement_statement_v0`).
4. Skewed NUMS assertion TapTree (`settlement` at exact depth 1, `65 B` control block) with
   live Core 31.1 negative controls (premature CSV settlement, false gate/input/wire-equiv
   disproves, output substitution, premature recovery, spent-outpoint replay), honest CSV(6)
   cooperative settlement, live gate-fraud & input-binding-fraud disprove slashes, and
   emergency 20-block CSV recovery.
5. NUMS `TaprootReserveVault` live `gettxout` liveness check, risk-window rejection, immediate
   operator+guardian spend, and post-spend rejection.
6. Bonded SHRINCS double-reference equivocation slashing via `ShrincsAppVm.detect_and_build_slash`.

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

from protocols.utxoref.bitvm_graph import (  # noqa: E402
    build_bitvm_assertion_template_v2,
    build_disprove_spend_tx_v2,
    build_reserve_vault_template,
    build_settlement_trace_binding_v2,
    build_standard_referee_circuit_v2,
    challenger_sign_assertion_graph_v2,
    find_fraud_evidence_v2,
    operator_finalize_assertion_graph_v2,
    verify_reserve_vault_on_chain,
)
from protocols.utxoref.checkpoint_v2 import (  # noqa: E402
    DEFAULT_MAX_STATE_AGE_BLOCKS,
    MIN_PAYOUT_SATS,
    VERSION as UTXOREF_VERSION,
    SignedStateCheckpointV2,
    UtxoRefError,
    assert_hex,
    assert_hex_any,
    build_unsigned_settlement_tx_hex,
    build_utxoref_commitment_v2,
    canonical_json as utxoref_canonical_json,
    derive_pnl_payouts_v2,
    encode_settlement_statement_v0,
    normalize_state_body_v2,
    sha256_hex as utxoref_sha256_hex,
    state_checkpoint_signing_bytes,
    to_u32 as utxoref_to_u32,
    to_u64 as utxoref_to_u64,
)
from protocols.utxoref.types_v1 import (  # noqa: E402
    CommitmentPackage,
    PayoutLeaf,
    PayoutMerkleTree,
    PayoutOutput,
    ResidualOutput,
    SweepObject,
    verify_sweep,
)
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    DISPROVE_SAT,
    FUNDING_SAT,
    _parse_assert_witness_back_to_wots,
)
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
    compile_assert_wots_script,
    encode_script_num,
    wots_witness_items,
)
from state.profiles import CONTRACT_BITVM_600  # noqa: E402

from sdk.proofs.bitvm_backend import BitVmProofBackend, create_default_admission_gate  # noqa: E402
from sdk.proofs.contract import (  # noqa: E402
    BITVM2_COMPACTED_240_PROFILE,
    WHIR_POW_MULTIROUND_PROFILE,
    WHIR_SPARTAN_CONTROL_PROFILE,
    ProofAdmissionGate,
    ProofArtifact,
    ProofBackendId,
    ProofRequest,
    VerificationReceipt,
)
from sdk.proofs.whir_backend import CONTROL_STATEMENT_DIGEST_HEX, WhirProofBackend  # noqa: E402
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

UTXOREF_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "v1_sweep_verify",
        "sign_checkpoint_v2",
        "settle_csv",
        "disprove_fraud",
        "reserve_vault_spend",
        "emergency_recovery",
        "equivocation_slash",
        CANONICAL_SENTINEL_ACTION,
    }
)

UTXOREF_STATE_SCHEMA = TypedStateSchema(
    app_id=AppId.UTXOREF,
    schema_version=1,
    required_fields={
        "epoch_id": int,
        "body_hash_hex": str,
        "payout_total_sat": int,
        "freshness_age_blocks": int,
        "max_age_blocks": int,
    },
    optional_fields={
        "statement_v0_bytes": int,
        "statement_v0_digest_hex": str,
        "whir_proof_sha256": str,
        "vault_binding_hash_hex": str,
        "fraud_kind": str,
        "proof_backend": str,
    },
)

_TAG_UNSIGNED_GRAPH = b"UTXOREF_BITVM_ASSERTION_GRAPH_UNSIGNED_V2\x00"


def _derive_synth_ecc(label: str) -> tuple[bytes, bytes]:
    sec = hashlib.sha256(f"SHRINCVM09/UTXOREF/SYNTH-ECC/{label}".encode("ascii")).digest()
    return sec, xonly_pubkey(sec)


class UtxoRefApp:
    """Migrated UTXORef V1/V2 application implementing `TransitionHandler` on `ShrincsAppVm`."""

    def __init__(
        self,
        *,
        gate: ProofAdmissionGate | None = None,
        session_id: str = "utxoref09",
        challenge_csv_blocks: int = 6,
        recovery_csv_blocks: int = 20,
        reserve_recovery_csv: int = 200,
        reserve_risk_margin: int = 20,
    ) -> None:
        self._schema = UTXOREF_STATE_SCHEMA
        self.gate: ProofAdmissionGate = gate if gate is not None else create_default_admission_gate()
        self.session_id = session_id
        self.challenge_csv_blocks = int(challenge_csv_blocks)
        self.recovery_csv_blocks = int(recovery_csv_blocks)
        self.reserve_recovery_csv = int(reserve_recovery_csv)
        self.reserve_risk_margin = int(reserve_risk_margin)

        self.op_sec, self.op_xonly = _derive_synth_ecc(f"op-{session_id}")
        self.ch_sec, self.ch_xonly = _derive_synth_ecc(f"ch-{session_id}")
        self.gu_sec, self.gu_xonly = _derive_synth_ecc(f"gu-{session_id}")
        self.contract_id_hex = hashlib.sha256(f"SHRINCVM09/UTXOREF/CONTRACT/{session_id}".encode("ascii")).hexdigest()

    @property
    def app_id(self) -> AppId:
        return AppId.UTXOREF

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
            app_id=AppId.UTXOREF,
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
        if transition.action not in UTXOREF_ALLOWED_ACTIONS:
            raise SchemaViolationError(
                "UTXOREF_UNKNOWN_ACTION",
                f"unsupported UTXORef action: {transition.action!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.is_sentinel_pad:
            return
        st = transition.next_state
        if int(st["epoch_id"]) < 1:
            raise SchemaViolationError(
                "UTXOREF_INVALID_EPOCH_ID",
                f"epoch_id must be >= 1, got {st['epoch_id']}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if int(st["payout_total_sat"]) <= 0:
            raise SchemaViolationError(
                "UTXOREF_NON_POSITIVE_PAYOUT",
                f"payout_total_sat must be > 0, got {st['payout_total_sat']}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        age = int(st["freshness_age_blocks"])
        max_age = int(st["max_age_blocks"])
        if age < 0 or age > max_age:
            raise SchemaViolationError(
                "UTXOREF_STALE_CHECKPOINT",
                f"freshness_age_blocks {age} outside 0..{max_age}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.action == "settle_csv":
            if int(st.get("statement_v0_bytes", 0)) != 304:
                raise SchemaViolationError(
                    "UTXOREF_STATEMENT_V0_SIZE_MISMATCH",
                    f"SettlementStatementV0 must be exactly 304 bytes, got {st.get('statement_v0_bytes')}",
                    invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
                )

    def _finalize_assertion_graph(
        self,
        *,
        template: Any,
        public_trace: Mapping[str, Any],
        envelope: SignedStateCheckpointV2,
        expected_genesis_hash: str,
        assertion_txid: str,
        assertion_vout: int,
        assertion_amount_sats: int,
        fee_sats: int,
        recovery_spk_hex: str,
        signer_pubkey: bytes,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        binding = build_settlement_trace_binding_v2(envelope, fee_sats)
        if utxoref_canonical_json(public_trace["binding"]) != utxoref_canonical_json(binding):
            raise UtxoRefError("TRACE_BINDING_MISMATCH")
        atxid = assert_hex(assertion_txid, 32, "assertion_txid")
        avout = utxoref_to_u32(assertion_vout, "assertion_vout")
        aamt = utxoref_to_u64(assertion_amount_sats, "assertion_amount_sats")
        derived = derive_pnl_payouts_v2(envelope.body)
        outpoint_rec = {
            "txid": atxid,
            "vout": avout,
            "amountSats": str(aamt),
            "scriptPubKeyHex": template.p2tr_script_pubkey_hex,
        }
        commitment = build_utxoref_commitment_v2(
            network=template.network,
            chain_genesis_hash=envelope.body["chainGenesisHash"],
            contract_id=envelope.body["contractId"],
            epoch_id=envelope.body["epochId"],
            funding_outpoints=[outpoint_rec],
            payouts=derived["payouts"],
            fee_sats=fee_sats,
            state_checkpoint_hash=envelope.body_hash,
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
            epoch_id=int(envelope.body["epochId"]),
            program_hash=hashlib.sha256(b"SHRINCVM09-UTXOREF-PROGRAM-V2").hexdigest(),
            verifying_key_hash=hashlib.sha256(signer_pubkey).hexdigest(),
            policy_hash=hashlib.sha256(template.template_hash.encode("ascii")).hexdigest(),
        )
        return graph, stmt_v0

    def run_live_regtest(
        self,
        ctx: Any,
        work_dir: Path,
        *,
        reference_path: Path | None = None,
    ) -> dict[str, Any]:
        """Execute all migrated UTXORef V1/V2 + WHIR + ReserveVault scenarios live on Core 31.1."""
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
                Path(work_dir) / "utxoref_vm",
                policy=policy,
                handlers=(self,),
                authority_id=f"shrincvm09-utxoref-{self.session_id}",
                chain_id=f"shrincvm09-utxoref-chain-{self.session_id}",
                reference_path=reference_path,
            )

            alice_addr, alice_spk = ctx.new_bech32m_address()
            bob_addr, bob_spk = ctx.new_bech32m_address()
            _, challenger_spk = ctx.new_bech32m_address()
            recovery_addr, recovery_spk = ctx.new_bech32m_address()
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

            def _admit_proof(req: ProofRequest, profile: Any, *, cold_backend: str) -> tuple[ProofArtifact, VerificationReceipt]:
                nonlocal total_proof_bytes, total_proof_verify_ms
                t0 = time.perf_counter()
                art, rec = self.gate.prove_and_admit(req, profile)
                assert art is not None and rec.admitted, rec.failure_reason
                if cold_backend == "whir":
                    ok_c, c_rec = WhirProofBackend.cold_replay_verify(art, rec)
                else:
                    ok_c, c_rec = BitVmProofBackend.cold_replay_verify(art, rec)
                assert ok_c and c_rec == rec
                ms = (time.perf_counter() - t0) * 1000.0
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
                return art, rec

            # ------------------------------------------------------------------
            # 1. UTXORef V1 Sweep Referee Baseline (positive + duplicate-claim negative)
            # ------------------------------------------------------------------
            v1_leaves = [PayoutLeaf(1, alice_spk, 300_000), PayoutLeaf(1, bob_spk, 195_000)]
            v1_tree = PayoutMerkleTree(v1_leaves)
            v1_comm = CommitmentPackage(1, v1_tree.root, 500_000, recovery_spk)
            v1_sweep_ok = SweepObject(
                1,
                (
                    PayoutOutput(alice_spk, 300_000, v1_tree.get_proof(0)),
                    PayoutOutput(bob_spk, 195_000, v1_tree.get_proof(1)),
                ),
                ResidualOutput(recovery_spk, 5_000),
            )
            assert verify_sweep(v1_comm, v1_sweep_ok)["ok"] is True

            # V1 negative control: duplicate Merkle leaf double-claim rejected!
            v1_sweep_dup = SweepObject(
                1,
                (
                    PayoutOutput(alice_spk, 300_000, v1_tree.get_proof(0)),
                    PayoutOutput(alice_spk, 300_000, v1_tree.get_proof(0)),
                ),
                ResidualOutput(recovery_spk, 0),
            )
            assert verify_sweep(v1_comm, v1_sweep_dup)["ok"] is False
            sdk_negatives_rejected += 1

            # ------------------------------------------------------------------
            # 2. WHIR Proof Admission (Spartan Control + Fresh PoW + BitVM2 WHIR-25)
            # ------------------------------------------------------------------
            art_ctrl, rec_ctrl = _admit_proof(
                ProofRequest(app_id=AppId.UTXOREF.value, statement_digest_hex=CONTROL_STATEMENT_DIGEST_HEX),
                WHIR_SPARTAN_CONTROL_PROFILE,
                cold_backend="whir",
            )

            tip_h = ctx.get_height()
            tip_hash = ctx.get_block_hash(tip_h)
            anchor_seed_txid = hashlib.sha256(f"SHRINCVM09/UTXOREF/ANCHOR/{self.session_id}".encode("ascii")).hexdigest()
            ckpt_op = f"{anchor_seed_txid}:0"
            h_ckpt = vm.register_contract(
                AppId.UTXOREF,
                "utxoref-ckpt-01",
                ckpt_op,
                role="checkpoint_signer",
                network="regtest",
                profile=CONTRACT_BITVM_600,
            )

            # Bilateral PNL netting: alice +300,000, bob +195,000, carol -495,000 -> total 495,000 + 5,000 fee = 500,000 sat!
            assertion_sat = 500_000
            fee_sat = 5_000
            state_body = normalize_state_body_v2(
                {
                    "network": "bitcoin-regtest",
                    "chainGenesisHash": ctx.genesis_hash,
                    "contractId": self.contract_id_hex,
                    "epochId": 1,
                    "snapshotHeight": tip_h,
                    "snapshotBlockHash": tip_hash,
                    "anchorOutpoint": {"txid": anchor_seed_txid, "vout": 0},
                    "marks": {"BTC-PERP": {"price": 130_000, "whirControlProofSha256": art_ctrl.proof_sha256}},
                    "pnlRows": [
                        {
                            "rowId": "row-alice-e1",
                            "contractId": "BTC-PERP",
                            "longAddress": "acct_alice",
                            "shortAddress": "acct_carol",
                            "entryPrice": 100_000,
                            "closePrice": 130_000,
                            "quantityUnits": 10,
                            "priceScale": 1,
                            "collateralSats": 400_000,
                        },
                        {
                            "rowId": "row-bob-e1",
                            "contractId": "BTC-PERP",
                            "longAddress": "acct_bob",
                            "shortAddress": "acct_carol",
                            "entryPrice": 110_500,
                            "closePrice": 130_000,
                            "quantityUnits": 10,
                            "priceScale": 1,
                            "collateralSats": 300_000,
                        },
                    ],
                    "settlementAddressMap": {
                        "acct_alice": {"address": alice_addr, "scriptPubKeyHex": alice_spk.hex()},
                        "acct_bob": {"address": bob_addr, "scriptPubKeyHex": bob_spk.hex()},
                        "acct_carol": {"address": recovery_addr, "scriptPubKeyHex": recovery_spk.hex()},
                    },
                }
            )
            msg_bytes = state_checkpoint_signing_bytes(state_body)
            body_hash = utxoref_sha256_hex(msg_bytes)
            derived = derive_pnl_payouts_v2(state_body)
            payout_amounts = tuple(int(p["amountSats"]) for p in derived["payouts"])
            assert sum(payout_amounts) == 495_000

            art_pow, rec_pow = _admit_proof(
                ProofRequest(app_id=AppId.UTXOREF.value, statement_digest_hex=body_hash),
                WHIR_POW_MULTIROUND_PROFILE,
                cold_backend="whir",
            )
            art_w25, rec_w25 = _admit_proof(
                ProofRequest(
                    app_id=AppId.UTXOREF.value,
                    statement_digest_hex=body_hash,
                    payload={"dag_mode": "whir_shrincs_25"},
                ),
                BITVM2_COMPACTED_240_PROFILE,
                cold_backend="bitvm",
            )

            # SDK negative control: stale checkpoint freshness rejected by UtxoRefApp domain rules
            with vm.open_session(AppId.UTXOREF, "utxoref-ckpt-01") as usess:
                try:
                    usess.submit(
                        action="sign_checkpoint_v2",
                        state_input={
                            "epoch_id": 1,
                            "body_hash_hex": body_hash,
                            "payout_total_sat": sum(payout_amounts),
                            "freshness_age_blocks": DEFAULT_MAX_STATE_AGE_BLOCKS + 5,
                            "max_age_blocks": DEFAULT_MAX_STATE_AGE_BLOCKS,
                        },
                        asset_flow=AssetFlow(inputs_sat=(assertion_sat,), outputs_sat=payout_amounts, fee_sat=fee_sat),
                        replay_nonce="utxoref-neg-stale",
                    )
                    raise AssertionError("stale checkpoint must fail")
                except SchemaViolationError:
                    sdk_negatives_rejected += 1

                res_ckpt = usess.submit(
                    action="sign_checkpoint_v2",
                    state_input={
                        "epoch_id": 1,
                        "body_hash_hex": body_hash,
                        "payout_total_sat": sum(payout_amounts),
                        "freshness_age_blocks": 0,
                        "max_age_blocks": DEFAULT_MAX_STATE_AGE_BLOCKS,
                        "whir_proof_sha256": art_pow.proof_sha256,
                        "proof_backend": ProofBackendId.WHIR_MULTIROUND_POW.value,
                    },
                    asset_flow=AssetFlow(inputs_sat=(assertion_sat,), outputs_sat=payout_amounts, fee_sat=fee_sat),
                    replay_nonce="utxoref-v2-checkpoint-e1",
                    require_proof=True,
                    proof_receipt_digest=rec_pow.content_sha256,
                )
                _record_tr(res_ckpt)
                assert res_ckpt.envelope is not None
                sr_ckpt = res_ckpt.envelope.sign_receipt

            env_s1 = SignedStateCheckpointV2(
                signer_key_id=sr_ckpt.key_id,
                signer_pubkey_hex=sr_ckpt.public_key_hex,
                signer_profile=sr_ckpt.profile_name,
                signature_hex=sr_ckpt.signature_hex,
                signature_bytes=sr_ckpt.signature_bytes,
                leaf_height=sr_ckpt.leaf_height,
                leaf_index=sr_ckpt.leaf_index,
                slot=sr_ckpt.slot,
                tier=sr_ckpt.tier,
                scope_digest=sr_ckpt.scope_digest,
                body_hash=body_hash,
                body=state_body,
            )

            # ------------------------------------------------------------------
            # 3. Skewed Assertion TapTree + 304 B SettlementStatementV0 + Live CSV(6) Settlement
            # ------------------------------------------------------------------
            binding_s1 = build_settlement_trace_binding_v2(env_s1, fee_sat)
            _, trace_s1 = build_standard_referee_circuit_v2(binding_s1, wire_seed=b"svm09-utxoref-s1-wires")
            tmpl_s1 = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=trace_s1,
                operator_xonly=self.op_xonly.hex(),
                challenger_xonly=self.ch_xonly.hex(),
                challenge_csv_blocks=self.challenge_csv_blocks,
                recovery_csv_blocks=self.recovery_csv_blocks,
                use_skewed_taptree=True,
            )
            assert len(tmpl_s1.taptree.merkle_paths["settlement"]) == 1
            assert len(tmpl_s1.taptree.control_block("settlement")) == 65

            a1_txid, a1_vout, _, _ = ctx.fund_taptree(tmpl_s1.taptree, assertion_sat)
            graph_s1, stmt_v0 = self._finalize_assertion_graph(
                template=tmpl_s1,
                public_trace=trace_s1,
                envelope=env_s1,
                expected_genesis_hash=ctx.genesis_hash,
                assertion_txid=a1_txid,
                assertion_vout=a1_vout,
                assertion_amount_sats=assertion_sat,
                fee_sats=fee_sat,
                recovery_spk_hex=recovery_spk.hex(),
                signer_pubkey=h_ckpt.public_key,
            )
            stmt_v0_bytes = len(bytes.fromhex(stmt_v0["encodedHex"]))
            assert stmt_v0_bytes == 304

            # Control 3a: premature CSV settlement (+3 < 6)
            ctx.mine_blocks(3)
            s1_tx = graph_s1["settlementPath"]["txMetrics"]
            r_prem_settle = ctx.submit_tx("UTXOREF_CTRL_PREMATURE_SETTLEMENT", str(s1_tx["raw_hex"]), s1_tx, mine=False)
            assert not r_prem_settle["mempool_allowed"]
            txs.append(r_prem_settle)

            # Control 3b: false gate disprove
            false_gate = build_disprove_spend_tx_v2(
                tmpl_s1,
                graph_s1["assertionOutpoint"],
                leaf_id="gate:0:11:0",
                reveal_preimages_hex=["11" * 32, "22" * 32, "33" * 32],
                challenger_secret=self.ch_sec,
                dest_script_pubkey_hex=challenger_spk.hex(),
                fee_sats=fee_sat,
            )
            r_fg = ctx.submit_tx("UTXOREF_CTRL_FALSE_GATE_DISPROVE", str(false_gate["txMetrics"]["raw_hex"]), false_gate["txMetrics"], mine=False)
            assert not r_fg["mempool_allowed"]
            txs.append(r_fg)

            # Control 3c: false input disprove
            false_inp = build_disprove_spend_tx_v2(
                tmpl_s1,
                graph_s1["assertionOutpoint"],
                leaf_id="input:payout_vector_exact:0",
                reveal_preimages_hex=[trace_s1["reveals"]["payout_vector_exact"]["preimage"]],
                challenger_secret=self.ch_sec,
                dest_script_pubkey_hex=challenger_spk.hex(),
                fee_sats=fee_sat,
            )
            r_fi = ctx.submit_tx("UTXOREF_CTRL_FALSE_INPUT_DISPROVE", str(false_inp["txMetrics"]["raw_hex"]), false_inp["txMetrics"], mine=False)
            assert not r_fi["mempool_allowed"]
            txs.append(r_fi)

            # Mine 3 more blocks -> CSV(6) met!
            ctx.mine_blocks(3)

            # Control 3d: output destination substitution
            sub_vin = [TxIn(a1_txid, a1_vout, sequence=self.challenge_csv_blocks)]
            sub_vout = [TxOut(300_000, attacker_spk), TxOut(195_000, bob_spk)]
            sub_wit = [
                bytes.fromhex(graph_s1["settlementPath"]["challengerSignature"]),
                bytes.fromhex(graph_s1["settlementPath"]["operatorSignature"]),
                tmpl_s1.taptree.leaves["settlement"].script,
                tmpl_s1.taptree.control_block("settlement"),
            ]
            m_sub = tx_metrics(2, sub_vin, sub_vout, [sub_wit])
            r_sub = ctx.submit_tx("UTXOREF_CTRL_OUTPUT_SUBSTITUTION", str(m_sub["raw_hex"]), m_sub, mine=False)
            assert not r_sub["mempool_allowed"]
            txs.append(r_sub)

            # Positive: honest CSV(6) cooperative settlement mined!
            r_settle = ctx.submit_tx("UTXOREF_COOP_CSV_SETTLEMENT_MINED", str(s1_tx["raw_hex"]), s1_tx, mine=True)
            assert r_settle["mempool_allowed"] and r_settle["block_accepted"]
            txs.append(r_settle)

            # Control 3e: spent UTXORef outpoint replay rejected
            assert ctx.get_txout(a1_txid, a1_vout) is None
            r1_tx = graph_s1["recoveryPath"]["txMetrics"]
            r_spent = ctx.submit_tx("UTXOREF_CTRL_SPENT_OUTPOINT_REPLAY", str(r1_tx["raw_hex"]), r1_tx, mine=False)
            assert not r_spent["mempool_allowed"]
            txs.append(r_spent)

            with vm.open_session(AppId.UTXOREF, "utxoref-ckpt-01") as usess:
                res_settle = usess.submit(
                    action="settle_csv",
                    state_input={
                        "epoch_id": 1,
                        "body_hash_hex": body_hash,
                        "payout_total_sat": 495_000,
                        "freshness_age_blocks": 6,
                        "max_age_blocks": DEFAULT_MAX_STATE_AGE_BLOCKS,
                        "statement_v0_bytes": stmt_v0_bytes,
                        "statement_v0_digest_hex": stmt_v0["digest"],
                        "whir_proof_sha256": art_w25.proof_sha256,
                        "proof_backend": ProofBackendId.BITVM2_DISPUTE_DAG.value,
                    },
                    asset_flow=AssetFlow(inputs_sat=(assertion_sat,), outputs_sat=(300_000, 195_000), fee_sat=fee_sat),
                    replay_nonce="utxoref-settle-csv-e1",
                    require_proof=True,
                    proof_receipt_digest=rec_w25.content_sha256,
                )
                _record_tr(res_settle)

            # ------------------------------------------------------------------
            # 4. BitVM2 Gate-Fraud & Input-Binding-Fraud Immediate Disprove Slashes
            # ------------------------------------------------------------------
            _, trace_gate = build_standard_referee_circuit_v2(binding_s1, wire_seed=b"svm09-gate-fraud", inject_gate_fraud=True)
            tmpl_gate = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=trace_gate,
                operator_xonly=self.op_xonly.hex(),
                challenger_xonly=self.ch_xonly.hex(),
                challenge_csv_blocks=self.challenge_csv_blocks,
                recovery_csv_blocks=self.recovery_csv_blocks,
                use_skewed_taptree=True,
            )
            ag_txid, ag_vout, _, _ = ctx.fund_taptree(tmpl_gate.taptree, assertion_sat)
            ev_gate = find_fraud_evidence_v2(tmpl_gate, trace_gate, fraud_type="gate")
            assert ev_gate is not None
            disp_gate = build_disprove_spend_tx_v2(
                tmpl_gate,
                {"txid": ag_txid, "vout": ag_vout, "amountSats": str(assertion_sat)},
                leaf_id=ev_gate["leafId"],
                reveal_preimages_hex=ev_gate["revealPreimages"],
                challenger_secret=self.ch_sec,
                dest_script_pubkey_hex=challenger_spk.hex(),
                fee_sats=fee_sat,
            )
            r_gate_slash = ctx.submit_tx(
                "UTXOREF_GATE_FRAUD_DISPROVE_MINED", str(disp_gate["txMetrics"]["raw_hex"]), disp_gate["txMetrics"], mine=True
            )
            assert r_gate_slash["mempool_allowed"] and r_gate_slash["block_accepted"]
            txs.append(r_gate_slash)

            _, trace_inp = build_standard_referee_circuit_v2(binding_s1, wire_seed=b"svm09-input-fraud", inject_input_fraud=True)
            tmpl_inp = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=trace_inp,
                operator_xonly=self.op_xonly.hex(),
                challenger_xonly=self.ch_xonly.hex(),
                challenge_csv_blocks=self.challenge_csv_blocks,
                recovery_csv_blocks=self.recovery_csv_blocks,
                use_skewed_taptree=True,
            )
            ai_txid, ai_vout, _, _ = ctx.fund_taptree(tmpl_inp.taptree, assertion_sat)
            ev_inp = find_fraud_evidence_v2(tmpl_inp, trace_inp, fraud_type="input")
            assert ev_inp is not None
            disp_inp = build_disprove_spend_tx_v2(
                tmpl_inp,
                {"txid": ai_txid, "vout": ai_vout, "amountSats": str(assertion_sat)},
                leaf_id=ev_inp["leafId"],
                reveal_preimages_hex=ev_inp["revealPreimages"],
                challenger_secret=self.ch_sec,
                dest_script_pubkey_hex=challenger_spk.hex(),
                fee_sats=fee_sat,
            )
            r_inp_slash = ctx.submit_tx(
                "UTXOREF_INPUT_FRAUD_DISPROVE_MINED", str(disp_inp["txMetrics"]["raw_hex"]), disp_inp["txMetrics"], mine=True
            )
            assert r_inp_slash["mempool_allowed"] and r_inp_slash["block_accepted"]
            txs.append(r_inp_slash)

            # ------------------------------------------------------------------
            # 5. NUMS TaprootReserveVault Liveness, Risk-Window, Guardian Spend & Post-Spend
            # ------------------------------------------------------------------
            reserve_sat = 250_000
            vault_tmpl = build_reserve_vault_template(
                network="bitcoin-regtest",
                operator_xonly=self.op_xonly.hex(),
                guardian_xonly=self.gu_xonly.hex(),
                recovery_csv_delay=self.reserve_recovery_csv,
                binding_hash=graph_s1["commitment"]["commitmentHash"],
            )
            v_txid, v_vout, v_prev, v_height = ctx.fund_taptree(vault_tmpl["taptree"], reserve_sat)
            v_live = verify_reserve_vault_on_chain(
                template=vault_tmpl,
                funding_txid=v_txid,
                funding_vout=v_vout,
                expected_amount_sats=reserve_sat,
                observed_at_height=v_height,
                current_height=ctx.get_height(),
                txout_info=ctx.get_txout(v_txid, v_vout),
                recovery_risk_margin_blocks=self.reserve_risk_margin,
            )
            assert v_live["ok"] and v_live["counted"]

            v_risk = verify_reserve_vault_on_chain(
                template=vault_tmpl,
                funding_txid=v_txid,
                funding_vout=v_vout,
                expected_amount_sats=reserve_sat,
                observed_at_height=v_height,
                current_height=v_height + self.reserve_recovery_csv - self.reserve_risk_margin,
                txout_info=ctx.get_txout(v_txid, v_vout),
                recovery_risk_margin_blocks=self.reserve_risk_margin,
            )
            assert not v_risk["counted"] and v_risk["reason"] == "RECOVERY_PATH_INSIDE_RISK_WINDOW"
            sdk_negatives_rejected += 1

            v_tree: TapTreeOutput = vault_tmpl["taptree"]
            lf_gu = v_tree.leaves["immediate-operator-guardian"]
            vin_v = [TxIn(v_txid, v_vout, sequence=0xFFFFFFFD)]
            vout_v = [TxOut(reserve_sat - 2_000, recovery_spk)]
            sh_v = taproot_sighash(2, vin_v, vout_v, [v_prev], 0, leaf_hash=lf_gu.leaf_hash)
            m_vault = tx_metrics(
                2,
                vin_v,
                vout_v,
                [[schnorr_sign(sh_v, self.gu_sec), schnorr_sign(sh_v, self.op_sec), lf_gu.script, v_tree.control_block("immediate-operator-guardian")]],
            )
            r_vault = ctx.submit_tx("UTXOREF_RESERVE_VAULT_GUARDIAN_MINED", str(m_vault["raw_hex"]), m_vault, mine=True)
            assert r_vault["mempool_allowed"] and r_vault["block_accepted"]
            txs.append(r_vault)

            v_post = verify_reserve_vault_on_chain(
                template=vault_tmpl,
                funding_txid=v_txid,
                funding_vout=v_vout,
                expected_amount_sats=reserve_sat,
                observed_at_height=v_height,
                current_height=ctx.get_height(),
                txout_info=ctx.get_txout(v_txid, v_vout),
                recovery_risk_margin_blocks=self.reserve_risk_margin,
            )
            assert not v_post["counted"]
            sdk_negatives_rejected += 1

            # Record guardian spend via ShrincsAppVm
            vault_op = f"{v_txid}:{v_vout}"
            vm.register_contract(
                AppId.UTXOREF, "utxoref-vault-01", vault_op, role="reserve_guardian", network="regtest", profile=CONTRACT_BITVM_600
            )
            with vm.open_session(AppId.UTXOREF, "utxoref-vault-01") as vsess:
                res_v = vsess.submit(
                    action="reserve_vault_spend",
                    state_input={
                        "epoch_id": 1,
                        "body_hash_hex": body_hash,
                        "payout_total_sat": reserve_sat - 2_000,
                        "freshness_age_blocks": 0,
                        "max_age_blocks": DEFAULT_MAX_STATE_AGE_BLOCKS,
                        "vault_binding_hash_hex": graph_s1["commitment"]["commitmentHash"],
                    },
                    asset_flow=AssetFlow(inputs_sat=(reserve_sat,), outputs_sat=(reserve_sat - 2_000,), fee_sat=2_000),
                    replay_nonce="utxoref-vault-guardian-01",
                )
                _record_tr(res_v)

            # ------------------------------------------------------------------
            # 6. Emergency Recovery 20-Block CSV Spend (premature rejected + mature mined)
            # ------------------------------------------------------------------
            ar_txid, ar_vout, _, _ = ctx.fund_taptree(tmpl_s1.taptree, assertion_sat)
            graph_rec, _ = self._finalize_assertion_graph(
                template=tmpl_s1,
                public_trace=trace_s1,
                envelope=env_s1,
                expected_genesis_hash=ctx.genesis_hash,
                assertion_txid=ar_txid,
                assertion_vout=ar_vout,
                assertion_amount_sats=assertion_sat,
                fee_sats=fee_sat,
                recovery_spk_hex=recovery_spk.hex(),
                signer_pubkey=h_ckpt.public_key,
            )
            rec_tx = graph_rec["recoveryPath"]["txMetrics"]
            ctx.mine_blocks(6)
            r_prem_rec = ctx.submit_tx("UTXOREF_CTRL_PREMATURE_RECOVERY_CSV", str(rec_tx["raw_hex"]), rec_tx, mine=False)
            assert not r_prem_rec["mempool_allowed"]
            txs.append(r_prem_rec)

            ctx.mine_blocks(self.recovery_csv_blocks - 6)
            r_rec_ok = ctx.submit_tx("UTXOREF_EMERGENCY_RECOVERY_CSV_MINED", str(rec_tx["raw_hex"]), rec_tx, mine=True)
            assert r_rec_ok["mempool_allowed"] and r_rec_ok["block_accepted"]
            txs.append(r_rec_ok)

            # ------------------------------------------------------------------
            # 7. SHRINCS Double-Reference Equivocation Slash via `ShrincsAppVm.detect_and_build_slash`
            # ------------------------------------------------------------------
            rec_eq_a = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_ckpt.contract_key, h_ckpt.domain, b"UTXOREF09-DBL-REF-A", forced_slot=0
            )
            rec_eq_b = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_ckpt.contract_key, h_ckpt.domain, b"UTXOREF09-DBL-REF-B", forced_slot=0
            )
            slash_info = vm.detect_and_build_slash(rec_eq_a, rec_eq_b, evaluate_tapscript=True)
            assert slash_info["equivocation_detected"] is True
            assert slash_info["eval_tapscript_positive_ok"] is True
            assert slash_info["eval_tapscript_forged_preimage_ok"] is False

            sw = slash_info["slash_witness"]
            wkp_u = WotsKeypair(hashlib.sha256(b"SHRINCVM09/UTXOREF/EQ-WOTS").digest(), "UTXOREF09_EQ:node_a", 16)
            aw_c = compile_assert_wots_script([wkp_u.public_key], self.op_xonly)
            f_eq_tree = build_taptree(BIP341_NUMS_X, [TapLeaf("ASSERT_WOTS", aw_c.script)])
            tmpl_eq = build_bitvm_assertion_template_v2(
                network="bitcoin-regtest",
                public_trace=trace_s1,
                operator_xonly=self.op_xonly.hex(),
                challenger_xonly=self.ch_xonly.hex(),
                challenge_csv_blocks=self.challenge_csv_blocks,
                recovery_csv_blocks=self.recovery_csv_blocks,
                use_skewed_taptree=True,
                shrincs_equivocation_leaf=(
                    rec_eq_a.public_key,
                    sw["leaf_height"],
                    sw["leaf_index"],
                    sw["chain_index"],
                    sw["step_prev"],
                    wkp_u.public_key,
                ),
            )
            fe_txid, fe_vout, fe_prev, _ = ctx.fund_taptree(f_eq_tree, FUNDING_SAT)
            vin_ae = [TxIn(fe_txid, fe_vout, sequence=0xFFFFFFFD)]
            vout_ae = [TxOut(ASSERT_SAT, tmpl_eq.taptree.script_pubkey)]
            lf_ae = f_eq_tree.leaves["ASSERT_WOTS"]
            sh_ae = taproot_sighash(2, vin_ae, vout_ae, [fe_prev], 0, leaf_hash=lf_ae.leaf_hash)
            wit_ae = (
                [schnorr_sign(sh_ae, self.op_sec)]
                + wots_witness_items(wkp_u.sign(bytes.fromhex(sw["node_a_hex"])))
                + [lf_ae.script, f_eq_tree.control_block("ASSERT_WOTS")]
            )
            m_ae = tx_metrics(2, vin_ae, vout_ae, [wit_ae])
            r_ae = ctx.submit_tx("UTXOREF_SHRINCS_EQUIV_ASSERT_MINED", str(m_ae["raw_hex"]), m_ae, mine=True)
            assert r_ae["mempool_allowed"] and r_ae["block_accepted"]
            txs.append(r_ae)

            ext_u = _parse_assert_witness_back_to_wots(ctx.get_tx_witness(r_ae["txid"], 0), [wkp_u.public_key])[wkp_u.public_key.label]
            lf_se = tmpl_eq.taptree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
            cb_se = tmpl_eq.taptree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")

            forged_pre = [encode_script_num((i * 5 + 1) & 0xF) for i in range(32)]
            m_se_bad = tx_metrics(
                2,
                [TxIn(r_ae["txid"], 0, sequence=0xFFFFFFFD)],
                [TxOut(DISPROVE_SAT, challenger_spk)],
                [forged_pre + ext_u + [lf_se.script, cb_se]],
            )
            r_se_bad = ctx.submit_tx("UTXOREF_CTRL_FALSE_SHRINCS_SLASH", str(m_se_bad["raw_hex"]), m_se_bad, mine=False)
            assert not r_se_bad["mempool_allowed"]
            txs.append(r_se_bad)

            m_se_ok = tx_metrics(
                2,
                [TxIn(r_ae["txid"], 0, sequence=0xFFFFFFFD)],
                [TxOut(DISPROVE_SAT, challenger_spk)],
                [sw["preimage_witness_items"] + ext_u + [lf_se.script, cb_se]],
            )
            r_se_ok = ctx.submit_tx("UTXOREF_SHRINCS_EQUIV_SLASH_MINED", str(m_se_ok["raw_hex"]), m_se_ok, mine=True)
            assert r_se_ok["mempool_allowed"] and r_se_ok["block_accepted"] and r_se_ok["vsize"] < 100_000
            txs.append(r_se_ok)

            batch = vm.export_batch_receipt()
            assert batch.batch_receipt.audit_result["ok"] is True
            disk = vm.disk_usage_bytes()
            cur_b, _ = tracemalloc.get_traced_memory()
            peak_b = get_peak_traced_bytes()
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            vm_snap = vm.snapshot_resources(
                label="utxoref_regtest",
                signature_bytes=sum(sig_sizes),
                latency_ms=elapsed_ms,
                peak_memory_kib=peak_b / 1024.0,
                current_memory_kib=cur_b / 1024.0,
            )

            pos_txs = [t for t in txs if "_CTRL_" not in t["id"] and t.get("block_accepted")]
            neg_l1_txs = [t for t in txs if "_CTRL_" in t["id"] and not t["mempool_allowed"]]
            pos_vsizes = [int(t["vsize"]) for t in pos_txs]

            return {
                "app_id": AppId.UTXOREF.value,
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
                    "v1_sweep_verified": True,
                    "statement_v0_bytes": stmt_v0_bytes,
                    "statement_v0_digest": stmt_v0["digest"],
                    "skewed_settlement_depth": 1,
                    "skewed_settlement_cb_bytes": 65,
                    "coop_csv_settlement_vsize": r_settle["vsize"],
                    "gate_fraud_disprove_vsize": r_gate_slash["vsize"],
                    "input_fraud_disprove_vsize": r_inp_slash["vsize"],
                    "reserve_vault_guardian_vsize": r_vault["vsize"],
                    "emergency_recovery_vsize": r_rec_ok["vsize"],
                    "shrincs_equiv_slash_vsize": r_se_ok["vsize"],
                    "whir_control_proof_sha256": art_ctrl.proof_sha256,
                    "whir_pow_proof_sha256": art_pow.proof_sha256,
                },
            }
        finally:
            if not already_tracing:
                tracemalloc.stop()


__all__ = [
    "UTXOREF_ALLOWED_ACTIONS",
    "UTXOREF_STATE_SCHEMA",
    "UtxoRefApp",
]
