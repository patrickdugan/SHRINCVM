"""SatsHedgeZero Synthetic-USD LN-DLC Settlement application migrated onto SHRINCVM-09 SDK.

Implements `LnSettlementApp` (`TransitionHandler`, `AppId.LN_SETTLEMENT`) running strictly on
`ShrincsAppVm` + `VmSession` + `ProofAdmissionGate` (`WhirProofBackend` + `BitVmProofBackend`):
1. Exact `round_half_even`, `ZeroFeePolicy` (0 bps; non-zero rejected), covered 1x short
   non-liquidation (`$1,000` notional @ `$100k`: `200,000` long / `1,000,000` short sats),
   and adaptive dyadic CET compression (`compress_cet_ranges`).
2. 3-of-5 SHRINCS PQ oracle confederation registered directly as contracts on `ShrincsAppVm`
   (`< 600 B`, upstream `shrincs_verify=True`).
3. Deterministic crash-reserve escalation to `596 B` (`ShrincsAppVm.simulate_abrupt_crash` ->
   `ShrincsAppVm.restart_and_recover` stranding primary leaf -> escalating cleanly to `596 B`
   reserve leaf, zero `5,777 B` stateless cliff!).
4. Cooperative rollover & mutual close at `$150,000` (`533,333 / 666,667` sats) mined on Core 31.1.
5. 3-of-5 PQ CET force-close (Split/Buffer tx + premature/wrong-CET/2-of-5/duplicate-preimage
   negative controls rejected -> winning 3-of-5 PQ CET mined).
6. Immediate 0-delay revocation penalty sweep (cheater broadcasts revoked commitment ->
   premature CSV claim & wrong preimage rejected -> honest 0-delay penalty sweep mined).
7. Unattested oracle timeout CLTV refund (premature refund rejected -> mature refund mined).
8. Oracle SHRINCS leaf-reuse equivocation slashing via `ShrincsAppVm.detect_and_build_slash`
   (`DISPROVE_SHRINCS_EQUIVOCATION` `< 100 kvB`, forged preimage rejected).

Zero third-party dependencies (Python 3.11+ stdlib + first-party repo imports only).
"""

from __future__ import annotations

import hashlib
import struct
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from protocols.ln_dlc.channel import derive_revocation_pair  # noqa: E402
from protocols.ln_dlc.oracle import (  # noqa: E402
    ORACLE_MEMBERS,
    ORACLE_QUORUM,
    HashRelease,
    HashlockCommitment,
    PqOracleAnnouncement,
    PqOracleMemberPublic,
    PqOraclePolicy,
    PqOracleStatement,
    derive_release_secret,
    release_commitment,
)
from protocols.ln_dlc.payoff import (  # noqa: E402
    InverseContractSpec,
    MarginError,
    ZeroFeePolicy,
    apply_dust_and_fee_reserve,
    compress_cet_ranges,
    lookup_cet_for_price,
    round_div_nearest_even,
)
from protocols.ln_dlc.scripts import (  # noqa: E402
    build_channel_funding_taptree,
    build_commitment_local_taptree,
    build_dlc_buffer_taptree,
    build_equivocation_bond_trees,
    sorted_party_keys,
)
from shrincvm.bitvm.native_bitvm import (  # noqa: E402
    ASSERT_SAT,
    CSV_CHALLENGE_BLOCKS,
    DISPROVE_SAT,
    FUNDING_SAT,
    _parse_assert_witness_back_to_wots,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    PrevOut,
    TxIn,
    TxOut,
    schnorr_sign,
    taproot_sighash,
    tx_metrics,
    xonly_pubkey,
)
from shrincvm.bitvm.tapscript_compiler import encode_script_num, wots_witness_items  # noqa: E402
from state.profiles import CONTRACT_BITVM_600  # noqa: E402

from sdk.proofs.bitvm_backend import (  # noqa: E402
    BITVM3_CIRCUIT_WHIR_SUMCHECK,
    BitVmProofBackend,
    create_default_admission_gate,
)
from sdk.proofs.contract import (  # noqa: E402
    BITVM2_COMPACTED_240_PROFILE,
    BITVM3_OBLIVIOUS_240_PROFILE,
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

LN_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "channel_fund",
        "dlc_open",
        "coop_rollover",
        "coop_close",
        "oracle_vote",
        "cet_force_close",
        "revocation_penalty",
        "cltv_refund",
        "oracle_equivocation_slash",
        CANONICAL_SENTINEL_ACTION,
    }
)

LN_SETTLEMENT_SCHEMA = TypedStateSchema(
    app_id=AppId.LN_SETTLEMENT,
    schema_version=1,
    required_fields={
        "channel_seq": int,
        "capacity_sat": int,
        "long_sats": int,
        "short_sats": int,
        "dlc_locked_sats": int,
        "protocol_fee_bps": int,
    },
    optional_fields={
        "mark_price_usd": int,
        "cet_index": int,
        "oracle_member_index": int,
        "revoked_state_num": int,
        "refund_height": int,
        "proof_backend": str,
    },
)


def _derive_synth_ecc(label: str) -> tuple[bytes, bytes]:
    sec = hashlib.sha256(f"SHRINCVM09/LN/SYNTH-ECC/{label}".encode("ascii")).digest()
    return sec, xonly_pubkey(sec)


def _sign_2of2_ordered(
    sighash: bytes,
    long_sec: bytes,
    long_xonly: bytes,
    short_sec: bytes,
    short_xonly: bytes,
) -> tuple[bytes, bytes]:
    pk0, _ = sorted_party_keys(long_xonly, short_xonly)
    if pk0 == long_xonly:
        return schnorr_sign(sighash, short_sec), schnorr_sign(sighash, long_sec)
    return schnorr_sign(sighash, long_sec), schnorr_sign(sighash, short_sec)


class LnSettlementApp:
    """Migrated SatsHedgeZero synthetic-USD LN-DLC application implementing `TransitionHandler`."""

    def __init__(
        self,
        *,
        gate: ProofAdmissionGate | None = None,
        session_id: str = "ln09",
    ) -> None:
        self._schema = LN_SETTLEMENT_SCHEMA
        self.gate: ProofAdmissionGate = gate if gate is not None else create_default_admission_gate()
        self.session_id = session_id

        self.long_sec, self.long_xonly = _derive_synth_ecc(f"long-{session_id}")
        self.short_sec, self.short_xonly = _derive_synth_ecc(f"short-{session_id}")
        self.op_sec, self.op_xonly = _derive_synth_ecc(f"oracle-op-{session_id}")
        self.comm_sec, self.comm_xonly = _derive_synth_ecc(f"committee-{session_id}")
        self.channel_id = hashlib.sha256(f"SHRINCVM09/LN/CHAN/{session_id}".encode("ascii")).digest()
        self.long_rev_seed = hashlib.sha256(f"SHRINCVM09/LN/REV-L/{session_id}".encode("ascii")).digest()
        self.short_rev_seed = hashlib.sha256(f"SHRINCVM09/LN/REV-S/{session_id}".encode("ascii")).digest()

        self.spec: InverseContractSpec = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
        assert self.spec.is_covered_synthetic_usd_short() is True
        assert self.spec.short_liquidation_price_usd() is None
        self.cets = tuple(compress_cet_ranges(self.spec, 20, 2_500))
        self.funding_tree = build_channel_funding_taptree(self.long_xonly, self.short_xonly)

    @property
    def app_id(self) -> AppId:
        return AppId.LN_SETTLEMENT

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
            app_id=AppId.LN_SETTLEMENT,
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
        if transition.action not in LN_ALLOWED_ACTIONS:
            raise SchemaViolationError(
                "LN_UNKNOWN_ACTION",
                f"unsupported LN settlement action: {transition.action!r}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if transition.is_sentinel_pad:
            return
        st = transition.next_state
        if int(st["protocol_fee_bps"]) != 0:
            raise SchemaViolationError(
                "LN_ZERO_FEE_POLICY_VIOLATION",
                f"SatsHedgeZero ZeroFeePolicy requires protocol_fee_bps==0, got {st['protocol_fee_bps']}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        long_s = int(st["long_sats"])
        short_s = int(st["short_sats"])
        locked_s = int(st["dlc_locked_sats"])
        cap_s = int(st["capacity_sat"])
        if long_s < 0 or short_s < 0 or locked_s < 0 or (long_s + short_s + locked_s != cap_s):
            raise SchemaViolationError(
                "LN_CHANNEL_BALANCE_CONSERVATION_VIOLATION",
                f"long ({long_s}) + short ({short_s}) + locked ({locked_s}) != capacity ({cap_s})",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )
        if int(st["channel_seq"]) < 0:
            raise SchemaViolationError(
                "LN_NEGATIVE_CHANNEL_SEQ",
                f"channel_seq must be >= 0, got {st['channel_seq']}",
                invariant_id=INV_8_TYPED_SCHEMA_CONFORMANCE,
            )

    def _build_oracle_confederation(
        self,
        vm: ShrincsAppVm,
    ) -> tuple[PqOraclePolicy, list[str], dict[bytes, bytes]]:
        """Register all 5 SHRINCS PQ oracle members directly on `ShrincsAppVm`."""
        raw_cids: list[str] = []
        raw_mids: list[bytes] = []
        raw_pubs: list[PqOracleMemberPublic] = []
        hseeds: dict[bytes, bytes] = {}
        for idx in range(ORACLE_MEMBERS):
            cid = f"ln-oracle-{idx}"
            op = f"{hashlib.sha256(f'SHRINCVM09/LN/ORACLE-OP/{self.session_id}/{idx}'.encode()).hexdigest()}:{idx}"
            h = vm.register_contract(
                AppId.LN_SETTLEMENT, cid, op, role="oracle_member", network="regtest", profile=CONTRACT_BITVM_600
            )
            mid = hashlib.sha256(f"SHRINCVM09/LN/ORACLE-MID/{self.session_id}/{idx}".encode()).digest()
            hseeds[mid] = hashlib.sha256(f"SHRINCVM09/LN/ORACLE-HLOCK/{self.session_id}/{idx}".encode()).digest()
            raw_cids.append(cid)
            raw_mids.append(mid)
            raw_pubs.append(
                PqOracleMemberPublic(
                    member_id=mid,
                    shrincs_pubkey=h.public_key,
                    profile_name=CONTRACT_BITVM_600.name,
                )
            )
        order = sorted(range(ORACLE_MEMBERS), key=lambda i: raw_mids[i])
        oracle_cids = [raw_cids[i] for i in order]
        policy = PqOraclePolicy.create(
            chain_id=hashlib.sha256(b"SHRINCVM09/LN/CHAIN/regtest").digest(),
            deployment_id=hashlib.sha256(f"SHRINCVM09/LN/DEPLOY/{self.session_id}".encode()).digest(),
            epoch=1,
            members=[raw_pubs[i] for i in order],
        )
        return policy, oracle_cids, hseeds

    def _announce_event(
        self,
        oracle_policy: PqOraclePolicy,
        hseeds: Mapping[bytes, bytes],
        event_label: str,
        *,
        maturity_height: int,
        refund_height: int,
        price_bits: int = 20,
    ) -> PqOracleAnnouncement:
        event_id = hashlib.sha256(b"SHRINCVM09/LN/EVENT/" + event_label.encode("ascii") + self.channel_id).digest()
        ctx_enc = bytearray(b"SHZ/HDC/Context/v1\x00")
        ctx_enc.extend(oracle_policy.chain_id)
        ctx_enc.extend(oracle_policy.deployment_id)
        ctx_enc.extend(self.channel_id)
        ctx_enc.extend(event_id)
        ctx_enc.extend(oracle_policy.policy_hash)
        ctx_enc.extend(struct.pack("<QIIBB", oracle_policy.epoch, maturity_height, refund_height, ORACLE_QUORUM, price_bits))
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
            ctx_enc.extend(struct.pack("<QQQQ", r.min_price_usd, r.max_price_usd, r.payout.long_sats, r.payout.short_sats))
        context_hash = hashlib.sha256(bytes(ctx_enc)).digest()

        rows: list[tuple[HashlockCommitment, ...]] = []
        plan_enc = bytearray(b"SHZ/HDC/Plan/v1\x00" + context_hash)
        for cet_idx in range(len(self.cets)):
            row_items: list[HashlockCommitment] = []
            for m in oracle_policy.members:
                sec = derive_release_secret(hseeds[m.member_id], context_hash, m.member_id, cet_idx)
                comm = HashlockCommitment(cet_index=cet_idx, member_id=m.member_id, digest=release_commitment(sec))
                plan_enc.extend(struct.pack("<I", comm.cet_index) + comm.member_id + comm.digest)
                row_items.append(comm)
            rows.append(tuple(row_items))

        ann = PqOracleAnnouncement(
            event_id=event_id,
            event_label=event_label,
            policy=oracle_policy,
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

    def run_live_regtest(
        self,
        ctx: Any,
        work_dir: Path,
        *,
        reference_path: Path | None = None,
    ) -> dict[str, Any]:
        """Execute all SatsHedgeZero LN-DLC flows live on Core 31.1 via `ShrincsAppVm` + `ProofAdmissionGate`."""
        assert isinstance(self, TransitionHandler)
        t_start = time.perf_counter()
        from sdk.types import get_peak_traced_bytes, reset_peak_traced_bytes

        already_tracing = tracemalloc.is_tracing()
        if not already_tracing:
            tracemalloc.start()
        reset_peak_traced_bytes()

        try:
            # Verify exact round_half_even + ZeroFeePolicy fail-closed invariants
            assert round_div_nearest_even(5, 2) == 2
            assert round_div_nearest_even(7, 2) == 4
            sdk_negatives_rejected = 0
            try:
                ZeroFeePolicy(maker_fee_bps=1).validate()
                raise AssertionError("non-zero fee policy must fail")
            except MarginError:
                sdk_negatives_rejected += 1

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
            vm_dir = Path(work_dir) / "ln_vm"
            auth_id = f"shrincvm09-ln-{self.session_id}"
            ch_id = f"shrincvm09-ln-chain-{self.session_id}"
            vm = ShrincsAppVm(
                vm_dir,
                policy=policy,
                handlers=(self,),
                authority_id=auth_id,
                chain_id=ch_id,
                reference_path=reference_path,
            )

            _, long_spk = ctx.new_bech32m_address()
            _, short_spk = ctx.new_bech32m_address()
            _, watcher_spk = ctx.new_bech32m_address()

            sig_sizes: list[int] = []
            upstream_flags: list[bool] = []
            proof_modes_used: list[str] = []
            total_proof_bytes = 0
            total_proof_verify_ms = 0.0
            txs: list[dict[str, Any]] = []

            def _record_tr(res: TransitionResult) -> None:
                assert res.accepted and res.envelope is not None
                sr = res.envelope.sign_receipt
                assert sr.signature_bytes < 600 and sr.upstream_verified
                sig_sizes.append(sr.signature_bytes)
                upstream_flags.append(sr.upstream_verified)

            def _admit_proof(active_vm: ShrincsAppVm, req: ProofRequest, profile: Any, *, cold_backend: str) -> tuple[ProofArtifact, VerificationReceipt]:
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
                active_vm.da_store.put_json(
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

            # Register 5-member PQ SHRINCS oracle confederation + Long/Short channel contracts on ShrincsAppVm
            oracle_policy, oracle_cids, hseeds = self._build_oracle_confederation(vm)
            f_coop_txid, f_coop_vout, f_coop_prev, _ = ctx.fund_taptree(self.funding_tree, 1_210_000)
            coop_op = f"{f_coop_txid}:{f_coop_vout}"
            h_long = vm.register_contract(
                AppId.LN_SETTLEMENT, "ln-chan-long", coop_op, role="channel_long", network="regtest", profile=CONTRACT_BITVM_600
            )
            short_op = f"{hashlib.sha256(b'SHRINCVM09/LN/SHORT-OP').hexdigest()}:1"
            vm.register_contract(
                AppId.LN_SETTLEMENT, "ln-chan-short", short_op, role="channel_short", network="regtest", profile=CONTRACT_BITVM_600
            )

            # ------------------------------------------------------------------
            # Flow 1: Channel Open -> Cooperative Rollover -> Crash-Reserve Escalation (596 B) -> Mutual Close @ $150k
            # ------------------------------------------------------------------
            with vm.open_session(AppId.LN_SETTLEMENT, "ln-chan-long") as lsess:
                # SDK negative control: non-zero protocol_fee_bps rejected by LnSettlementApp domain rules
                try:
                    lsess.submit(
                        action="dlc_open",
                        state_input={
                            "channel_seq": 1,
                            "capacity_sat": 1_200_000,
                            "long_sats": 0,
                            "short_sats": 0,
                            "dlc_locked_sats": 1_200_000,
                            "protocol_fee_bps": 5,
                        },
                        asset_flow=AssetFlow(inputs_sat=(200_000, 1_000_000), outputs_sat=(1_200_000,)),
                        replay_nonce="ln-neg-nonzero-fee",
                    )
                    raise AssertionError("non-zero fee must fail")
                except SchemaViolationError:
                    sdk_negatives_rejected += 1

                # Commit channel_open on primary slot 0 (564 B)
                res_open = lsess.submit(
                    action="dlc_open",
                    state_input={
                        "channel_seq": 1,
                        "capacity_sat": 1_200_000,
                        "long_sats": 0,
                        "short_sats": 0,
                        "dlc_locked_sats": 1_200_000,
                        "protocol_fee_bps": 0,
                        "mark_price_usd": 100_000,
                    },
                    asset_flow=AssetFlow(inputs_sat=(200_000, 1_000_000), outputs_sat=(1_200_000,)),
                    replay_nonce="ln-dlc-open-01",
                )
                _record_tr(res_open)
                assert res_open.envelope is not None and res_open.envelope.sign_receipt.slot == 0
                assert res_open.envelope.sign_receipt.signature_bytes == 564

                # Admit cooperative rollover/close at $150,000 pending into WAL BEFORE abrupt crash!
                coop_payout = self.spec.payout_at_price(150_000)
                assert coop_payout.long_sats == 533_333 and coop_payout.short_sats == 666_667
                art_coop, rec_coop = _admit_proof(
                    vm,
                    ProofRequest(
                        app_id=AppId.LN_SETTLEMENT.value,
                        statement_digest_hex=canonical_sha256(
                            {"action": "coop_close", "price": 150_000, "long": coop_payout.long_sats, "short": coop_payout.short_sats},
                            domain_prefix="SHRINCVM09/LN-COOP/v1",
                        ),
                    ),
                    WHIR_POW_MULTIROUND_PROFILE,
                    cold_backend="whir",
                )
                tr_close_pend = lsess.prepare(
                    action="coop_close",
                    state_input={
                        "channel_seq": 2,
                        "capacity_sat": 1_200_000,
                        "long_sats": coop_payout.long_sats,
                        "short_sats": coop_payout.short_sats,
                        "dlc_locked_sats": 0,
                        "protocol_fee_bps": 0,
                        "mark_price_usd": 150_000,
                        "proof_backend": ProofBackendId.WHIR_MULTIROUND_POW.value,
                    },
                    asset_flow=AssetFlow(
                        inputs_sat=(1_200_000,),
                        outputs_sat=(coop_payout.long_sats, coop_payout.short_sats),
                    ),
                    replay_nonce="ln-coop-close-150k",
                    require_proof=True,
                )
                admit_close = lsess.admit(tr_close_pend, proof_receipt_digest=rec_coop.content_sha256)
                assert admit_close.http_status == 202

            # Abrupt crash stranding primary leaf slot 1 -> restart & escalate to 596 B reserve leaf (slot 2)!
            crash_info = vm.simulate_abrupt_crash(
                strand_contract_keys=(h_long.contract_key,),
                reason="ln_settlement_crash_after_reserve",
            )
            assert crash_info["stranded_contracts"][0]["stranded_slot"] == 1

            vm, rec_report = ShrincsAppVm.restart_and_recover(
                vm_dir,
                handlers=(self,),
                policy=policy,
                authority_id=auth_id,
                chain_id=ch_id,
                reference_path=reference_path,
                drain_pending=True,
            )
            assert rec_report.status == "RECOVERED"
            assert rec_report.pending_drained_count == 1
            assert rec_report.stateless_cliff_avoided is True
            assert h_long.contract_key in rec_report.escalated_contracts
            drained_close = rec_report.drained_results[0]
            _record_tr(drained_close)
            assert drained_close.envelope is not None
            assert drained_close.envelope.sign_receipt.slot == 2
            assert drained_close.envelope.sign_receipt.tier == "reserve"
            assert drained_close.envelope.sign_receipt.signature_bytes == 596

            # Mine live 2-of-2 mutual close @ $150k verifying exact 533,333 / 666,667 payouts!
            lf_fund = self.funding_tree.leaves["CHANNEL_2OF2"]
            vin_coop = [TxIn(f_coop_txid, f_coop_vout, sequence=0xFFFFFFFD)]
            vout_coop = [TxOut(coop_payout.long_sats, long_spk), TxOut(coop_payout.short_sats, short_spk)]
            sh_coop = taproot_sighash(2, vin_coop, vout_coop, [f_coop_prev], 0, leaf_hash=lf_fund.leaf_hash)
            cs1, cs0 = _sign_2of2_ordered(sh_coop, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_coop = tx_metrics(2, vin_coop, vout_coop, [[cs1, cs0, lf_fund.script, self.funding_tree.control_block("CHANNEL_2OF2")]])
            r_coop = ctx.submit_tx("LN_COOP_CLOSE_150K_MINED", str(m_coop["raw_hex"]), m_coop, mine=True)
            assert r_coop["mempool_allowed"] and r_coop["block_accepted"]
            assert ctx.get_tx_vout_sats(r_coop["txid"]) == [533_333, 666_667]
            txs.append(r_coop)

            # ------------------------------------------------------------------
            # Flow 2: 3-of-5 PQ Oracle Confederation + Force-Close Split/Buffer + Winning CET (+4 L1 controls)
            # ------------------------------------------------------------------
            f_fc_txid, f_fc_vout, f_fc_prev, _ = ctx.fund_taptree(self.funding_tree, 1_400_000)
            tip_fc = ctx.get_height()
            mat_h = tip_fc + 4
            ref_h = mat_h + 6
            ann_fc = self._announce_event(oracle_policy, hseeds, "SHZ09-FORCE-CLOSE", maturity_height=mat_h, refund_height=ref_h)

            # 3-of-5 oracle quorum votes signed through ShrincsAppVm sessions!
            cet_idx, _ = lookup_cet_for_price(ann_fc.cet_ranges, 150_000, ann_fc.price_bits)
            releases: list[HashRelease] = []
            for m_idx in (0, 2, 4):
                member = oracle_policy.members[m_idx]
                with vm.open_session(AppId.LN_SETTLEMENT, oracle_cids[m_idx]) as osess:
                    res_ov = osess.submit(
                        action="oracle_vote",
                        state_input={
                            "channel_seq": 1,
                            "capacity_sat": 1_200_000,
                            "long_sats": 0,
                            "short_sats": 0,
                            "dlc_locked_sats": 1_200_000,
                            "protocol_fee_bps": 0,
                            "mark_price_usd": 150_000,
                            "cet_index": cet_idx,
                            "oracle_member_index": m_idx,
                        },
                        asset_flow=AssetFlow(inputs_sat=(1_200_000,), outputs_sat=(1_200_000,)),
                        replay_nonce=f"ln-oracle-vote-m{m_idx}-150k",
                    )
                    _record_tr(res_ov)
                sec_rel = derive_release_secret(hseeds[member.member_id], ann_fc.context_hash, member.member_id, cet_idx)
                assert release_commitment(sec_rel) == ann_fc.commitments_by_cet[cet_idx][m_idx].digest
                releases.append(HashRelease(cet_index=cet_idx, member_id=member.member_id, secret=sec_rel))

            by_member = {r.member_id: r.secret for r in releases}
            openings_win = [by_member.get(m.member_id, b"") for m in reversed(oracle_policy.members)]

            buffer_tree, _ = build_dlc_buffer_taptree(
                mat_h,
                ref_h,
                [ann_fc.digests_for_cet(i) for i in range(len(self.cets))],
                self.long_xonly,
                self.short_xonly,
                quorum=ORACLE_QUORUM,
            )
            rev1_l = derive_revocation_pair(self.long_rev_seed, self.channel_id, 1)
            local_tree, _ = build_commitment_local_taptree(
                rev1_l.digest, self.short_xonly, self.long_xonly, csv_blocks=CSV_CHALLENGE_BLOCKS
            )

            vin_split = [TxIn(f_fc_txid, f_fc_vout, sequence=0xFFFFFFFD)]
            vout_split = [TxOut(1_205_000, buffer_tree.script_pubkey), TxOut(185_000, local_tree.script_pubkey)]
            sh_split = taproot_sighash(2, vin_split, vout_split, [f_fc_prev], 0, leaf_hash=lf_fund.leaf_hash)
            sp1, sp0 = _sign_2of2_ordered(sh_split, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_split = tx_metrics(2, vin_split, vout_split, [[sp1, sp0, lf_fund.script, self.funding_tree.control_block("CHANNEL_2OF2")]])
            r_split = ctx.submit_tx("LN_FORCE_CLOSE_SPLIT_BUFFER_MINED", str(m_split["raw_hex"]), m_split, mine=True)
            assert r_split["mempool_allowed"] and r_split["block_accepted"]
            txs.append(r_split)
            buf_prev = PrevOut(1_205_000, buffer_tree.script_pubkey)

            win_name = f"CET_{cet_idx:04d}"
            win_leaf = buffer_tree.leaves[win_name]
            win_out = apply_dust_and_fee_reserve(self.cets[cet_idx].payout, fee_reserve_sats=5_000, reserve_funded_separately=True)
            vin_cet = [TxIn(r_split["txid"], 0, sequence=0xFFFFFFFE)]
            vout_cet = [TxOut(win_out.long_output_sats, long_spk), TxOut(win_out.short_output_sats, short_spk)]
            sh_cet = taproot_sighash(2, vin_cet, vout_cet, [buf_prev], 0, locktime=mat_h, leaf_hash=win_leaf.leaf_hash)
            c1, c0 = _sign_2of2_ordered(sh_cet, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_cet = tx_metrics(
                2, vin_cet, vout_cet, [[c1, c0] + openings_win + [win_leaf.script, buffer_tree.control_block(win_name)]], locktime=mat_h
            )

            # Control 2a: premature CET before maturity
            r_cet_prem = ctx.submit_tx("LN_CTRL_PREMATURE_CET", str(m_cet["raw_hex"]), m_cet, mine=False)
            assert not r_cet_prem["mempool_allowed"]
            txs.append(r_cet_prem)

            ctx.mine_to(mat_h)

            # Control 2b: wrong CET branch
            wrong_idx = 0 if cet_idx != 0 else 1
            wrong_name = f"CET_{wrong_idx:04d}"
            wrong_leaf = buffer_tree.leaves[wrong_name]
            sh_w = taproot_sighash(2, vin_cet, vout_cet, [buf_prev], 0, locktime=mat_h, leaf_hash=wrong_leaf.leaf_hash)
            ws1, ws0 = _sign_2of2_ordered(sh_w, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_w = tx_metrics(
                2, vin_cet, vout_cet, [[ws1, ws0] + openings_win + [wrong_leaf.script, buffer_tree.control_block(wrong_name)]], locktime=mat_h
            )
            r_cet_wrong = ctx.submit_tx("LN_CTRL_WRONG_CET_BRANCH", str(m_w["raw_hex"]), m_w, mine=False)
            assert not r_cet_wrong["mempool_allowed"]
            txs.append(r_cet_wrong)

            # Control 2c: 2-of-5 insufficient quorum
            open_2of5 = list(openings_win)
            for i, it in enumerate(open_2of5):
                if it:
                    open_2of5[i] = b""
                    break
            m_2of5 = tx_metrics(
                2, vin_cet, vout_cet, [[c1, c0] + open_2of5 + [win_leaf.script, buffer_tree.control_block(win_name)]], locktime=mat_h
            )
            r_cet_2of5 = ctx.submit_tx("LN_CTRL_2OF5_QUORUM", str(m_2of5["raw_hex"]), m_2of5, mine=False)
            assert not r_cet_2of5["mempool_allowed"]
            txs.append(r_cet_2of5)

            # Control 2d: duplicate preimage replay
            open_dup = list(open_2of5)
            valid_pre = next(x for x in open_2of5 if x)
            for i, it in enumerate(open_dup):
                if not it:
                    open_dup[i] = valid_pre
                    break
            m_dup = tx_metrics(
                2, vin_cet, vout_cet, [[c1, c0] + open_dup + [win_leaf.script, buffer_tree.control_block(win_name)]], locktime=mat_h
            )
            r_cet_dup = ctx.submit_tx("LN_CTRL_DUPLICATE_PREIMAGE", str(m_dup["raw_hex"]), m_dup, mine=False)
            assert not r_cet_dup["mempool_allowed"]
            txs.append(r_cet_dup)

            # Positive: winning 3-of-5 PQ CET mined!
            r_cet_ok = ctx.submit_tx("LN_3OF5_PQ_CET_SETTLED_MINED", str(m_cet["raw_hex"]), m_cet, mine=True)
            assert r_cet_ok["mempool_allowed"] and r_cet_ok["block_accepted"]
            txs.append(r_cet_ok)

            # Prove CET settlement via BitVM3 garbled sumcheck circuit & commit on ShrincsAppVm
            art_b3, rec_b3 = _admit_proof(
                vm,
                ProofRequest(
                    app_id=AppId.LN_SETTLEMENT.value,
                    statement_digest_hex=canonical_sha256({"cet_txid": r_cet_ok["txid"], "cet_idx": cet_idx}, domain_prefix="SHRINCVM09/LN-CET/v1"),
                    payload={"circuit_id": BITVM3_CIRCUIT_WHIR_SUMCHECK},
                ),
                BITVM3_OBLIVIOUS_240_PROFILE,
                cold_backend="bitvm",
            )
            with vm.open_session(AppId.LN_SETTLEMENT, "ln-chan-short") as ssess:
                res_fc = ssess.submit(
                    action="cet_force_close",
                    state_input={
                        "channel_seq": 3,
                        "capacity_sat": 1_200_000,
                        "long_sats": win_out.long_output_sats,
                        "short_sats": win_out.short_output_sats,
                        "dlc_locked_sats": 0,
                        "protocol_fee_bps": 0,
                        "mark_price_usd": 150_000,
                        "cet_index": cet_idx,
                        "proof_backend": ProofBackendId.BITVM3_GARBLED_CIRCUIT.value,
                    },
                    asset_flow=AssetFlow(
                        inputs_sat=(1_205_000,),
                        outputs_sat=(win_out.long_output_sats, win_out.short_output_sats),
                        fee_sat=5_000,
                    ),
                    replay_nonce="ln-cet-force-close-01",
                    require_proof=True,
                    proof_receipt_digest=rec_b3.content_sha256,
                )
                _record_tr(res_fc)

            # ------------------------------------------------------------------
            # Flow 3: Revoked Commitment Broadcast -> 0-Delay Revocation Penalty Sweep (+2 controls)
            # ------------------------------------------------------------------
            f_rev_txid, f_rev_vout, f_rev_prev, _ = ctx.fund_taptree(self.funding_tree, 1_210_000)
            rev_tree, _ = build_commitment_local_taptree(
                rev1_l.digest, self.short_xonly, self.long_xonly, csv_blocks=CSV_CHALLENGE_BLOCKS
            )
            vin_rc = [TxIn(f_rev_txid, f_rev_vout, sequence=0xFFFFFFFD)]
            vout_rc = [TxOut(1_200_000, rev_tree.script_pubkey)]
            sh_rc = taproot_sighash(2, vin_rc, vout_rc, [f_rev_prev], 0, leaf_hash=lf_fund.leaf_hash)
            rc1, rc0 = _sign_2of2_ordered(sh_rc, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_rc = tx_metrics(2, vin_rc, vout_rc, [[rc1, rc0, lf_fund.script, self.funding_tree.control_block("CHANNEL_2OF2")]])
            r_rc = ctx.submit_tx("LN_REVOKED_COMMITMENT_BROADCAST_MINED", str(m_rc["raw_hex"]), m_rc, mine=True)
            assert r_rc["mempool_allowed"] and r_rc["block_accepted"]
            txs.append(r_rc)
            rev_prev = PrevOut(1_200_000, rev_tree.script_pubkey)

            ctx.mine_blocks(2)
            lf_del = rev_tree.leaves["DELAYED_TO_LOCAL"]
            vin_d = [TxIn(r_rc["txid"], 0, sequence=CSV_CHALLENGE_BLOCKS)]
            vout_d = [TxOut(1_195_000, long_spk)]
            sh_d = taproot_sighash(2, vin_d, vout_d, [rev_prev], 0, leaf_hash=lf_del.leaf_hash)
            m_d = tx_metrics(2, vin_d, vout_d, [[schnorr_sign(sh_d, self.long_sec), lf_del.script, rev_tree.control_block("DELAYED_TO_LOCAL")]])
            r_cheat_prem = ctx.submit_tx("LN_CTRL_CHEATER_PREMATURE_CSV", str(m_d["raw_hex"]), m_d, mine=False)
            assert not r_cheat_prem["mempool_allowed"]
            txs.append(r_cheat_prem)

            lf_pen = rev_tree.leaves["REVOCATION_PENALTY"]
            vin_p = [TxIn(r_rc["txid"], 0, sequence=0xFFFFFFFD)]
            vout_p = [TxOut(1_195_000, short_spk)]
            sh_p = taproot_sighash(2, vin_p, vout_p, [rev_prev], 0, leaf_hash=lf_pen.leaf_hash)
            short_pen_sig = schnorr_sign(sh_p, self.short_sec)
            m_p_bad = tx_metrics(2, vin_p, vout_p, [[short_pen_sig, bytes(32), lf_pen.script, rev_tree.control_block("REVOCATION_PENALTY")]])
            r_p_bad = ctx.submit_tx("LN_CTRL_WRONG_REVOCATION_PREIMAGE", str(m_p_bad["raw_hex"]), m_p_bad, mine=False)
            assert not r_p_bad["mempool_allowed"]
            txs.append(r_p_bad)

            m_p_ok = tx_metrics(2, vin_p, vout_p, [[short_pen_sig, rev1_l.secret, lf_pen.script, rev_tree.control_block("REVOCATION_PENALTY")]])
            r_p_ok = ctx.submit_tx("LN_0DELAY_REVOCATION_PENALTY_MINED", str(m_p_ok["raw_hex"]), m_p_ok, mine=True)
            assert r_p_ok["mempool_allowed"] and r_p_ok["block_accepted"]
            txs.append(r_p_ok)

            # ------------------------------------------------------------------
            # Flow 4: Unattested Oracle Timeout -> Pre-Signed CLTV Refund (+1 control)
            # ------------------------------------------------------------------
            tip_ref = ctx.get_height()
            mat_r = tip_ref + 3
            ref_r = mat_r + 4
            ann_ref = self._announce_event(oracle_policy, hseeds, "SHZ09-UNATTESTED-REFUND", maturity_height=mat_r, refund_height=ref_r)
            buf_ref_tree, _ = build_dlc_buffer_taptree(
                mat_r, ref_r, [ann_ref.digests_for_cet(i) for i in range(len(self.cets))], self.long_xonly, self.short_xonly, quorum=ORACLE_QUORUM
            )
            fr_txid, fr_vout, fr_prev, _ = ctx.fund_taptree(buf_ref_tree, 1_205_000)
            lf_ref = buf_ref_tree.leaves["REFUND_CLTV"]
            vin_ref = [TxIn(fr_txid, fr_vout, sequence=0xFFFFFFFE)]
            vout_ref = [TxOut(self.spec.long_margin_sats, long_spk), TxOut(self.spec.short_margin_sats, short_spk)]
            sh_ref = taproot_sighash(2, vin_ref, vout_ref, [fr_prev], 0, locktime=ref_r, leaf_hash=lf_ref.leaf_hash)
            rs1, rs0 = _sign_2of2_ordered(sh_ref, self.long_sec, self.long_xonly, self.short_sec, self.short_xonly)
            m_ref = tx_metrics(
                2, vin_ref, vout_ref, [[rs1, rs0, lf_ref.script, buf_ref_tree.control_block("REFUND_CLTV")]], locktime=ref_r
            )
            ctx.mine_to(ref_r - 1)
            r_ref_prem = ctx.submit_tx("LN_CTRL_PREMATURE_CLTV_REFUND", str(m_ref["raw_hex"]), m_ref, mine=False)
            assert not r_ref_prem["mempool_allowed"]
            txs.append(r_ref_prem)

            ctx.mine_to(ref_r)
            r_ref_ok = ctx.submit_tx("LN_CLTV_REFUND_MINED", str(m_ref["raw_hex"]), m_ref, mine=True)
            assert r_ref_ok["mempool_allowed"] and r_ref_ok["block_accepted"]
            txs.append(r_ref_ok)

            # ------------------------------------------------------------------
            # Flow 5: Oracle SHRINCS Equivocation Slash via `ShrincsAppVm.detect_and_build_slash`
            # ------------------------------------------------------------------
            h_rogue = vm.get_contract_handle(AppId.LN_SETTLEMENT, oracle_cids[0])
            rec_oa = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_rogue.contract_key, h_rogue.domain, b"LN09-ORACLE-EQUIV-150K", forced_slot=0
            )
            rec_ob = vm.authority.unsafe_sign_forced_slot_for_equivocation_test(
                h_rogue.contract_key, h_rogue.domain, b"LN09-ORACLE-EQUIV-65K", forced_slot=0
            )
            slash_info = vm.detect_and_build_slash(rec_oa, rec_ob, evaluate_tapscript=True)
            assert slash_info["equivocation_detected"] is True
            assert slash_info["eval_tapscript_positive_ok"] is True
            assert slash_info["eval_tapscript_forged_preimage_ok"] is False

            sw = slash_info["slash_witness"]
            f_eq_tree, a_eq_tree, wkp_eq, _ = build_equivocation_bond_trees(
                rec_oa.public_key, sw, b"svm09-ln-oracle-eq-wots", self.op_xonly, self.comm_xonly, csv_blocks=CSV_CHALLENGE_BLOCKS
            )
            feq_txid, feq_vout, feq_prev, _ = ctx.fund_taptree(f_eq_tree, FUNDING_SAT)
            vin_a4 = [TxIn(feq_txid, feq_vout, sequence=0xFFFFFFFD)]
            vout_a4 = [TxOut(ASSERT_SAT, a_eq_tree.script_pubkey)]
            lf_a4 = f_eq_tree.leaves["ASSERT_WOTS"]
            sh_a4 = taproot_sighash(2, vin_a4, vout_a4, [feq_prev], 0, leaf_hash=lf_a4.leaf_hash)
            w4_sig = wkp_eq.sign(bytes.fromhex(sw["node_a_hex"]))
            m_a4 = tx_metrics(
                2, vin_a4, vout_a4, [[schnorr_sign(sh_a4, self.op_sec)] + wots_witness_items(w4_sig) + [lf_a4.script, f_eq_tree.control_block("ASSERT_WOTS")]]
            )
            r_a4 = ctx.submit_tx("LN_ORACLE_EQUIV_BOND_ASSERT_MINED", str(m_a4["raw_hex"]), m_a4, mine=True)
            assert r_a4["mempool_allowed"] and r_a4["block_accepted"]
            txs.append(r_a4)

            ext4 = _parse_assert_witness_back_to_wots(ctx.get_tx_witness(r_a4["txid"], 0), [wkp_eq.public_key])[wkp_eq.public_key.label]
            lf_eq4 = a_eq_tree.leaves["DISPROVE_SHRINCS_EQUIVOCATION"]
            cb_eq4 = a_eq_tree.control_block("DISPROVE_SHRINCS_EQUIVOCATION")

            forged_pre4 = [encode_script_num((i * 5 + 3) & 0xF) for i in range(32)]
            m_eq_bad = tx_metrics(
                2, [TxIn(r_a4["txid"], 0, sequence=0xFFFFFFFD)], [TxOut(DISPROVE_SAT, watcher_spk)], [forged_pre4 + ext4 + [lf_eq4.script, cb_eq4]]
            )
            r_eq_bad = ctx.submit_tx("LN_CTRL_FORGED_ORACLE_EQUIV_PREIMAGE", str(m_eq_bad["raw_hex"]), m_eq_bad, mine=False)
            assert not r_eq_bad["mempool_allowed"]
            txs.append(r_eq_bad)

            m_eq_ok = tx_metrics(
                2, [TxIn(r_a4["txid"], 0, sequence=0xFFFFFFFD)], [TxOut(DISPROVE_SAT, watcher_spk)], [sw["preimage_witness_items"] + ext4 + [lf_eq4.script, cb_eq4]]
            )
            r_eq_ok = ctx.submit_tx("LN_ORACLE_SHRINCS_EQUIV_SLASH_MINED", str(m_eq_ok["raw_hex"]), m_eq_ok, mine=True)
            assert r_eq_ok["mempool_allowed"] and r_eq_ok["block_accepted"] and r_eq_ok["vsize"] < 100_000
            txs.append(r_eq_ok)

            art_b2, rec_b2 = _admit_proof(
                vm,
                ProofRequest(
                    app_id=AppId.LN_SETTLEMENT.value,
                    statement_digest_hex=canonical_sha256({"slash_txid": r_eq_ok["txid"]}, domain_prefix="SHRINCVM09/LN-EQ/v1"),
                    payload={"dag_mode": "compacted_240"},
                ),
                BITVM2_COMPACTED_240_PROFILE,
                cold_backend="bitvm",
            )
            with vm.open_session(AppId.LN_SETTLEMENT, "ln-chan-short") as ssess:
                res_eq_tr = ssess.submit(
                    action="oracle_equivocation_slash",
                    state_input={
                        "channel_seq": 4,
                        "capacity_sat": 1_200_000,
                        "long_sats": 0,
                        "short_sats": 1_200_000,
                        "dlc_locked_sats": 0,
                        "protocol_fee_bps": 0,
                        "oracle_member_index": 0,
                        "proof_backend": ProofBackendId.BITVM2_DISPUTE_DAG.value,
                    },
                    asset_flow=AssetFlow(inputs_sat=(ASSERT_SAT,), outputs_sat=(DISPROVE_SAT,), fee_sat=ASSERT_SAT - DISPROVE_SAT),
                    replay_nonce="ln-oracle-equiv-slash-01",
                    require_proof=True,
                    proof_receipt_digest=rec_b2.content_sha256,
                )
                _record_tr(res_eq_tr)

            batch = vm.export_batch_receipt()
            assert batch.batch_receipt.audit_result["ok"] is True
            disk = vm.disk_usage_bytes()
            cur_b, _ = tracemalloc.get_traced_memory()
            peak_b = get_peak_traced_bytes()
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            vm_snap = vm.snapshot_resources(
                label="ln_settlement_regtest",
                signature_bytes=sum(sig_sizes),
                latency_ms=elapsed_ms,
                peak_memory_kib=peak_b / 1024.0,
                current_memory_kib=cur_b / 1024.0,
            )

            pos_txs = [t for t in txs if "_CTRL_" not in t["id"] and t.get("block_accepted")]
            neg_l1_txs = [t for t in txs if "_CTRL_" in t["id"] and not t["mempool_allowed"]]
            pos_vsizes = [int(t["vsize"]) for t in pos_txs]

            return {
                "app_id": AppId.LN_SETTLEMENT.value,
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
                    "covered_1x_short_non_liquidation": self.spec.short_liquidation_price_usd() is None,
                    "compressed_cet_count": len(self.cets),
                    "crash_reserve_escalation": {
                        "stranded_primary_slot": 1,
                        "escalated_reserve_slot": 2,
                        "escalated_sig_bytes": 596,
                        "stateless_cliff_avoided": rec_report.stateless_cliff_avoided,
                    },
                    "coop_close_150k_vsize": r_coop["vsize"],
                    "coop_close_payouts_sat": {"long_sats": 533_333, "short_sats": 666_667},
                    "winning_3of5_pq_cet_vsize": r_cet_ok["vsize"],
                    "revocation_penalty_0delay_vsize": r_p_ok["vsize"],
                    "cltv_refund_vsize": r_ref_ok["vsize"],
                    "oracle_shrincs_equiv_slash_vsize": r_eq_ok["vsize"],
                },
            }
        finally:
            if not already_tracing:
                tracemalloc.stop()


__all__ = [
    "LN_ALLOWED_ACTIONS",
    "LN_SETTLEMENT_SCHEMA",
    "LnSettlementApp",
]
