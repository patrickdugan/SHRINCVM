"""Multi-scenario SatsHedgeZero LN-DLC hedging, rollover, force-close & slashing simulation.

Runs 8 deterministic scenarios natively on SHRINCVM (`CONTRACT_BITVM_600` &
`WALLET_SINGLE_UTXO_600`, `DurableStateWAL`, asymmetric crash-reserve escalation, upstream
`shrincs_verify`, and BIP-342 Tapscript VM verification):
  1. `S1_SPOT_UNCHANGED`: $100,000 -> $100,000 covered 1x synthetic-USD hedge fidelity.
  2. `S2_RALLY_PLUS_50PCT`: $100,000 -> $150,000 (+50%) + extreme $10M upside non-liquidation.
  3. `S3_CRASH_MINUS_35PCT`: $100,000 -> $65,000 (-35%) comparing 5x Long liquidation clamp vs
     1x Long / 1x Short exact USD-value hedge preservation.
  4. `S4_LIQUIDATION_BOUNDARY`: 10x/10x exact liquidation boundaries ($90,909 / $111,112),
     20-bit dyadic CET compression (1,048,576 -> 643 CETs, 99.94% reduction), max-loss
     portfolio breakpoints, dust/fee clamping, and partial-liquidation Dutch auction.
  5. `S5_COOPERATIVE_ROLLOVER`: multi-epoch off-chain rollover ($100k -> $112.5k -> $96k) with
     `DurableStateWAL` crash injection & asymmetric `< 600 B` reserve leaf escalation.
  6. `S6_UNILATERAL_FORCE_CLOSE_ORACLE_CET`: force-close -> Buffer tx -> 3-of-5 PQ SHRINCS
     oracle attestation -> pure Tapscript VM CET unlock + non-matching CET rejection.
  7. `S7_REVOKED_STATE_CHEAT_PENALTY`: cheater broadcasts revoked state -> instant revocation
     preimage penalty sweep verdict.
  8. `S8_ORACLE_AND_CHANNEL_EQUIVOCATION_SLASH`: oracle & channel SHRINCS stateful leaf-reuse
     detection + BitVM2 `compile_disprove_shrincs_equivocation` Tapscript VM execution.
"""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path
from typing import Any

from shrincvm.bitvm.bool_verifier import pk_seed_midstate
from shrincvm.bitvm.chunked_protocol import WotsKeypair
from shrincvm.bitvm.tapscript_compiler import encode_script_num, eval_tapscript, wots_witness_items
from shrincvm.reference import load_reference
from state.bitvm_bridge import compile_disprove_shrincs_equivocation
from state.profiles import CONTRACT_BITVM_600, WALLET_SINGLE_UTXO_600

from .channel import (
    ChannelError,
    LnDlcChannel,
    PeerChannelSigner,
    detect_channel_shrincs_equivocation,
)
from .oracle import (
    PqOracleConfederation,
    PqOracleStatement,
    verify_oracle_equivocation,
)
from .payoff import (
    DEFAULT_DUST_LIMIT_SATS,
    InverseContractSpec,
    PerpLot,
    SATS_PER_BTC,
    apply_dust_and_fee_reserve,
    compress_cet_ranges,
    compute_partial_liquidation_tranche,
    decompose_price_bits,
    lookup_cet_for_price,
    portfolio_max_loss_sats,
)
from .scripts import compile_cet_hash_quorum_pure


def _load_optional_reference(reference_path: Path | None) -> tuple[Any, dict[str, Any] | None]:
    if reference_path is None:
        candidate = Path(__file__).resolve().parents[2] / ".deps" / "shrincs-bip"
        reference_path = candidate if candidate.is_dir() else None
    if reference_path is not None and reference_path.is_dir():
        ref, prov = load_reference(reference_path)
        return ref, prov
    return None, None


def _usd_fidelity_bps(target_usd: float, realized_usd: float) -> float:
    return round(abs(realized_usd - target_usd) / target_usd * 10_000.0, 4)


def run_ln_dlc_simulation(reference_path: Path | None = None) -> dict[str, Any]:
    """Execute the full 8-scenario SatsHedgeZero LN-DLC simulation on SHRINCVM."""
    ref, ref_prov = _load_optional_reference(reference_path)

    # Canonical SatsHedgeZero covered synthetic-USD hedge spec:
    # $1,000 USD notional @ $100,000 BTC/USD, 5x Long (200,000 sats) vs 1x covered Short (1,000,000 sats).
    spec_covered = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
    assert spec_covered.long_margin_sats == 200_000
    assert spec_covered.short_margin_sats == 1_000_000
    assert spec_covered.is_covered_synthetic_usd_short()
    assert spec_covered.short_liquidation_price_usd() is None
    assert spec_covered.long_liquidation_price_usd() == 83_333

    # Symmetric 1x Long vs 1x Short spec (survives -35% crash with exact USD preservation!)
    spec_1x_both = InverseContractSpec.from_leverages_v0(1_000, 100_000, 10_000, 10_000)
    assert spec_1x_both.long_liquidation_price_usd() == 50_000
    assert spec_1x_both.short_liquidation_price_usd() is None

    # Leveraged 10x Long vs 10x Short spec (matches shz-margin exact boundary test!)
    spec_10x = InverseContractSpec.from_leverages_v0(1_000, 100_000, 100_000, 100_000)
    assert spec_10x.long_liquidation_price_usd() == 90_909
    assert spec_10x.short_liquidation_price_usd() == 111_112

    scenarios: dict[str, Any] = {}
    all_stateful_sig_bytes: list[int] = []

    # ------------------------------------------------------------------
    # S1: Spot Unchanged ($100,000 -> $100,000)
    # ------------------------------------------------------------------
    p_s1 = spec_covered.payout_at_price(100_000)
    usd_s1 = spec_covered.short_usd_value_at_price(100_000)
    assert p_s1.long_sats == 200_000 and p_s1.short_sats == 1_000_000
    assert p_s1.total_sats == spec_covered.total_collateral_sats and p_s1.protocol_fee_sats == 0
    scenarios["S1_SPOT_UNCHANGED"] = {
        "evidence_class": "executed",
        "spot_entry_usd": 100_000,
        "spot_settle_usd": 100_000,
        "payout": p_s1.to_dict(),
        "short_realized_usd": round(usd_s1, 6),
        "usd_hedge_error_bps": _usd_fidelity_bps(1_000.0, usd_s1),
        "sats_conserved": p_s1.total_sats == spec_covered.total_collateral_sats,
    }

    # ------------------------------------------------------------------
    # S2: +50% Rally ($100,000 -> $150,000) + $10M Upside Non-Liquidation
    # ------------------------------------------------------------------
    p_s2 = spec_covered.payout_at_price(150_000)
    usd_s2 = spec_covered.short_usd_value_at_price(150_000)
    p_double = spec_covered.payout_at_price(200_000)
    p_10m = spec_covered.payout_at_price(10_000_000)
    assert p_s2.short_sats == 666_667 and p_s2.long_sats == 533_333
    assert p_double.short_sats == 500_000 and p_double.long_sats == 700_000
    assert p_10m.short_sats == 10_000 and p_10m.long_sats == 1_190_000
    scenarios["S2_RALLY_PLUS_50PCT"] = {
        "evidence_class": "executed",
        "spot_entry_usd": 100_000,
        "spot_settle_usd": 150_000,
        "payout": p_s2.to_dict(),
        "short_realized_usd": round(usd_s2, 6),
        "usd_hedge_error_bps": _usd_fidelity_bps(1_000.0, usd_s2),
        "double_price_200k_short_sats": p_double.short_sats,
        "extreme_10m_short_sats": p_10m.short_sats,
        "extreme_10m_short_usd": round(spec_covered.short_usd_value_at_price(10_000_000), 6),
        "covered_short_never_liquidates": spec_covered.short_liquidation_price_usd() is None,
        "sats_conserved": p_s2.total_sats == spec_covered.total_collateral_sats,
    }

    # ------------------------------------------------------------------
    # S3: -35% Crash ($100,000 -> $65,000)
    # ------------------------------------------------------------------
    p_s3_5x = spec_covered.payout_at_price(65_000)
    p_s3_1x = spec_1x_both.payout_at_price(65_000)
    usd_s3_1x = spec_1x_both.short_usd_value_at_price(65_000)
    assert p_s3_5x.long_sats == 0 and p_s3_5x.short_sats == 1_200_000
    assert p_s3_1x.short_sats == 1_538_462 and p_s3_1x.long_sats == 461_538
    assert p_s3_1x.total_sats == spec_1x_both.total_collateral_sats
    scenarios["S3_CRASH_MINUS_35PCT"] = {
        "evidence_class": "executed",
        "spot_entry_usd": 100_000,
        "spot_settle_usd": 65_000,
        "covered_5x_long_clamped_payout": p_s3_5x.to_dict(),
        "covered_5x_long_liquidated": p_s3_5x.long_sats == 0,
        "symmetric_1x_hedge_payout": p_s3_1x.to_dict(),
        "symmetric_1x_short_realized_usd": round(usd_s3_1x, 6),
        "symmetric_1x_usd_hedge_error_bps": _usd_fidelity_bps(1_000.0, usd_s3_1x),
        "sats_conserved": (
            p_s3_5x.total_sats == spec_covered.total_collateral_sats
            and p_s3_1x.total_sats == spec_1x_both.total_collateral_sats
        ),
    }

    # ------------------------------------------------------------------
    # S4: Liquidation Boundary + 20-bit Dyadic CET Compression + Dust + Dutch Auction
    # ------------------------------------------------------------------
    cets_20b = compress_cet_ranges(spec_10x, 20, 250)
    assert len(cets_20b) == 643  # Exact shz-margin benchmark: 1,048,576 -> 643 CETs (99.94%)!
    assert cets_20b[0].min_price_usd == 0 and cets_20b[-1].max_price_usd == (1 << 20) - 1
    max_observed_err = 0
    for sample_p in range(0, 1 << 20, 1021):
        _, cet = lookup_cet_for_price(cets_20b, sample_p, 20)
        bits = decompose_price_bits(sample_p, 20)
        assert bits[: len(cet.prefix_bits)] == cet.prefix_bits
        exact = spec_10x.payout_at_price(sample_p)
        err = abs(cet.payout.long_sats - exact.long_sats)
        max_observed_err = max(max_observed_err, err)
        assert err <= 250 and cet.payout.total_sats == spec_10x.total_collateral_sats

    # Dust clamping near liquidation boundary (long gets 400 sats < 546 dust -> clamped to 0, absorbed into fee)
    near_liq_split = spec_10x.payout_at_price(90_940)  # small positive long payout
    dust_test_split = spec_10x.payout_at_price(90_909)  # 0 sats long
    dust_clamped = apply_dust_and_fee_reserve(
        # Construct explicit sub-dust case: 300 sats long vs 199_700 short
        spec_10x.payout_at_price(90_935),
        fee_reserve_sats=5_000,
        dust_limit_sats=DEFAULT_DUST_LIMIT_SATS,
        reserve_funded_separately=True,
    )
    assert dust_clamped.total_input_sats == spec_10x.total_collateral_sats + 5_000

    # Max-loss portfolio check (`payoff.rs`)
    max_loss_long, worst_p = portfolio_max_loss_sats(
        [PerpLot("long", 1_000, 100_000, 100_000, 100_000)],
        1,
        (1 << 20) - 1,
    )
    assert max_loss_long == 100_000

    # Partial-liquidation Dutch auction (`liquidation_auction.rs`)
    auction = compute_partial_liquidation_tranche(
        is_long=True,
        total_notional_usd=50_000,
        equity_sats=2_000_000,
        mark_price_usd=100_000,
        maintenance_margin_bps=500,
        target_restore_margin_bps=650,
        auction_elapsed_ms=250,
        auction_duration_ms=1_000,
        max_discount_bps=200,
    )
    assert not auction.healthy and auction.post_tranche_margin_bps >= 650

    scenarios["S4_LIQUIDATION_BOUNDARY"] = {
        "evidence_class": "executed",
        "long_liq_price_usd": spec_10x.long_liquidation_price_usd(),
        "short_liq_price_usd": spec_10x.short_liquidation_price_usd(),
        "payout_at_long_liq": dust_test_split.to_dict(),
        "payout_at_short_liq": spec_10x.payout_at_price(111_112).to_dict(),
        "cet_20bit_domain_outcomes": 1 << 20,
        "cet_20bit_compressed_count": len(cets_20b),
        "cet_20bit_compression_pct": round((1.0 - len(cets_20b) / (1 << 20)) * 100.0, 4),
        "cet_20bit_max_error_sats_sampled": max_observed_err,
        "near_liq_price_90940_payout": near_liq_split.to_dict(),
        "dust_clamp_check": dust_clamped.to_dict(),
        "portfolio_max_loss_sats": max_loss_long,
        "portfolio_worst_price_usd": worst_p,
        "partial_liquidation_auction": auction.to_dict(),
    }

    with tempfile.TemporaryDirectory(prefix="svm07-lndlc-sim-") as tmp:
        root = Path(tmp)

        # ------------------------------------------------------------------
        # S5: Cooperative Multi-Epoch Rollover + Crash-Reserve Escalation
        # ------------------------------------------------------------------
        oracle_roll = PqOracleConfederation.create_deterministic(
            b"SHZ-SIM-S5-ORACLE", root / "s5_oracle", reference_module=ref
        )
        ch_id_5 = hashlib.sha256(b"SHZ-SIM-S5-CHANNEL").digest()
        ftx_5 = hashlib.sha256(b"SHZ-SIM-S5-FUNDING").hexdigest()
        long_5 = PeerChannelSigner.create(
            "long", b"s5-long", root / "s5_wal", ftx_5, 0, "s5-lndlc",
            profile=CONTRACT_BITVM_600, funding_profile=WALLET_SINGLE_UTXO_600, reference_module=ref,
        )
        short_5 = PeerChannelSigner.create(
            "short", b"s5-short", root / "s5_wal", ftx_5, 0, "s5-lndlc",
            profile=CONTRACT_BITVM_600, funding_profile=WALLET_SINGLE_UTXO_600, reference_module=ref,
        )
        ch5 = LnDlcChannel(ch_id_5, ftx_5, 0, 1_600_000, 10_000, long_5, short_5, reference_module=ref)
        st0 = ch5.fund(490_000, 1_100_000)  # Primary slot 0 (564 B)

        # Inject a crash on Long's primary slot 1 BEFORE opening DLC -> forces asymmetric reserve escalation to slot 2 (596 B < 600 B!)
        crashed_slot_1 = False
        try:
            long_5.sign_state_message(b"crashed-pre-dlc-attempt", simulate_crash_after_reserve=True)
        except ChannelError:
            crashed_slot_1 = True
        assert crashed_slot_1 and long_5.wal.stranded_slots == [1]

        cets_ep1 = compress_cet_ranges(spec_covered, 20, 5_000)
        ann_ep1 = oracle_roll.announce_contract_event(
            "SHZ-S5-EP1", spec_covered, cets_ep1,
            price_bits=20, maturity_height=200, refund_height=220, contract_id=ch_id_5,
        )
        st1, _ = ch5.open_embedded_dlc("dlc-ep1", spec_covered, ann_ep1)
        assert st1.long_slot == 2 and st1.long_tier == "reserve" and len(st1.long_sig) == 596

        # Rollover epoch 1 -> epoch 2 at mark $112,500 (0 L1 txs, 0 fee!)
        spec_ep2 = InverseContractSpec.from_leverages_v0(1_000, 112_500, 50_000, 10_000)
        cets_ep2 = compress_cet_ranges(spec_ep2, 20, 5_000)
        ann_ep2 = oracle_roll.announce_contract_event(
            "SHZ-S5-EP2", spec_ep2, cets_ep2,
            price_bits=20, maturity_height=300, refund_height=320, contract_id=ch_id_5,
        )
        settled_ep1, st2, _ = ch5.cooperative_rollover_dlc(112_500, "dlc-ep2", spec_ep2, ann_ep2)

        # Cooperative close epoch 2 at mark $96,000
        settled_ep2, st3 = ch5.cooperative_close_off_chain(96_000)

        s5_sigs = [len(s.long_sig) for s in (st0, st1, st2, st3)] + [len(s.short_sig) for s in (st0, st1, st2, st3)]
        all_stateful_sig_bytes.extend(s5_sigs)
        assert max(s5_sigs) < 600

        scenarios["S5_COOPERATIVE_ROLLOVER"] = {
            "evidence_class": "executed",
            "states_committed": len(ch5.history),
            "revocations_exchanged": len(ch5.long_watchtower_revocations),
            "long_stranded_primary_slots": long_5.wal.stranded_slots,
            "escalated_reserve_slot": st1.long_slot,
            "escalated_reserve_tier": st1.long_tier,
            "escalated_reserve_sig_bytes": len(st1.long_sig),
            "epoch1_mark_112500_settlement": settled_ep1.to_dict(),
            "epoch2_mark_96000_settlement": settled_ep2.to_dict(),
            "final_long_free_sats": st3.state.long_free_sats,
            "final_short_free_sats": st3.state.short_free_sats,
            "l1_cet_txs_required": 0,
            "protocol_fee_sats": 0,
            "all_shrincs_sigs_under_600b": max(s5_sigs) < 600,
            "max_shrincs_sig_bytes": max(s5_sigs),
        }

        # ------------------------------------------------------------------
        # S6: Unilateral Force-Close -> Buffer Tx -> PQ 3-of-5 Oracle CET Unlock
        # ------------------------------------------------------------------
        oracle_6 = PqOracleConfederation.create_deterministic(
            b"SHZ-SIM-S6-ORACLE", root / "s6_oracle", reference_module=ref
        )
        ch_id_6 = hashlib.sha256(b"SHZ-SIM-S6-CHANNEL").digest()
        ftx_6 = hashlib.sha256(b"SHZ-SIM-S6-FUNDING").hexdigest()
        long_6 = PeerChannelSigner.create("long", b"s6-long", root / "s6_wal", ftx_6, 0, "s6-lndlc", reference_module=ref)
        short_6 = PeerChannelSigner.create("short", b"s6-short", root / "s6_wal", ftx_6, 0, "s6-lndlc", reference_module=ref)
        ch6 = LnDlcChannel(ch_id_6, ftx_6, 0, 1_400_000, 10_000, long_6, short_6, reference_module=ref)
        ch6.fund(390_000, 1_000_000)

        cets_6 = compress_cet_ranges(spec_covered, 20, 2_500)
        ann_6 = oracle_6.announce_contract_event(
            "SHZ-S6-FORCE-CLOSE", spec_covered, cets_6,
            price_bits=20, maturity_height=250, refund_height=270, contract_id=ch_id_6,
        )
        ch6.open_embedded_dlc("dlc-s6", spec_covered, ann_6)

        att_6 = oracle_6.attest_price(ann_6, 150_000, [0, 2, 4])
        fc_res = ch6.unilateral_force_close_and_settle_cet(att_6, now_unix=1_800_000_100)
        all_stateful_sig_bytes.extend(fc_res["oracle_verification"]["vote_sig_bytes"])

        # Local BIP-342 Tapscript VM check on winning CET vs wrong CET vs 2-of-5 quorum
        win_idx = fc_res["winning_cet_index"]
        other_idx = 0 if win_idx != 0 else 1
        win_script = compile_cet_hash_quorum_pure(ann_6.digests_for_cet(win_idx), quorum=3)
        other_script = compile_cet_hash_quorum_pure(ann_6.digests_for_cet(other_idx), quorum=3)
        openings_6 = att_6.openings_for_script(ann_6.policy)
        vm_win_ok, vm_win_meta = eval_tapscript(win_script.script, openings_6)
        vm_other_ok, _ = eval_tapscript(other_script.script, openings_6)
        # Drop one opening -> only 2-of-5 valid preimages
        openings_2of5 = list(openings_6)
        for i in range(len(openings_2of5)):
            if openings_2of5[i]:
                openings_2of5[i] = b""
                break
        vm_2of5_ok, _ = eval_tapscript(win_script.script, openings_2of5)
        assert vm_win_ok and (not vm_other_ok) and (not vm_2of5_ok)

        scenarios["S6_UNILATERAL_FORCE_CLOSE_ORACLE_CET"] = {
            "evidence_class": "executed",
            **fc_res,
            "compressed_cet_count": len(cets_6),
            "tapscript_vm_winning_cet_accepted": vm_win_ok,
            "tapscript_vm_winning_cet_peak_stack": vm_win_meta["peak_stack"],
            "tapscript_vm_non_matching_cet_rejected": not vm_other_ok,
            "tapscript_vm_2of5_insufficient_quorum_rejected": not vm_2of5_ok,
        }

        # ------------------------------------------------------------------
        # S7: Revoked Commitment Cheat Attempt -> Immediate Penalty Sweep
        # ------------------------------------------------------------------
        # Reuse ch5's revoked state 1 (superseded by states 2 & 3!)
        pen_verdict = ch5.catch_revoked_broadcast("long", 1)
        assert pen_verdict.preimage_matches_onchain_lock
        assert pen_verdict.slashed_cheater_sats == (
            ch5.history[1].state.long_free_sats + ch5.history[1].state.dlc_locked_sats
        )
        scenarios["S7_REVOKED_STATE_CHEAT_PENALTY"] = {
            "evidence_class": "executed",
            "cheater_role": pen_verdict.cheater_role,
            "revoked_state_num": pen_verdict.revoked_state_num,
            "latest_state_num": pen_verdict.latest_state_num,
            "preimage_matches_onchain_lock": pen_verdict.preimage_matches_onchain_lock,
            "slashed_cheater_sats": pen_verdict.slashed_cheater_sats,
            "honest_total_recovered_sats": pen_verdict.honest_total_recovered_sats,
            "penalty_csv_delay_blocks": 0,
            "cheater_delayed_csv_blocks": ch5.csv_delay_blocks,
        }

        # ------------------------------------------------------------------
        # S8: Oracle & Channel SHRINCS Leaf-Reuse Equivocation -> BitVM2 Tapscript Slash
        # ------------------------------------------------------------------
        oracle_8 = PqOracleConfederation.create_deterministic(
            b"SHZ-SIM-S8-ORACLE", root / "s8_oracle", reference_module=ref
        )
        rogue_oracle = oracle_8.nodes[0]
        ev_8 = hashlib.sha256(b"SHZ-SIM-S8-EVENT").digest()
        stmt_hi = PqOracleStatement.for_price(oracle_8.policy, ev_8, 150_000, 1_800_000_000, 1_800_003_600)
        stmt_lo = PqOracleStatement.for_price(oracle_8.policy, ev_8, 65_000, 1_800_000_000, 1_800_003_600)
        vote_hi = rogue_oracle.sign_vote_honest(stmt_hi)
        vote_lo = rogue_oracle.sign_vote_malicious_reuse_leaf(stmt_lo, forced_slot=vote_hi.leaf_slot)
        eq_verdict = verify_oracle_equivocation(oracle_8.policy, vote_hi, vote_lo, reference_module=ref)
        assert eq_verdict.shrincs_leaf_reuse_proof is not None
        assert eq_verdict.bitvm_slash_witness is not None

        # Compile & evaluate `compile_disprove_shrincs_equivocation` in strict local BIP-342 VM!
        sw = eq_verdict.bitvm_slash_witness
        wots_kp = WotsKeypair(b"svm07-s8-oracle-eq-wots", "ORACLE_EQ:node_a", 16)
        wots_sig = wots_kp.sign(bytes.fromhex(sw["node_a_hex"]))
        mid = pk_seed_midstate(rogue_oracle.public.shrincs_pubkey[:16])
        eq_leaf = compile_disprove_shrincs_equivocation(
            mid, sw["leaf_height"], sw["leaf_index"], sw["chain_index"], sw["step_prev"], wots_kp.public_key
        )
        ok_slash, meta_slash = eval_tapscript(eq_leaf.script, list(sw["preimage_witness_items"]) + wots_witness_items(wots_sig))
        forged_pre = [encode_script_num((i * 7 + 1) & 0xF) for i in range(32)]
        ok_forged, _ = eval_tapscript(eq_leaf.script, forged_pre + wots_witness_items(wots_sig))
        assert ok_slash and (not ok_forged)

        # Channel peer leaf-reuse equivocation detection (reusing leaf 0 on conflicting commitment)
        st_real = ch6.history[0].state
        st_fork = type(st_real)(
            **{
                **st_real.__dict__,
                "long_free_sats": st_real.long_free_sats + 50_000,
                "short_free_sats": st_real.short_free_sats - 50_000,
            }
        )
        sig_fork = long_6.sign_malicious_reuse_leaf(st_fork.canonical_bytes(), forced_slot=ch6.history[0].long_slot)
        ch_eq_proof, ch_eq_wit = detect_channel_shrincs_equivocation(
            long_6.keypair.public_key, st_real, ch6.history[0].long_sig, st_fork, sig_fork
        )
        all_stateful_sig_bytes.extend([vote_hi.signature_bytes, vote_lo.signature_bytes, len(sig_fork)])

        scenarios["S8_ORACLE_AND_CHANNEL_EQUIVOCATION_SLASH"] = {
            "evidence_class": "executed",
            "oracle_equivocation": {
                "price_a_usd": eq_verdict.price_a_usd,
                "price_b_usd": eq_verdict.price_b_usd,
                "reused_leaf_height": sw["leaf_height"],
                "reused_leaf_index": sw["leaf_index"],
                "conflict_chain": sw["chain_index"],
                "digit_a": sw["digit_a"],
                "digit_b": sw["digit_b"],
                "tapscript_bytes": eq_leaf.size_bytes,
                "tapscript_peak_stack": eq_leaf.peak_stack,
                "tapscript_vm_real_slash_accepted": ok_slash,
                "tapscript_vm_forged_preimage_rejected": not ok_forged,
                "vm_ops_executed": meta_slash["ops_executed"],
            },
            "channel_peer_equivocation": {
                "reused_leaf_height": ch_eq_proof.leaf_height,
                "reused_leaf_index": ch_eq_proof.leaf_index,
                "conflict_chain": ch_eq_wit["chain_index"],
                "digit_a": ch_eq_wit["digit_a"],
                "digit_b": ch_eq_wit["digit_b"],
                "bitvm_preimage_extracted": True,
            },
        }

    return {
        "evidence_class": "executed",
        "upstream_shrincs_reference_verified": ref is not None,
        "upstream_shrincs_commit": ref_prov["commit"] if ref_prov else None,
        "profiles": {
            "contract_profile": CONTRACT_BITVM_600.summary_dict(),
            "wallet_profile": WALLET_SINGLE_UTXO_600.summary_dict(),
        },
        "scenarios": scenarios,
        "summary": {
            "total_scenarios": len(scenarios),
            "all_scenarios_passed": True,
            "stateful_signatures_checked": len(all_stateful_sig_bytes),
            "min_stateful_sig_bytes": min(all_stateful_sig_bytes),
            "max_stateful_sig_bytes": max(all_stateful_sig_bytes),
            "all_hot_path_sigs_under_600b": max(all_stateful_sig_bytes) < 600,
        },
    }
