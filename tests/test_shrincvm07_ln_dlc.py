"""Comprehensive unit & live Bitcoin Core 31.1.0 regtest suite for `protocols.ln_dlc`.

Verifies:
1. Exact SatsHedgeZero `shz-margin` inverse payoff, rounding, zero-fee, collateral v0 guards,
   dust/fee clamping, 20-bit dyadic CET compression (1,048,576 -> 643 CETs), max-loss breakpoints,
   and partial-liquidation Dutch auction.
2. Post-Quantum 3-of-5 SHRINCS oracle confederation (`CONTRACT_BITVM_600`, `< 600 B`, upstream
   `shrincs_verify`), hash-quorum Tapscript VM unlocking, non-matching CET rejection, and
   BitVM2 `compile_disprove_shrincs_equivocation` slashing.
3. Lightning Channel + Embedded DLC Sub-Channel lifecycle: `DurableStateWAL` crash-reserve
   escalation (`564 B -> 596 B < 600 B`), cooperative rollover/close, unilateral force-close,
   revocation penalty catch, and channel peer SHRINCS leaf-reuse equivocation detection.
4. Full 8-scenario deterministic simulation (`run_ln_dlc_simulation`).
5. Live isolated Bitcoin Core 31.1.0 regtest execution on unique RPC port `19132`
   (`-listen=0 -networkactive=0`) for all 5 flows + negative controls + scrubbed JSON receipt.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from protocols.ln_dlc import (  # noqa: E402
    CollateralAsset,
    DEFAULT_DUST_LIMIT_SATS,
    DEFAULT_REGTEST_RPC_PORT,
    InverseContractSpec,
    LnDlcChannel,
    MarginError,
    PeerChannelSigner,
    PerpLot,
    PqOracleConfederation,
    PqOracleError,
    PqOracleStatement,
    ZeroFeePolicy,
    apply_dust_and_fee_reserve,
    compile_cet_hash_quorum_pure,
    compress_cet_ranges,
    compute_partial_liquidation_tranche,
    decompose_price_bits,
    detect_channel_shrincs_equivocation,
    exact_portfolio_btc_pnl_sats,
    lookup_cet_for_price,
    portfolio_max_loss_sats,
    run_full_ln_dlc_benchmark_and_write_receipt,
    run_ln_dlc_simulation,
    verify_oracle_equivocation,
)
from protocols.ln_dlc.channel import ChannelError  # noqa: E402
from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import WotsKeypair  # noqa: E402
from shrincvm.bitvm.tapscript_compiler import encode_script_num, eval_tapscript, wots_witness_items  # noqa: E402
from shrincvm.reference import load_reference  # noqa: E402
from state.bitvm_bridge import compile_disprove_shrincs_equivocation  # noqa: E402
from state.profiles import CONTRACT_BITVM_600  # noqa: E402


class Shrincvm07LnDlcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ref_dir = ROOT / ".deps/shrincs-bip"
        cls.ref = load_reference(ref_dir)[0] if ref_dir.is_dir() else None

    def test_inverse_payoff_covered_synthetic_usd_and_shz_margin_vectors(self) -> None:
        # Exact shz-margin covered synthetic-USD test vector ($1,000 @ $100k, 5x Long / 1x Short)
        spec = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
        self.assertEqual(spec.long_margin_sats, 200_000)
        self.assertEqual(spec.short_margin_sats, 1_000_000)
        self.assertTrue(spec.is_covered_synthetic_usd_short())
        self.assertIsNone(spec.short_liquidation_price_usd())
        self.assertEqual(spec.long_liquidation_price_usd(), 83_333)

        p200k = spec.payout_at_price(200_000)
        self.assertEqual(p200k.short_sats, 500_000)
        self.assertEqual(p200k.long_sats, 700_000)
        self.assertEqual(p200k.protocol_fee_sats, 0)
        self.assertEqual(p200k.total_sats, 1_200_000)

        p10m = spec.payout_at_price(10_000_000)
        self.assertEqual(p10m.short_sats, 10_000)
        self.assertEqual(p10m.long_sats, 1_190_000)

        # Exact shz-margin 10x / 10x liquidation vector
        spec10 = InverseContractSpec.from_leverages_v0(1_000, 100_000, 100_000, 100_000)
        self.assertEqual(spec10.long_liquidation_price_usd(), 90_909)
        self.assertEqual(spec10.short_liquidation_price_usd(), 111_112)
        for price in (0, 1, 50_000, 90_909, 95_000, 100_000, 105_000, 111_112, 250_000):
            split = spec10.payout_at_price(price)
            self.assertEqual(split.protocol_fee_sats, 0)
            self.assertEqual(split.total_sats, 200_000)
        self.assertEqual(spec10.payout_at_price(90_909).long_sats, 0)
        self.assertEqual(spec10.payout_at_price(111_112).short_sats, 0)

        # Non-zero fee and non-VanillaBtc v0 guards
        bad_fee = InverseContractSpec(1_000, 100_000, 100_000, 100_000, fee_policy=ZeroFeePolicy(taker_fee_bps=1))
        with self.assertRaises(MarginError):
            bad_fee.validate_v0()

        tap = CollateralAsset.taproot_asset(b"\xab" * 32)
        self.assertIsNotNone(tap.tap_commitment_leaf_hash(1_000_000))
        with self.assertRaises(MarginError):
            InverseContractSpec(1_000, 100_000, 100_000, 100_000, collateral=tap).validate_v0()

        with self.assertRaises(MarginError):
            InverseContractSpec(1_000, 100_000, 100_000, 100_000, collateral=CollateralAsset.rgb(b"\xcd" * 32)).validate_v0()

        # Dust clamping + fee reserve conservation
        sub_dust_split = spec10.payout_at_price(90_935)
        self.assertTrue(0 < sub_dust_split.long_sats < DEFAULT_DUST_LIMIT_SATS)
        clamped = apply_dust_and_fee_reserve(
            sub_dust_split, fee_reserve_sats=5_000, dust_limit_sats=DEFAULT_DUST_LIMIT_SATS, reserve_funded_separately=True
        )
        self.assertTrue(clamped.long_clamped_to_zero)
        self.assertEqual(clamped.long_output_sats, 0)
        self.assertEqual(clamped.dust_absorbed_sats, sub_dust_split.long_sats)
        self.assertEqual(clamped.total_input_sats, 205_000)

    def test_dyadic_cet_compression_643_ranges_and_prefix_lookup(self) -> None:
        spec10 = InverseContractSpec.from_leverages_v0(1_000, 100_000, 100_000, 100_000)
        cets = compress_cet_ranges(spec10, 20, 250)
        self.assertEqual(len(cets), 643)
        self.assertEqual(cets[0].min_price_usd, 0)
        self.assertEqual(cets[-1].max_price_usd, (1 << 20) - 1)
        for prev, nxt in zip(cets, cets[1:]):
            self.assertEqual(prev.max_price_usd + 1, nxt.min_price_usd)

        for p in range(0, 1 << 20, 997):
            _, cet = lookup_cet_for_price(cets, p, 20)
            bits = decompose_price_bits(p, 20)
            self.assertEqual(bits[: len(cet.prefix_bits)], cet.prefix_bits)
            exact = spec10.payout_at_price(p)
            self.assertLessEqual(abs(cet.payout.long_sats - exact.long_sats), 250)
            self.assertEqual(cet.payout.total_sats, spec10.total_collateral_sats)

    def test_portfolio_max_loss_breakpoints_and_dutch_auction(self) -> None:
        lots = [
            PerpLot("long", 20, 100, 5_000_000, 5_000_000),
            PerpLot("short", 15, 110, 3_000_000, 6_000_000),
        ]
        got_loss, _ = portfolio_max_loss_sats(lots, 1, 255)
        brute = abs(min(0, *(exact_portfolio_btc_pnl_sats(lots, p) for p in range(1, 256))))
        self.assertEqual(got_loss, brute)

        plan = compute_partial_liquidation_tranche(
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
        self.assertFalse(plan.healthy)
        self.assertGreater(plan.tranche_notional_usd, 0)
        self.assertLess(plan.tranche_notional_usd, 50_000)
        self.assertGreaterEqual(plan.post_tranche_margin_bps, 650)

    def test_pq_oracle_quorum_non_matching_cet_and_equivocation_vm(self) -> None:
        spec = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
        cets = compress_cet_ranges(spec, 20, 5_000)
        with tempfile.TemporaryDirectory(prefix="svm07-test-oracle-") as tmp:
            oracle = PqOracleConfederation.create_deterministic(
                b"UNIT-ORACLE-TEST", Path(tmp), profile=CONTRACT_BITVM_600, reference_module=self.ref
            )
            ann = oracle.announce_contract_event(
                "UNIT-EVENT-1", spec, cets,
                price_bits=20, maturity_height=200, refund_height=220, contract_id=b"\x11" * 32,
            )
            # Insufficient quorum (< 3) rejected
            with self.assertRaises(PqOracleError):
                oracle.attest_price(ann, 150_000, [0, 1])
            # Duplicate signer rejected
            with self.assertRaises(PqOracleError):
                oracle.attest_price(ann, 150_000, [0, 0, 1])

            att = oracle.attest_price(ann, 150_000, [0, 2, 4])
            self.assertTrue(all(v.signature_bytes < 600 for v in att.votes))

            # Pure Tapscript VM accepts winning CET, rejects non-matching CET & 2-of-5 & duplicate preimage
            win_sc = compile_cet_hash_quorum_pure(ann.digests_for_cet(att.cet_index), quorum=3)
            other_idx = 0 if att.cet_index != 0 else 1
            other_sc = compile_cet_hash_quorum_pure(ann.digests_for_cet(other_idx), quorum=3)
            openings = att.openings_for_script(ann.policy)
            self.assertTrue(eval_tapscript(win_sc.script, openings)[0])
            self.assertFalse(eval_tapscript(other_sc.script, openings)[0])

            two_of_five = list(openings)
            first_nonempty = next(i for i, x in enumerate(two_of_five) if x)
            two_of_five[first_nonempty] = b""
            self.assertFalse(eval_tapscript(win_sc.script, two_of_five)[0])
            dup = list(two_of_five)
            dup[first_nonempty] = next(x for x in two_of_five if x)
            self.assertFalse(eval_tapscript(win_sc.script, dup)[0])

            # Oracle equivocation with reused SHRINCS leaf -> BitVM2 Tapscript VM slash!
            rogue = oracle.nodes[1]
            ev2 = hashlib.sha256(b"UNIT-EVENT-EQ").digest()
            s_a = PqOracleStatement.for_price(oracle.policy, ev2, 150_000, 1_800_000_000, 1_800_003_600)
            s_b = PqOracleStatement.for_price(oracle.policy, ev2, 65_000, 1_800_000_000, 1_800_003_600)
            va = rogue.sign_vote_honest(s_a)
            # Honest signer refuses conflicting outcome
            with self.assertRaises(PqOracleError):
                rogue.sign_vote_honest(s_b)
            vb = rogue.sign_vote_malicious_reuse_leaf(s_b, forced_slot=va.leaf_slot)
            verdict = verify_oracle_equivocation(oracle.policy, va, vb, reference_module=self.ref)
            self.assertIsNotNone(verdict.bitvm_slash_witness)
            sw = verdict.bitvm_slash_witness
            assert sw is not None
            wkp = WotsKeypair(b"unit-oracle-eq-wots", "UNIT_EQ:node_a", 16)
            wsig = wkp.sign(bytes.fromhex(sw["node_a_hex"]))
            leaf = compile_disprove_shrincs_equivocation(
                pk_seed_midstate(rogue.public.shrincs_pubkey[:16]),
                sw["leaf_height"], sw["leaf_index"], sw["chain_index"], sw["step_prev"], wkp.public_key,
            )
            self.assertTrue(eval_tapscript(leaf.script, list(sw["preimage_witness_items"]) + wots_witness_items(wsig))[0])
            forged = [encode_script_num((i * 3 + 1) & 0xF) for i in range(32)]
            self.assertFalse(eval_tapscript(leaf.script, forged + wots_witness_items(wsig))[0])

    def test_ln_dlc_channel_crash_reserve_rollover_revocation_and_equivocation(self) -> None:
        spec1 = InverseContractSpec.from_leverages_v0(1_000, 100_000, 50_000, 10_000)
        spec2 = InverseContractSpec.from_leverages_v0(1_000, 120_000, 50_000, 10_000)
        with tempfile.TemporaryDirectory(prefix="svm07-test-chan-") as tmp:
            root = Path(tmp)
            oracle = PqOracleConfederation.create_deterministic(b"UNIT-CH-ORC", root / "orc", reference_module=self.ref)
            ch_id = hashlib.sha256(b"UNIT-CH-ID").digest()
            ftx = "22" * 32
            ls = PeerChannelSigner.create("long", b"u-long", root / "wal", ftx, 0, "u-ch", reference_module=self.ref)
            ss = PeerChannelSigner.create("short", b"u-short", root / "wal", ftx, 0, "u-ch", reference_module=self.ref)
            ch = LnDlcChannel(ch_id, ftx, 0, 1_600_000, 10_000, ls, ss, reference_module=self.ref)
            st0 = ch.fund(490_000, 1_100_000)
            self.assertEqual(st0.long_slot, 0)
            self.assertEqual(len(st0.long_sig), 564)

            # Inject crash stranding primary slot 1 -> must escalate to reserve slot 2 (596 B < 600 B)!
            with self.assertRaises(ChannelError):
                ls.sign_state_message(b"crash-mid-sign", simulate_crash_after_reserve=True)
            self.assertEqual(ls.wal.stranded_slots, [1])

            ann1 = oracle.announce_contract_event(
                "U-EP1", spec1, compress_cet_ranges(spec1, 20, 5_000),
                price_bits=20, maturity_height=200, refund_height=220, contract_id=ch_id,
            )
            st1, _ = ch.open_embedded_dlc("dlc-1", spec1, ann1)
            self.assertEqual(st1.long_slot, 2)
            self.assertEqual(st1.long_tier, "reserve")
            self.assertEqual(len(st1.long_sig), 596)

            ann2 = oracle.announce_contract_event(
                "U-EP2", spec2, compress_cet_ranges(spec2, 20, 5_000),
                price_bits=20, maturity_height=260, refund_height=280, contract_id=ch_id,
            )
            settled1, st2, _ = ch.cooperative_rollover_dlc(120_000, "dlc-2", spec2, ann2)
            self.assertEqual(settled1.protocol_fee_sats, 0)
            self.assertEqual(st2.state.state_num, 2)

            # Cannot catch non-revoked latest state 2
            with self.assertRaises(ChannelError):
                ch.catch_revoked_broadcast("long", 2)
            # Catching revoked state 1 succeeds with verified preimage
            pen = ch.catch_revoked_broadcast("long", 1)
            self.assertTrue(pen.preimage_matches_onchain_lock)
            self.assertGreater(pen.slashed_cheater_sats, 0)

            # Channel peer leaf-reuse equivocation detection
            fork_state = type(st0.state)(
                **{**st0.state.__dict__, "long_free_sats": st0.state.long_free_sats + 1_000, "short_free_sats": st0.state.short_free_sats - 1_000}
            )
            fork_sig = ls.sign_malicious_reuse_leaf(fork_state.canonical_bytes(), forced_slot=0)
            eq_proof, eq_wit = detect_channel_shrincs_equivocation(
                ls.keypair.public_key, st0.state, st0.long_sig, fork_state, fork_sig
            )
            self.assertEqual(eq_proof.leaf_height, 253)
            self.assertEqual(eq_proof.leaf_index, 0)
            self.assertEqual(len(eq_wit["preimage_witness_items"]), 32)

    def test_multi_scenario_simulation_all_8_scenarios(self) -> None:
        sim = run_ln_dlc_simulation()
        self.assertTrue(sim["summary"]["all_scenarios_passed"])
        self.assertEqual(sim["summary"]["total_scenarios"], 8)
        self.assertTrue(sim["summary"]["all_hot_path_sigs_under_600b"])
        self.assertLess(sim["summary"]["max_stateful_sig_bytes"], 600)
        if self.ref is not None:
            self.assertTrue(sim["upstream_shrincs_reference_verified"])

    def test_live_bitcoin_core31_regtest_and_scrubbed_receipt(self) -> None:
        bitcoind = ROOT / ".deps/core31/bitcoin-31.1/bin/bitcoind.exe"
        ref_dir = ROOT / ".deps/shrincs-bip"
        if not bitcoind.is_file() or not ref_dir.is_dir():
            self.skipTest("pinned Bitcoin Core 31.1.0 or shrincs-bip reference not available")

        receipt_path = ROOT / "research/shrincvm07/results/ln_dlc.json"
        report = run_full_ln_dlc_benchmark_and_write_receipt(
            output_path=receipt_path,
            bitcoind_path=bitcoind,
            reference_path=ref_dir,
            rpc_port=DEFAULT_REGTEST_RPC_PORT,
        )
        self.assertEqual(report["status"], "PASS_SHRINCVM07_LN_DLC_SIMULATION_AND_NATIVE_CORE31")
        reg = report["regtest_core31"]
        self.assertEqual(reg["core_pin"]["rpc_port"], 19132)
        self.assertFalse(reg["core_pin"]["networkactive_before"])
        self.assertFalse(reg["core_pin"]["networkactive_after"])
        self.assertEqual(reg["core_pin"]["connections_before"], 0)
        self.assertEqual(reg["core_pin"]["connections_after"], 0)
        self.assertTrue(reg["summary"]["all_positive_mempool_and_block_accepted"])
        self.assertTrue(reg["summary"]["all_negative_controls_rejected"])
        self.assertEqual(reg["summary"]["positive_txs_mined"], 8)
        self.assertEqual(reg["summary"]["negative_controls_rejected"], 8)
        self.assertLess(reg["flow4_shrincs_equivocation_slash"]["slash_vsize"], 100_000)

        # Verify receipt file exists and is completely scrubbed of local paths / handles / tokens
        self.assertTrue(receipt_path.is_file())
        raw = receipt_path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        self.assertEqual(parsed["campaign"], "SHRINCVM-07")
        import re
        self.assertIsNone(re.search(r"[A-Za-z]:[/\\]Users[/\\]", raw), "Windows user path leaked")
        self.assertIsNone(re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+", raw), "POSIX user path leaked")
        self.assertNotIn("@", raw, "Handle or email symbol leaked")


if __name__ == "__main__":
    unittest.main()
