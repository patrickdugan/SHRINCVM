"""Comprehensive composition & live Core 31.1 regtest test suite for SHRINCVM-08 WT3.

Verifies:
1. Cross-platform `bitcoind` binary lookup (Linux `bitcoind` and Windows `bitcoind.exe`) + SHA-256 pin.
2. All five unified protocol adapters (`ArkUnifiedAdapter`, `RubinStateUnifiedAdapter`,
   `LnDlcUnifiedAdapter`, `WhirUnifiedAdapter`, `UtxoRefUnifiedAdapter`) sharing one
   `UnifiedAuthority` and `StateTransitionInvariantChecker`, including crash-after-reserve
   escalation (`596 B < 600 B`), cross-protocol domain-replay rejection, WHIR proof verification,
   and UTXORef freshness bounds.
3. Live end-to-end execution of BOTH `JOURNEY_A_COOPERATIVE_PROOF_VERIFIED` and
   `JOURNEY_B_ADVERSARIAL_DISPUTE_AND_SLASHING` on isolated pinned Bitcoin Core 31.1.0 regtest
   (`rpcport=19212`, `-listen=0 -networkactive=0 -maxconnections=0`).
4. Committed receipt verification (`unified.demo --verify-receipt`) and strict scrub hygiene
   across all WT3 deliverables.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.native_bitvm import CORE_31_1_PINS, verify_core_binary_pin  # noqa: E402
from unified.adapters import (  # noqa: E402
    ArkUnifiedAdapter,
    LnDlcUnifiedAdapter,
    RubinStateUnifiedAdapter,
    UtxoRefUnifiedAdapter,
    WhirUnifiedAdapter,
)
from unified.demo import format_journey_summary_table, main as demo_main  # noqa: E402
from unified.domain import DomainTag, ProtocolId, is_legacy_context  # noqa: E402
from unified.errors import DomainSeparationError, InvariantViolationError  # noqa: E402
from unified.journey import (  # noqa: E402
    COHORT_PRINCIPAL_SAT,
    DEFAULT_JOURNEY_RPC_PORT,
    default_bitcoind_path,
    default_receipt_path,
    run_unified_journeys_regtest,
    verify_journey_receipt,
)
from unified.lifecycle import (  # noqa: E402
    INVARIANT_IDS,
    INV_4_CANONICAL_DOMAIN_SEPARATION,
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedSignRequest,
)


class TestCrossPlatformBitcoindLookup(unittest.TestCase):
    def test_resolves_linux_and_windows_bitcoind_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="svm08-bd-linux-") as tmp_linux:
            bin_dir = Path(tmp_linux) / ".deps" / "core31" / "bitcoin-31.1" / "bin"
            bin_dir.mkdir(parents=True)
            linux_bin = bin_dir / "bitcoind"
            linux_bin.write_bytes(b"ELF")
            self.assertEqual(default_bitcoind_path(Path(tmp_linux)), linux_bin)

        with tempfile.TemporaryDirectory(prefix="svm08-bd-win-") as tmp_win:
            bin_dir = Path(tmp_win) / ".deps" / "core31" / "bitcoin-31.1" / "bin"
            bin_dir.mkdir(parents=True)
            win_bin = bin_dir / "bitcoind.exe"
            win_bin.write_bytes(b"MZ")
            self.assertEqual(default_bitcoind_path(Path(tmp_win)), win_bin)

    def test_local_pinned_core31_binary_present_and_verified(self) -> None:
        bd = default_bitcoind_path()
        self.assertTrue(bd.is_file(), f"Missing pinned Core 31.1 binary: {bd}")
        sha = verify_core_binary_pin(bd)
        self.assertIn(
            sha,
            {
                CORE_31_1_PINS["linux_x86_64_bitcoind_sha256"],
                CORE_31_1_PINS["windows_x86_64_bitcoind_sha256"],
            },
        )


class TestUnifiedAdaptersAndInvariants(unittest.TestCase):
    def test_five_adapters_domain_isolation_crash_reserve_and_freshness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="svm08-wt3-unit-") as tmp:
            base = Path(tmp)
            auth = UnifiedAuthority(base / "auth", authority_id="svm08-wt3-unit")
            self.assertTrue(auth.upstream_available)
            checker = StateTransitionInvariantChecker(auth, chain_id="svm08-wt3-unit-chain", require_upstream=True)

            ark = ArkUnifiedAdapter(auth, checker, base / "ark_wal", session_id="u01")
            rubin = RubinStateUnifiedAdapter(auth, checker, session_id="u01")
            lndlc = LnDlcUnifiedAdapter(auth, checker, session_id="u01")
            whir = WhirUnifiedAdapter(auth, checker, session_id="u01")
            utxoref = UtxoRefUnifiedAdapter(auth, checker, session_id="u01")

            domains = [ark.asp_domain, rubin.domain, lndlc.long_domain, whir.domain, utxoref.domain]
            self.assertEqual(len({d.to_bytes() for d in domains}), 5)
            for dom in domains:
                raw = dom.to_bytes()
                self.assertLessEqual(len(raw), 128)
                self.assertFalse(is_legacy_context(raw))
                self.assertEqual(DomainTag.parse(raw), dom)

            # Ark board transition
            board = ark.board_user(
                "alice",
                amount_sat=COHORT_PRINCIPAL_SAT,
                funding_txid="11" * 32,
                funding_vout=0,
                target_round_id="unit-r1",
                record_transition=True,
            )
            self.assertLess(board.receipt.signature_bytes, 600)
            self.assertTrue(board.receipt.upstream_verified)

            # Cross-protocol domain mismatch rejected before signing and on verification
            with self.assertRaises(DomainSeparationError):
                auth.sign(UnifiedSignRequest(ark.asp_handle.contract_key, lndlc.long_domain, b"replay"))
            self.assertFalse(auth.verify(board.receipt, require_upstream=True, expected_domain=rubin.domain))

            # Cross-protocol receipt substitution rejected by StateTransitionInvariantChecker INV-4
            with self.assertRaises(InvariantViolationError) as inv_ctx:
                bad_tr = checker.propose_transition(
                    rubin.handle.contract_key,
                    rubin.domain,
                    b"rubin-unit-payload",
                    inputs_sat=(10_000,),
                    outputs_sat=(10_000,),
                    fee_sat=0,
                )
                checker.apply_transition(dataclasses.replace(bad_tr, domain=whir.domain))
            self.assertEqual(inv_ctx.exception.invariant_id, INV_4_CANONICAL_DOMAIN_SEPARATION)

            # LN-DLC crash-after-reserve escalation strands [0, 1] -> escalates cleanly to reserve slot 2 (596 B)
            crash_rep = lndlc.inject_crash_after_reserve_and_recover()
            self.assertEqual(crash_rep["stranded_primary_slots"], [0, 1])
            self.assertEqual(crash_rep["next_free_slot"], 2)
            self.assertEqual(crash_rep["next_tier"], "reserve")
            self.assertEqual(crash_rep["next_signature_bytes"], 596)
            self.assertTrue(crash_rep["escalated_to_reserve"])
            self.assertTrue(crash_rep["stateless_avoided"])
            self.assertTrue(crash_rep["pre_recovery_sign_blocked"])
            self.assertTrue(crash_rep["stale_checkpoint_rollback_rejected"])
            self.assertTrue(crash_rep["stale_fencing_epoch_rejected"])

            # WHIR pinned control proof + fresh state-root proof
            ctrl_res, ctrl_meta = whir.verify_pinned_control_proof()
            self.assertTrue(ctrl_res.accepted)
            self.assertEqual(ctrl_meta["transcript_events"], 215)
            _, fresh_res, fresh_meta = whir.prove_and_verify_state_root(checker.current_head_root_hex)
            self.assertTrue(fresh_res.accepted)
            self.assertGreaterEqual(fresh_meta["pow_checks"], 4)

            # UTXORef V2 checkpoint freshness check (fresh accepted, stale rejected)
            gen_hex = "0f" * 32
            body = utxoref.build_whir_attested_state_body(
                chain_genesis_hash=gen_hex,
                epoch_id=1,
                anchor_txid="aa" * 32,
                anchor_vout=0,
                snapshot_height=200,
                snapshot_block_hash="bb" * 32,
                long_payout_sats=533_333,
                short_payout_sats=666_667,
                long_addr="bcrt1qlong",
                long_spk_hex="5120" + "11" * 32,
                short_addr="bcrt1qshort",
                short_spk_hex="5120" + "22" * 32,
                clearing_addr="bcrt1qclear",
                clearing_spk_hex="5120" + "33" * 32,
                whir_control_sha256=ctrl_meta["proof_sha256"],
                whir_fresh_bundle_sha256=fresh_meta["bundle_sha256"],
                upstream_state_root_hex=checker.current_head_root_hex,
            )
            env, tr_u = utxoref.sign_checkpoint_v2(body, settlement_fee_sat=5_000, record_transition=False)
            fresh_chk = utxoref.verify_unified_checkpoint(
                env, tr_u.receipt, expected_genesis_hash=gen_hex, current_height=203, max_age_blocks=6
            )
            self.assertTrue(fresh_chk["ok"])
            stale_chk = utxoref.verify_unified_checkpoint(
                env, tr_u.receipt, expected_genesis_hash=gen_hex, current_height=220, max_age_blocks=6
            )
            self.assertFalse(stale_chk["ok"])
            self.assertEqual(stale_chk["reason"], "STALE_OR_FUTURE_CHECKPOINT")


class TestLiveCore31UnifiedJourneys(unittest.TestCase):
    def test_live_journeys_a_and_b_on_isolated_core31_regtest(self) -> None:
        report = run_unified_journeys_regtest(rpc_port=DEFAULT_JOURNEY_RPC_PORT)

        # Core 31.1 pin & strict offline isolation
        cp = report["core_pin"]
        self.assertEqual(cp["version_int"], CORE_31_1_PINS["version_int"])
        self.assertEqual(cp["rpc_port"], DEFAULT_JOURNEY_RPC_PORT)
        self.assertFalse(cp["networkactive_before"])
        self.assertFalse(cp["networkactive_after"])
        self.assertEqual(cp["connections_before"], 0)
        self.assertEqual(cp["connections_after"], 0)

        # Journey A: 5-protocol continuous cooperative flow under one authority & batch root
        ja = report["journey_a_cooperative_proof_verified"]
        self.assertEqual(
            set(ja["protocols_covered"]),
            {"ark", "rubin_state", "ln_dlc", "whir", "utxoref"},
        )
        self.assertEqual(ja["invariants_enforced"], list(INVARIANT_IDS))
        self.assertTrue(ja["all_hot_path_sigs_under_600_bytes"])
        self.assertTrue(ja["all_upstream_verified"])
        self.assertTrue(ja["authority_ledger_integrity"]["ok"])
        self.assertTrue(ja["state_batch"]["audit_result"]["ok"])

        hops = ja["hops"]
        self.assertTrue(hops["hop_1_ark"]["forfeit_without_connector_rejected"])
        self.assertTrue(hops["hop_1_ark"]["forfeit_stripped_connector_rejected"])
        self.assertTrue(hops["hop_2_rubin_state"]["lamport_stale_rollback_rejected"])
        self.assertTrue(hops["hop_2_rubin_state"]["wots_balance_inflation_rejected"])
        self.assertEqual(
            hops["hop_2_rubin_state"]["post_state_balances_sat"],
            {"long_margin_sat": 200_000, "short_margin_sat": 1_000_000},
        )
        self.assertEqual(hops["hop_3_ln_dlc"]["settled_slot"], 2)
        self.assertEqual(hops["hop_3_ln_dlc"]["settled_tier"], "reserve")
        self.assertEqual(hops["hop_3_ln_dlc"]["settled_sig_bytes"], 596)
        self.assertEqual(
            hops["hop_3_ln_dlc"]["onchain_payouts_sat"],
            {"long_sat": 533_333, "short_sat": 666_667},
        )
        self.assertTrue(hops["hop_4_whir_verifier"]["pinned_control_proof"]["accepted"])
        self.assertTrue(hops["hop_4_whir_verifier"]["fresh_pow_whir_iopp"]["accepted"])
        self.assertEqual(hops["hop_4_whir_verifier"]["skewed_depth1_take_vsize"], 137)
        self.assertTrue(hops["hop_4_whir_verifier"]["premature_take_rejected"])
        self.assertTrue(hops["hop_4_whir_verifier"]["false_sumcheck_disprove_rejected"])
        self.assertEqual(hops["hop_5_utxoref_v2"]["coop_csv_settlement_vsize"], 205)
        self.assertEqual(
            hops["hop_5_utxoref_v2"]["onchain_payouts_sat"],
            {"long_sat": 533_333, "short_sat": 666_667},
        )
        self.assertTrue(hops["hop_5_utxoref_v2"]["reserve_vault_audit"]["live_counted"])
        self.assertEqual(
            hops["hop_5_utxoref_v2"]["reserve_vault_audit"]["post_spend_rejected_reason"],
            "VAULT_UTXO_SPENT_OR_MISSING",
        )

        # Journey B: adversarial disputes, slashing, cross-protocol equivocation & residual boundary
        jb = report["journey_b_adversarial_dispute_and_slashing"]
        scen = jb["scenarios"]
        self.assertEqual(scen["b1_ark_unilateral_csv_exit"]["premature_reject_reason"], "non-BIP68-final")
        self.assertTrue(scen["b2_lndlc_forced_3of5_pq_cet"]["premature_cet_rejected"])
        self.assertTrue(scen["b2_lndlc_forced_3of5_pq_cet"]["wrong_cet_rejected"])
        self.assertTrue(scen["b2_lndlc_forced_3of5_pq_cet"]["quorum_2of5_rejected"])
        self.assertTrue(scen["b3_lndlc_revocation_penalty"]["cheater_premature_csv_rejected"])
        self.assertTrue(scen["b3_lndlc_revocation_penalty"]["wrong_preimage_rejected"])
        self.assertLess(scen["b4_whir_forged_sumcheck_slash"]["slash_vsize"], 2_500)

        b5 = scen["b5_cross_protocol_shrincs_equivocation_slash"]
        self.assertTrue(b5["cross_domain_detected"])
        self.assertTrue(b5["forged_preimage_rejected"])
        self.assertTrue(b5["under_100kvb_standard"])
        self.assertLess(b5["slash_vsize"], 70_000)

        b6 = scen["b6_cross_protocol_domain_replay_rejection"]
        self.assertTrue(all(b6.values()))

        b7 = scen["b7_bip341_ecc_keypath_residual_control"]
        self.assertTrue(b7["keypath_bypass_mined"])
        self.assertEqual(b7["keypath_bypass_vsize"], 111)

        # Summary table renders cleanly
        rendered = format_journey_summary_table(report)
        self.assertIn("SHRINCVM-08 Unified Multi-Protocol Regtest Summary", rendered)
        self.assertIn("533,333/666,667", rendered)
        self.assertIn("137 vB", rendered)
        self.assertIn("205 vB", rendered)
        self.assertIn("111 vB", rendered)


class TestCommittedReceiptAndScrubHygiene(unittest.TestCase):
    def test_committed_receipt_passes_verify_and_cli(self) -> None:
        receipt_path = default_receipt_path()
        self.assertTrue(receipt_path.is_file(), f"Missing committed receipt: {receipt_path}")
        ver = verify_journey_receipt(receipt_path)
        self.assertTrue(ver["ok"], f"Receipt verification failed: {ver}")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = demo_main(["--verify-receipt", "--receipt-path", str(receipt_path)])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", buf.getvalue())

    def test_scrub_hygiene_across_all_wt3_deliverables(self) -> None:
        forbidden_handle = bytes.fromhex("6564696c6d65646569726f73").decode("ascii")
        allowed_py_decorators = {"@dataclass", "@staticmethod", "@classmethod", "@property"}
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:\\Users\\"),
            re.compile(r"/home/[A-Za-z0-9_.-]+/"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"hf_[A-Za-z0-9]{20,}"),
            re.compile(re.escape(forbidden_handle), re.IGNORECASE),
            re.compile(r"(?<![A-Za-z0-9_/-])@[A-Za-z][A-Za-z0-9_-]{2,}"),
        ]
        deliverables = (
            ROOT / "unified" / "adapters.py",
            ROOT / "unified" / "journey.py",
            ROOT / "unified" / "demo.py",
            default_receipt_path(),
            Path(__file__).resolve(),
        )
        for artifact in deliverables:
            self.assertTrue(artifact.is_file(), f"Missing deliverable: {artifact}")
            content = artifact.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                if artifact.suffix == ".py" and pat.pattern.startswith("(?<!"):
                    matches = [m.group(0) for m in pat.finditer(content) if m.group(0) not in allowed_py_decorators]
                    self.assertEqual(matches, [], f"Unexpected handle-like token in {artifact.name}: {matches}")
                    continue
                self.assertIsNone(
                    pat.search(content),
                    f"Forbidden pattern {pat.pattern!r} found in {artifact.name}",
                )


if __name__ == "__main__":
    unittest.main()
