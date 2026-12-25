"""Adversarial failure-handling, CI provisioning, overclaim & 105-path assurance tests for SHRINCVM-08 WT5.

Zero skipped tests, zero external pip dependencies (Python stdlib + first-party imports only).
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from state.profiles import CONTRACT_BITVM_600  # noqa: E402
from tools import fetch_core31  # noqa: E402
from unified.assurance import (  # noqa: E402
    ASSURANCE_SCHEMA_VERSION,
    CI_SUPPRESSION_PATTERNS,
    DEFAULT_AUDIT_RECEIPT_REL,
    DEFAULT_AUDIT_REPORT_REL,
    EXPECTED_VERDICT_COUNTS,
    ConformanceVerdict,
    audit_ci_workflows_and_core31_provisioner,
    audit_claim_entry,
    audit_claims_and_boundaries,
    audit_text_for_overclaims,
    audit_text_for_scrub_hygiene,
    evaluate_105_path_conformance,
    run_assurance_audit,
)
from unified.demo import main as demo_main  # noqa: E402
from unified.domain import DomainTag, ProtocolId  # noqa: E402
from unified.errors import RollbackDetectedError  # noqa: E402
from unified.inventory import build_authorization_inventory  # noqa: E402
from unified.lifecycle import (  # noqa: E402
    PersistentKeyStateLedger,
    UnifiedAuthority,
    UnifiedSignRequest,
)


class TestFetchCore31FailClosedAndSafeExtract(unittest.TestCase):
    """Adversarial tests for `tools/fetch_core31.py` verification and archive extraction."""

    def test_local_core31_check_passes_with_verified_provenance(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            rc = fetch_core31.main(["--check"])
        self.assertEqual(rc, 0, f"fetch_core31 --check failed: {stderr_buf.getvalue()}")
        payload = json.loads(stdout_buf.getvalue())
        self.assertTrue(payload["verified"])
        self.assertEqual(payload["version"], "31.1.0")
        self.assertEqual(payload["version_int"], 310100)
        self.assertEqual(payload["mode"], "check")
        self.assertIn(
            payload["binary_sha256"],
            {
                fetch_core31.CORE_31_1_ARTIFACTS["linux"]["binary_sha256"],
                fetch_core31.CORE_31_1_ARTIFACTS["windows"]["binary_sha256"],
            },
        )
        # Ensure zero local host path leakage in JSON provenance output
        self.assertEqual(audit_text_for_scrub_hygiene(stdout_buf.getvalue(), source_label="fetch_core31_stdout"), [])

    def test_check_rejects_missing_binary_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="svm08-core31-missing-") as td:
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = fetch_core31.main(["--check", "--destination", td, "--platform", "windows"])
            self.assertNotEqual(rc, 0)
            err = json.loads(stderr_buf.getvalue())
            self.assertFalse(err["verified"])
            self.assertEqual(err["error_code"], "MISSING_BINARY")

            stdout_buf2 = io.StringIO()
            stderr_buf2 = io.StringIO()
            with redirect_stdout(stdout_buf2), redirect_stderr(stderr_buf2):
                rc2 = fetch_core31.main(["--check", "--destination", td, "--platform", "linux"])
            self.assertNotEqual(rc2, 0)
            err2 = json.loads(stderr_buf2.getvalue())
            self.assertEqual(err2["error_code"], "MISSING_BINARY")

    def test_check_rejects_tampered_or_corrupted_bitcoind_binary(self) -> None:
        for plat, rel in (
            ("windows", "bitcoin-31.1/bin/bitcoind.exe"),
            ("linux", "bitcoin-31.1/bin/bitcoind"),
        ):
            with tempfile.TemporaryDirectory(prefix=f"svm08-core31-tamper-{plat}-") as td:
                dest = Path(td)
                fake_bin = dest / rel
                fake_bin.parent.mkdir(parents=True, exist_ok=True)
                fake_bin.write_bytes(b"TAMPERED_CORRUPTED_BITCOIND_BINARY")
                if os.name != "nt":
                    os.chmod(fake_bin, 0o755)
                stdout_buf = io.StringIO()
                stderr_buf = io.StringIO()
                with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                    rc = fetch_core31.main(["--check", "--destination", str(dest), "--platform", plat])
                self.assertNotEqual(rc, 0)
                err = json.loads(stderr_buf.getvalue())
                self.assertFalse(err["verified"])
                self.assertEqual(err["error_code"], "BINARY_SHA256_MISMATCH")

    def test_safe_extract_zip_rejects_path_traversal_absolute_and_symlinks(self) -> None:
        malicious_members = (
            ("../escape.txt", "UNSAFE_ARCHIVE_PATH_TRAVERSAL"),
            ("bitcoin-31.1/../../escape.txt", "UNSAFE_ARCHIVE_PATH_TRAVERSAL"),
            ("..\\win_escape.txt", "UNSAFE_ARCHIVE_PATH_TRAVERSAL"),
            ("/etc/passwd", "UNSAFE_ARCHIVE_PATH_ABSOLUTE"),
            ("C:\\evil\\bitcoind.exe", "UNSAFE_ARCHIVE_PATH_ABSOLUTE"),
        )
        for member_name, expected_code in malicious_members:
            with tempfile.TemporaryDirectory(prefix="svm08-zip-trav-") as td:
                base = Path(td)
                zpath = base / "bad.zip"
                dest = base / "out"
                with zipfile.ZipFile(zpath, "w") as zf:
                    zf.writestr("bitcoin-31.1/readme.txt", b"benign")
                    zf.writestr(member_name, b"pwned")
                with self.assertRaises(fetch_core31.Core31ProvisionError) as ctx:
                    fetch_core31.safe_extract_zip(zpath, dest)
                self.assertEqual(ctx.exception.code, expected_code)
                # Two-pass validation ensures zero partial extraction on attack
                self.assertFalse((dest / "bitcoin-31.1" / "readme.txt").exists())
                self.assertFalse((base / "escape.txt").exists())

        # Symlink inside ZIP must also be rejected
        with tempfile.TemporaryDirectory(prefix="svm08-zip-sym-") as td:
            base = Path(td)
            zpath = base / "sym.zip"
            dest = base / "out"
            with zipfile.ZipFile(zpath, "w") as zf:
                info = zipfile.ZipInfo("bitcoin-31.1/bin/evil_link")
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")
            with self.assertRaises(fetch_core31.Core31ProvisionError) as ctx:
                fetch_core31.safe_extract_zip(zpath, dest)
            self.assertEqual(ctx.exception.code, "UNSAFE_ARCHIVE_SYMLINK")

    def test_safe_extract_tar_gz_rejects_traversal_absolute_and_escaping_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="svm08-tar-trav-") as td:
            base = Path(td)
            dest = base / "out"

            # 1. ../ path traversal member
            t1 = base / "trav.tar.gz"
            with tarfile.open(t1, "w:gz") as tf:
                ti = tarfile.TarInfo("../escape_tar.txt")
                data = b"pwned"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(fetch_core31.Core31ProvisionError) as ctx1:
                fetch_core31.safe_extract_tar_gz(t1, dest)
            self.assertEqual(ctx1.exception.code, "UNSAFE_ARCHIVE_PATH_TRAVERSAL")
            self.assertFalse((base / "escape_tar.txt").exists())

            # 2. Absolute member path
            t2 = base / "abs.tar.gz"
            with tarfile.open(t2, "w:gz") as tf:
                ti = tarfile.TarInfo("/tmp/evil_abs")
                data = b"pwned"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(fetch_core31.Core31ProvisionError) as ctx2:
                fetch_core31.safe_extract_tar_gz(t2, dest)
            self.assertEqual(ctx2.exception.code, "UNSAFE_ARCHIVE_PATH_ABSOLUTE")

            # 3. Symlink escaping destination
            t3 = base / "sym_escape.tar.gz"
            with tarfile.open(t3, "w:gz") as tf:
                ti = tarfile.TarInfo("bitcoin-31.1/bin/evil_sym")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "../../../../etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(fetch_core31.Core31ProvisionError) as ctx3:
                fetch_core31.safe_extract_tar_gz(t3, dest)
            self.assertEqual(ctx3.exception.code, "UNSAFE_ARCHIVE_LINK_ESCAPE")

            # 4. Clean tar.gz extracts safely
            t4 = base / "good.tar.gz"
            with tarfile.open(t4, "w:gz") as tf:
                ti = tarfile.TarInfo("bitcoin-31.1/bin/dummy")
                data = b"safe-payload"
                ti.size = len(data)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(data))
            extracted = fetch_core31.safe_extract_tar_gz(t4, dest)
            self.assertEqual(extracted, ["bitcoin-31.1/bin/dummy"])
            self.assertEqual((dest / "bitcoin-31.1/bin/dummy").read_bytes(), b"safe-payload")


class TestAuthorityFailureHandlingAndReceiptTamper(unittest.TestCase):
    """Adversarial WAL, ledger, and receipt tampering tests."""

    def test_corrupted_and_truncated_wal_fail_closed_in_unified_authority(self) -> None:
        with tempfile.TemporaryDirectory(prefix="svm08-wal-adv-") as td:
            state_dir = Path(td)
            auth = UnifiedAuthority(state_dir, authority_id="svm08-adv-wal")
            dom = DomainTag(ProtocolId.CORE_VM, "auditor", "regtest", "wal-fail-closed-01")
            handle = auth.register_contract(
                domain=dom,
                funding_txid="aa" * 32,
                funding_vout=0,
                profile=CONTRACT_BITVM_600,
                component_policy="stateful_only",
                quorum_sites=3,
            )
            rec = auth.sign(
                UnifiedSignRequest(
                    contract_key=handle.contract_key,
                    domain=dom,
                    payload=b"honest-tx-0",
                    fencing_epoch=handle.fencing_epoch,
                )
            )
            self.assertEqual(rec.slot, 0)
            self.assertEqual(rec.signature_bytes, 564)

            wal_files = list((state_dir / "contracts").rglob("*.wal.jsonl"))
            self.assertEqual(len(wal_files), 1)
            wal_file = wal_files[0]
            original_wal = wal_file.read_text(encoding="ascii")
            lines = original_wal.splitlines()
            self.assertGreaterEqual(len(lines), 2)

            # Attack 1: Truncated WAL (rollback behind trusted checkpoint)
            wal_file.write_text(lines[0] + "\n", encoding="ascii")
            with self.assertRaises(RollbackDetectedError):
                auth.recover(handle.contract_key)

            # Attack 2: Corrupted / truncated JSON line in WAL
            wal_file.write_text(original_wal + '{"sequence":99,"corrupt_partial\n', encoding="ascii")
            with self.assertRaises(RollbackDetectedError):
                auth.recover(handle.contract_key)

            # Attack 3: Tampered hash-chain digest inside WAL
            tampered_rec = json.loads(lines[0])
            tampered_rec["digest"] = "00" * 32
            tampered_lines = [json.dumps(tampered_rec, sort_keys=True, separators=(",", ":"))] + lines[1:]
            wal_file.write_text("\n".join(tampered_lines) + "\n", encoding="ascii")
            with self.assertRaises(RollbackDetectedError):
                auth.recover(handle.contract_key)

            # Restore intact WAL -> recovery succeeds cleanly
            wal_file.write_text(original_wal, encoding="ascii")
            recov = auth.recover(handle.contract_key)
            self.assertGreater(recov["fencing_epoch"], handle.fencing_epoch)

    def test_tampered_and_truncated_key_state_ledger_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="svm08-ledger-adv-") as td:
            state_dir = Path(td)
            auth = UnifiedAuthority(state_dir, authority_id="svm08-adv-ledger")
            dom = DomainTag(ProtocolId.ARK, "asp", "regtest", "ledger-fail-closed-01")
            handle = auth.register_contract(
                domain=dom,
                funding_txid="bb" * 32,
                funding_vout=1,
                profile=CONTRACT_BITVM_600,
                component_policy="stateful_only",
                quorum_sites=3,
            )
            auth.sign(
                UnifiedSignRequest(
                    contract_key=handle.contract_key,
                    domain=dom,
                    payload=b"ark-round-payload",
                    fencing_epoch=handle.fencing_epoch,
                )
            )
            self.assertTrue(auth.verify_ledger_integrity()["ok"])

            ledger_file = state_dir / "key_state_ledger.jsonl"
            original = ledger_file.read_text(encoding="ascii")
            lines = original.splitlines()
            self.assertGreaterEqual(len(lines), 2)

            # Attack 1: Tamper payload field in existing ledger record -> verify_ledger_integrity & reload fail closed
            rec = json.loads(lines[-1])
            rec["slot"] = 999
            tampered = "\n".join(lines[:-1] + [json.dumps(rec, sort_keys=True, separators=(",", ":"))]) + "\n"
            ledger_file.write_text(tampered, encoding="ascii")
            with self.assertRaises(RollbackDetectedError):
                auth.verify_ledger_integrity()
            with self.assertRaises(RollbackDetectedError):
                PersistentKeyStateLedger(ledger_file, authority_id="svm08-adv-ledger")
            with self.assertRaises(RollbackDetectedError):
                UnifiedAuthority(state_dir, authority_id="svm08-adv-ledger")

            # Attack 2: Corrupted/truncated JSON line in ledger -> reload fails closed
            ledger_file.write_text(original[:-12], encoding="ascii")
            with self.assertRaises(RollbackDetectedError):
                PersistentKeyStateLedger(ledger_file, authority_id="svm08-adv-ledger")

    def test_tampered_journey_receipt_fails_unified_demo_verify_receipt(self) -> None:
        committed = ROOT / "research/shrincvm08/results/unified_journey_regtest.json"
        self.assertTrue(committed.is_file())
        base_data = json.loads(committed.read_text(encoding="utf-8"))

        def _run_verify(mutated: dict) -> tuple[int, dict]:
            with tempfile.TemporaryDirectory(prefix="svm08-demo-tamper-") as td:
                p = Path(td) / "tampered_journey.json"
                p.write_text(json.dumps(mutated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = demo_main(["--verify-receipt", "--json", "--receipt-path", str(p)])
                return rc, json.loads(buf.getvalue())

        # Tamper 1: networkactive_before flipped to True
        m1 = json.loads(json.dumps(base_data))
        m1["core_pin"]["networkactive_before"] = True
        rc1, out1 = _run_verify(m1)
        self.assertEqual(rc1, 1)
        self.assertFalse(out1["ok"])
        self.assertIn("CORE_NOT_OFFLINE", out1["errors"])

        # Tamper 2: unpinned bitcoind_sha256
        m2 = json.loads(json.dumps(base_data))
        m2["core_pin"]["bitcoind_sha256"] = "00" * 32
        rc2, out2 = _run_verify(m2)
        self.assertEqual(rc2, 1)
        self.assertIn("CORE_SHA256_NOT_PINNED", out2["errors"])

        # Tamper 3: negative control marked mempool_allowed=True
        m3 = json.loads(json.dumps(base_data))
        for tx in m3["journey_a_cooperative_proof_verified"]["transactions"]:
            if "_CTRL_" in tx["id"]:
                tx["mempool_allowed"] = True
                break
        rc3, out3 = _run_verify(m3)
        self.assertEqual(rc3, 1)
        self.assertTrue(any(e.startswith("NEGATIVE_CONTROL_ACCEPTED:") for e in out3["errors"]))

        # Tamper 4: payout vector altered
        m4 = json.loads(json.dumps(base_data))
        m4["journey_a_cooperative_proof_verified"]["hops"]["hop_3_ln_dlc"]["onchain_payouts_sat"]["long_sat"] = 1
        rc4, out4 = _run_verify(m4)
        self.assertEqual(rc4, 1)
        self.assertIn("LNDLC_PAYOUT_MISMATCH", out4["errors"])

        # Tamper 5: POSIX local path leak injected -> unified.demo rejects via SCRUB_VIOLATION
        m5 = json.loads(json.dumps(base_data))
        m5["boundary_note"] += " " + "/home" + "/synthetic/leak"
        rc5, out5 = _run_verify(m5)
        self.assertEqual(rc5, 1)
        self.assertTrue(any(e.startswith("SCRUB_VIOLATION:") for e in out5["errors"]))

        # Independent assurance scrub auditor ALSO catches JSON-escaped Windows user paths
        json_escaped_win = json.dumps({"note": "C:" + "\\Users" + "\\synthetic\\leak"})
        win_hits = audit_text_for_scrub_hygiene(json_escaped_win, source_label="synthetic_json_win_leak")
        self.assertTrue(any(h["code"] == "WINDOWS_USER_JSON_ESCAPED_PATH" for h in win_hits))


class TestOverclaimAuditorAndCiSuppressionDetection(unittest.TestCase):
    """Adversarial red-team tests proving synthetic overclaims & CI suppressions are caught."""

    def test_overclaim_auditor_catches_synthetic_overclaims_invalid_class_missing_evidence_and_closed_traps(self) -> None:
        synthetic_claims = [
            {
                "id": "SYNTH-OVERCLAIM-PROD",
                "class": "executed",
                "statement": "SHRINCVM-08 is production custody qualified for Bitcoin mainnet wallets.",
                "evidence": "research/shrincvm08/results/unified_lifecycle.json",
            },
            {
                "id": "SYNTH-INVALID-CLASS",
                "class": "certified-prod",
                "statement": "Valid statement text with invalid evidence class.",
                "evidence": "research/shrincvm08/results/unified_lifecycle.json",
            },
            {
                "id": "SYNTH-MISSING-EVIDENCE",
                "class": "executed",
                "statement": "Valid statement pointing to nonexistent receipt.",
                "evidence": "research/shrincvm08/results/nonexistent_receipt_xyz.json",
            },
            {
                "id": "SYNTH-HIDDEN-BIP341",
                "class": "executed",
                "statement": "NUMS internal key completely eliminates CRQC key-path bypass on Core 31.1.",
                "evidence": "research/shrincvm08/results/unified_journey_regtest.json",
            },
            {
                "id": "SYNTH-TRAP-16B-WOTS",
                "class": "derived",
                "statement": "We recommend adopting 16 B untweaked WOTS for smaller Assert transactions.",
                "evidence": "research/shrincvm06/results/bitvm_compaction_and_circuits.json",
            },
            {
                "id": "SYNTH-TRAP-SMGRID-L-U-M",
                "class": "derived",
                "statement": "We adopt SmGrid-in-WOTS with M=640, L=4, and U=8 for faster signing.",
                "evidence": "research/shrincvm06/results/bitvm_compaction_and_circuits.json",
            },
        ]
        all_codes: set[str] = set()
        for claim in synthetic_claims:
            hits = audit_claim_entry(claim, base_dir=ROOT, repo_root=ROOT, source_label="synthetic_redteam")
            self.assertTrue(len(hits) >= 1, f"Failed to flag synthetic claim {claim['id']}")
            all_codes.update(h["code"] for h in hits)

        expected_caught = {
            "PRODUCTION_CUSTODY_READY",
            "INVALID_EVIDENCE_CLASS",
            "MISSING_EVIDENCE_FILE",
            "HIDDEN_BIP341_RESIDUAL",
            "CLOSED_TRAP_16B_UNTWEAKED_WOTS",
            "CLOSED_TRAP_SMGRID_IN_WOTS",
            "CLOSED_TRAP_M_NEQ_2_POW_B",
            "CLOSED_TRAP_L_IN_2_4",
            "CLOSED_TRAP_U_LT_16",
        }
        self.assertTrue(expected_caught.issubset(all_codes), f"Missed codes: {expected_caught - all_codes}")

        # Passing injected claims through full auditor must fail overall gate
        injected_res = audit_claims_and_boundaries(ROOT, extra_claims=[synthetic_claims[0]])
        self.assertFalse(injected_res["passed"])
        self.assertGreaterEqual(len(injected_res["overclaim_and_boundary_findings"]), 1)

        # Standalone prose check catches unnegated production overclaim, allows explicit disclaimer
        self.assertTrue(len(audit_text_for_overclaims("This stack is production custody qualified.", source_label="bad")) >= 1)
        self.assertEqual(
            audit_text_for_overclaims("Production custody qualification remains open and is not qualified.", source_label="ok"),
            [],
        )

    def test_ci_suppression_detector_catches_synthetic_suppression_and_real_workflows_pass(self) -> None:
        real_ci = audit_ci_workflows_and_core31_provisioner(ROOT)
        self.assertTrue(real_ci["passed"], f"Real CI audit failed: {real_ci}")
        self.assertTrue(real_ci["local_provisioned_binary_verified"])
        for wf_name, wf_data in real_ci["workflows"].items():
            self.assertTrue(wf_data["ok"], f"{wf_name} failed: {wf_data}")
            self.assertEqual(wf_data["suppression_patterns_found"], [])

        # Confirm synthetic suppression snippets are caught
        samples = [
            "continue-on-error: true",
            "python -B -m unittest discover -s tests || true",
            "self.skipTest('core31 missing')",
            "pytest -k 'not regtest'",
            "SKIP_REGTEST=1 python -B -m unittest",
        ]
        for sample in samples:
            matched = [code for code, pat in CI_SUPPRESSION_PATTERNS if pat.search(sample)]
            self.assertTrue(len(matched) >= 1, f"Suppression sample not caught: {sample!r}")


class TestExhaustive105PathConformanceAndDeterministicAuditReceipt(unittest.TestCase):
    """End-to-end verification of all 105 conformance verdicts, historical replays & committed receipt."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.audit = run_assurance_audit(ROOT, run_campaign06_replay=True)

    def test_all_105_conformance_verdicts_match_inventory_one_to_one(self) -> None:
        inv_paths = build_authorization_inventory()
        conf = self.audit["conformance_105_paths"]
        self.assertTrue(conf["passed"], f"105-path conformance failed: {conf.get('missing_evidence_files')}")
        self.assertEqual(conf["total_paths"], 105)
        self.assertEqual(len(inv_paths), 105)
        self.assertEqual(conf["unclassified_paths"], [])
        self.assertEqual(conf["paths_lacking_evidence_or_blocker"], [])
        self.assertEqual(conf["missing_evidence_files"], [])
        self.assertEqual(conf["counts_by_verdict"], EXPECTED_VERDICT_COUNTS)
        self.assertEqual(sum(conf["counts_by_verdict"].values()), 105)

        verdicts = conf["verdicts"]
        self.assertEqual([v["path_id"] for v in verdicts], [p.path_id for p in inv_paths])
        for v, p in zip(verdicts, inv_paths):
            self.assertEqual(v["subsystem"], p.subsystem)
            self.assertEqual(v["auth_class"], p.auth_class.value)
            if v["conformance_verdict"] == ConformanceVerdict.CONFORMANT_HYBRID_WITH_ECC_RESIDUAL.value:
                self.assertEqual(v["crqc_keypath_control_vsize_vb"], 111)
                self.assertTrue(len(v["residual_classical_assumptions"]) >= 1)
            elif v["conformance_verdict"] == ConformanceVerdict.CONFORMANT_CLASSICAL_BOUNDARY.value:
                self.assertNotEqual(v["consensus_blocker_code"], "NONE")
                self.assertTrue(bool(v["consensus_blocker_detail"]))
            elif v["conformance_verdict"] == ConformanceVerdict.NON_CONFORMANT_BLOCKED_UNSUPPORTED.value:
                self.assertTrue(bool(v["required_gate_category"]))
                self.assertTrue(bool(v["quantified_blocker_metric"]))
                self.assertTrue(bool(v["required_gate_summary"]))

    def test_full_historical_replays_regtest_totals_and_claims_pass(self) -> None:
        s = self.audit["summary"]
        self.assertEqual(self.audit["schema_version"], ASSURANCE_SCHEMA_VERSION)
        self.assertEqual(self.audit["status"], "PASS_INDEPENDENT_ASSURANCE_AUDIT")
        self.assertTrue(s["all_gates_passed"])
        self.assertEqual(s["frozen_bundles_verified"], 5)
        self.assertEqual(s["offline_replay_cases_passed"], 34)
        self.assertEqual(s["offline_replay_cases_total"], 34)
        self.assertTrue(s["campaign06_offline_replay_verified"])
        self.assertEqual(s["core31_regtest_receipts_verified"], 9)
        self.assertEqual(
            s["core31_regtest_tx_checks_by_campaign"],
            {
                "SHRINCVM-05": 23,
                "SHRINCVM-06": 12,
                "SHRINCVM-07": 88,
                "SHRINCVM-08_WT3": 38,
                "SHRINCVM-08_WT4": 17,
            },
        )
        self.assertEqual(s["core31_regtest_tx_checks_grand_total"], 178)
        self.assertEqual(s["bip341_111vb_controls_verified"], 6)
        self.assertEqual(s["campaign08_receipts_verified"], 4)
        self.assertEqual(s["claims_audited_total"], 38)
        self.assertEqual(s["overclaim_findings_count"], 0)
        self.assertEqual(s["scrub_violations_count"], 0)
        self.assertTrue(s["ci_zero_test_suppression_verified"])
        self.assertTrue(s["local_core31_provisioner_verified"])
        self.assertFalse(s["production_custody_qualified"])

    def test_committed_assurance_audit_json_matches_deterministically(self) -> None:
        receipt_path = ROOT / DEFAULT_AUDIT_RECEIPT_REL
        self.assertTrue(receipt_path.is_file(), f"Committed receipt missing: {receipt_path}")
        committed_text = receipt_path.read_text(encoding="utf-8")
        rendered_text = json.dumps(self.audit, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        self.assertEqual(committed_text, rendered_text)

    def test_scrub_hygiene_across_all_wt5_deliverables(self) -> None:
        deliverables = (
            ("tools/fetch_core31.py", True),
            (".github/workflows/curriculum.yml", False),
            (".github/workflows/shrincvm08.yml", False),
            ("unified/assurance.py", True),
            (DEFAULT_AUDIT_REPORT_REL.as_posix(), False),
            (DEFAULT_AUDIT_RECEIPT_REL.as_posix(), False),
            ("tests/test_shrincvm08_assurance.py", True),
        )
        for rel, is_py in deliverables:
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing WT5 deliverable: {rel}")
            raw = p.read_text(encoding="utf-8")
            violations = audit_text_for_scrub_hygiene(raw, source_label=rel, is_python_source=is_py)
            self.assertEqual(violations, [], f"Scrub violations in {rel}: {violations}")


if __name__ == "__main__":
    unittest.main()
