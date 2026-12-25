"""Unit and AST-verification tests for SHRINCVM-08 WT1 Authorization Inventory."""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from unified.inventory import (
    INVENTORY_SCHEMA_VERSION,
    REQUIRED_SUBSYSTEMS,
    AuthorizationClass,
    AuthorizationPath,
    ConsensusAssumption,
    InventorySummary,
    build_authorization_inventory,
    build_consensus_assumptions,
    summarize_inventory,
    verify_inventory_against_codebase,
    write_inventory_receipt,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RECEIPT_PATH = REPO_ROOT / "research" / "shrincvm08" / "results" / "authorization_inventory.json"
REPORT_PATH = REPO_ROOT / "research" / "shrincvm08" / "AUTHORIZATION_INVENTORY.md"
MODULE_PATH = REPO_ROOT / "unified" / "inventory.py"


class TestAuthorizationInventoryStructure(unittest.TestCase):
    def test_four_strict_authorization_classes(self) -> None:
        values = {c.value for c in AuthorizationClass}
        self.assertEqual(
            values,
            {"SHRINCS-native", "hybrid", "classical-required", "unsupported"},
        )

    def test_strict_partition_no_duplicates_and_all_classes_populated(self) -> None:
        paths = build_authorization_inventory()
        self.assertGreaterEqual(len(paths), 90)
        seen: set[str] = set()
        class_counts = {c: 0 for c in AuthorizationClass}
        for p in paths:
            self.assertIsInstance(p, AuthorizationPath)
            self.assertNotIn(p.path_id, seen, f"Duplicate path_id: {p.path_id}")
            seen.add(p.path_id)
            self.assertIsInstance(p.auth_class, AuthorizationClass)
            class_counts[p.auth_class] += 1
        for cls, count in class_counts.items():
            self.assertGreater(count, 0, f"Class {cls.value} must have at least one path")

    def test_non_native_paths_require_blocker_and_target_architecture(self) -> None:
        paths = build_authorization_inventory()
        for p in paths:
            self.assertTrue(p.target_architecture.strip(), f"{p.path_id} missing target_architecture")
            if p.auth_class == AuthorizationClass.SHRINCS_NATIVE:
                self.assertIsNone(p.migration_blocker, f"{p.path_id} should have None blocker")
                self.assertEqual(p.blocker_code, "NONE")
            else:
                self.assertTrue(
                    p.migration_blocker and p.migration_blocker.strip(),
                    f"Non-native path {p.path_id} must specify migration_blocker",
                )
                self.assertNotEqual(
                    p.blocker_code,
                    "NONE",
                    f"Non-native path {p.path_id} must have non-NONE blocker_code",
                )

    def test_required_consensus_assumptions_documented(self) -> None:
        assumptions = build_consensus_assumptions()
        self.assertGreaterEqual(len(assumptions), 12)
        ids = {a.assumption_id for a in assumptions}
        required_ids = {
            "CA-BIP340-SCHNORR",
            "CA-BIP341-KEYPATH-CRQC",
            "CA-BIP342-TAPSCRIPT-LIMITS",
            "CA-CORE31-MEMPOOL-STANDARDNESS",
            "CA-BIP65-CLTV",
            "CA-BIP68-CSV",
            "CA-WOTS-2R-MULTITARGET-FLOOR",
            "CA-MISSING-BIP360-P2MR",
            "CA-MISSING-COVENANTS",
            "CA-MISSING-OP-CAT",
            "CA-MISSING-OP-CHECKSHRINCS",
            "CA-SIGNER-FRESHNESS-NV-BOUNDARY",
        }
        self.assertTrue(required_ids.issubset(ids), f"Missing assumptions: {required_ids - ids}")
        for a in assumptions:
            self.assertIsInstance(a, ConsensusAssumption)
            self.assertIn(a.evidence_class, {"executed", "derived", "model-only", "open"})


class TestAstCodebaseVerification(unittest.TestCase):
    def test_real_codebase_passes_ast_and_entry_point_coverage(self) -> None:
        result = verify_inventory_against_codebase(REPO_ROOT)
        self.assertTrue(result["passed"], f"AST verification failed: {json.dumps(result, indent=2)}")
        self.assertEqual(result["missing_subsystems"], [])
        self.assertEqual(result["missing_files"], [])
        self.assertEqual(result["missing_symbols"], [])
        self.assertEqual(result["uncataloged_entry_points"], [])
        self.assertEqual(result["duplicate_path_ids"], [])
        self.assertEqual(result["missing_migration_metadata"], [])
        self.assertEqual(result["unknown_assumption_refs"], [])
        self.assertEqual(set(result["subsystems_covered"]), set(REQUIRED_SUBSYSTEMS))
        self.assertGreaterEqual(result["checked_files_count"], 35)
        self.assertGreaterEqual(result["checked_symbols_count"], 180)
        self.assertGreaterEqual(result["scanned_entry_points_count"], 150)

    def test_negative_missing_symbol_detected_by_ast(self) -> None:
        paths = build_authorization_inventory()
        bad = replace(paths[0], symbol="nonexistent_ast_symbol_xyz")
        mutated = [bad] + paths[1:]
        result = verify_inventory_against_codebase(REPO_ROOT, paths=mutated)
        self.assertFalse(result["passed"])
        self.assertEqual(len(result["missing_symbols"]), 1)
        self.assertEqual(result["missing_symbols"][0]["symbol"], "nonexistent_ast_symbol_xyz")

    def test_negative_missing_file_detected(self) -> None:
        paths = build_authorization_inventory()
        bad = replace(paths[0], source_file="src/shrincvm/does_not_exist.py")
        mutated = [bad] + paths[1:]
        result = verify_inventory_against_codebase(REPO_ROOT, paths=mutated)
        self.assertFalse(result["passed"])
        self.assertEqual(len(result["missing_files"]), 1)
        self.assertEqual(result["missing_files"][0]["source_file"], "src/shrincvm/does_not_exist.py")

    def test_negative_uncataloged_signing_entry_point_detected_via_ast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for sub in REQUIRED_SUBSYSTEMS:
                shutil.copytree(REPO_ROOT / sub, tmp_root / sub)
            rogue = tmp_root / "protocols" / "ark" / "rogue_signer.py"
            rogue.write_text(
                "def sign_rogue_vtxo_escape(msg: bytes) -> bytes:\n    return msg\n",
                encoding="utf-8",
            )
            result = verify_inventory_against_codebase(tmp_root)
            self.assertFalse(result["passed"])
            self.assertIn(
                {
                    "source_file": "protocols/ark/rogue_signer.py",
                    "symbol": "sign_rogue_vtxo_escape",
                },
                result["uncataloged_entry_points"],
            )

    def test_negative_missing_blocker_metadata_rejected(self) -> None:
        paths = build_authorization_inventory()
        idx = next(i for i, p in enumerate(paths) if p.auth_class == AuthorizationClass.HYBRID)
        bad = replace(paths[idx], migration_blocker="", blocker_code="NONE")
        mutated = paths[:idx] + [bad] + paths[idx + 1 :]
        result = verify_inventory_against_codebase(REPO_ROOT, paths=mutated)
        self.assertFalse(result["passed"])
        self.assertIn(bad.path_id, result["missing_migration_metadata"])


class TestSummaryReceiptAndScrubHygiene(unittest.TestCase):
    def test_summary_invariants(self) -> None:
        ver = verify_inventory_against_codebase(REPO_ROOT)
        summary = summarize_inventory(verification=ver)
        self.assertIsInstance(summary, InventorySummary)
        self.assertTrue(summary.verification_passed)
        self.assertTrue(summary.all_non_native_have_blockers)
        self.assertTrue(summary.all_non_native_have_target_architecture)
        self.assertEqual(
            sum(summary.counts_by_class.values()),
            summary.total_paths,
        )
        self.assertEqual(
            summary.implemented_path_count + summary.counts_by_class["unsupported"],
            summary.total_paths,
        )
        self.assertEqual(
            sum(summary.blocker_counts.values()),
            summary.non_native_path_count,
        )
        self.assertEqual(set(summary.subsystems_covered), set(REQUIRED_SUBSYSTEMS))

    def test_receipt_deterministic_and_matches_committed_json(self) -> None:
        self.assertTrue(RECEIPT_PATH.is_file(), "Committed authorization_inventory.json missing")
        committed_text = RECEIPT_PATH.read_text(encoding="utf-8")
        committed = json.loads(committed_text)
        self.assertEqual(committed["schema_version"], INVENTORY_SCHEMA_VERSION)
        self.assertTrue(committed["verification"]["passed"])

        with tempfile.TemporaryDirectory() as tmp:
            out_a = Path(tmp) / "a.json"
            out_b = Path(tmp) / "b.json"
            rec_a = write_inventory_receipt(REPO_ROOT, out_a)
            rec_b = write_inventory_receipt(REPO_ROOT, out_b)
            text_a = out_a.read_text(encoding="utf-8")
            text_b = out_b.read_text(encoding="utf-8")
            self.assertEqual(text_a, text_b)
            self.assertEqual(rec_a["content_sha256"], rec_b["content_sha256"])
            self.assertEqual(text_a, committed_text)

    def test_scrub_hygiene_across_all_wt1_deliverables(self) -> None:
        forbidden_handle = bytes.fromhex("6564696c6d65646569726f73").decode("ascii")
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:\\Users\\"),
            re.compile(r"/home/[A-Za-z0-9_.-]+/"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"hf_[A-Za-z0-9]{20,}"),
            re.compile(re.escape(forbidden_handle), re.IGNORECASE),
            re.compile(r"(?<![A-Za-z0-9_/-])@[A-Za-z][A-Za-z0-9_-]{2,}"),
        ]
        for artifact in (MODULE_PATH, REPORT_PATH, RECEIPT_PATH, Path(__file__).resolve()):
            self.assertTrue(artifact.is_file(), f"Missing deliverable: {artifact}")
            content = artifact.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                if artifact.suffix == ".py" and pat.pattern.startswith("(?<!"):
                    # Python @dataclass decorators in .py files are valid syntax, not handles.
                    matches = [m.group(0) for m in pat.finditer(content) if m.group(0) != "@dataclass"]
                    self.assertEqual(matches, [], f"Unexpected handle-like token in {artifact.name}: {matches}")
                    continue
                self.assertIsNone(
                    pat.search(content),
                    f"Forbidden pattern {pat.pattern!r} found in {artifact.name}",
                )


if __name__ == "__main__":
    unittest.main()
