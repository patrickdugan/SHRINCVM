#!/usr/bin/env python3
"""Replay bounded offline models; compare receipts byte-for-byte by default gate."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from shrincvm import authority, dispute, resources


def build_reports() -> dict:
    reports = {"authority": authority.run_cases(), "dispute": dispute.run_cases(), "resources": resources.run_cases()}
    total = sum(len(report["cases"]) for report in reports.values())
    passed = sum(sum(c["pass"] is True for c in report["cases"]) for report in reports.values())
    reports["summary"] = {
        "schema_version": 1,
        "status": "PASS_SCOPED_MODELS" if total == passed else "FAIL",
        "offline_model_cases": {"total": total, "passed": passed},
        "lanes": {name: {"cases": len(report["cases"]), "status": report["status"], "scope": report["scope"]} for name, report in reports.items()},
        "reference_lane": "Run tools/run_reference.py separately against the pinned source; this command does not replay it.",
        "qualification": {
            "upstream_signature_security_theorem_replayed": False,
            "real_signature_bound_to_dispute": False,
            "durable_rollback_resistant_storage": False,
            "bitcoin_script_executed": False,
            "ecc_independent_settlement": False,
            "production_qualified": False,
        },
    }
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    reports = build_reports()
    ok = reports["summary"]["status"] == "PASS_SCOPED_MODELS"
    for name, report in reports.items():
        path = ROOT / "research/shrincvm01/results" / f"{name}.json"
        raw = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(raw)
        else:
            same = path.is_file() and path.read_text() == raw
            ok = ok and same
            print(f"{'MATCH' if same else 'MISMATCH'} {path.relative_to(ROOT)}")
    print(json.dumps(reports["summary"]["offline_model_cases"], sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
