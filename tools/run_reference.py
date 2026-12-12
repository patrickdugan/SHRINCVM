#!/usr/bin/env python3
"""Regenerate or check the deterministic reference lane (about ten CPU seconds)."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from shrincvm.reference import run_reference


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference", type=Path, default=ROOT / ".deps/shrincs-bip")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = p.parse_args()
    report, fixtures = run_reference(args.reference.resolve())
    outputs = [(ROOT / "research/shrincvm01/results/reference.json", report),
               (ROOT / "research/shrincvm01/fixtures/reference_vectors.json", fixtures)]
    ok = report["status"] == "PASS"
    for path, data in outputs:
        raw = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(raw)
        else:
            same = path.is_file() and path.read_text() == raw
            ok = ok and same
            print(f"{'MATCH' if same else 'MISMATCH'} {path.relative_to(ROOT)}")
    print(f"reference: {sum(c['pass'] for c in report['cases'])}/{len(report['cases'])} cases; {report['status']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
