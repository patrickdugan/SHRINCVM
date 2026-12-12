"""CLI runner for C10 native Bitcoin Core 31.1 SHRINCVM-BitVM execution."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from shrincvm.bitvm.native_bitvm import run_native_bitvm_suite
from shrincvm.reference import load_reference


def main() -> None:
    parser = argparse.ArgumentParser(description="Execute SHRINCVM-BitVM on pinned Bitcoin Core 31.1 regtest.")
    parser.add_argument("bitcoind", type=Path, help="Path to pinned Bitcoin Core 31.1 bitcoind binary")
    parser.add_argument("output", type=Path, help="Path to write native JSON receipt")
    parser.add_argument("--reference", type=Path, default=ROOT / ".deps" / "shrincs-bip")
    args = parser.parse_args()

    t0 = time.monotonic()
    ref, provenance = load_reference(args.reference)
    report = run_native_bitvm_suite(args.bitcoind.resolve(), ref, args.output.resolve())
    report["shrincs_reference_provenance"] = provenance
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")

    elapsed = round(time.monotonic() - t0, 3)
    print(json.dumps({
        "status": report["status"],
        "summary": report["summary"],
        "elapsed_seconds": elapsed,
        "transactions": [
            {
                "id": t["id"],
                "vsize": t["vsize"],
                "weight": t["weight"],
                "mempool_allowed": t["mempool_allowed"],
                "block_accepted": t.get("block_accepted"),
                "reject_reason": t.get("mempool_reject_reason"),
            }
            for t in report["transactions"]
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
