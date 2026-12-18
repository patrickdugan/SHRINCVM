#!/usr/bin/env python3
"""Run the frozen SHRINCVM-02 matrix with real pinned reference signatures."""

import argparse
import json
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from shrincvm.experiment02 import run_campaign


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, default=ROOT / ".deps/shrincs-bip")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    resource = None
    if sys.platform.startswith("linux"):
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
        resource.setrlimit(resource.RLIMIT_CPU, (900, 900))
        signal.alarm(900)
    started = time.perf_counter()
    report, fixtures = run_campaign(args.reference.resolve())
    ok = report["status"] == "PASS_SCOPED_INTEGRATION"
    for name, data in [("results/reference_integration.json", report), ("fixtures/signed_transcripts.json", fixtures)]:
        path = ROOT / "research/shrincvm02" / name
        raw = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(raw)
        else:
            same = path.is_file() and path.read_text() == raw
            print(f"{'MATCH' if same else 'MISMATCH'} {path.relative_to(ROOT)}")
            ok &= same
    print(json.dumps({"status": report["status"], "counts": report["counts"],
                      "required_matrix": report["required_matrix"],
                      "elapsed_seconds": round(time.perf_counter() - started, 6),
                      "peak_rss_kib": None if resource is None else resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      "resource_limits": {"workers": 1, "address_space_bytes_linux": 2 * 1024**3, "wall_seconds_linux": 900}}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
