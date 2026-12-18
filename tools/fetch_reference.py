#!/usr/bin/env python3
"""Fetch only the version in sources.lock.json, then check its source hashes."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from shrincvm.reference import LOCK_PATH, verify_reference


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=ROOT / ".deps/shrincs-bip")
    args = parser.parse_args()
    destination = args.destination.resolve()
    lock = json.loads(LOCK_PATH.read_text())["shrincs_reference"]
    if not destination.exists():
        destination.mkdir(parents=True)
        subprocess.run(["git", "init", str(destination)], check=True)
        subprocess.run(["git", "-C", str(destination), "remote", "add", "origin", lock["repository"]], check=True)
        subprocess.run(["git", "-C", str(destination), "-c", "core.autocrlf=false", "fetch", "--depth=1", "origin", lock["commit"]], check=True)
        subprocess.run(["git", "-C", str(destination), "-c", "core.autocrlf=false", "checkout", "--detach", "FETCH_HEAD"], check=True)
    provenance = verify_reference(destination)
    print(json.dumps({"verified": True, "commit": provenance["commit"], "files": len(provenance["files"])}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
