"""Replay archive integrity and cross-protocol integration tests for SHRINCVM-07."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import bundle07  # type: ignore[import-not-found]
from shrincvm.reference import load_reference
from state.profiles import CONTRACT_BITVM_600, fxmss_profile_keygen, fxmss_profile_sign_stateful


class Bundle07AndCrossProtocolTests(unittest.TestCase):
    def test_bundle_is_deterministic_and_verifies(self) -> None:
        raw1 = bundle07.build_bundle(ROOT)
        raw2 = bundle07.build_bundle(ROOT)
        self.assertEqual(raw1, raw2)
        count = bundle07.verify_bundle(raw1)
        self.assertEqual(count, len(bundle07.INCLUDED_FILES))

    def test_tampered_member_and_path_traversal_rejected(self) -> None:
        raw = bundle07.build_bundle(ROOT)
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(buf, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "research/shrincvm07/claims.json":
                    data = data + b" "
                zout.writestr(item, data)
        with self.assertRaises(ValueError):
            bundle07.verify_bundle(buf.getvalue())

        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zout:
            manifest = {"files": {"../escape.txt": {"bytes": 1, "sha256": "0" * 64}}}
            zout.writestr("MANIFEST.json", json.dumps(manifest))
            zout.writestr("../escape.txt", b"x")
        with self.assertRaises(ValueError):
            bundle07.verify_bundle(bad_buf.getvalue())

    def test_all_five_protocols_coexist_and_receipts_verify_core31_isolation(self) -> None:
        import protocols.ark as ark_mod
        import protocols.ln_dlc as ln_dlc_mod
        import protocols.rubin_state as rubin_mod
        import protocols.utxoref as utxoref_mod
        import protocols.whir_verifier as whir_mod

        for mod in (rubin_mod, ark_mod, ln_dlc_mod, utxoref_mod, whir_mod):
            self.assertIsNotNone(mod)

        results_dir = ROOT / "research/shrincvm07/results"
        receipt_names = ["rubin_state", "ark", "ln_dlc", "utxoref", "whir_verifier"]
        combined_digests: list[bytes] = []
        total_tx_checks = 0
        for name in receipt_names:
            raw = (results_dir / f"{name}.json").read_bytes()
            data = json.loads(raw.decode("utf-8"))
            self.assertEqual(data["evidence_class"], "executed")
            self.assertTrue(str(data["status"]).startswith("PASS"))
            core_pin = data.get("core_pin") or data.get("regtest_core31", {}).get("core_pin")
            self.assertIsNotNone(core_pin, f"missing core_pin in {name}")
            self.assertEqual(core_pin["version_int"], 310100)
            self.assertFalse(core_pin["networkactive_before"])
            self.assertFalse(core_pin["networkactive_after"])
            self.assertEqual(core_pin["connections_before"], 0)
            self.assertEqual(core_pin["connections_after"], 0)
            summary = data.get("summary") or data.get("regtest_core31", {}).get("summary")
            total_tx_checks += int(summary["total_tx_checks"])
            combined_digests.append(hashlib.sha256(raw).digest())

        self.assertEqual(total_tx_checks, 88)

        # Cross-sign the combined 5-protocol receipt root with CONTRACT_BITVM_600 (<600 B)
        # and verify against pinned upstream shrincs_verify.
        ref_dir = ROOT / ".deps/shrincs-bip"
        if not ref_dir.is_dir():
            self.skipTest("pinned shrincs-bip reference not fetched")
        ref, _ = load_reference(ref_dir)
        kp = fxmss_profile_keygen(b"SHRINCVM07-CROSS-PROTOCOL-SEED__________________", CONTRACT_BITVM_600)
        root_digest = hashlib.sha256(b"".join(combined_digests)).digest()
        sig = fxmss_profile_sign_stateful(kp, 0, root_digest, b"SHRINCVM07:bundle-attest")
        self.assertLess(len(sig), 600)
        self.assertTrue(ref.shrincs_verify(root_digest, sig, b"SHRINCVM07:bundle-attest", kp.public_key))


if __name__ == "__main__":
    unittest.main()
