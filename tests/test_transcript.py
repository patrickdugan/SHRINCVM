"""Canonical authority statements must survive parsing without ambiguity."""

import copy
import dataclasses
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from shrincvm.transcript import (
    CONTEXT_DOMAIN, MAX_TRANSCRIPT_BYTES, Transcript, TranscriptError,
    fixture_transcript, fixture_vectors,
)


class TranscriptTests(unittest.TestCase):
    def setUp(self):
        self.transcript = fixture_transcript()
        self.value = self.transcript.to_dict()

    def test_frozen_reference_hash_and_wire_form(self):
        encoded = self.transcript.encode()
        self.assertEqual(len(encoded), 768)
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), "a1e75bae176c19ecfa53b4c3c779b8777dc2b6e09802c6f9bf5ba59c59c23cd6")
        self.assertEqual(encoded, json.dumps(self.value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
        self.assertEqual(Transcript.decode(encoded), self.transcript)
        self.assertEqual(self.transcript.context().game_id, "b6ba7107549c8e00c3384d4ca1621fc32aec9966145de0130251490eddbfff79")

    def test_fixture_file_matches_unsigned_codec(self):
        expected = json.loads((ROOT / "research/shrincvm02/fixtures/transcript_vectors.json").read_text())
        self.assertEqual(fixture_vectors(), expected)

    def test_false_execution_is_a_valid_public_statement(self):
        faulty = fixture_transcript(True)
        self.assertEqual(faulty.claimed_output, 50)
        self.assertEqual(faulty.digest, "7703424b2dfc32be98218c280fd042dbd76f3d5c076656766837aef7bd531b44")
        self.assertEqual(Transcript.decode(faulty.encode()), faulty)
        self.assertEqual(faulty.context(), self.transcript.context())
        self.assertNotEqual(faulty.encode(), self.transcript.encode())

    def test_context_derivation_is_independently_reproducible(self):
        fields = {k: v for k, v in self.value.items() if k not in {"claimed_output", "trace_root"}}
        expected = hashlib.sha256(CONTEXT_DOMAIN + json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        self.assertEqual(self.transcript.context().game_id, expected)

    def test_economic_context_changes_trace_domain(self):
        changes = {
            "network": "signet", "funding_txid": "33" * 32, "funding_vout": 1,
            "destination_script": "51", "amount_sat": 100001, "sequence": 1,
            "contract_id": "another-contract", "session_id": "another-session",
            "deadline": 101, "signing_key": "44" * 48,
            "component_policy": "stateful_only", "claimant": "claimant-C",
            "challengers": ["watcher-C"], "input_value": 3,
            "program": [["ADD", 4]],
        }
        for name, value in changes.items():
            with self.subTest(name=name):
                candidate = dict(self.value, **{name: value})
                changed = Transcript.from_dict(candidate)
                self.assertNotEqual(self.transcript.context().game_id, changed.context().game_id)
                self.assertNotEqual(self.transcript.digest, changed.digest)

    def test_mutable_inputs_cannot_change_frozen_statement(self):
        original = self.transcript.encode()
        source = copy.deepcopy(self.value)
        transcript = Transcript.from_dict(source)
        source["program"][0][1] = 999
        source["challengers"].append("watcher-C")
        exported = transcript.to_dict()
        exported["program"][0][1] = 1000
        self.assertEqual(transcript.encode(), original)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            transcript.amount_sat = 1
        with self.assertRaises(TranscriptError):
            dataclasses.replace(transcript, challengers=["watcher-B"])

    def test_exact_field_set(self):
        for key in self.value:
            with self.subTest(missing=key), self.assertRaises(TranscriptError):
                Transcript.from_dict({k: v for k, v in self.value.items() if k != key})
        with self.assertRaises(TranscriptError):
            Transcript.from_dict(dict(self.value, ignored="attacker-value"))
        for value in [[], None, "{}", 1]:
            with self.subTest(value=value), self.assertRaises(TranscriptError):
                Transcript.from_dict(value)

    def test_numeric_bounds_and_types(self):
        fields = ["version", "funding_vout", "amount_sat", "sequence", "input_value", "claimed_output", "deadline"]
        for name in fields:
            for invalid in [True, False, 1.0, "1", None]:
                with self.subTest(name=name, invalid=invalid), self.assertRaises(TranscriptError):
                    Transcript.from_dict(dict(self.value, **{name: invalid}))
        invalid_values = {"version": [0, 2], "funding_vout": [-1, 2**32],
                          "sequence": [-1, 2**32], "amount_sat": [-1, 2100000000000001],
                          "input_value": [-(2**63)-1, 2**63], "claimed_output": [-(2**63)-1, 2**63],
                          "deadline": [0, 2**63]}
        for name, values in invalid_values.items():
            for invalid in values:
                with self.subTest(name=name, invalid=invalid), self.assertRaises(TranscriptError):
                    Transcript.from_dict(dict(self.value, **{name: invalid}))

    def test_profile_tags_and_hex_are_strict(self):
        invalid_values = {
            "protocol": ["shrincvm", "SHRINCVM\u0000"], "profile": ["unknown", None],
            "network": ["bitcoin", "REGTEST"], "component_policy": ["stateless_only", []],
            "contract_id": ["", "x" * 65, "two words", "\u00e9", "a\n"],
            "session_id": [None, 123], "claimant": ["watcher-B", "\u0000"],
            "funding_txid": ["AB" * 32, "a" * 63, "gg" * 32],
            "trace_root": [""], "signing_key": ["ab" * 47, "AB" * 48],
            "destination_script": ["", "0", "ab" * 257, "XY"],
        }
        for name, values in invalid_values.items():
            for invalid in values:
                with self.subTest(name=name, invalid=invalid), self.assertRaises(TranscriptError):
                    Transcript.from_dict(dict(self.value, **{name: invalid}))

    def test_challengers_have_one_order_and_distinct_roles(self):
        for invalid in [[], ["watcher-B", "watcher-B"], ["z", "a"], ["claimant-A"],
                        ["x"] * 17, [1], [["x"]], ("watcher-B",)]:
            with self.subTest(invalid=invalid), self.assertRaises(TranscriptError):
                Transcript.from_dict(dict(self.value, challengers=invalid))

    def test_program_is_bounded_and_typed(self):
        for invalid in [[], [["ADD", 1]] * 17, [["XOR", 1]], [["ADD", True]],
                        [["ADD", 2**63]], [["ADD"]], [("ADD", 1)], "ADD"]:
            with self.subTest(invalid=invalid), self.assertRaises(TranscriptError):
                Transcript.from_dict(dict(self.value, program=invalid))

    def test_duplicate_fields_reject_before_canonical_check(self):
        encoded = self.transcript.encode()
        duplicate = b'{"version":1,' + encoded[1:]
        with self.assertRaisesRegex(TranscriptError, "DUPLICATE_FIELD"):
            Transcript.decode(duplicate)

    def test_noncanonical_json_rejects(self):
        encoded = self.transcript.encode()
        alternatives = [encoded + b"\n", b" " + encoded, encoded.replace(b'"version":1', b'"version":1.0'),
                        encoded.replace(b'"protocol":"SHRINCVM"', b'"protocol":"\\u0053HRINCVM"'),
                        encoded.replace(b'"funding_vout":0', b'"funding_vout":-0'),
                        json.dumps(self.value, indent=2).encode(),
                        encoded.replace(b'"amount_sat":100000', b'"amount_sat":NaN')]
        for candidate in alternatives:
            with self.subTest(candidate=candidate[:40]), self.assertRaises(TranscriptError):
                Transcript.decode(candidate)

    def test_truncation_nonascii_and_depth_limits_reject(self):
        for encoded in [b"", self.transcript.encode()[:-1], b"\xff", b"[" * 2000 + b"]" * 2000,
                        b" " * (MAX_TRANSCRIPT_BYTES + 1), self.transcript.encode().decode()]:
            with self.subTest(length=len(encoded)), self.assertRaises(TranscriptError):
                Transcript.decode(encoded)


if __name__ == "__main__":
    unittest.main()
