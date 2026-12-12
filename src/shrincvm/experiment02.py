"""Deterministic acceptance campaign for the frozen SHRINCVM-02 contract."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .dispute import DisputeError, TraceTree, Witness, execute
from .integration import AdmissionError, AdmissionGate, SIGNING_CONTEXT, ShrincsAdapter
from .reference import PUBLIC_SEED
from .signing import GuardedSigner, MemoryStore, SigningError, TrustedAnchor
from .transcript import FIELDS, Transcript, TranscriptError, fixture_transcript, fixture_vectors

ROOT = Path(__file__).resolve().parents[2]
CAMPAIGN = ROOT / "research/shrincvm02"


def baseline_integrity() -> dict:
    inventory = json.loads((CAMPAIGN / "baseline_inventory.json").read_text())
    checked = []
    for name, receipt in inventory["files"].items():
        # Old archives are separately authenticated and deliberately excluded
        # from the new archive. Their first-party receipt files are included.
        if "/bundle/" in name:
            continue
        data = (ROOT / name).read_bytes()
        if len(data) != receipt["bytes"] or hashlib.sha256(data).hexdigest() != receipt["sha256"]:
            raise RuntimeError(f"baseline artifact changed: {name}")
        checked.append(name)
    for name, digest in inventory["frozen_inputs"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise RuntimeError(f"frozen input changed: {name}")
    expected_vectors = (CAMPAIGN / "fixtures/transcript_vectors.json").read_text()
    if expected_vectors != json.dumps(fixture_vectors(), indent=2, sort_keys=True) + "\n":
        raise RuntimeError("unsigned transcript vectors differ from frozen codec")
    return {"baseline_commit": inventory["baseline_commit"], "preserved_files": checked,
            "frozen_inputs": inventory["frozen_inputs"], "status": "PASS"}


def _encode(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _error(call) -> str:
    try:
        call()
        return "ACCEPTED"
    except (AdmissionError, SigningError, TranscriptError, DisputeError) as exc:
        return str(exc)


def _mutation(transcript: Transcript, name: str) -> bytes:
    fields = transcript.to_dict()
    replacements = {
        "protocol": "SHRINCVM-other", "version": 2, "profile": "unrecognized-profile",
        "component_policy": "stateful_only", "network": "signet", "funding_txid": "12" * 32,
        "funding_vout": 1, "destination_script": "0014" + "23" * 20,
        "amount_sat": 100001, "sequence": 4294967292, "contract_id": "different-contract",
        "session_id": "different-session", "claimant": "claimant-C", "challengers": ["watcher-C"],
        "input_value": 3, "program": [["ADD", 4], ["MUL", 2], ["ADD", -1], ["MUL", 5]],
        "claimed_output": 46, "trace_root": "01" * 32, "deadline": 101,
        "signing_key": bytes([int(transcript.signing_key[:2], 16) ^ 1]).hex() + transcript.signing_key[2:],
    }
    fields[name] = replacements[name]
    return _encode(fields)


def run_campaign(reference: Path) -> tuple[dict, dict]:
    integrity = baseline_integrity()
    adapter = ShrincsAdapter(reference)
    ref = adapter.reference
    pair = ref.shrincs_keygen(PUBLIC_SEED, bytes([ref.FXMSS_SHAPE_BALANCED, 2]))
    if isinstance(pair, ref.Err):
        raise RuntimeError("reference key generation failed")
    secret, public = pair
    honest = fixture_transcript()
    false_claim = fixture_transcript(True)
    if honest.signing_key != public.hex():
        raise RuntimeError("fixture key differs from pinned upstream")
    store, anchor = MemoryStore(), TrustedAnchor()
    signer = GuardedSigner(adapter, secret, public, store, anchor)
    empty_image, empty_checkpoint = store.image, anchor.checkpoint
    transcripts = [honest, false_claim, fixture_transcript(session_id="svm02-session-02"),
                   fixture_transcript(session_id="svm02-session-03"), fixture_transcript(session_id="svm02-session-04")]
    names = ["honest", "false_transition", "session2", "session3", "fallback"]
    vectors = []
    signatures = []
    for counter, (name, transcript) in enumerate(zip(names, transcripts)):
        signature = signer.sign(transcript, counter)
        signatures.append(signature)
        vectors.append({"name": name, "counter": counter, "transcript": transcript.to_dict(),
                        "encoded_hex": transcript.encode().hex(), "transcript_sha256": transcript.digest,
                        "signature_hex": signature.hex(), "signature_bytes": len(signature),
                        "signature_sha256": hashlib.sha256(signature).hexdigest(),
                        "component": "stateless" if signature[0] == 255 else "stateful"})
    stateful, false_signature, _, _, fallback_signature = signatures
    fallback = transcripts[-1]

    # A second public test key receives its own isolated stateful signing call.
    other_seed = bytes(x ^ 255 for x in PUBLIC_SEED)
    other_secret, other_public = ref.shrincs_keygen(other_seed, bytes([ref.FXMSS_SHAPE_BALANCED, 2]))
    other_fields = honest.to_dict()
    other_fields["signing_key"] = other_public.hex()
    other_provisional = Transcript.from_dict(other_fields)
    other_tree = TraceTree(other_provisional.context(), execute(other_provisional.context()))
    other_fields.update(trace_root=other_tree.root, claimed_output=other_tree.trace[-1])
    other_transcript = Transcript.from_dict(other_fields)
    other_signature = ref.shrincs_sign(other_transcript.encode(), SIGNING_CONTEXT, other_secret, 0, None)
    if isinstance(other_signature, ref.Err):
        raise RuntimeError("other-key reference signing failed")
    other_vector = {"public_test_seed_hex": other_seed.hex(), "public_key_hex": other_public.hex(),
                    "transcript": other_transcript.to_dict(), "encoded_hex": other_transcript.encode().hex(),
                    "signature_hex": other_signature.hex(), "signature_sha256": hashlib.sha256(other_signature).hexdigest()}

    cases = []
    def record(case_id: str, expected, observed, **detail) -> bool:
        passed = observed == expected
        cases.append({"case_id": case_id, "expected": expected, "observed": observed, "pass": passed, **detail})
        return passed

    def reject_without_mutation(gate: AdmissionGate, encoded: bytes, signature: bytes, now: int = 10) -> dict:
        before = gate.snapshot()
        result = _error(lambda: gate.admit(encoded, signature, now=now))
        after = gate.snapshot()
        return {"rejection": result, "unchanged": before == after, "pass": result != "ACCEPTED" and before == after}

    make_gate = lambda expected=honest: AdmissionGate(adapter, expected, public)
    honest_gate = make_gate()
    admission = honest_gate.admit(honest.encode(), stateful, now=10)
    honest_tree = TraceTree(honest.context(), execute(honest.context()))
    honest_step = admission.game.challenge_step("watcher-B", honest_tree.witness(1), honest_tree.witness(2), 20)
    honest_settlement = admission.game.settle(100)
    record("P01", ["stateful", "STEP_VALID", "SETTLED_CLAIMANT"], [admission.component, honest_step, honest_settlement])

    false_gate = make_gate()
    false_admission = false_gate.admit(false_claim.encode(), false_signature, now=10)
    false_tree = TraceTree(false_claim.context(), (2, 5, 11, 10, 50))
    fraud = false_admission.game.challenge_step("watcher-B", false_tree.witness(1), false_tree.witness(2), 20)
    fraud_settlement = false_admission.game.settle(20)
    record("P02", ["stateful", "FRAUD_PROVED", "SETTLED_CHALLENGER"], [false_admission.component, fraud, fraud_settlement])

    mutation_results = []
    for name in sorted(FIELDS):
        mutated = _mutation(honest, name)
        relation_accepts = adapter.verify(mutated, stateful, public)
        result = reject_without_mutation(make_gate(), mutated, stateful)
        mutation_results.append(record("field:" + name, True, not relation_accepts and result["pass"],
                                       reference_accepts=relation_accepts, admission=result))
    record("P03", True, all(mutation_results), mutated_fields=sorted(FIELDS))

    wrong_message = reject_without_mutation(make_gate(), false_claim.encode(), stateful)
    wrong_key = reject_without_mutation(make_gate(), honest.encode(), other_signature)
    other_key_valid = adapter.verify(other_transcript.encode(), other_signature, other_public)
    own_key_rejected = reject_without_mutation(make_gate(), other_transcript.encode(), other_signature)
    record("P04", True, wrong_message["pass"] and wrong_key["pass"] and other_key_valid and own_key_rejected["pass"],
           wrong_message=wrong_message, wrong_key=wrong_key, other_key_valid=other_key_valid, policy_rejection=own_key_rejected)

    malformed = []
    for name, message, signature in [
        ("empty_signature", honest.encode(), b""), ("truncated_signature", honest.encode(), stateful[:-1]),
        ("extended_signature", honest.encode(), stateful + b"\x00"),
        ("truncated_transcript", honest.encode()[:-1], stateful),
        ("duplicate_key", b'{"protocol":"SHRINCVM",' + honest.encode()[1:], stateful),
        ("noncanonical_whitespace", honest.encode() + b"\n", stateful),
    ]:
        result = reject_without_mutation(make_gate(), message, signature)
        malformed.append(record("malformed:" + name, True, result["pass"], admission=result))
    record("P05", True, all(malformed))

    fresh_false = make_gate().admit(false_claim.encode(), false_signature, now=10).game
    bad_right = Witness(2, 12, false_tree.witness(2).siblings)
    opening_error = _error(lambda: fresh_false.challenge_step("watcher-B", false_tree.witness(1), bad_right, 20))
    record("P06", ["BAD_MEMBERSHIP", "OPEN"], [opening_error, fresh_false.verdict])

    old_calls, old_state = signer.reference_calls, signer.snapshot()
    cached = signer.sign(honest, 0)
    recovered = GuardedSigner(adapter, secret, public, MemoryStore(store.image), TrustedAnchor(anchor.checkpoint))
    recovered_cached = recovered.sign(honest, 0)
    record("P07", True, cached == stateful == recovered_cached and signer.reference_calls == old_calls
           and signer.snapshot() == old_state and recovered.reference_calls == 0,
           signature_sha256=hashlib.sha256(cached).hexdigest())

    consumed_before = signer.snapshot()
    fresh_request = fixture_transcript(session_id="svm02-fresh-conflicting-request")
    used_error = _error(lambda: signer.sign(fresh_request, 0))
    record("P08", True, used_error == "LEAF_ALREADY_BOUND" and signer.reference_calls == old_calls
           and signer.snapshot() == consumed_before, rejection=used_error)

    stale_error = _error(lambda: GuardedSigner(adapter, secret, public, MemoryStore(empty_image), TrustedAnchor(anchor.checkpoint)))
    record("P09", "STORAGE_CHECKPOINT_MISMATCH", stale_error)

    fallback_admission = make_gate(fallback).admit(fallback.encode(), fallback_signature, now=10)
    fallback_mutations = []
    for name in sorted(FIELDS):
        accepted = adapter.verify(_mutation(fallback, name), fallback_signature, public)
        fallback_mutations.append(record("fallback_field:" + name, False, accepted))
    record("P10", True, fallback_admission.component == "stateless" and len(fallback_signature) == 5777
           and signer.snapshot()["consumed_leaves"] == [0, 1, 2, 3] and all(fallback_mutations),
           fallback_signature_bytes=len(fallback_signature), stateless_calls=signer.snapshot()["stateless_calls"])

    modified_sl = public[:16] + bytes([public[16] ^ 1]) + public[17:]
    modified_sf = public[:32] + bytes([public[32] ^ 1]) + public[33:]
    unused_root_outcomes = [adapter.verify(honest.encode(), stateful, modified_sl),
                            adapter.verify(fallback.encode(), fallback_signature, modified_sf)]
    record("P11", [False, False], unused_root_outcomes,
           meaning=["stateful signature under changed stateless root", "stateless signature under changed stateful root"])

    cross_scope = []
    for field in ("contract_id", "session_id"):
        expected = Transcript.decode(_mutation(honest, field))
        rejection = reject_without_mutation(make_gate(expected), honest.encode(), stateful)
        cross_scope.append(record("cross_scope:" + field, True, rejection["pass"], admission=rejection))
    record("P12", True, all(cross_scope))

    # Additional diagnostics preserve the frozen acceptance matrix above.
    settled_before = honest_gate.snapshot()
    settled_again = honest_gate.admit(honest.encode(), stateful, now=200)
    record("D01_valid_cached_admission_after_deadline", True,
           settled_again is admission and honest_gate.snapshot() == settled_before)
    cached_bad = reject_without_mutation(honest_gate, honest.encode(), stateful[:-1], now=200)
    record("D02_verify_before_cached_admission", True, cached_bad["pass"], admission=cached_bad)
    conflicting = reject_without_mutation(honest_gate, false_claim.encode(), false_signature)
    record("D03_valid_conflicting_claim", "SESSION_ALREADY_ADMITTED", conflicting["rejection"], unchanged=conflicting["unchanged"])
    for now, expected in [(90, "ACCEPTED"), (91, "INSUFFICIENT_CHALLENGE_WINDOW"), (100, "INSUFFICIENT_CHALLENGE_WINDOW")]:
        observed = _error(lambda: make_gate().admit(honest.encode(), stateful, now=now))
        record("D04_window:" + str(now), expected, observed)

    forbid = fallback.to_dict()
    forbid["component_policy"] = "stateful_only"
    forbid_transcript = Transcript.from_dict(forbid)
    calls_before = signer.reference_calls
    state_before = signer.snapshot()
    forbidden_result = _error(lambda: signer.sign(forbid_transcript, 4))
    record("D05_forbidden_fallback", True, forbidden_result == "STATELESS_FORBIDDEN"
           and signer.reference_calls == calls_before and signer.snapshot() == state_before, rejection=forbidden_result)

    uncertain_store, uncertain_anchor = MemoryStore(), TrustedAnchor()
    uncertain = GuardedSigner(adapter, secret, public, uncertain_store, uncertain_anchor)
    fault_result = _error(lambda: uncertain.sign(honest, 0, stop_at="after_burn"))
    resumed = GuardedSigner(adapter, secret, public, uncertain_store, uncertain_anchor)
    retry_result = _error(lambda: resumed.sign(honest, 0))
    record("D06_interruption_after_burn", True, fault_result == "INJECTED_AFTER_BURN"
           and retry_result == "UNCERTAIN_OR_RELEASED_LEAF" and uncertain.reference_calls == resumed.reference_calls == 0,
           interruption=fault_result, retry=retry_result)
    after_sign = GuardedSigner(adapter, secret, public, MemoryStore(), TrustedAnchor())
    fault_result = _error(lambda: after_sign.sign(honest, 0, stop_at="after_sign"))
    retry_result = _error(lambda: after_sign.sign(honest, 0))
    record("D07_interruption_after_sign", True, fault_result == "INJECTED_AFTER_SIGN"
           and retry_result == "UNCERTAIN_OR_RELEASED_LEAF" and after_sign.reference_calls == 1,
           interruption=fault_result, retry=retry_result)

    corrupted_image = store.image[:-1] + b"!"
    corrupted_result = _error(lambda: GuardedSigner(adapter, secret, public, MemoryStore(corrupted_image), TrustedAnchor(anchor.checkpoint)))
    record("D08_corrupt_stored_image", "STORAGE_CHECKPOINT_MISMATCH", corrupted_result)
    swapped_result = _error(lambda: GuardedSigner(adapter, other_secret, other_public, MemoryStore(store.image), TrustedAnchor(anchor.checkpoint)))
    record("D09_store_belongs_to_key", "STORAGE_KEY_SCOPE", swapped_result)

    # Whole-anchor rollback deliberately violates the freshness premise.
    rolled = GuardedSigner(adapter, secret, public, MemoryStore(empty_image), TrustedAnchor(empty_checkpoint))
    try:
        rolled.sign(false_claim, 0, stop_at="after_burn")
    except SigningError as exc:
        rolled_result = str(exc)
    else:
        rolled_result = "ACCEPTED"
    record("D10_rollback_of_both_state_and_anchor", True,
           rolled_result == "INJECTED_AFTER_BURN" and rolled.snapshot()["consumed_leaves"] == [0],
           finding="Old state plus old trusted anchor grants a new modeled attempt; external freshness is required.")

    order_ok = True
    for index, event in enumerate(signer.events):
        if event["event"] == "invoke_reference":
            order_ok &= index > 0 and signer.events[index - 1]["event"] == "persist_attempt" and signer.events[index - 1]["counter"] == event["counter"]
    record("D11_persist_before_reference_call", True, order_ok)
    missing_output_state = GuardedSigner(adapter, secret, public, MemoryStore(), TrustedAnchor())
    premature_fallback = _error(lambda: missing_output_state.sign(fallback, 4))
    record("D12_fallback_requires_exhaustion", "STATEFUL_LEAVES_REMAIN", premature_fallback)
    cache_counter_error = _error(lambda: signer.sign(false_claim, 0))
    record("D13_cached_request_wrong_counter", True,
           cache_counter_error == "CACHE_REQUEST_MISMATCH" and signer.reference_calls == old_calls,
           rejection=cache_counter_error,
           origin="Initial P08 probe reached this earlier cache rejection; P08 now uses a fresh conflicting request.")

    required_ids = [case["id"] for case in json.loads((CAMPAIGN / "acceptance.json").read_text())["cases"]]
    by_id = {case["case_id"]: case for case in cases}
    if len(by_id) != len(cases) or set(required_ids) - set(by_id):
        raise RuntimeError("missing or duplicate acceptance cases")
    required_passed = sum(by_id[name]["pass"] for name in required_ids)
    passed = sum(case["pass"] for case in cases)
    report = {
        "schema_version": 1, "campaign": "SHRINCVM-02",
        "status": "PASS_SCOPED_INTEGRATION" if passed == len(cases) else "FAIL",
        "evidence_class": "executed_reference_and_host_integration",
        "source": adapter.provenance, "baseline_integrity": integrity,
        "signing_context_hex": SIGNING_CONTEXT.hex(),
        "required_matrix": {"ids": required_ids, "passed": required_passed, "total": len(required_ids)},
        "counts": {"passed": passed, "total": len(cases), "signed_primary_vectors": len(vectors)},
        "cases": cases, "signer_events": signer.events, "final_signer_state": signer.snapshot(),
        "fraud_witness": {"trace": list(false_tree.trace), "root": false_tree.root,
                          "left": {"index": 1, "value": 5, "siblings": list(false_tree.witness(1).siblings)},
                          "right": {"index": 2, "value": 11, "siblings": list(false_tree.witness(2).siblings)}},
        "qualification": {"reference_signature_admission_tested": True, "durable_hardware_state": False,
                          "external_checkpoint_freshness_assumed": True, "authenticated_challenger_transport": False,
                          "bitcoin_consensus_executed": False, "scheme_security_proved": False, "production_qualified": False},
    }
    fixtures = {"schema_version": 1, "scope": "Public keys; isolated synthetic state histories; no historical per-key non-reuse claim.",
                "public_test_seed_hex": PUBLIC_SEED.hex(), "public_key_hex": public.hex(),
                "source": adapter.provenance, "signing_context_hex": SIGNING_CONTEXT.hex(),
                "vectors": vectors, "other_key": other_vector}
    return report, fixtures
