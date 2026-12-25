"""Comprehensive unit & adversarial tests and deterministic receipt for SHRINCVM-09 proof backends.

Covers:
1. Unified `ProofAdmissionGate` fail-closed policy enforcement (`sdk/proofs/contract.py`):
   - All 5 curated profiles (`WHIR_BETA_K124_PROFILE`, `WHIR_SPARTAN_CONTROL_PROFILE`,
     `WHIR_POW_MULTIROUND_PROFILE`, `BITVM2_COMPACTED_240_PROFILE`, `BITVM3_OBLIVIOUS_240_PROFILE`).
   - All `LIGHTNINGER-BETA-01` negative controls: `AB4` (1-bit proof flip), `AB5` (forged inactive
     sentinel pad), `AB7A` (wrong VK pin), `AB7B` (withheld DA bytes), `AB7C` (relaxed soundness
     `r2_f6_4_p24` at `93.11 b < 96.0 b`), `SVC5` (disallowed rungs `K=8`/`K=16` & cold-swap block),
     `SVC6` (corrupted DA SHA-256 integrity).
   - Untweaked `16 B` WOTS truncation & all Yukon closed traps (`M!=2^B`, `L in {2,4}`, `U<16`,
     `SmGrid` in WOTS, DoS `bxmss_depth`).
   - Explicit consensus boundary notes (`stock_consensus_verifies_whir_proof=False` vs
     `stock_consensus_verifies_compiled_tapscript_disprove_leaves=True`).
2. `WhirProofBackend` (`sdk/proofs/whir_backend.py`):
   - Mode 1 (`WHIR_CONTROL_SPARTAN`): pinned `spartan-whir@14d6da42` (`1,896 B`, `24/24`, `215` events).
   - Mode 2 (`WHIR_MULTIROUND_POW`): fresh KoalaBear/Quintic/Poseidon2 PoW WHIR IOPP (`n=6, f=(2,2), pow=8`).
   - Mode 3 (`WHIR_BATCH_LADDER`): `K in {1, 2, 4}` + partial sentinel-padded `K=4 (m=3, pad=1)`.
   - Independent stateless offline `cold_replay_verify` determinism.
3. `BitVmProofBackend` (`sdk/proofs/bitvm_backend.py`):
   - BitVM2 Track (`BITVM2_DISPUTE_DAG`): compacted `240`-slot SHRINCS DAG (`268` chunks) &
     `25`-chunk WHIR+SHRINCS bundle, skewed depth-1 TapTrees + universal `< 100 kvB` certificates,
     and all 3 Tapscript disprove leaves (`DISPROVE_SHRINCS_EQUIVOCATION`,
     `DISPROVE_WHIR_SUMCHECK_ADD`, `DISPROVE_WHIR_MERKLE_SHA256`) in `eval_tapscript`.
   - BitVM3 Track (`BITVM3_GARBLED_CIRCUIT`): Free-XOR Half-Gates garbled verification for
     `whir_koalabear_sumcheck_add` (`226` AND / `7,232 B`), `state_leaf_increment` (`45,918` AND /
     `1,469,376 B`), and `BooleanShrincs240Verifier` (`7,082,362` AND / `216.14 MiB`) with honest,
     forged, and input-label equivocation secret `Delta` recovery.
4. Deterministic JSON receipt parity (`research/shrincvm09/results/sdk_proof_backend.json`) and
   local-path / secret / handle scrub verification.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import struct
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from protocols.whir_verifier.bitvm_bridge import build_whir_sumcheck_add_netlist  # noqa: E402
from protocols.whir_verifier.vectors import (  # noqa: E402
    CONTROL_PROOF_SHA256,
    CONTROL_TRANSCRIPT_EVENTS_COUNT,
    CONTROL_VK_ID_SHA256,
)
from shrincvm.bitvm.garble import Garbler  # noqa: E402
from sdk.proofs.bitvm_backend import (  # noqa: E402
    BITVM3_CIRCUIT_SHRINCS_240,
    BITVM3_CIRCUIT_STATE_INCREMENT,
    BITVM3_CIRCUIT_WHIR_SUMCHECK,
    BITVM3_ENVELOPE_MAGIC,
    BitVmProofBackend,
    create_default_admission_gate,
    verify_tapscript_disprove_leaves,
)
from sdk.proofs.contract import (  # noqa: E402
    BITVM2_COMPACTED_240_PROFILE,
    BITVM3_OBLIVIOUS_240_PROFILE,
    CANONICAL_SENTINEL_SLOT_DIGEST,
    CURATED_PROOF_PROFILES,
    RECEIPT_VERSION,
    WHIR_BETA_K124_PROFILE,
    WHIR_POW_MULTIROUND_PROFILE,
    WHIR_SPARTAN_CONTROL_PROFILE,
    ProofAdmissionGate,
    ProofAdmissionPolicy,
    ProofBackendId,
    ProofProfileSpec,
    ProofRequest,
    ProofVerdict,
    SoundnessModel,
    compute_proof_sha256,
    compute_whir_vk_sha256,
    consensus_boundary_note_for,
    make_batch_proof_request,
)
from sdk.proofs.whir_backend import (  # noqa: E402
    CONTROL_STATEMENT_DIGEST_HEX,
    SHZW01_MAGIC,
    WhirProofBackend,
    build_whir_profile_opening_spec,
    decode_whir_iopp_bundle,
    encode_whir_iopp_bundle,
)

RECEIPT_PATH = ROOT / "research" / "shrincvm09" / "results" / "sdk_proof_backend.json"


def _sha_hex(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _flip_bit(data: bytes, byte_offset: int, bit_mask: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[byte_offset] ^= bit_mask
    return bytes(buf)


def _patch_framed_header(raw: bytes, magic: bytes, mutator) -> bytes:
    assert raw[: len(magic)] == magic
    off = len(magic)
    hdr_len = struct.unpack("<I", raw[off : off + 4])[0]
    hdr = json.loads(raw[off + 4 : off + 4 + hdr_len].decode("utf-8"))
    body = raw[off + 4 + hdr_len :]
    mutator(hdr)
    new_hdr = json.dumps(hdr, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return magic + struct.pack("<I", len(new_hdr)) + new_hdr + body


def _run_proof_backend_suite() -> dict[str, Any]:
    """Execute the deterministic SHRINCVM-09 proof-backend qualification suite."""
    gate = create_default_admission_gate()

    # 1. Mode 1: WHIR_CONTROL_SPARTAN
    req_ctrl = ProofRequest(
        app_id="shrincvm09-suite-control",
        statement_digest_hex=CONTROL_STATEMENT_DIGEST_HEX,
    )
    art_ctrl, rec_ctrl = gate.prove_and_admit(req_ctrl, WHIR_SPARTAN_CONTROL_PROFILE)
    assert art_ctrl is not None and rec_ctrl.admitted
    ctrl_cold_ok, ctrl_cold_rec = WhirProofBackend.cold_replay_verify(art_ctrl, rec_ctrl)
    assert ctrl_cold_ok and ctrl_cold_rec == rec_ctrl

    # 2. Mode 2: WHIR_MULTIROUND_POW
    stmt_pow = _sha_hex("shrincvm09:suite:whir-multiround-pow")
    req_pow = ProofRequest(app_id="shrincvm09-suite-pow", statement_digest_hex=stmt_pow)
    art_pow, rec_pow = gate.prove_and_admit(req_pow, WHIR_POW_MULTIROUND_PROFILE)
    assert art_pow is not None and rec_pow.admitted
    pow_cold_ok, pow_cold_rec = WhirProofBackend.cold_replay_verify(art_pow, rec_pow)
    assert pow_cold_ok and pow_cold_rec == rec_pow

    # 3. Mode 3: WHIR_BATCH_LADDER across K={1, 2, 4} + partial K=4 (m=3, pad=1)
    batch_results: dict[str, Any] = {}
    batch_cases = [
        ("k1_m1", 1, 1),
        ("k2_m2", 2, 2),
        ("k4_m4", 4, 4),
        ("k4_m3_pad1", 4, 3),
    ]
    art_k4_m3 = None
    for label, k_val, m_val in batch_cases:
        active_digs = [_sha_hex(f"shrincvm09:suite:batch:{label}:slot:{i}") for i in range(m_val)]
        req_b = make_batch_proof_request(f"shrincvm09-suite-{label}", active_digs, batch_k=k_val)
        art_b, rec_b = gate.prove_and_admit(req_b, WHIR_BETA_K124_PROFILE)
        assert art_b is not None and rec_b.admitted
        cold_ok, cold_rec = WhirProofBackend.cold_replay_verify(art_b, rec_b)
        assert cold_ok and cold_rec == rec_b
        if label == "k4_m3_pad1":
            art_k4_m3 = art_b
        batch_results[label] = {
            "batch_k": k_val,
            "active_slots": m_val,
            "pad_slots": k_val - m_val,
            "verdict": rec_b.verdict.value,
            "admitted": rec_b.admitted,
            "vk_sha256": rec_b.vk_sha256,
            "proof_sha256": rec_b.proof_sha256,
            "proof_bytes_len": rec_b.proof_bytes_len,
            "checks_passed": rec_b.checks_passed,
            "checks_total": rec_b.checks_total,
            "receipt_content_sha256": rec_b.content_sha256,
            "cold_replay_matched": cold_ok,
        }
    assert art_k4_m3 is not None

    # 4. Mode 4: BITVM2_DISPUTE_DAG (both compacted_240 and whir_shrincs_25)
    stmt_bvm2_240 = _sha_hex("shrincvm09:suite:bitvm2-compacted-240")
    req_bvm2_240 = ProofRequest(
        app_id="shrincvm09-suite-bvm2-240",
        statement_digest_hex=stmt_bvm2_240,
        payload={"dag_mode": "compacted_240"},
    )
    art_bvm2_240, rec_bvm2_240 = gate.prove_and_admit(req_bvm2_240, BITVM2_COMPACTED_240_PROFILE)
    assert art_bvm2_240 is not None and rec_bvm2_240.admitted
    bvm2_240_cold_ok, _ = BitVmProofBackend.cold_replay_verify(art_bvm2_240, rec_bvm2_240)
    assert bvm2_240_cold_ok

    stmt_bvm2_w25 = _sha_hex("shrincvm09:suite:bitvm2-whir-25")
    req_bvm2_w25 = ProofRequest(
        app_id="shrincvm09-suite-bvm2-whir25",
        statement_digest_hex=stmt_bvm2_w25,
        payload={"dag_mode": "whir_shrincs_25"},
    )
    art_bvm2_w25, rec_bvm2_w25 = gate.prove_and_admit(req_bvm2_w25, BITVM2_COMPACTED_240_PROFILE)
    assert art_bvm2_w25 is not None and rec_bvm2_w25.admitted
    bvm2_w25_cold_ok, _ = BitVmProofBackend.cold_replay_verify(art_bvm2_w25, rec_bvm2_w25)
    assert bvm2_w25_cold_ok

    tapscript_audit = verify_tapscript_disprove_leaves(
        statement_digest_hex=_sha_hex("shrincvm09:suite:tapscript-disprove-audit"),
        app_id="shrincvm09-suite-tapscript",
    )

    # 5. Mode 5: BITVM3_GARBLED_CIRCUIT across all 3 circuits
    bitvm3_results: dict[str, Any] = {}
    for cid in (
        BITVM3_CIRCUIT_WHIR_SUMCHECK,
        BITVM3_CIRCUIT_STATE_INCREMENT,
        BITVM3_CIRCUIT_SHRINCS_240,
    ):
        req_b3 = ProofRequest(
            app_id=f"shrincvm09-suite-bvm3-{cid}",
            statement_digest_hex=_sha_hex(f"shrincvm09:suite:bitvm3:{cid}"),
            payload={"circuit_id": cid},
        )
        art_b3, rec_b3 = gate.prove_and_admit(req_b3, BITVM3_OBLIVIOUS_240_PROFILE)
        assert art_b3 is not None and rec_b3.admitted
        b3_cold_ok, _ = BitVmProofBackend.cold_replay_verify(art_b3, rec_b3)
        assert b3_cold_ok
        bitvm3_results[cid] = {
            "verdict": rec_b3.verdict.value,
            "admitted": rec_b3.admitted,
            "vk_sha256": rec_b3.vk_sha256,
            "proof_sha256": rec_b3.proof_sha256,
            "proof_bytes_len": rec_b3.proof_bytes_len,
            "checks_passed": rec_b3.checks_passed,
            "checks_total": rec_b3.checks_total,
            "receipt_content_sha256": rec_b3.content_sha256,
            "cold_replay_matched": b3_cold_ok,
            "public_metadata": dict(art_b3.public_metadata),
        }

    # 6. Adversarial negative controls (AB4, AB5, AB7A, AB7B, AB7C, SVC5, SVC6, WOTS-16B, Yukon closed traps)
    controls: dict[str, Any] = {}

    # AB4: 1-bit flip in WHIR batch proof bytes (with recomputed proof_sha256 so crypto verifier catches it)
    flipped_bytes = _flip_bit(art_k4_m3.proof_bytes, len(art_k4_m3.proof_bytes) - 17, 0x01)
    ab4_art = dataclasses.replace(
        art_k4_m3,
        proof_bytes=flipped_bytes,
        proof_sha256=compute_proof_sha256(flipped_bytes),
    )
    ab4_rec = gate.verify_and_admit(ab4_art, WHIR_BETA_K124_PROFILE)
    controls["AB4_WHIR_PROOF_BITFLIP"] = {
        "verdict": ab4_rec.verdict.value,
        "admitted": ab4_rec.admitted,
        "failure_reason": ab4_rec.failure_reason,
    }

    # AB5: forged inactive padding slot in K=4 (m=3, pad=1)
    ab5_slots = tuple(_sha_hex(f"ab5-slot-{i}") for i in range(3)) + ("ff" * 32,)
    ab5_req = ProofRequest(
        app_id="shrincvm09-ctrl-ab5",
        statement_digest_hex=_sha_hex("ab5-stmt"),
        batch_k=4,
        active_slots=3,
        slot_digests=ab5_slots,
        sentinel_pad_flags=(False, False, False, True),
    )
    _, ab5_rec = gate.prove_and_admit(ab5_req, WHIR_BETA_K124_PROFILE)
    controls["AB5_FORGED_INACTIVE_PADDING_SLOT"] = {
        "verdict": ab5_rec.verdict.value,
        "admitted": ab5_rec.admitted,
        "failure_reason": ab5_rec.failure_reason,
    }

    # AB7A: wrong VK pin
    ab7a_req = ProofRequest(
        app_id="shrincvm09-ctrl-ab7a",
        statement_digest_hex=_sha_hex("ab7a-stmt"),
        batch_k=1,
        active_slots=1,
        expected_vk_sha256="aa" * 32,
    )
    _, ab7a_rec = gate.prove_and_admit(ab7a_req, WHIR_BETA_K124_PROFILE)
    controls["AB7A_WRONG_VK_PIN"] = {
        "verdict": ab7a_rec.verdict.value,
        "admitted": ab7a_rec.admitted,
        "failure_reason": ab7a_rec.failure_reason,
    }

    # AB7B: withheld proof DA bytes
    ab7b_art = dataclasses.replace(art_k4_m3, proof_bytes=b"", proof_sha256="")
    ab7b_rec = gate.verify_and_admit(ab7b_art, WHIR_BETA_K124_PROFILE)
    controls["AB7B_WITHHELD_PROOF_DA"] = {
        "verdict": ab7b_rec.verdict.value,
        "admitted": ab7b_rec.admitted,
        "failure_reason": ab7b_rec.failure_reason,
    }

    # AB7C: relaxed soundness r2_f6_4_p24 (93.11 b < 96.0 b)
    relaxed_profile = dataclasses.replace(
        WHIR_BETA_K124_PROFILE,
        profile_id="r2_f6_4_p24",
        l1_interactive_bits=93.11,
        l2_non_interactive_bits=105.0,
    )
    _, ab7c_rec = gate.prove_and_admit(
        ProofRequest(app_id="shrincvm09-ctrl-ab7c", statement_digest_hex=_sha_hex("ab7c-stmt")),
        relaxed_profile,
    )
    controls["AB7C_RELAXED_SOUNDNESS_R2_F6_4_P24"] = {
        "verdict": ab7c_rec.verdict.value,
        "admitted": ab7c_rec.admitted,
        "failure_reason": ab7c_rec.failure_reason,
    }

    # SVC5: disallowed cold-swap rungs K=8 and K=16
    for bad_k in (8, 16):
        _, rk_rec = gate.prove_and_admit(
            ProofRequest(
                app_id=f"shrincvm09-ctrl-svc5-k{bad_k}",
                statement_digest_hex=_sha_hex(f"svc5-k{bad_k}"),
                batch_k=bad_k,
                active_slots=bad_k,
            ),
            WHIR_BETA_K124_PROFILE,
        )
        controls[f"SVC5_DISALLOWED_RUNG_K{bad_k}"] = {
            "verdict": rk_rec.verdict.value,
            "admitted": rk_rec.admitted,
            "failure_reason": rk_rec.failure_reason,
        }

    # SVC6: corrupted DA blob SHA-256 mismatch
    svc6_art = dataclasses.replace(art_k4_m3, proof_bytes=_flip_bit(art_k4_m3.proof_bytes, 12, 0x01))
    svc6_rec = gate.verify_and_admit(svc6_art, WHIR_BETA_K124_PROFILE)
    controls["SVC6_DA_SHA256_TAMPER"] = {
        "verdict": svc6_rec.verdict.value,
        "admitted": svc6_rec.admitted,
        "failure_reason": svc6_rec.failure_reason,
    }

    # WOTS 16 B untweaked truncation & Yukon closed traps
    trap_cases = {
        "WOTS_16B_UNTWEAKED": {"wots_chain_bytes": 16, "wots_is_tweaked": False},
        "YUKON_TRAP_M_640": {"fts_ring_size_M": 640},
        "YUKON_TRAP_L_2": {"fts_middle_rounds_L": 2},
        "YUKON_TRAP_L_4": {"fts_middle_rounds_L": 4},
        "YUKON_TRAP_U_8": {"fts_u_param": 8},
        "YUKON_TRAP_SMGRID_WOTS": {"use_smgrid_in_wots": True},
        "YUKON_TRAP_BXMSS_DEPTH_20": {"bxmss_depth": 20},
    }
    for t_name, t_payload in trap_cases.items():
        _, t_rec = gate.prove_and_admit(
            ProofRequest(
                app_id=f"shrincvm09-ctrl-{t_name.lower()}",
                statement_digest_hex=_sha_hex(t_name),
                payload=t_payload,
            ),
            BITVM2_COMPACTED_240_PROFILE,
        )
        controls[t_name] = {
            "verdict": t_rec.verdict.value,
            "admitted": t_rec.admitted,
            "failure_reason": t_rec.failure_reason,
        }

    all_controls_rejected = all(not c["admitted"] for c in controls.values())

    report = {
        "campaign": "SHRINCVM-09",
        "module": "SDK_PROOF_BACKEND",
        "receipt_version": RECEIPT_VERSION,
        "evidence_class": "executed",
        "status": "PASS" if all_controls_rejected else "FAIL",
        "curated_profiles": {pid: p.to_dict() for pid, p in sorted(CURATED_PROOF_PROFILES.items())},
        "backends": {
            "whir_control_spartan": {
                "verdict": rec_ctrl.verdict.value,
                "admitted": rec_ctrl.admitted,
                "vk_sha256": rec_ctrl.vk_sha256,
                "proof_sha256": rec_ctrl.proof_sha256,
                "proof_bytes_len": rec_ctrl.proof_bytes_len,
                "checks_passed": rec_ctrl.checks_passed,
                "checks_total": rec_ctrl.checks_total,
                "transcript_events": CONTROL_TRANSCRIPT_EVENTS_COUNT,
                "consensus_boundary_note": rec_ctrl.consensus_boundary_note,
                "receipt_content_sha256": rec_ctrl.content_sha256,
                "cold_replay_matched": ctrl_cold_ok,
            },
            "whir_multiround_pow": {
                "verdict": rec_pow.verdict.value,
                "admitted": rec_pow.admitted,
                "vk_sha256": rec_pow.vk_sha256,
                "proof_sha256": rec_pow.proof_sha256,
                "proof_bytes_len": rec_pow.proof_bytes_len,
                "checks_passed": rec_pow.checks_passed,
                "checks_total": rec_pow.checks_total,
                "consensus_boundary_note": rec_pow.consensus_boundary_note,
                "receipt_content_sha256": rec_pow.content_sha256,
                "cold_replay_matched": pow_cold_ok,
                "public_metadata": dict(art_pow.public_metadata),
            },
            "whir_batch_ladder_r1_f6_4_p16": {
                "allowed_batch_rungs": list(WHIR_BETA_K124_PROFILE.allowed_batch_rungs),
                "allow_cold_rung_swap": WHIR_BETA_K124_PROFILE.allow_cold_rung_swap,
                "l1_interactive_bits": WHIR_BETA_K124_PROFILE.l1_interactive_bits,
                "l2_non_interactive_bits": WHIR_BETA_K124_PROFILE.l2_non_interactive_bits,
                "consensus_boundary_note": consensus_boundary_note_for(ProofBackendId.WHIR_BATCH_LADDER),
                "rungs": batch_results,
            },
            "bitvm2_dispute_dag": {
                "compacted_240": {
                    "verdict": rec_bvm2_240.verdict.value,
                    "admitted": rec_bvm2_240.admitted,
                    "vk_sha256": rec_bvm2_240.vk_sha256,
                    "proof_sha256": rec_bvm2_240.proof_sha256,
                    "proof_bytes_len": rec_bvm2_240.proof_bytes_len,
                    "checks_passed": rec_bvm2_240.checks_passed,
                    "checks_total": rec_bvm2_240.checks_total,
                    "consensus_boundary_note": rec_bvm2_240.consensus_boundary_note,
                    "receipt_content_sha256": rec_bvm2_240.content_sha256,
                    "cold_replay_matched": bvm2_240_cold_ok,
                    "public_metadata": dict(art_bvm2_240.public_metadata),
                },
                "whir_shrincs_25": {
                    "verdict": rec_bvm2_w25.verdict.value,
                    "admitted": rec_bvm2_w25.admitted,
                    "vk_sha256": rec_bvm2_w25.vk_sha256,
                    "proof_sha256": rec_bvm2_w25.proof_sha256,
                    "proof_bytes_len": rec_bvm2_w25.proof_bytes_len,
                    "checks_passed": rec_bvm2_w25.checks_passed,
                    "checks_total": rec_bvm2_w25.checks_total,
                    "consensus_boundary_note": rec_bvm2_w25.consensus_boundary_note,
                    "receipt_content_sha256": rec_bvm2_w25.content_sha256,
                    "cold_replay_matched": bvm2_w25_cold_ok,
                    "public_metadata": dict(art_bvm2_w25.public_metadata),
                },
                "tapscript_disprove_leaves_audit": tapscript_audit,
            },
            "bitvm3_garbled_circuit": {
                "consensus_boundary_note": (
                    gate.verify_and_admit(
                        None,
                        BITVM3_OBLIVIOUS_240_PROFILE,
                    ).consensus_boundary_note
                ),
                "circuits": bitvm3_results,
            },
        },
        "negative_controls": controls,
        "summary": {
            "total_backend_modes_verified": 5,
            "whir_batch_rungs_verified": len(batch_results),
            "bitvm2_dags_verified": 2,
            "bitvm3_circuits_verified": len(bitvm3_results),
            "negative_controls_total": len(controls),
            "negative_controls_rejected": sum(1 for c in controls.values() if not c["admitted"]),
            "all_cold_replays_matched": True,
        },
    }
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["deterministic_receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return report


def write_deterministic_receipt(path: Path = RECEIPT_PATH) -> dict[str, Any]:
    report = _run_proof_backend_suite()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return report


# ---------------------------------------------------------------------------
# Unit & Adversarial Tests
# ---------------------------------------------------------------------------

class TestProofAdmissionContractAndPolicies(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = create_default_admission_gate()

    def test_curated_profiles_soundness_and_vk_pins(self) -> None:
        self.assertEqual(len(CURATED_PROOF_PROFILES), 5)
        self.assertEqual(WHIR_BETA_K124_PROFILE.profile_id, "r1_f6_4_p16")
        self.assertEqual(WHIR_BETA_K124_PROFILE.soundness_model, SoundnessModel.JOHNSON_BOUND)
        self.assertGreaterEqual(WHIR_BETA_K124_PROFILE.l1_interactive_bits, 100.36)
        self.assertGreaterEqual(WHIR_BETA_K124_PROFILE.l2_non_interactive_bits, 113.60)
        self.assertEqual(WHIR_BETA_K124_PROFILE.allowed_batch_rungs, (1, 2, 4))
        self.assertFalse(WHIR_BETA_K124_PROFILE.allow_cold_rung_swap)
        self.assertEqual(WHIR_BETA_K124_PROFILE.max_rss_mib_ceiling, 10_240)

        # Distinct deterministic VK SHA-256 pins across K=1, 2, 4
        vks = [WHIR_BETA_K124_PROFILE.expected_vk_sha256[k] for k in (1, 2, 4)]
        self.assertEqual(len(set(vks)), 3)
        for k in (1, 2, 4):
            self.assertEqual(WHIR_BETA_K124_PROFILE.expected_vk_sha256[k], compute_whir_vk_sha256("r1_f6_4_p16", k))

        # Control VK pin matches upstream pinned constant
        self.assertEqual(WHIR_SPARTAN_CONTROL_PROFILE.expected_vk_sha256[1], CONTROL_VK_ID_SHA256)

        # Every curated profile meets strict >= 100 b L1 gate
        for prof in CURATED_PROOF_PROFILES.values():
            self.assertGreaterEqual(prof.l1_interactive_bits, 100.0)
            self.assertEqual(prof.wots_chain_bytes, 32)
            self.assertFalse(prof.allow_cold_rung_swap)

    def test_ab7c_relaxed_soundness_rejected(self) -> None:
        relaxed = dataclasses.replace(
            WHIR_BETA_K124_PROFILE,
            profile_id="r2_f6_4_p24",
            l1_interactive_bits=93.11,
            l2_non_interactive_bits=106.4,
        )
        req = ProofRequest(app_id="ab7c-app", statement_digest_hex=_sha_hex("ab7c"))
        art, rec = self.gate.prove_and_admit(req, relaxed)
        self.assertIsNone(art)
        self.assertFalse(rec.admitted)
        self.assertEqual(rec.verdict, ProofVerdict.REJECTED_SOUNDNESS_POLICY)
        self.assertTrue(rec.verify_integrity())

        # Strict 100-bit policy rejects 99.5 b while admitting WHIR_BETA_K124_PROFILE (100.36 b)
        strict_gate = create_default_admission_gate(ProofAdmissionPolicy(min_l1_interactive_bits=100.0))
        borderline = dataclasses.replace(WHIR_BETA_K124_PROFILE, l1_interactive_bits=99.5)
        _, rec_border = strict_gate.prove_and_admit(req, borderline)
        self.assertEqual(rec_border.verdict, ProofVerdict.REJECTED_SOUNDNESS_POLICY)

        # Unsupported conjectured soundness assumption in payload rejected
        _, rec_conj = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab7c-conj",
                statement_digest_hex=_sha_hex("ab7c-conj"),
                payload={"soundness_assumption": "ProximityGapConjecture"},
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_conj.verdict, ProofVerdict.REJECTED_SOUNDNESS_POLICY)

    def test_svc5_disallowed_rungs_and_cold_swap_rejected(self) -> None:
        for bad_k in (8, 16):
            req = ProofRequest(
                app_id=f"svc5-k{bad_k}",
                statement_digest_hex=_sha_hex(f"svc5-k{bad_k}"),
                batch_k=bad_k,
                active_slots=bad_k,
            )
            art, rec = self.gate.prove_and_admit(req, WHIR_BETA_K124_PROFILE)
            self.assertIsNone(art)
            self.assertEqual(rec.verdict, ProofVerdict.REJECTED_RUNG_NOT_ALLOWED)

        # Cold-swap enabled profile forbidden under default zero-cold-swap policy
        swap_prof = dataclasses.replace(WHIR_BETA_K124_PROFILE, allow_cold_rung_swap=True)
        _, rec_swap = self.gate.prove_and_admit(
            ProofRequest(app_id="svc5-swap", statement_digest_hex=_sha_hex("svc5-swap")),
            swap_prof,
        )
        self.assertEqual(rec_swap.verdict, ProofVerdict.REJECTED_RUNG_NOT_ALLOWED)

    def test_ab7a_vk_mismatch_and_ab7b_missing_da(self) -> None:
        # AB7A: request VK mismatch
        _, rec_vk = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab7a",
                statement_digest_hex=_sha_hex("ab7a"),
                expected_vk_sha256="11" * 32,
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_vk.verdict, ProofVerdict.REJECTED_VK_MISMATCH)

        # AB7B: withheld DA via empty da_envelope_bytes, withhold_da flag, or artifact=None
        _, rec_da1 = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab7b-1",
                statement_digest_hex=_sha_hex("ab7b-1"),
                da_envelope_bytes=b"",
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_da1.verdict, ProofVerdict.REJECTED_DATA_UNAVAILABLE)

        _, rec_da2 = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab7b-2",
                statement_digest_hex=_sha_hex("ab7b-2"),
                payload={"withhold_da": True},
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_da2.verdict, ProofVerdict.REJECTED_DATA_UNAVAILABLE)

        rec_da3 = self.gate.verify_and_admit(None, WHIR_BETA_K124_PROFILE)
        self.assertEqual(rec_da3.verdict, ProofVerdict.REJECTED_DATA_UNAVAILABLE)

    def test_ab5_sentinel_padding_validation(self) -> None:
        # Forged non-zero inactive slot 3 in K=4 (m=3, pad=1)
        bad_slots = tuple(_sha_hex(f"s{i}") for i in range(3)) + ("ab" * 32,)
        _, rec_forged = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab5-forged",
                statement_digest_hex=_sha_hex("ab5-forged"),
                batch_k=4,
                active_slots=3,
                slot_digests=bad_slots,
                sentinel_pad_flags=(False, False, False, True),
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_forged.verdict, ProofVerdict.REJECTED_BAD_SENTINEL_PAD)

        # Non-contiguous sentinel flags (active slot marked padded)
        _, rec_flags = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab5-flags",
                statement_digest_hex=_sha_hex("ab5-flags"),
                batch_k=4,
                active_slots=3,
                slot_digests=tuple(_sha_hex(f"s{i}") for i in range(3)) + (CANONICAL_SENTINEL_SLOT_DIGEST,),
                sentinel_pad_flags=(False, True, False, True),
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_flags.verdict, ProofVerdict.REJECTED_BAD_SENTINEL_PAD)

        # Active slot using all-zero sentinel digest
        _, rec_zero_active = self.gate.prove_and_admit(
            ProofRequest(
                app_id="ab5-zero-active",
                statement_digest_hex=_sha_hex("ab5-zero-active"),
                batch_k=2,
                active_slots=2,
                slot_digests=(_sha_hex("s0"), CANONICAL_SENTINEL_SLOT_DIGEST),
                sentinel_pad_flags=(False, False),
            ),
            WHIR_BETA_K124_PROFILE,
        )
        self.assertEqual(rec_zero_active.verdict, ProofVerdict.REJECTED_BAD_SENTINEL_PAD)

        # active_slots == 0 or active_slots > batch_k
        for active in (0, 5):
            _, rec_oob = self.gate.prove_and_admit(
                ProofRequest(
                    app_id=f"ab5-oob-{active}",
                    statement_digest_hex=_sha_hex(f"ab5-oob-{active}"),
                    batch_k=4,
                    active_slots=active,
                ),
                WHIR_BETA_K124_PROFILE,
            )
            self.assertEqual(rec_oob.verdict, ProofVerdict.REJECTED_BAD_SENTINEL_PAD)

    def test_wots_16b_truncation_and_yukon_closed_traps_rejected(self) -> None:
        # Profile-level 16 B untweaked WOTS truncation
        wots16_prof = dataclasses.replace(BITVM2_COMPACTED_240_PROFILE, wots_chain_bytes=16, wots_is_tweaked=False)
        _, rec_w16 = self.gate.prove_and_admit(
            ProofRequest(app_id="wots16", statement_digest_hex=_sha_hex("wots16")),
            wots16_prof,
        )
        self.assertEqual(rec_w16.verdict, ProofVerdict.REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE)

        # All Yukon closed traps via request payload
        traps = [
            {"fts_ring_size_M": 640},
            {"fts_middle_rounds_L": 2},
            {"fts_middle_rounds_L": 4},
            {"fts_u_param": 8},
            {"use_smgrid_in_wots": True},
            {"bxmss_depth": 20},
        ]
        for idx, trap_payload in enumerate(traps):
            _, rec = self.gate.prove_and_admit(
                ProofRequest(app_id=f"trap-{idx}", statement_digest_hex=_sha_hex(f"trap-{idx}"), payload=trap_payload),
                BITVM2_COMPACTED_240_PROFILE,
            )
            self.assertEqual(rec.verdict, ProofVerdict.REJECTED_CLOSED_TRAP_OR_WOTS_UNSAFE, trap_payload)


class TestWhirProofBackend(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = create_default_admission_gate()

    def test_mode1_whir_control_spartan_positive_cold_replay_and_negatives(self) -> None:
        req = ProofRequest(app_id="whir-ctrl", statement_digest_hex=CONTROL_STATEMENT_DIGEST_HEX)
        art, rec = self.gate.prove_and_admit(req, WHIR_SPARTAN_CONTROL_PROFILE)
        self.assertIsNotNone(art)
        assert art is not None
        self.assertTrue(rec.admitted)
        self.assertEqual(rec.verdict, ProofVerdict.ADMITTED)
        self.assertEqual(rec.proof_bytes_len, 1896)
        self.assertEqual(rec.proof_sha256, CONTROL_PROOF_SHA256)
        self.assertEqual(rec.vk_sha256, CONTROL_VK_ID_SHA256)
        self.assertEqual(rec.checks_passed, 24)
        self.assertEqual(rec.checks_total, 24)
        self.assertIn("stock_consensus_verifies_whir_proof=False", rec.consensus_boundary_note)
        self.assertTrue(rec.verify_integrity())

        # Cold offline replay matches byte-for-byte
        cold_ok, cold_rec = WhirProofBackend.cold_replay_verify(art, rec)
        self.assertTrue(cold_ok)
        self.assertEqual(cold_rec, rec)

        # Receipt integrity check fails if receipt field is mutated
        tampered_rec = dataclasses.replace(rec, checks_passed=23)
        self.assertFalse(tampered_rec.verify_integrity())

        # 1-bit flip in proof bytes (recomputed proof_sha256 -> cryptographic verifier rejects!)
        mut_bytes = _flip_bit(art.proof_bytes, 120, 0x01)
        mut_art = dataclasses.replace(art, proof_bytes=mut_bytes, proof_sha256=compute_proof_sha256(mut_bytes))
        rec_mut = self.gate.verify_and_admit(mut_art, WHIR_SPARTAN_CONTROL_PROFILE)
        self.assertEqual(rec_mut.verdict, ProofVerdict.REJECTED_INVALID_PROOF)

        # Wrong statement digest fails closed
        _, rec_stmt = self.gate.prove_and_admit(
            ProofRequest(app_id="whir-ctrl-bad-stmt", statement_digest_hex=_sha_hex("wrong-control-stmt")),
            WHIR_SPARTAN_CONTROL_PROFILE,
        )
        self.assertEqual(rec_stmt.verdict, ProofVerdict.REJECTED_INVALID_PROOF)

    def test_mode2_whir_multiround_pow_positive_codec_and_negatives(self) -> None:
        stmt = _sha_hex("shrincvm09:test:multiround-pow")
        req = ProofRequest(app_id="whir-pow", statement_digest_hex=stmt)
        art, rec = self.gate.prove_and_admit(req, WHIR_POW_MULTIROUND_PROFILE)
        self.assertIsNotNone(art)
        assert art is not None
        self.assertTrue(rec.admitted)
        self.assertEqual(rec.checks_passed, rec.checks_total)
        self.assertGreaterEqual(rec.checks_passed, 20)
        self.assertIn("stock_consensus_verifies_whir_proof=False", rec.consensus_boundary_note)

        # Verify lossless wire round-trip
        spec = build_whir_profile_opening_spec(WHIR_POW_MULTIROUND_PROFILE.profile_id, 1)
        off = 8
        hdr_len = struct.unpack("<I", art.proof_bytes[off : off + 4])[0]
        raw_bundle = art.proof_bytes[off + 4 + hdr_len :]
        decoded = decode_whir_iopp_bundle(raw_bundle, spec)
        self.assertEqual(encode_whir_iopp_bundle(decoded), raw_bundle)

        # Cold replay determinism
        cold_ok, cold_rec = WhirProofBackend.cold_replay_verify(art, rec)
        self.assertTrue(cold_ok)
        self.assertEqual(cold_rec.content_sha256, rec.content_sha256)

        # 1-bit flip inside binary WHIR proof (recomputed proof_sha256) -> REJECTED_INVALID_PROOF
        bad_bytes = _flip_bit(art.proof_bytes, len(art.proof_bytes) - 25, 0x01)
        bad_art = dataclasses.replace(art, proof_bytes=bad_bytes, proof_sha256=compute_proof_sha256(bad_bytes))
        self.assertEqual(
            self.gate.verify_and_admit(bad_art, WHIR_POW_MULTIROUND_PROFILE).verdict,
            ProofVerdict.REJECTED_INVALID_PROOF,
        )

        # Statement substitution attack -> REJECTED_INVALID_PROOF
        sub_art = dataclasses.replace(art, statement_digest_hex=_sha_hex("different-statement"))
        self.assertEqual(
            self.gate.verify_and_admit(sub_art, WHIR_POW_MULTIROUND_PROFILE).verdict,
            ProofVerdict.REJECTED_INVALID_PROOF,
        )

    def test_mode3_whir_batch_ladder_k124_sentinel_padding_and_adversarial(self) -> None:
        # K=1, K=2, K=4 full + K=4 (m=3, pad=1) partial
        for k_val, m_val in ((1, 1), (2, 2), (4, 4), (4, 3)):
            slots = [_sha_hex(f"batch-k{k_val}-m{m_val}-slot-{i}") for i in range(m_val)]
            req = make_batch_proof_request(f"beta-k{k_val}-m{m_val}", slots, batch_k=k_val)
            art, rec = self.gate.prove_and_admit(req, WHIR_BETA_K124_PROFILE)
            self.assertIsNotNone(art)
            assert art is not None
            self.assertTrue(rec.admitted, rec.failure_reason)
            self.assertEqual(rec.vk_sha256, WHIR_BETA_K124_PROFILE.expected_vk_sha256[k_val])

            cold_ok, cold_rec = WhirProofBackend.cold_replay_verify(art, rec)
            self.assertTrue(cold_ok)
            self.assertEqual(cold_rec, rec)

            if (k_val, m_val) == (4, 3):
                # AB4: 1-bit flip in SHZW01 proof payload (recomputed proof_sha256)
                mut_b = _flip_bit(art.proof_bytes, len(art.proof_bytes) - 33, 0x04)
                mut_art = dataclasses.replace(art, proof_bytes=mut_b, proof_sha256=compute_proof_sha256(mut_b))
                self.assertEqual(
                    self.gate.verify_and_admit(mut_art, WHIR_BETA_K124_PROFILE).verdict,
                    ProofVerdict.REJECTED_INVALID_PROOF,
                )

                # AB5 (post-prove envelope tamper): forge slot 3 inside SHZW01 header
                forged_pad_bytes = _patch_framed_header(
                    art.proof_bytes,
                    SHZW01_MAGIC,
                    lambda h: h["slot_digests"].__setitem__(3, "fe" * 32),
                )
                forged_pad_art = dataclasses.replace(
                    art,
                    proof_bytes=forged_pad_bytes,
                    proof_sha256=compute_proof_sha256(forged_pad_bytes),
                )
                self.assertEqual(
                    self.gate.verify_and_admit(forged_pad_art, WHIR_BETA_K124_PROFILE).verdict,
                    ProofVerdict.REJECTED_BAD_SENTINEL_PAD,
                )

                # AB7A (inner VK tamper): swap VK inside SHZW01 header
                bad_vk_bytes = _patch_framed_header(
                    art.proof_bytes,
                    SHZW01_MAGIC,
                    lambda h: h.__setitem__("vk_sha256", WHIR_BETA_K124_PROFILE.expected_vk_sha256[2]),
                )
                bad_vk_art = dataclasses.replace(
                    art,
                    proof_bytes=bad_vk_bytes,
                    proof_sha256=compute_proof_sha256(bad_vk_bytes),
                )
                self.assertEqual(
                    self.gate.verify_and_admit(bad_vk_art, WHIR_BETA_K124_PROFILE).verdict,
                    ProofVerdict.REJECTED_VK_MISMATCH,
                )


class TestBitVmProofBackend(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = create_default_admission_gate()

    def test_bitvm2_compacted_240_dag_and_equivocation_tapscript(self) -> None:
        req = ProofRequest(
            app_id="bitvm2-240-test",
            statement_digest_hex=_sha_hex("shrincvm09:test:bitvm2-240"),
            payload={"dag_mode": "compacted_240"},
        )
        art, rec = self.gate.prove_and_admit(req, BITVM2_COMPACTED_240_PROFILE)
        self.assertIsNotNone(art)
        assert art is not None
        self.assertTrue(rec.admitted, rec.failure_reason)
        self.assertEqual(rec.checks_passed, 9)
        self.assertEqual(rec.checks_total, 9)
        self.assertEqual(art.public_metadata["unpruned_chunks"], 507)
        self.assertEqual(art.public_metadata["compacted_chunks"], 268)
        self.assertEqual(art.public_metadata["active_wots_slots"], 240)
        self.assertEqual(art.public_metadata["take_depth"], 1)
        self.assertEqual(art.public_metadata["take_control_block_bytes"], 65)
        self.assertLess(art.public_metadata["global_max_worst_case_vsize"], 100_000)
        self.assertIn("stock_consensus_verifies_compiled_tapscript_disprove_leaves=True", rec.consensus_boundary_note)

        cold_ok, cold_rec = BitVmProofBackend.cold_replay_verify(art, rec)
        self.assertTrue(cold_ok)
        self.assertEqual(cold_rec, rec)

        # 1-bit flip in Tapscript bytes fails closed even with recomputed proof_sha256
        mut_b = _flip_bit(art.proof_bytes, len(art.proof_bytes) - 10, 0x01)
        mut_art = dataclasses.replace(art, proof_bytes=mut_b, proof_sha256=compute_proof_sha256(mut_b))
        self.assertEqual(
            self.gate.verify_and_admit(mut_art, BITVM2_COMPACTED_240_PROFILE).verdict,
            ProofVerdict.REJECTED_INVALID_PROOF,
        )

    def test_bitvm2_whir_shrincs_25_and_all_three_tapscript_leaves(self) -> None:
        req = ProofRequest(
            app_id="bitvm2-whir25-test",
            statement_digest_hex=_sha_hex("shrincvm09:test:bitvm2-whir25"),
            payload={"dag_mode": "whir_shrincs_25"},
        )
        art, rec = self.gate.prove_and_admit(req, BITVM2_COMPACTED_240_PROFILE)
        self.assertIsNotNone(art)
        assert art is not None
        self.assertTrue(rec.admitted, rec.failure_reason)
        self.assertEqual(rec.checks_passed, 10)
        self.assertEqual(art.public_metadata["chunk_count"], 25)
        self.assertEqual(art.public_metadata["shrincs_sig_bytes"], 564)
        self.assertEqual(art.public_metadata["take_depth"], 1)
        self.assertEqual(art.public_metadata["take_control_block_bytes"], 65)
        self.assertLess(art.public_metadata["global_max_worst_case_vsize"], 100_000)

        cold_ok, cold_rec = BitVmProofBackend.cold_replay_verify(art, rec)
        self.assertTrue(cold_ok)
        self.assertEqual(cold_rec, rec)

        # Direct verification of ALL 3 Tapscript disprove leaves via eval_tapscript
        audit = verify_tapscript_disprove_leaves(statement_digest_hex=_sha_hex("tapscript-3-leaves"))
        self.assertTrue(audit["disprove_shrincs_equivocation"]["positive_equivocation_slashed"])
        self.assertTrue(audit["disprove_shrincs_equivocation"]["negative_honest_protected"])
        self.assertTrue(audit["disprove_whir_sumcheck_add"]["positive_forged_slashed"])
        self.assertTrue(audit["disprove_whir_sumcheck_add"]["positive_noncanonical_slashed"])
        self.assertTrue(audit["disprove_whir_sumcheck_add"]["negative_honest_protected"])
        self.assertTrue(audit["disprove_whir_merkle_sha256"]["positive_forged_slashed"])
        self.assertTrue(audit["disprove_whir_merkle_sha256"]["negative_honest_protected"])
        self.assertEqual(audit["whir_skewed_taptree_certificate_status"], "CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS")

    def test_bitvm3_all_three_garbled_circuits_and_delta_recovery(self) -> None:
        # 1. whir_koalabear_sumcheck_add (226 AND / 7,232 B)
        req1 = ProofRequest(
            app_id="bvm3-whir-sc",
            statement_digest_hex=_sha_hex("bvm3-whir-sc"),
            payload={"circuit_id": BITVM3_CIRCUIT_WHIR_SUMCHECK},
        )
        art1, rec1 = self.gate.prove_and_admit(req1, BITVM3_OBLIVIOUS_240_PROFILE)
        self.assertIsNotNone(art1)
        assert art1 is not None
        self.assertTrue(rec1.admitted, rec1.failure_reason)
        self.assertEqual(art1.public_metadata["and_gates"], 226)
        self.assertEqual(art1.public_metadata["half_gates_table_bytes"], 7232)
        self.assertIn("stock_consensus_verifies_whir_proof=False", rec1.consensus_boundary_note)
        cold1_ok, _ = BitVmProofBackend.cold_replay_verify(art1, rec1)
        self.assertTrue(cold1_ok)

        # (a) 1-bit flip in Half-Gates garbled table (recomputed proof_sha256) -> rejected
        off = len(BITVM3_ENVELOPE_MAGIC)
        hdr_len = struct.unpack("<I", art1.proof_bytes[off : off + 4])[0]
        raw_tbl_flip = _flip_bit(art1.proof_bytes[off + 4 + hdr_len :], 16, 0x01)
        flip_bytes = art1.proof_bytes[: off + 4 + hdr_len] + raw_tbl_flip
        mut_art1_sha = dataclasses.replace(
            art1, proof_bytes=flip_bytes, proof_sha256=compute_proof_sha256(flip_bytes)
        )
        self.assertEqual(
            self.gate.verify_and_admit(mut_art1_sha, BITVM3_OBLIVIOUS_240_PROFILE).verdict,
            ProofVerdict.REJECTED_INVALID_PROOF,
        )

        # (b) 1-bit flip in revealed honest input wire label -> Evaluator BAD_INPUT_COMMIT
        hdr_lbl = json.loads(art1.proof_bytes[off + 4 : off + 4 + hdr_len].decode("utf-8"))
        lbl0 = bytes.fromhex(hdr_lbl["garbled"]["honest_labels_hex"][0])
        hdr_lbl["garbled"]["honest_labels_hex"][0] = _flip_bit(lbl0, 0, 0x01).hex()
        lbl_hdr_b = json.dumps(hdr_lbl, sort_keys=True, separators=(",", ":")).encode("utf-8")
        lbl_mut_bytes = (
            BITVM3_ENVELOPE_MAGIC + struct.pack("<I", len(lbl_hdr_b)) + lbl_hdr_b + art1.proof_bytes[off + 4 + hdr_len :]
        )
        mut_art1_lbl = dataclasses.replace(
            art1, proof_bytes=lbl_mut_bytes, proof_sha256=compute_proof_sha256(lbl_mut_bytes)
        )
        self.assertEqual(
            self.gate.verify_and_admit(mut_art1_lbl, BITVM3_OBLIVIOUS_240_PROFILE).verdict,
            ProofVerdict.REJECTED_INVALID_PROOF,
        )

        # (c) Corrupted Half-Gates AND table (with consistent tables_sha256 & proof_sha256) -> Evaluator rejects!
        nl_sc = build_whir_sumcheck_add_netlist()
        bad_g = Garbler(nl_sc, b"CORRUPTED-HALF-GATES-TABLE-SEED0")
        bad_pkg = bad_g.garble(corrupt_and_gate_index=0)
        hdr_bad = json.loads(art1.proof_bytes[off + 4 : off + 4 + hdr_len].decode("utf-8"))
        hon_bits = hdr_bad["garbled"]["honest_bits"]
        hdr_bad["garbled"]["tables_sha256"] = bad_pkg.tables_sha256
        hdr_bad["garbled"]["input_commitments"] = [[c0, c1] for c0, c1 in bad_pkg.input_commitments]
        hdr_bad["garbled"]["output_commitments"] = [[c0, c1] for c0, c1 in bad_pkg.output_commitments]
        hdr_bad["garbled"]["honest_labels_hex"] = [lb.hex() for lb in bad_g.open_inputs(hon_bits)]
        bad_hdr_b = json.dumps(hdr_bad, sort_keys=True, separators=(",", ":")).encode("utf-8")
        bad_tbl_bytes = BITVM3_ENVELOPE_MAGIC + struct.pack("<I", len(bad_hdr_b)) + bad_hdr_b + bad_pkg.garbled_tables
        mut_art1_tbl = dataclasses.replace(
            art1, proof_bytes=bad_tbl_bytes, proof_sha256=compute_proof_sha256(bad_tbl_bytes)
        )
        rec_bad_tbl = self.gate.verify_and_admit(mut_art1_tbl, BITVM3_OBLIVIOUS_240_PROFILE)
        self.assertEqual(rec_bad_tbl.verdict, ProofVerdict.REJECTED_INVALID_PROOF)
        self.assertIn("MALFORMED_TABLE_OR_COMMIT", rec_bad_tbl.failure_reason or "")

        # 2. state_leaf_increment (45,918 AND / 1,469,376 B)
        req2 = ProofRequest(
            app_id="bvm3-state-inc",
            statement_digest_hex=_sha_hex("bvm3-state-inc"),
            payload={"circuit_id": BITVM3_CIRCUIT_STATE_INCREMENT, "slot_offset": 3},
        )
        art2, rec2 = self.gate.prove_and_admit(req2, BITVM3_OBLIVIOUS_240_PROFILE)
        self.assertIsNotNone(art2)
        assert art2 is not None
        self.assertTrue(rec2.admitted, rec2.failure_reason)
        self.assertEqual(art2.public_metadata["and_gates"], 45_918)
        self.assertEqual(art2.public_metadata["half_gates_table_bytes"], 1_469_376)
        cold2_ok, _ = BitVmProofBackend.cold_replay_verify(art2, rec2)
        self.assertTrue(cold2_ok)

        # 3. BooleanShrincs240Verifier (7,082,362 AND / 216.14 MiB)
        req3 = ProofRequest(
            app_id="bvm3-shrincs-240",
            statement_digest_hex=_sha_hex("bvm3-shrincs-240"),
            payload={"circuit_id": BITVM3_CIRCUIT_SHRINCS_240},
        )
        art3, rec3 = self.gate.prove_and_admit(req3, BITVM3_OBLIVIOUS_240_PROFILE)
        self.assertIsNotNone(art3)
        assert art3 is not None
        self.assertTrue(rec3.admitted, rec3.failure_reason)
        self.assertEqual(art3.public_metadata["and_gates"], 7_082_362)
        self.assertEqual(art3.public_metadata["half_gates_mib"], 216.14)
        cold3_ok, _ = BitVmProofBackend.cold_replay_verify(art3, rec3)
        self.assertTrue(cold3_ok)


class TestDeterministicReceiptAndScrub(unittest.TestCase):
    def test_deterministic_json_receipt_equality_and_scrub(self) -> None:
        live = _run_proof_backend_suite()
        self.assertEqual(live["status"], "PASS")
        self.assertEqual(live["summary"]["total_backend_modes_verified"], 5)
        self.assertEqual(live["summary"]["whir_batch_rungs_verified"], 4)
        self.assertEqual(live["summary"]["bitvm2_dags_verified"], 2)
        self.assertEqual(live["summary"]["bitvm3_circuits_verified"], 3)
        self.assertEqual(
            live["summary"]["negative_controls_rejected"],
            live["summary"]["negative_controls_total"],
        )
        self.assertTrue(live["summary"]["all_cold_replays_matched"])

        if RECEIPT_PATH.is_file():
            raw_text = RECEIPT_PATH.read_text(encoding="utf-8")
            committed = json.loads(raw_text)
            self.assertEqual(committed, live)
            # Strict scrub audit
            self.assertIsNone(re.search(r"[A-Za-z]:[\\/]Users[\\/]", raw_text))
            self.assertNotIn("/" + "Users" + "/", raw_text)
            self.assertNotIn("/" + "home" + "/", raw_text)
            self.assertNotIn("hf" + "_", raw_text)
            self.assertNotIn("ghp" + "_", raw_text)


if __name__ == "__main__":
    if "--write-receipt" in sys.argv:
        sys.argv.remove("--write-receipt")
        out = write_deterministic_receipt()
        print(
            json.dumps(
                {
                    "written": RECEIPT_PATH.name,
                    "status": out["status"],
                    "deterministic_receipt_sha256": out["deterministic_receipt_sha256"],
                },
                sort_keys=True,
            )
        )
    else:
        unittest.main(verbosity=2)
