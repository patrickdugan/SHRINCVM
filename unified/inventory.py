"""Exhaustive AST-verified authorization inventory for SHRINCVM-08.

Enumerates every signing, verification, key-management, state-management,
Tapscript, TapTree output, covenant/presigning, dispute/slashing, and
settlement path across all seven implementation subsystems (`src/shrincvm`,
`state`, `protocols/rubin_state`, `protocols/ark`, `protocols/ln_dlc`,
`protocols/utxoref`, `protocols/whir_verifier`) together with consensus-blocked
and unbuilt capabilities (`unsupported`).

Every path is strictly partitioned into one of four classes:
- ``SHRINCS-native``: Pure post-quantum SHRINCS stateful/stateless signatures
  or pure ``OP_SHA256`` hash-based (WOTS/Lamport/SHA-256 preimage/Merkle/WHIR)
  paths with zero classical ECC assumption.
- ``hybrid``: Combines SHRINCS stateful PQ signatures or ``OP_SHA256``
  hashlock/fraud/equivocation leaves with BIP-341 Taproot presigning, Schnorr
  committee/cooperative paths, or ECC output anchors.
- ``classical-required``: Directly requires secp256k1 BIP-340 Schnorr, BIP-341
  Taproot key-path/NUMS output tweaking, or ``OP_CHECKSIG`` under unmodified
  Bitcoin Core 31.1 consensus.
- ``unsupported``: Capabilities blocked by unmodified Bitcoin Core 31.1
  consensus or not yet built/qualified.

Zero external pip dependencies (Python stdlib only).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Sequence

INVENTORY_SCHEMA_VERSION = 1

REQUIRED_SUBSYSTEMS: tuple[str, ...] = (
    "src/shrincvm",
    "state",
    "protocols/rubin_state",
    "protocols/ark",
    "protocols/ln_dlc",
    "protocols/utxoref",
    "protocols/whir_verifier",
)

UNSUPPORTED_SUBSYSTEM = "consensus_and_deployment"

# Regex matching security-relevant public functions & methods across all 7 subsystems.
# Any newly added signing, verification, Tapscript, TapTree, covenant, slashing,
# or settlement entry point matching this pattern must be cataloged in the inventory
# or verification fails with `uncataloged_entry_points`.
ENTRY_POINT_SCAN_PATTERN = re.compile(
    r"(^|_)(sign|verify|keygen|tweak|schnorr|compile_|"
    r"build_.*(taptree|script|tx|template|assert|graph|slash|manifest|vault|commitment)|"
    r"disprove|slash|equivocation|forfeit|finalize_round|operator_finalize|"
    r"challenger_sign|admit|burn|reserve_for_sign|commit_release|commit_state_batch|"
    r"commit_lineage|mark_exhausted|challenge_|settle|accepts_spend|audit|"
    r"open_key|set_counter|advance_state|verify_and_advance|derive_seed|"
    r"reverse_lookup|encode_subaccount|decode_subaccount|signing_mode|"
    r"restore_from_seed|derive_receive|preflight_validate|commit_all_sites|"
    r"resolve_state|garble|open_inputs|taproot_sighash|eval_tapscript|"
    r"emit_wots|certify_taptree|run_.*(regtest|suite|bitvm|campaign)|"
    r"prove_whir|attest_price|announce_contract|cooperative_|unilateral_|"
    r"catch_revoked|create_boarding|spend_oor|create_atomic_forfeit|"
    r"encode_settlement|derive_assertion_nums|derive_reserve_vault|"
    r"find_fraud|extract_.*equivocation|forge_reused|check_witness|"
    r"grind_witness|xonly_pubkey|derive_revocation|derive_release_secret|"
    r"release_commitment|open_embedded_dlc)"
)

# Strictly pure non-authorization getters and binary hash pins whose identifier
# names incidentally match ENTRY_POINT_SCAN_PATTERN.
NON_AUTHORIZATION_AST_HELPERS: frozenset[tuple[str, str]] = frozenset(
    {
        ("src/shrincvm/bitvm/native_bitvm.py", "verify_core_binary_pin"),
        ("state/profiles.py", "LeafSpec.signature_bytes"),
        ("state/profiles.py", "LeafSpec.verify_compressions"),
        ("state/profiles.py", "FxmssProfile.min_signature_bytes"),
        ("state/profiles.py", "FxmssProfile.max_signature_bytes"),
        ("protocols/rubin_state/taproot_state_machine.py", "TaprootStateRecord.settlement_hash"),
        ("protocols/ln_dlc/oracle.py", "PqOracleVote.signature_bytes"),
    }
)


class AuthorizationClass(str, Enum):
    """Strict 4-way partition for every authorization and settlement path."""

    SHRINCS_NATIVE = "SHRINCS-native"
    HYBRID = "hybrid"
    CLASSICAL_REQUIRED = "classical-required"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class ConsensusAssumption:
    """Explicit inherited Bitcoin Core 31.1 consensus, policy, or security assumption."""

    assumption_id: str
    category: str
    title: str
    bip_or_spec: str
    core31_rule: str
    quantum_impact: str
    affected_subsystems: tuple[str, ...]
    mitigation_or_softfork: str
    evidence_class: str
    evidence_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "assumption_id": self.assumption_id,
            "category": self.category,
            "title": self.title,
            "bip_or_spec": self.bip_or_spec,
            "core31_rule": self.core31_rule,
            "quantum_impact": self.quantum_impact,
            "affected_subsystems": list(self.affected_subsystems),
            "mitigation_or_softfork": self.mitigation_or_softfork,
            "evidence_class": self.evidence_class,
            "evidence_ref": self.evidence_ref,
        }


@dataclass(frozen=True)
class AuthorizationPath:
    """Single signing, verification, Tapscript, covenant, or settlement entry point."""

    path_id: str
    subsystem: str
    name: str
    source_file: str | None
    symbol: str | None
    auth_class: AuthorizationClass
    category: str
    mechanism: str
    evidence_class: str
    consensus_assumptions: tuple[str, ...]
    migration_blocker: str | None
    blocker_code: str
    target_architecture: str
    campaign_origin: str
    notes: str
    related_symbols: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "path_id": self.path_id,
            "subsystem": self.subsystem,
            "name": self.name,
            "source_file": self.source_file,
            "symbol": self.symbol,
            "related_symbols": list(self.related_symbols),
            "auth_class": self.auth_class.value,
            "category": self.category,
            "mechanism": self.mechanism,
            "evidence_class": self.evidence_class,
            "consensus_assumptions": list(self.consensus_assumptions),
            "migration_blocker": self.migration_blocker,
            "blocker_code": self.blocker_code,
            "target_architecture": self.target_architecture,
            "campaign_origin": self.campaign_origin,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class InventorySummary:
    """Aggregate counts, subsystem breakdowns, and blocker quantification."""

    total_paths: int
    implemented_path_count: int
    non_native_path_count: int
    counts_by_class: dict[str, int]
    percentages_by_class: dict[str, float]
    counts_by_subsystem: dict[str, int]
    class_by_subsystem: dict[str, dict[str, int]]
    blocker_counts: dict[str, int]
    assumption_count: int
    subsystems_covered: tuple[str, ...]
    all_non_native_have_blockers: bool
    all_non_native_have_target_architecture: bool
    verification_passed: bool | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_paths": self.total_paths,
            "implemented_path_count": self.implemented_path_count,
            "non_native_path_count": self.non_native_path_count,
            "counts_by_class": dict(self.counts_by_class),
            "percentages_by_class": dict(self.percentages_by_class),
            "counts_by_subsystem": dict(self.counts_by_subsystem),
            "class_by_subsystem": {k: dict(v) for k, v in self.class_by_subsystem.items()},
            "blocker_counts": dict(self.blocker_counts),
            "assumption_count": self.assumption_count,
            "subsystems_covered": list(self.subsystems_covered),
            "all_non_native_have_blockers": self.all_non_native_have_blockers,
            "all_non_native_have_target_architecture": self.all_non_native_have_target_architecture,
            "verification_passed": self.verification_passed,
        }


def build_consensus_assumptions() -> list[ConsensusAssumption]:
    """Return the complete catalog of inherited Bitcoin Core 31.1 consensus assumptions."""
    all_subs = REQUIRED_SUBSYSTEMS
    return [
        ConsensusAssumption(
            assumption_id="CA-BIP340-SCHNORR",
            category="cryptographic_primitive",
            title="BIP-340 secp256k1 Schnorr Signatures",
            bip_or_spec="BIP-340",
            core31_rule=(
                "64-byte Schnorr signatures over secp256k1 x-only 32-byte pubkeys verified via "
                "OP_CHECKSIG / OP_CHECKSIGVERIFY and BIP-341 key-path validation."
            ),
            quantum_impact="CRQC-broken (Shor discrete logarithm breaks secp256k1 completely).",
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Retire on-chain OP_CHECKSIG / Schnorr presigning via keypath-less covenants "
                "(OP_CTV / OP_TEMPLATEHASH) and/or native OP_CHECKSHRINCS (BIP-363)."
            ),
            evidence_class="executed",
            evidence_ref="src/shrincvm/bitvm/taproot.py",
        ),
        ConsensusAssumption(
            assumption_id="CA-BIP341-KEYPATH-CRQC",
            category="output_script_consensus",
            title="BIP-341 Taproot Key-Path CRQC Residual (Even Under NUMS)",
            bip_or_spec="BIP-341",
            core31_rule=(
                "Every SegWit v1 P2TR output commits Q = P + H_TapTweak(P || m) * G and unconditionally "
                "permits a 64-byte Schnorr key-path spend directly against Q, even when P is a NUMS "
                "point such as BIP341_NUMS_X or hash-to-curve NUMS."
            ),
            quantum_impact=(
                "CRQC-bypassable: Shor's algorithm extracts d_Q = dlog_G(Q) directly from the "
                "published output key Q (111 vB key-path bypass executed natively in SHRINCVM-05, "
                "SHRINCVM-06, rubin_state, and whir_verifier)."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Activate keypath-less SegWit output class BIP-360 Pay-to-Merkle-Root (P2MR) "
                "committing directly to the TapTree Merkle root without an ECC output key Q."
            ),
            evidence_class="executed",
            evidence_ref="research/shrincvm05/results/native_core31_receipt.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-BIP342-TAPSCRIPT-LIMITS",
            category="tapscript_vm_limits",
            title="BIP-342 Tapscript Stack, Push, and Arithmetic Limits",
            bip_or_spec="BIP-342",
            core31_rule=(
                "Max stack element size <= 520 B; max combined main+alt stack <= 1000 items; "
                "strict MINIMALIF; 4-byte signed CScriptNum arithmetic with no OP_MUL/OP_CAT/OP_XOR; "
                "leaf version 0xC0; OP_SUCCESS reserved for soft-fork upgrades."
            ),
            quantum_impact=(
                "Non-cryptographic VM constraint; forces 548-5,777 B SHRINCS signatures to be "
                "verified via BitVM2 WOTS chunks and 64-round u4-LUT SHA-256 (~65-69 kvB) instead "
                "of single-push native verification, and prevents full Poseidon2/Quintic field math."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Certified compile-time resource bounds (max_push=32<=520, peak_stack=725<=1000) "
                "today; OP_CAT / OP_CHECKSHRINCS / 64-bit script arithmetic soft forks long-term."
            ),
            evidence_class="executed",
            evidence_ref="research/shrincvm06/results/taptree_certificate.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-CORE31-MEMPOOL-STANDARDNESS",
            category="mempool_policy",
            title="Bitcoin Core 31.1.0 Default Mempool Standardness & Weight Ceiling",
            bip_or_spec="Bitcoin Core 31.1.0 policy",
            core31_rule=(
                "MAX_STANDARD_TX_WEIGHT = 400,000 WU (< 100,000 vB); P2TR witness 4:1 discount; "
                "dust threshold and minrelaytxfee enforced by testmempoolaccept."
            ),
            quantum_impact=(
                "Non-cryptographic relay constraint; all single-leaf BitVM2 SHA-256 disprove txs "
                "(65,420-69,143 vB) fit under 100 kvB, while 240-chunk BitVM2 Assert witnesses "
                "require 23 chained Assert txs (491,782 vB total, peak 21,408 vB)."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Active-240 compaction + chained Assert splitting under Core 31.1; native "
                "OP_CHECKSHRINCS or OP_CAT collapses proof tx weight by >100x."
            ),
            evidence_class="executed",
            evidence_ref="research/shrincvm06/results/bitvm_compaction_and_circuits.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-BIP65-CLTV",
            category="timelock_consensus",
            title="BIP-65 Absolute Timelock (OP_CHECKLOCKTIMEVERIFY)",
            bip_or_spec="BIP-65",
            core31_rule=(
                "Enforces tx nLockTime >= script locktime with non-final input sequence (< 0xFFFFFFFF) "
                "for Ark round expiry sweeps, VHTLC refunds, and LN-DLC CET maturity / refund branches."
            ),
            quantum_impact="Non-cryptographic consensus rule (post-quantum neutral).",
            affected_subsystems=("protocols/ark", "protocols/ln_dlc"),
            mitigation_or_softfork="Retained natively under post-quantum Bitcoin consensus.",
            evidence_class="executed",
            evidence_ref="research/shrincvm07/results/ark.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-BIP68-CSV",
            category="timelock_consensus",
            title="BIP-68 / BIP-112 Relative Timelock (OP_CHECKSEQUENCEVERIFY)",
            bip_or_spec="BIP-68 / BIP-112",
            core31_rule=(
                "Enforces relative block-age confirmation depth via tx version >= 2 and input "
                "nSequence for BitVM2 challenge windows (Take), Rubin CSV settle, Ark unilateral "
                "exits, LN-DLC delayed local claims, and UTXORef emergency recovery."
            ),
            quantum_impact=(
                "Non-cryptographic liveness assumption; requires honest watcher / owner inclusion "
                "before the CSV window expires under bounded censorship resistance."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork="Retained natively; production deployments require fee-bumping/anchor analysis.",
            evidence_class="executed",
            evidence_ref="research/shrincvm06/results/native_core31_shrincvm06.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-WOTS-2R-MULTITARGET-FLOOR",
            category="hash_security_floor",
            title="WOTS+C 2/R ROM Security Floor & Untweaked Multi-Target OP_SHA256 Loss",
            bip_or_spec="SHRINCS v0.2.0 / Yukon ROM / Untweaked OP_SHA256 WOTS",
            core31_rule=(
                "Stock Tapscript lacks OP_CAT, so BitVM2 WOTS chains iterate untweaked OP_SHA256 "
                "over 32-byte digests. Under the conservative 2/R chain-collision floor + multi-target "
                "loss, 32 B WOTS provides 237.710 b classical / 118.855 b Grover security (safe), "
                "whereas 16 B truncation drops to 109.710 b classical / 54.855 b Grover (rejected)."
            ),
            quantum_impact=(
                "Grover-bounded hash security: 32 B untweaked WOTS remains >= 118.855 b Grover-safe; "
                "truncating to 16 B without OP_CAT domain tweaks is cryptographically unsafe."
            ),
            affected_subsystems=(
                "src/shrincvm",
                "state",
                "protocols/rubin_state",
                "protocols/whir_verifier",
            ),
            mitigation_or_softfork=(
                "Mandate full 32 B untweaked WOTS digests today (audit_configuration_safety / "
                "discrete_parameter_frontier_audit); activate OP_CAT to permit tweaked compact chains."
            ),
            evidence_class="derived",
            evidence_ref="research/shrincvm06/results/bitvm_compaction_and_circuits.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-MISSING-BIP360-P2MR",
            category="missing_soft_fork",
            title="Absence of Keypath-Less BIP-360 P2MR Output Class",
            bip_or_spec="BIP-360 (draft, not in Core 31.1)",
            core31_rule=(
                "Unmodified Bitcoin Core 31.1 provides no script-tree-only SegWit output without "
                "an ECC internal/output key."
            ),
            quantum_impact="Blocks elimination of the BIP-341 CRQC key-path bypass on L1.",
            affected_subsystems=all_subs,
            mitigation_or_softfork="Activate BIP-360 Pay-to-Merkle-Root (P2MR) soft fork.",
            evidence_class="open",
            evidence_ref="docs/SECURITY_ASSUMPTIONS.md",
        ),
        ConsensusAssumption(
            assumption_id="CA-MISSING-COVENANTS",
            category="missing_soft_fork",
            title="Absence of Native Covenants (OP_CTV / OP_TEMPLATEHASH / OP_CSFS)",
            bip_or_spec="BIP-119 (OP_CTV) / OP_TEMPLATEHASH / BIP-348 (OP_CSFS)",
            core31_rule=(
                "Unmodified Bitcoin Core 31.1 has no transaction-template introspection opcode; "
                "binding an output spend to exact downstream outputs requires presigned BIP-340 "
                "Schnorr signatures (1-of-N committee, 2-of-2 channel/forfeit, N-of-N Ark tree)."
            ),
            quantum_impact=(
                "Forces classical secp256k1 presigning across BitVM2 Assert/Take, Rubin state "
                "transitions, Ark VTXO trees/forfeits, LN-DLC CETs/refunds, and UTXORef graphs."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Activate keypath-less covenant soft fork (OP_CTV / OP_TEMPLATEHASH / OP_TXHASH) "
                "combined with BIP-360 P2MR to retire all ECC presigning keys."
            ),
            evidence_class="open",
            evidence_ref="research/shrincvm07/claims.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-MISSING-OP-CAT",
            category="missing_soft_fork",
            title="Absence of OP_CAT in Bitcoin Core 31.1 Tapscript",
            bip_or_spec="BIP-347 (OP_CAT, not in Core 31.1)",
            core31_rule=(
                "Bitcoin Core 31.1 disables OP_CAT; Tapscript cannot concatenate domain tweaks, "
                "sibling Merkle hashes, or transaction preimages directly inside OP_SHA256."
            ),
            quantum_impact=(
                "Forces untweaked 32 B WOTS chains and ~65-69 kvB 64-round u4-LUT SHA-256 "
                "Tapscripts for SHRINCS F/H/equivocation and WHIR SHA-256 Merkle verification."
            ),
            affected_subsystems=(
                "src/shrincvm",
                "state",
                "protocols/rubin_state",
                "protocols/utxoref",
                "protocols/whir_verifier",
            ),
            mitigation_or_softfork=(
                "Activate OP_CAT soft fork to enable native tweaked WOTS+C, 2-input SHA-256 "
                "Merkle proofs, and compact covenant introspection."
            ),
            evidence_class="open",
            evidence_ref="research/shrincvm06/REPORT.md",
        ),
        ConsensusAssumption(
            assumption_id="CA-MISSING-OP-CHECKSHRINCS",
            category="missing_soft_fork",
            title="Absence of Native OP_CHECKSHRINCS (BIP-363) Consensus Opcode",
            bip_or_spec="BIP-363 SHRINCS v0.2.0 (draft, not in Core 31.1)",
            core31_rule=(
                "Bitcoin Core 31.1 cannot natively validate 548-660 B stateful FXMSS or 5,777 B "
                "stateless SLH-DSA SHRINCS signatures in consensus script; verification must be "
                "offloaded to optimistic BitVM2/BitVM3 disprove graphs or off-chain attestation."
            ),
            quantum_impact=(
                "Does not prevent PQ BitVM2 verification once P2MR + covenants exist, but imposes "
                "multi-tx Assert/Disprove complexity and interactive watcher liveness overhead."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Either activate native OP_CHECKSHRINCS (BIP-363) for direct L1 PQ spends, or pair "
                "BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH for pure PQ BitVM2 without OP_CHECKSHRINCS."
            ),
            evidence_class="open",
            evidence_ref="research/shrincvm05/claims.json",
        ),
        ConsensusAssumption(
            assumption_id="CA-SIGNER-FRESHNESS-NV-BOUNDARY",
            category="hardware_freshness_boundary",
            title="Stateful SHRINCS Signer Non-Rollback & Hardware Monotonic NV Boundary",
            bip_or_spec="SHRINCS Store-then-Sign / Delving #3583/#3666/#3810",
            core31_rule=(
                "Reusing a stateful FXMSS WOTS+C leaf across distinct messages compromises security "
                "and enables permissionless on-chain equivocation slashing. Current WAL (fsync + "
                "O_CREAT|O_EXCL) and 32 B streaming Merkle anchor are host-software primitives."
            ),
            quantum_impact=(
                "State-rollback vulnerability (orthogonal to CRQC): whole-disk VM/snapshot clones "
                "without an external monotonic hardware counter or authenticated quorum can induce "
                "leaf reuse (reproduced in SHRINCVM-01/06 negative controls)."
            ),
            affected_subsystems=all_subs,
            mitigation_or_softfork=(
                "Qualify physical secure-element / TPM monotonic NV counters + multi-site "
                "authenticated quorum + on-chain equivocation slashing bonds."
            ),
            evidence_class="open",
            evidence_ref="docs/SECURITY_ASSUMPTIONS.md",
        ),
    ]


def build_authorization_inventory() -> list[AuthorizationPath]:
    """Build the exhaustive, granular, deterministically ordered authorization inventory."""
    return [
        # =====================================================================
        # SUBSYSTEM 1: src/shrincvm (Core SHRINCS, Authority, Dispute, BitVM)
        # =====================================================================
        AuthorizationPath(
            path_id="SRC-REF-01",
            subsystem="src/shrincvm",
            name="Pinned Upstream SHRINCS v0.2.0 Reference Keygen/Sign/Verify",
            source_file="src/shrincvm/reference.py",
            symbol="verify_reference",
            related_symbols=("load_reference", "run_reference"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="verification",
            mechanism="Pinned upstream shrincs-bip@9a04e765 SHA-256 FXMSS stateful (564 B) & SLH-DSA stateless (5,777 B) reference verifier.",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native (host cryptographic oracle; direct L1 target is BIP-363 OP_CHECKSHRINCS or P2MR+covenant BitVM2).",
            campaign_origin="SHRINCVM-01",
            notes="Verified byte-pinned upstream SHA-256 reference; zero ECC dependency.",
        ),
        AuthorizationPath(
            path_id="SRC-TRANS-01",
            subsystem="src/shrincvm",
            name="Canonical 20-Field SHRINCS Authorization Transcript Codec",
            source_file="src/shrincvm/transcript.py",
            symbol="Transcript.encode",
            related_symbols=("Transcript.decode", "Transcript.context"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Frozen ASCII JSON authorization transcript binding funding outpoint, destination script, program, trace_root, deadline, and 48 B SHRINCS public key.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native canonical signing message format.",
            campaign_origin="SHRINCVM-02",
            notes="All 20 single-field mutations rejected under real stateful & stateless SHRINCS signatures.",
        ),
        AuthorizationPath(
            path_id="SRC-AUTH-01",
            subsystem="src/shrincvm",
            name="Single-Process Hash-Chained Public Burn Journal",
            source_file="src/shrincvm/authority.py",
            symbol="LeafJournal.burn",
            related_symbols=("LeafJournal.release", "LeafJournal.recover"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="state_management",
            mechanism="Hash-chained SHA-256 burn/release/recover journal over stateful leaf indices with external Checkpoint.",
            evidence_class="model-only",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native (superseded in production by state/storage.py DurableStateWAL + hardware monotonic NV).",
            campaign_origin="SHRINCVM-01",
            notes="Model-only single-process authority prototype; explicitly reproduces rollback hazard when checkpoint is cloned.",
        ),
        AuthorizationPath(
            path_id="SRC-SIGN-01",
            subsystem="src/shrincvm",
            name="Guarded Store-then-Sign SHRINCS Signer Wrapper",
            source_file="src/shrincvm/signing.py",
            symbol="GuardedSigner.sign",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Pairs LeafJournal + MemoryStore + TrustedAnchor with pinned upstream shrincs_sign for stateful leaves 0..3 and stateless fallback counter 4.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native (upgraded to DurableStateWAL + asymmetric FXMSS in state/wallet.py).",
            campaign_origin="SHRINCVM-02",
            notes="Zero ECC; enforces burn-before-release ordering against in-memory store.",
        ),
        AuthorizationPath(
            path_id="SRC-INT-01",
            subsystem="src/shrincvm",
            name="SHRINCS Transcript Admission Verification Gate",
            source_file="src/shrincvm/integration.py",
            symbol="AdmissionGate.admit",
            related_symbols=("ShrincsAdapter.verify", "signature_component"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="verification",
            mechanism="Verifies real pinned SHRINCS signature over frozen 20-field canonical ASCII JSON transcript before creating a Dispute.",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native host admission gate.",
            campaign_origin="SHRINCVM-02",
            notes="Rejects all 20 transcript field mutations across both stateful and stateless components.",
        ),
        AuthorizationPath(
            path_id="SRC-DISP-01",
            subsystem="src/shrincvm",
            name="Committed SHA-256 TraceTree Dispute Challenge & Settlement",
            source_file="src/shrincvm/dispute.py",
            symbol="Dispute.challenge_step",
            related_symbols=("Dispute.challenge_boundary", "Dispute.settle", "verify_membership"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Pure SHA-256 Merkle inclusion witness verification for invalid execution step or boundary fraud challenges.",
            evidence_class="model-only",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-committed dispute state transition.",
            campaign_origin="SHRINCVM-01",
            notes="Host dispute state machine with zero ECC dependency.",
        ),
        AuthorizationPath(
            path_id="SRC-DISP-02",
            subsystem="src/shrincvm",
            name="Boolean Spend Policy Gate (pq_required / pq_and_ecc / pq_or_ecc)",
            source_file="src/shrincvm/dispute.py",
            symbol="accepts_spend",
            auth_class=AuthorizationClass.HYBRID,
            category="verification",
            mechanism="Evaluates PQ-only, PQ-AND-ECC, and PQ-OR-ECC boolean spend policies (explicitly demonstrating ECC bypass under pq_or_ecc).",
            evidence_class="model-only",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC"),
            migration_blocker="Models hybrid PQ/ECC spend policy semantics mirroring BIP-341 PQ-OR-ECC key-path residual.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Enforce strict pq_required policy at consensus layer via BIP-360 P2MR.",
            campaign_origin="SHRINCVM-01",
            notes="Explicit negative-control model proving PQ-OR-ECC preserves classical attack surface.",
        ),
        AuthorizationPath(
            path_id="SRC-EXP02-01",
            subsystem="src/shrincvm",
            name="SHRINCVM-02 Transcript & Admission Campaign Runner",
            source_file="src/shrincvm/experiment02.py",
            symbol="run_campaign",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="verification",
            mechanism="Orchestrates GuardedSigner + AdmissionGate + TraceTree dispute replay across all 20 transcript mutation controls.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native host regression suite.",
            campaign_origin="SHRINCVM-02",
            notes="Zero ECC; pure SHRINCS reference + SHA-256 trace verification.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-BOOL-01",
            subsystem="src/shrincvm",
            name="Full Static Boolean Stateful SHRINCS Verifier Circuit (501 SHA-256 Blocks)",
            source_file="src/shrincvm/bitvm/bool_verifier.py",
            symbol="verify_stateful_boolean",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="Zero-host-shortcut Boolean XOR/AND/INV verifier for balanced depth-2 stateful SHRINCS (11,434,868 AND, 501 cached-midstate SHA blocks).",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native oblivious Boolean verifier (compacted to 7.08M AND in state/bitvm_bridge.py).",
            campaign_origin="SHRINCVM-05",
            notes="Matches upstream shrincs_verify on 4/4 real leaves and rejects 16/16 oblivious adversarial negatives.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-GARB-01",
            subsystem="src/shrincvm",
            name="BitVM3 Free-XOR + Half-Gates Garbler & Label Equivocation Slashing",
            source_file="src/shrincvm/bitvm/garble.py",
            symbol="Garbler.garble",
            related_symbols=("Garbler.open_inputs", "Garbler.leak_equivocation_pair", "Evaluator.check_equivocation"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="Actor-isolated Zahur-Rosulek-Evans Free-XOR + Half-Gates SHA-256 garbling, wire label SHA-256 commitments, and exact global Delta recovery on equivocation.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native BitVM3 garbled verifier (cut-and-choose amplification tracked separately as UNSUP-07).",
            campaign_origin="SHRINCVM-05",
            notes="Pure symmetric SHA-256 garbling; zero elliptic-curve operations.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-CHUNK-01",
            subsystem="src/shrincvm",
            name="BitVM2 Untweaked OP_SHA256 WOTS Sign/Verify/Equivocation & 507-Chunk DAG",
            source_file="src/shrincvm/bitvm/chunked_protocol.py",
            symbol="WotsKeypair.sign",
            related_symbols=(
                "verify_wots_signature",
                "verify_wots_equivocation",
                "BitVMOperator.build_assert",
                "BitVMWatcher.audit",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="32-byte untweaked OP_SHA256 Winternitz OTS (w=16 + checksum) committing all 507 SHRINCS+execution DAG chunks with zero-secret watcher audit.",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-based BitVM2 assertion & zero-secret watcher fraud detection.",
            campaign_origin="SHRINCVM-05",
            notes="Zero ECC in WOTS signing/auditing; L1 transaction linking is separately classified in tapscript_compiler.py & native_bitvm.py.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TAP-01",
            subsystem="src/shrincvm",
            name="BIP-340 secp256k1 Schnorr Keygen, Sign, and Verify",
            source_file="src/shrincvm/bitvm/taproot.py",
            symbol="schnorr_sign",
            related_symbols=("schnorr_verify", "xonly_pubkey"),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="signing",
            mechanism="Pure-Python secp256k1 BIP-340 x-only Schnorr signing and verification over tagged challenge hashes.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR",),
            migration_blocker="Bitcoin Core 31.1 consensus requires secp256k1 BIP-340 Schnorr for OP_CHECKSIG and Taproot key-path spending.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Retire BIP-340 Schnorr in favor of BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH and/or native OP_CHECKSHRINCS.",
            campaign_origin="SHRINCVM-05",
            notes="Foundational classical ECC primitive imported by all on-chain regtest protocols.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TAP-02",
            subsystem="src/shrincvm",
            name="BIP-341 Taproot Output Key Tweak, Key-Path Sign & TapTree Builder",
            source_file="src/shrincvm/bitvm/taproot.py",
            symbol="tweak_pubkey",
            related_symbols=("tweak_seckey", "build_taptree"),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="taptree_output",
            mechanism="Computes secp256k1 Taproot output key Q = P + H_TapTweak(P||m)*G, tweaked private key d_Q, and balanced TapTree output.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC", "CA-MISSING-BIP360-P2MR"),
            migration_blocker="BIP-341 requires secp256k1 point tweaking Q = P + H(P||m)*G, exposing every P2TR output to CRQC key-path bypass.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Replace P2TR output tweaking with keypath-less BIP-360 Pay-to-Merkle-Root (P2MR) outputs.",
            campaign_origin="SHRINCVM-05",
            notes="Even with BIP341_NUMS_X internal key, Q remains a secp256k1 curve point vulnerable to Shor's algorithm.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TAP-03",
            subsystem="src/shrincvm",
            name="BIP-341/342 Taproot Sighash Digest Computation",
            source_file="src/shrincvm/bitvm/taproot.py",
            symbol="taproot_sighash",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="signing",
            mechanism="Computes BIP-341 key-path and BIP-342 script-path tagged TapSighash digests consumed exclusively by BIP-340 Schnorr signing.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC"),
            migration_blocker="Sighash computation directly feeds secp256k1 BIP-340 Schnorr signatures on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Bind sighash digests to BIP-363 OP_CHECKSHRINCS or replace interactive signing with OP_CTV/OP_TEMPLATEHASH.",
            campaign_origin="SHRINCVM-05",
            notes="Used across all BitVM2, Rubin, Ark, LN-DLC, UTXORef, and WHIR regtest spend transactions.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-01",
            subsystem="src/shrincvm",
            name="Permissionless BitVM2 Disprove SHRINCS WOTS+C F-Chain Tapscript (67,146 vB)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_disprove_shrincs_f",
            related_symbols=("emit_wots_verify", "U4Sha256Tapscript.compile_compress", "eval_tapscript"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="tapscript",
            mechanism="Pure OP_SHA256 WOTS + 64-round u4-LUT SHA-256 Tapscript leaf proving a forged SHRINCS WOTS+C F link (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-CORE31-MEMPOOL-STANDARDNESS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless Tapscript leaf (compactable via OP_CAT; hosted directly under BIP-360 P2MR).",
            campaign_origin="SHRINCVM-05",
            notes="Mined on Bitcoin Core 31.1 regtest at 67,146 vB (67,130 vB under active-240 skewed TapTree).",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-02",
            subsystem="src/shrincvm",
            name="Permissionless BitVM2 Disprove SHRINCS FXMSS Merkle H-Node Tapscript (68,944 vB)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_disprove_shrincs_h",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="tapscript",
            mechanism="Pure OP_SHA256 WOTS + 64-round u4-LUT SHA-256 Tapscript leaf proving a forged SHRINCS FXMSS Merkle parent node (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-CORE31-MEMPOOL-STANDARDNESS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless Tapscript leaf (compactable via OP_CAT; hosted directly under BIP-360 P2MR).",
            campaign_origin="SHRINCVM-05",
            notes="Mined on Bitcoin Core 31.1 regtest at 68,944 vB.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-03",
            subsystem="src/shrincvm",
            name="Permissionless BitVM2 Disprove SHRINCS H_grind + Sum=240 Tapscript (69,143 vB)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_disprove_shrincs_grind_sum",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="tapscript",
            mechanism="Pure OP_SHA256 WOTS + 64-round u4-LUT SHA-256 Tapscript leaf proving invalid WOTS+C grinding counter or sum!=240 (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-CORE31-MEMPOOL-STANDARDNESS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless Tapscript leaf (compactable via OP_CAT; hosted directly under BIP-360 P2MR).",
            campaign_origin="SHRINCVM-05",
            notes="Mined on Bitcoin Core 31.1 regtest at 69,143 vB.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-04",
            subsystem="src/shrincvm",
            name="Permissionless BitVM2 Disprove SHRINCS sf_root Mismatch Tapscript (1,932 vB)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_disprove_shrincs_root",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="tapscript",
            mechanism="Pure OP_SHA256 WOTS Tapscript leaf proving final FXMSS root != committed sf_root (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless Tapscript leaf hosted directly under BIP-360 P2MR.",
            campaign_origin="SHRINCVM-05",
            notes="Mined on Bitcoin Core 31.1 regtest at 1,932 vB.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-05",
            subsystem="src/shrincvm",
            name="Permissionless BitVM2 Disprove Execution Step MUL 2 Tapscript (1,999 vB)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_disprove_exec_step",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="tapscript",
            mechanism="Pure OP_SHA256 WOTS + arithmetic Tapscript leaf proving a faulty program transition under a valid SHRINCS signature (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless Tapscript leaf hosted directly under BIP-360 P2MR.",
            campaign_origin="SHRINCVM-05",
            notes="Mined on Bitcoin Core 31.1 regtest at 1,999 vB.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-06",
            subsystem="src/shrincvm",
            name="Permissionless BitVM2 Disprove WOTS Equivocation Tapscript (3,717 vB)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_disprove_equivocation",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Pure OP_SHA256 Tapscript leaf proving conflicting BitVM2 WOTS openings on the same chunk key (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless WOTS slashing leaf hosted directly under BIP-360 P2MR.",
            campaign_origin="SHRINCVM-05",
            notes="Mined on Bitcoin Core 31.1 regtest at 3,717 vB (and 750 vB in rubin_state).",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-07",
            subsystem="src/shrincvm",
            name="BitVM2 Assert Tapscript (OP_SHA256 WOTS Commitments + Operator Schnorr)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_assert_wots_script",
            auth_class=AuthorizationClass.HYBRID,
            category="tapscript",
            mechanism="Verifies 32 B OP_SHA256 WOTS chunk openings AND enforces <operator_xonly> OP_CHECKSIG to bind Assert outputs.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP342-TAPSCRIPT-LIMITS", "CA-MISSING-COVENANTS"),
            migration_blocker="Requires <operator_xonly> OP_CHECKSIG for transaction-output binding because Core 31.1 lacks OP_CTV / OP_TEMPLATEHASH.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Replace operator Schnorr gate with BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH covenant binding to the exact Assert output.",
            campaign_origin="SHRINCVM-05",
            notes="Combines PQ hash-based WOTS commitments with classical Schnorr authorization (18,076 vB).",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-TS-08",
            subsystem="src/shrincvm",
            name="BitVM2 Honest Take Timelock Tapscript (CSV + Presigned Committee Schnorr)",
            source_file="src/shrincvm/bitvm/tapscript_compiler.py",
            symbol="compile_take_timelock_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <committee_xonly> OP_CHECKSIG enforcing challenge delay + 1-of-N presigned settlement.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP68-CSV", "CA-MISSING-COVENANTS"),
            migration_blocker="Honest BitVM2 Take settlement relies on presigned BIP-340 Schnorr committee/claimant signature due to missing Bitcoin covenants.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Replace presigned Schnorr Take with CSV + OP_CTV/OP_TEMPLATEHASH output-template lock inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-05",
            notes="Executed natively at 153 vB (balanced) and 137 vB (skewed depth-1) on Bitcoin Core 31.1 regtest; also reused by rubin_state, ln_dlc, and whir_verifier.",
        ),
        AuthorizationPath(
            path_id="SRC-BVM-NAT-01",
            subsystem="src/shrincvm",
            name="End-to-End Native Bitcoin Core 31.1 BitVM2-SHRINCS Contract Graph Suite",
            source_file="src/shrincvm/bitvm/native_bitvm.py",
            symbol="run_native_bitvm_suite",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Executes live Core 31.1 regtest Funding -> Assert (WOTS+Schnorr) -> Honest Take (CSV+Schnorr) / 6 pure-SHA-256 Disprove leaves + Scenario 7 BIP-341 key-path bypass control.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Enclosing P2TR outputs retain BIP-341 key-path CRQC residual (Scenario 7, 111 vB) and Assert/Take linking requires presigned Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="BIP-360 P2MR output containers + OP_CTV/OP_TEMPLATEHASH covenant linking over the existing pure-SHA-256 Disprove leaves.",
            campaign_origin="SHRINCVM-05",
            notes="23/23 tx checks passed on isolated Bitcoin Core 31.1.0 regtest.",
        ),
        # =====================================================================
        # SUBSYSTEM 2: state/ (~600 B Asymmetric SHRINCS Wallet & BitVM Bridge)
        # =====================================================================
        AuthorizationPath(
            path_id="STATE-PROF-01",
            subsystem="state",
            name="Asymmetric Shallow/Deep FXMSS, BXMSS, and UXMSS Keygen & Stateful/Stateless Signing",
            source_file="state/profiles.py",
            symbol="fxmss_profile_keygen",
            related_symbols=(
                "fxmss_profile_sign_stateful",
                "fxmss_profile_sign_stateless",
                "fxmss_profile_verify_stateful",
                "parse_stateful_signature_header",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Curated ~600 B asymmetric FXMSS profiles (WALLET_SINGLE_UTXO_600, CONTRACT_BITVM_600, WALLET_ACTIVE_600, WALLET_BIPOLAR_DEEP) 100% compatible with unmodified upstream shrincs_verify.",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native PQ signature engine (direct L1 spend target: BIP-363 OP_CHECKSHRINCS).",
            campaign_origin="SHRINCVM-06",
            notes="Zero ECC; produces 548-660 B stateful signatures and 5,777 B stateless SLH-DSA fallback.",
        ),
        AuthorizationPath(
            path_id="STATE-PROF-02",
            subsystem="state",
            name="FXMSS Configuration & Yukon 2/R / Untweaked Multi-Target Security Auditor",
            source_file="state/profiles.py",
            symbol="audit_configuration_safety",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="verification",
            mechanism="Programmatically enforces Yukon 2/R ROM chain floor, rejects unsafe 16 B untweaked WOTS truncation, and blocks all 6 closed Yukon/Delving traps.",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native cryptographic parameter safety gate.",
            campaign_origin="SHRINCVM-06",
            notes="Zero ECC; enforces exact discrete parameter safety.",
        ),
        AuthorizationPath(
            path_id="STATE-DERIV-01",
            subsystem="state",
            name="Seed-Bound SHRINCS Key Derivation, Feistel Reverse Lookup & Masked OP_RETURN Recovery",
            source_file="state/derivation.py",
            symbol="DeterministicKeyDeriver.derive_seed48",
            related_symbols=(
                "DeterministicKeyDeriver.reverse_lookup_pk_seed",
                "DeterministicKeyDeriver.encode_subaccount_announcement",
                "DeterministicKeyDeriver.decode_subaccount_announcement",
                "SubaccountPolicyState.signing_mode_for_subaccount",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="key_management",
            mechanism="HMAC-SHA256 deterministic 48-byte seed derivation, 6-round Feistel PRP O(1) self-explaining pk_seed lookup, and 44 B seed-masked HMAC-authenticated OP_RETURN subaccount announcements (Delving #3583/#3666/#3810).",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native deterministic HD derivation and stateless-recovery policy engine.",
            campaign_origin="SHRINCVM-06",
            notes="Zero ECC; eliminates BXMSS depth-24 scanning DoS via O(1) Feistel inversion.",
        ),
        AuthorizationPath(
            path_id="STATE-STOR-01",
            subsystem="state",
            name="Contract-Scoped Durable Store-then-Sign Fsync WAL & Exclusive Lock",
            source_file="state/storage.py",
            symbol="DurableStateWAL.reserve_for_sign",
            related_symbols=(
                "DurableStateWAL.commit_release",
                "DurableStateWAL.mark_exhausted_durable",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="state_management",
            mechanism="O_CREAT|O_EXCL lockfile + fsync'd JSONL Store-then-Sign lease journal binding each leaf slot to a ContractScope digest and escalating crash-stranded primaries to asymmetric reserve leaves.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native durable WAL paired with future hardware secure-element monotonic NV counter.",
            campaign_origin="SHRINCVM-06",
            notes="Software durability executed on local filesystem; whole-disk hardware rollback resistance tracked in UNSUP-06.",
        ),
        AuthorizationPath(
            path_id="STATE-STOR-02",
            subsystem="state",
            name="Authenticated Multi-Site State Quorum (Rollback & Forged-Site Resilience)",
            source_file="state/storage.py",
            symbol="RedundantStateQuorum.commit_all_sites",
            related_symbols=("RedundantStateQuorum.verify_envelope", "RedundantStateQuorum.resolve_state"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="state_management",
            mechanism="HMAC-SHA256 authenticated counter envelopes replicated across n independent sites, rejecting rolled-back and tampered-counter DoS replicas.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native multi-site quorum state freshness.",
            campaign_origin="SHRINCVM-06",
            notes="Pure symmetric HMAC-SHA256 quorum; zero ECC.",
        ),
        AuthorizationPath(
            path_id="STATE-CACHE-01",
            subsystem="state",
            name="Public FXMSS Tree Cache & O(h) BDS Auth-Path Integrity Verification",
            source_file="state/caching.py",
            symbol="FxmsTreeCache.verify_cache_integrity",
            related_symbols=("FxmsTreeCache.build", "BdsTraversalState.advance"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="key_management",
            mechanism="Stores only public SHA-256 FXMSS Merkle nodes (zero secret key material), verified against sf_root on load, delivering 17.31x-64.44x signing speedup.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native signing acceleration cache.",
            campaign_origin="SHRINCVM-06",
            notes="Bit-exact across all asymmetric profiles and 16/16 BXMSS-4 BDS traversal steps.",
        ),
        AuthorizationPath(
            path_id="STATE-OFFLOAD-01",
            subsystem="state",
            name="Height-27 Packed Sparse Merkle Host State Offload & 32 B Streaming Anchor",
            source_file="state/merkle_offload.py",
            symbol="StreamingHardwareStateAnchor.verify_and_advance_stream",
            related_symbols=("PackedSparseMerkleState.open_key", "PackedSparseMerkleState.set_counter"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="state_management",
            mechanism="p=32 packed sparse SHA-256 Merkle tree (2^32 keys) verified in O(1) RAM against a single 32-byte hardware root anchor with monotonic counter transitions.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native constant-RAM device anchor (awaiting physical secure-element NV silicon qualification).",
            campaign_origin="SHRINCVM-06",
            notes="Pure SHA-256 streaming verifier; zero ECC.",
        ),
        AuthorizationPath(
            path_id="STATE-WAL-01",
            subsystem="state",
            name="Turnkey ~600 B SHRINCS Wallet Lifecycle & Leaf-Reuse Equivocation Detector",
            source_file="state/wallet.py",
            symbol="ShrincsWalletStateManager.sign_spend",
            related_symbols=(
                "ShrincsWalletStateManager.restore_from_seed",
                "ShrincsWalletStateManager.derive_receive_address",
                "ShrincsWalletStateManager.reverse_lookup_pubkey",
                "detect_shrincs_equivocation",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Combines deterministic seed derivation, public tree cache, DurableStateWAL crash-reserve escalation, stateless fallback on exhaustion, and WOTS+C leaf-reuse equivocation proof extraction.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native single-wallet PQ signing lifecycle.",
            campaign_origin="SHRINCVM-06",
            notes="Zero ECC; forms the foundation for SHRINCVM-08 unified lifecycle.",
        ),
        AuthorizationPath(
            path_id="STATE-WAL-02",
            subsystem="state",
            name="PSBT All-or-None Multi-Method Coordinator (SHRINCS + Classical Schnorr)",
            source_file="state/wallet.py",
            symbol="PsbtAllOrNoneCoordinator.preflight_validate",
            related_symbols=("PsbtAllOrNoneCoordinator.verify_psbt_completeness",),
            auth_class=AuthorizationClass.HYBRID,
            category="signing",
            mechanism="Enforces atomic preflight & completeness across mixed PSBT inputs requiring both stateful SHRINCS signatures and classical BIP-340 / P-521 Schnorr signatures (Delving #3864).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-SIGNER-FRESHNESS-NV-BOUNDARY"),
            migration_blocker="Coordinates hybrid transitional PSBTs containing classical BIP-340 inputs alongside SHRINCS inputs.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Pure PQ PSBT signing once all spend inputs migrate to BIP-360 P2MR / BIP-363 SHRINCS outputs.",
            campaign_origin="SHRINCVM-06",
            notes="Prevents burning stateful SHRINCS leaves when co-signing classical inputs fail preflight.",
        ),
        AuthorizationPath(
            path_id="STATE-BVM-01",
            subsystem="state",
            name="ShrincsStateBatchV1 Ordered Lineage Commit, Audit & Garbled Monotonic Increment",
            source_file="state/bitvm_bridge.py",
            symbol="commit_state_batch",
            related_symbols=("audit_state_batch", "run_garbled_state_increment_demo"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="SHA-256 ordered state-continuity batch commitment catching 6/6 tamper modes plus a 45,918-AND BitVM3 garbled monotonic state-leaf increment circuit.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native state lineage & garbled monotonic counter proof.",
            campaign_origin="SHRINCVM-06",
            notes="Reused across Ark OOR lineages and UTXORef V2 checkpoint batches.",
        ),
        AuthorizationPath(
            path_id="STATE-BVM-02",
            subsystem="state",
            name="Active-240 Compacted BitVM2 DAG & Oblivious 7.08M-AND BooleanShrincs240Verifier",
            source_file="state/bitvm_bridge.py",
            symbol="BooleanShrincs240Verifier.verify",
            related_symbols=("verify_active_240_schedule", "discrete_parameter_frontier_audit"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="Exploits exact WOTS+C constant-sum=240 invariant to compact BitVM2 DAG to 268 chunks (-47.14%) and oblivious Boolean verifier to 7,082,362 AND / 216.14 MiB Half-Gates (-38.06%).",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR", "CA-CORE31-MEMPOOL-STANDARDNESS"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native compacted BitVM2/BitVM3 SHRINCS verifier.",
            campaign_origin="SHRINCVM-06",
            notes="Zero ECC; 4/4 valid leaves accepted, 8/8 oblivious adversarial negatives rejected.",
        ),
        AuthorizationPath(
            path_id="STATE-BVM-03",
            subsystem="state",
            name="Permissionless 64-Round SHA-256 DISPROVE_SHRINCS_EQUIVOCATION Tapscript Leaf",
            source_file="state/bitvm_bridge.py",
            symbol="compile_disprove_shrincs_equivocation",
            related_symbols=("extract_equivocation_preimage_from_sigs",),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Extracts colliding WOTS+C chain step from two distinct SHRINCS signatures on the same (sf_root, leaf_height, leaf_index) and compiles a permissionless ~65.4 kvB pure OP_SHA256 + 64-round u4 SHA-256 slashing Tapscript (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-CORE31-MEMPOOL-STANDARDNESS", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native universal equivocation slashing leaf (compactable via OP_CAT; keypath-free under BIP-360 P2MR).",
            campaign_origin="SHRINCVM-06",
            notes="Executed natively on Bitcoin Core 31.1 regtest across SHRINCVM-06, rubin_state, ark, ln_dlc, and utxoref (~65.4 kvB).",
        ),
        AuthorizationPath(
            path_id="STATE-BVM-04",
            subsystem="state",
            name="Skewed Asymmetric BIP-341 TapTree Builder & Core 31.1 Resource Certifier",
            source_file="state/bitvm_bridge.py",
            symbol="build_asymmetric_taptree",
            related_symbols=("certify_taptree_resources",),
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="Huffman-skewed TapTree placing high-frequency settlement leaves at depth 1 (65 B control block) and certifying max_push<=520, peak_stack<=1000, vsize<100 kvB — wrapped in a BIP-341 secp256k1 tweaked P2TR output.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-MISSING-BIP360-P2MR",
            ),
            migration_blocker="BIP-341 output container embeds secp256k1 tweaked key Q = P + H(P||m)*G, leaving key-path CRQC residual.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Retain identical Huffman-skewed Merkle tree and resource certifier directly over keypath-less BIP-360 P2MR outputs.",
            campaign_origin="SHRINCVM-06",
            notes="Used universally across SHRINCVM-06 and all five SHRINCVM-07 protocol suites.",
        ),
        # =====================================================================
        # SUBSYSTEM 3: protocols/rubin_state/ (Rubin Taproot State Scripts)
        # =====================================================================
        AuthorizationPath(
            path_id="RUBIN-LAMP-01",
            subsystem="protocols/rubin_state",
            name="Bitwise OP_SHA256 Lamport 16-Bit State Sign, Verify & Equivocation Extraction",
            source_file="protocols/rubin_state/lamport_state.py",
            symbol="LamportStateKeypair.sign",
            related_symbols=(
                "verify_lamport_state_signature",
                "extract_lamport_equivocation",
                "forge_reused_lamport_combination",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Pure SHA-256 bitwise Lamport one-time state signatures with dual-preimage equivocation extraction and reuse forgery negative control.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-based one-time state commitment primitive.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; models rubin.io 5-byte/16-bit hash-signed state disclosure.",
        ),
        AuthorizationPath(
            path_id="RUBIN-LAMP-02",
            subsystem="protocols/rubin_state",
            name="Permissionless Lamport Dual-Preimage Equivocation Slashing Tapscript (202 vB)",
            source_file="protocols/rubin_state/lamport_state.py",
            symbol="compile_rubin_lamport_equivocation_slash",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Permissionless pure OP_SHA256 Tapscript verifying both preimage_0 and preimage_1 for a reused bit slot (ZERO OP_CHECKSIG; 202 vB mined on Core 31.1).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native permissionless hash-slashing leaf hosted inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC opcodes inside script leaf.",
        ),
        AuthorizationPath(
            path_id="RUBIN-LAMP-03",
            subsystem="protocols/rubin_state",
            name="Rubin Lamport State Transition Tapscript (OP_SHA256 Decode + Schnorr TX Binding)",
            source_file="protocols/rubin_state/lamport_state.py",
            symbol="compile_rubin_lamport_state_script",
            auth_class=AuthorizationClass.HYBRID,
            category="tapscript",
            mechanism="Decodes 16-bit integer state via pure OP_SHA256 Lamport preimages and enforces <auth_xonly> OP_CHECKSIGVERIFY when binding the spend to specific L1 outputs (600 vB on Core 31.1).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP342-TAPSCRIPT-LIMITS", "CA-MISSING-COVENANTS"),
            migration_blocker="Requires <auth_xonly> OP_CHECKSIGVERIFY for L1 output binding because Core 31.1 lacks OP_CTV / OP_TEMPLATEHASH.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Pair pure OP_SHA256 Lamport decoding with OP_CTV/OP_TEMPLATEHASH covenant output binding inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Pure hash-based when auth_xonly=None; regtest runner enables auth_xonly to bind state outputs.",
        ),
        AuthorizationPath(
            path_id="RUBIN-SM-01",
            subsystem="protocols/rubin_state",
            name="WOTS Multi-Variable State Transition Signer & Verifier",
            source_file="protocols/rubin_state/taproot_state_machine.py",
            symbol="WotsStateTransitionSigner.sign_transition",
            related_symbols=("verify_wots_transition_signatures",),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="6-key untweaked 32 B OP_SHA256 WOTS signing over old/new sequence, balances, and anti-replay state tags.",
            evidence_class="executed",
            consensus_assumptions=("CA-WOTS-2R-MULTITARGET-FLOOR",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-based state-transition signatures.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; enforces monotonic seq, balance conservation, and tag inequality.",
        ),
        AuthorizationPath(
            path_id="RUBIN-SM-02",
            subsystem="protocols/rubin_state",
            name="SHRINCS Stateful State-Machine Controller (DurableStateWAL + Upstream Verify)",
            source_file="protocols/rubin_state/taproot_state_machine.py",
            symbol="RubinShrincsStateController.advance_state",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Authorizes state transitions with CONTRACT_BITVM_600 / WALLET_SINGLE_UTXO_600 stateful SHRINCS signatures guarded by DurableStateWAL crash-reserve escalation.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native PQ state controller.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; verified 100% against upstream shrincs_verify.",
        ),
        AuthorizationPath(
            path_id="RUBIN-SM-03",
            subsystem="protocols/rubin_state",
            name="WOTS Monotonic + Conservation + Anti-Replay State Transition Tapscript (2,838 vB)",
            source_file="protocols/rubin_state/taproot_state_machine.py",
            symbol="compile_wots_state_transition_script",
            auth_class=AuthorizationClass.HYBRID,
            category="tapscript",
            mechanism="Verifies 6-key OP_SHA256 WOTS openings, monotonic seq_new > seq_old, balance conservation, tag inequality, plus <auth_xonly> OP_CHECKSIG TX binding (2,838 vB on Core 31.1).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP342-TAPSCRIPT-LIMITS", "CA-WOTS-2R-MULTITARGET-FLOOR", "CA-MISSING-COVENANTS"),
            migration_blocker="Requires <auth_xonly> OP_CHECKSIG to bind output templates on unmodified Bitcoin Core 31.1.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Replace Schnorr TX binding with OP_CTV/OP_TEMPLATEHASH covenant verification inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="All state-transition invariants are checked purely via OP_SHA256 and Script arithmetic.",
        ),
        AuthorizationPath(
            path_id="RUBIN-SM-04",
            subsystem="protocols/rubin_state",
            name="21-Leaf Skewed Rubin-SHRINCS Taproot State Machine Tree",
            source_file="protocols/rubin_state/taproot_state_machine.py",
            symbol="build_rubin_shrincs_state_taptree",
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="Certified skewed BIP-341 NUMS TapTree combining depth-1 SETTLE_STATE_CSV (Schnorr+CSV via compile_take_timelock_script), hybrid WOTS/Lamport updates, and permissionless WOTS/Lamport/SHRINCS equivocation slashes.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="BIP-341 NUMS output retains key-path CRQC residual; depth-1 SETTLE_STATE_CSV and update binding use BIP-340 Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Keypath-less BIP-360 P2MR tree with OP_CTV/OP_TEMPLATEHASH settlement & update leaves plus pure PQ slashing leaves.",
            campaign_origin="SHRINCVM-07",
            notes="All 21 leaves pass Core 31.1 compile-time resource certification.",
        ),
        AuthorizationPath(
            path_id="RUBIN-REG-01",
            subsystem="protocols/rubin_state",
            name="Live Core 31.1 Rubin State Scripts Regtest Suite (Scenarios 1-7 incl. S7 Keypath Control)",
            source_file="protocols/rubin_state/regtest_runner.py",
            symbol="run_rubin_state_regtest",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Executes 17 tx checks on isolated Core 31.1 regtest including Lamport/WOTS/SHRINCS slashes, hybrid state transitions, classical CSV settlement (137 vB), and classical S7 BIP-341 key-path bypass (111 vB).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP68-CSV",
            ),
            migration_blocker="Includes classical SETTLE_STATE_CSV (137 vB) and demonstrates BIP-341 key-path bypass (111 vB) under Core 31.1.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Migrate regtest suite to BIP-360 P2MR + covenant-native state transitions when activated.",
            campaign_origin="SHRINCVM-07",
            notes="17/17 checks passed (8 positive mined, 9 negative controls rejected).",
        ),
        # =====================================================================
        # SUBSYSTEM 4: protocols/ark/ (Ark VTXO Pool, OOR, Connectors, VHTLC)
        # =====================================================================
        AuthorizationPath(
            path_id="ARK-SIGN-01",
            subsystem="protocols/ark",
            name="Ark Scoped Stateful SHRINCS Signer, Boarding Intent & ShrincsStateBatchV1 Lineage",
            source_file="protocols/ark/engine.py",
            symbol="ArkShrincsSigner.sign_scoped",
            related_symbols=(
                "ArkProtocolEngine.create_boarding_intent",
                "ArkProtocolEngine.verify_boarding_intent",
                "ArkProtocolEngine.commit_lineage_batch",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="WAL-guarded <600 B SHRINCS stateful authorization for round boarding intents and SHA-256 ShrincsStateBatchV1 VTXO lineage anchors.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native off-chain Ark participant authorization and lineage commitment.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC in SHRINCS boarding attestation and lineage batching.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-01",
            subsystem="protocols/ark",
            name="Ark Connector Single-Sig Schnorr Tapscript Leaf",
            source_file="protocols/ark/scripts.py",
            symbol="compile_single_sig_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<asp_xonly> OP_CHECKSIG spending ASP connector outputs bound into 2-input atomic Forfeit transactions.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-COVENANTS"),
            migration_blocker="Connector output spend directly requires BIP-340 Schnorr OP_CHECKSIG under Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Replace connector chains with covenant-native Ark (OP_CTV / OP_TEMPLATEHASH) + OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Pure secp256k1 consensus predicate.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-02",
            subsystem="protocols/ark",
            name="Ark N-of-N Tree Unrolling Cosign Schnorr Tapscript Leaf",
            source_file="protocols/ark/scripts.py",
            symbol="compile_n_of_n_cosign_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<pk_0> OP_CHECKSIGVERIFY ... <pk_{n-1}> OP_CHECKSIG authorizing presigned binary VTXO tree fanout branches.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-COVENANTS"),
            migration_blocker="Interactive N-of-N VTXO tree presigning requires BIP-340 Schnorr because Core 31.1 lacks OP_CTV / OP_TEMPLATEHASH.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Replace N-of-N presigned tree edges with non-interactive OP_CTV / OP_TEMPLATEHASH fanout covenants inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Core interactivity & ECC bottleneck of stock-Bitcoin Ark (covenant-less mode).",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-03",
            subsystem="protocols/ark",
            name="Ark Cooperative 2-of-2 Forfeit & OOR Schnorr Tapscript Leaf",
            source_file="protocols/ark/scripts.py",
            symbol="compile_coop_2of2_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<user_xonly> OP_CHECKSIGVERIFY <asp_xonly> OP_CHECKSIG placed at depth 1 (65 B control block) for fast forfeit and OOR spends.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Cooperative VTXO forfeiture and OOR transfer execution directly validate 2-of-2 BIP-340 Schnorr on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="2-of-2 BIP-363 OP_CHECKSHRINCS (or P2MR covenant + BitVM2) cooperative spend inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Depth-1 happy path on every leaf VTXO.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-04",
            subsystem="protocols/ark",
            name="Ark Owner Unilateral CSV Exit Schnorr Tapscript Leaf",
            source_file="protocols/ark/scripts.py",
            symbol="compile_owner_csv_exit_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<exit_delta> OP_CHECKSEQUENCEVERIFY OP_DROP <owner_xonly> OP_CHECKSIG allowing unilateral VTXO exit without ASP cooperation.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP68-CSV", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Unilateral VTXO owner claim enforces BIP-340 Schnorr OP_CHECKSIG under Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="CSV + BIP-363 OP_CHECKSHRINCS owner claim inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Executed across 2-hop and 3-hop OOR unilateral exits (145 vB).",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-05",
            subsystem="protocols/ark",
            name="Ark ASP Round-Expiry CLTV Sweep Schnorr Tapscript Leaf",
            source_file="protocols/ark/scripts.py",
            symbol="compile_asp_cltv_sweep_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<expiry_height> OP_CHECKLOCKTIMEVERIFY OP_DROP <asp_xonly> OP_CHECKSIG enabling single-tx liquidity reclamation after round expiry.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP65-CLTV", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="ASP round-expiry sweep directly requires BIP-340 Schnorr OP_CHECKSIG under Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="CLTV + BIP-363 OP_CHECKSHRINCS ASP sweep inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Placed at depth 1 (65 B CB, 138 vB) on Round Root TapTree.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-06",
            subsystem="protocols/ark",
            name="Arkade VHTLC CLTV Sender Refund Schnorr Tapscript Leaf",
            source_file="protocols/ark/scripts.py",
            symbol="compile_vhtlc_refund_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<refund_height> OP_CHECKLOCKTIMEVERIFY OP_DROP <sender_xonly> OP_CHECKSIG for expired VHTLC refund.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP65-CLTV", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="VHTLC timeout refund enforces BIP-340 Schnorr OP_CHECKSIG under Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="CLTV + BIP-363 OP_CHECKSHRINCS sender refund inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Pure secp256k1 + CLTV timeout branch.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-07",
            subsystem="protocols/ark",
            name="Ark Branch & Round Root BIP-341 TapTree (Pure Schnorr Output Container)",
            source_file="protocols/ark/scripts.py",
            symbol="build_branch_skewed_taptree",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="taptree_output",
            mechanism="Skewed BIP-341 NUMS P2TR tree combining exclusively Schnorr leaves (ASP expiry sweep, N-of-N tree unroll, coop round close).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP65-CLTV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Both BIP-341 P2TR output and all three branch leaves rely exclusively on secp256k1 ECC.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH covenant fanout tree.",
            campaign_origin="SHRINCVM-07",
            notes="Certified via certify_taptree_resources.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-08",
            subsystem="protocols/ark",
            name="Ark Connector BIP-341 TapTree (Pure Schnorr Output Container)",
            source_file="protocols/ark/scripts.py",
            symbol="build_connector_taptree",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="taptree_output",
            mechanism="Depth-0 BIP-341 NUMS P2TR output wrapping CONNECTOR_SPEND (<asp_xonly> OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Connector output container and spend leaf are exclusively secp256k1 ECC.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Retire connector outputs via covenant-native Ark or host OP_CHECKSHRINCS connector inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Atomically links 2-input Forfeit txs to round funding.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-09",
            subsystem="protocols/ark",
            name="Ark Forfeit Guard Tapscript (SHRINCS PK Digest Anchor + CSV + ASP Schnorr)",
            source_file="protocols/ark/scripts.py",
            symbol="compile_forfeit_guard_script",
            auth_class=AuthorizationClass.HYBRID,
            category="tapscript",
            mechanism="Commits 32-byte SHA-256(owner_shrincs_pk) into TapTree via <digest> OP_DROP, followed by CSV+2 and <asp_xonly> OP_CHECKSIG.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP68-CSV", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Anchors PQ key digest via OP_DROP while actual spend validation still enforces classical ASP Schnorr.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Validate SHRINCS key directly via BIP-363 OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Explicitly documented commitment anchor — does not verify a SHRINCS signature in Script.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-10",
            subsystem="protocols/ark",
            name="Ark Leaf VTXO Skewed BIP-341 TapTree & Bark Claim Manifest",
            source_file="protocols/ark/scripts.py",
            symbol="build_vtxo_skewed_taptree",
            related_symbols=("build_vtxo_claim_manifest",),
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="Skewed BIP-341 NUMS VTXO TapTree combining depth-1 COOP_FORFEIT, OWNER_CSV_EXIT, ASP_EXPIRY_SWEEP, and SHRINCS-anchored ASP_FORFEIT_GUARD plus Bark vtxo-claim-export v1 manifest.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP65-CLTV",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
            ),
            migration_blocker="BIP-341 P2TR container exposes CRQC key-path bypass and all leaf spend routes use classical Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="BIP-360 P2MR VTXO tree with OP_CHECKSHRINCS + covenant exits.",
            campaign_origin="SHRINCVM-07",
            notes="Universally certified against Core 31.1 resource limits.",
        ),
        AuthorizationPath(
            path_id="ARK-SCR-11",
            subsystem="protocols/ark",
            name="Arkade VHTLC Hashlock Claim Tapscript & Skewed VHTLC TapTree",
            source_file="protocols/ark/scripts.py",
            symbol="compile_vhtlc_claim_script",
            related_symbols=("build_vhtlc_skewed_taptree",),
            auth_class=AuthorizationClass.HYBRID,
            category="tapscript",
            mechanism="Combines 32-byte OP_SHA256 payment preimage verification with <receiver_xonly> OP_CHECKSIG inside a skewed BIP-341 VHTLC TapTree (163 vB mined).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP65-CLTV",
                "CA-MISSING-BIP360-P2MR",
            ),
            migration_blocker="Hashlock preimage check is PQ-safe, but receiver claim authorization and TapTree output require secp256k1 Schnorr / BIP-341.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="OP_SHA256 payment hashlock + OP_CHECKSHRINCS receiver authentication inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Bridges Ark VTXOs to Lightning HTLCs.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-01",
            subsystem="protocols/ark",
            name="Ark Round Tree Finalization & Presigned N-of-N Cosigning",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.finalize_round_from_anchor",
            auth_class=AuthorizationClass.HYBRID,
            category="covenant_presigning",
            mechanism="Verifies SHRINCS boarding intents then cosigns the full binary VTXO transaction tree and connector chain using BIP-340 N-of-N Schnorr.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC", "CA-MISSING-COVENANTS"),
            migration_blocker="Binary VTXO tree edges require interactive N-of-N BIP-340 Schnorr presigning on unmodified Core 31.1.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Non-interactive OP_CTV / OP_TEMPLATEHASH covenant VTXO tree fanout inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Pairs PQ boarding intents with classical L1 tree presigning.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-02",
            subsystem="protocols/ark",
            name="Ark Atomic 2-Input Connector-Bound Forfeit Creation & Verification",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.create_atomic_forfeit",
            related_symbols=("ArkProtocolEngine.verify_forfeit_atomicity",),
            auth_class=AuthorizationClass.HYBRID,
            category="covenant_presigning",
            mechanism="Pairs WAL-guarded stateful SHRINCS forfeit attestation with BIP-340 2-of-2 COOP_FORFEIT + ASP CONNECTOR_SPEND Schnorr signatures (236 vB mined).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-COVENANTS", "CA-SIGNER-FRESHNESS-NV-BOUNDARY"),
            migration_blocker="Atomic forfeit tx execution requires 2-of-2 + connector BIP-340 Schnorr signatures on Core 31.1.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Covenant-bound OP_CHECKSHRINCS forfeit transactions inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Rejects connector-stripped forfeit forgery natively.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-03",
            subsystem="protocols/ark",
            name="Ark Out-of-Round (OOR) Virtual Spend Execution",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.spend_oor",
            auth_class=AuthorizationClass.HYBRID,
            category="covenant_presigning",
            mechanism="Signs virtual OOR VTXO transfers with stateful SHRINCS + ShrincsStateBatchV1 lineage AND 2-of-2 BIP-340 COOP_FORFEIT Schnorr signatures.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-SIGNER-FRESHNESS-NV-BOUNDARY"),
            migration_blocker="OOR virtual transactions rely on 2-of-2 BIP-340 Schnorr cosigning for L1 unilateral exit validity.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="OP_CHECKSHRINCS 2-of-2 OOR spends inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Supports 2-hop and 3-hop unilateral CSV exits on Core 31.1.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-04",
            subsystem="protocols/ark",
            name="Ark Double-Forfeit BitVM2 SHRINCS Equivocation Slash Bundle (65,420 vB)",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.build_double_forfeit_slash_bundle",
            auth_class=AuthorizationClass.HYBRID,
            category="dispute_slashing",
            mechanism="Extracts SHRINCS leaf-reuse equivocation from conflicting forfeit attestations and builds a BIP-341 TapTree bond hosting the permissionless 64-round SHA-256 DISPROVE_SHRINCS_EQUIVOCATION leaf.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-MISSING-BIP360-P2MR",
            ),
            migration_blocker="Disprove leaf is pure OP_SHA256, but enclosing equivocation bond container uses BIP-341 P2TR + classical Take fallback.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Host unchanged permissionless DISPROVE_SHRINCS_EQUIVOCATION leaf inside keypath-less BIP-360 P2MR bond.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 65,420 vB on isolated Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-05",
            subsystem="protocols/ark",
            name="Arkade VHTLC Hashlock + Schnorr Claim Transaction Builder",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.build_vhtlc_claim_tx",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Constructs VHTLC claim tx combining 32 B SHA-256 payment preimage with BIP-340 receiver Schnorr signature (163 vB mined).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC"),
            migration_blocker="Receiver claim witness requires BIP-340 Schnorr signature on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="OP_SHA256 preimage + OP_CHECKSHRINCS receiver claim inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Verified positive & forged-preimage negative controls on Core 31.1.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-06",
            subsystem="protocols/ark",
            name="Ark Unilateral CSV Exit Claim TX Builder & Exit-Chain Schnorr Verifier",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.build_unilateral_exit_claim_tx",
            related_symbols=("verify_exit_chain",),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="settlement",
            mechanism="Verifies BIP-340 Schnorr cosigned exit-chain hops and signs owner unilateral CSV exit claim tx (145 vB).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC", "CA-BIP68-CSV"),
            migration_blocker="Exit-chain verification and owner exit claim directly rely on BIP-340 Schnorr signatures.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH exit chain + OP_CHECKSHRINCS owner claim.",
            campaign_origin="SHRINCVM-07",
            notes="Executed across 2-hop and 3-hop OOR exits on Core 31.1.",
        ),
        AuthorizationPath(
            path_id="ARK-ENG-07",
            subsystem="protocols/ark",
            name="Ark ASP CLTV Expiry Sweep TX Builder & Connector-Stripped Forgery Control",
            source_file="protocols/ark/engine.py",
            symbol="ArkProtocolEngine.build_expiry_sweep_tx",
            related_symbols=("ArkProtocolEngine.build_connector_stripped_forfeit_forgery",),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="settlement",
            mechanism="Signs ASP CLTV round expiry sweep (138 vB) via BIP-340 Schnorr and builds connector-stripped Schnorr forgery negative control.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC", "CA-BIP65-CLTV"),
            migration_blocker="ASP expiry sweep directly requires BIP-340 Schnorr OP_CHECKSIG on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="BIP-360 P2MR + CLTV + OP_CHECKSHRINCS ASP sweep.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 138 vB (depth-1 control block) on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="ARK-REG-01",
            subsystem="protocols/ark",
            name="Live Core 31.1 Ark-SHRINCS Regtest Campaign (24 Tx Checks)",
            source_file="protocols/ark/regtest.py",
            symbol="run_ark_regtest",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Executes full Ark round funding, 2-hop/3-hop OOR CSV exits, atomic connector forfeits, CLTV sweeps, VHTLC claims, and 65,420 vB BitVM2 double-forfeit SHRINCS equivocation slashing on Core 31.1 regtest.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP65-CLTV",
                "CA-BIP68-CSV",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Requires presigned secp256k1 Schnorr VTXO tree / forfeit transactions and BIP-341 P2TR outputs on Core 31.1.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Covenant-native P2MR Ark with pure PQ SHRINCS authorization.",
            campaign_origin="SHRINCVM-07",
            notes="24/24 checks passed (15 positive mined, 9 negative controls rejected).",
        ),
        # =====================================================================
        # SUBSYSTEM 5: protocols/ln_dlc/ (SatsHedgeZero LN-DLC + PQ Oracles)
        # =====================================================================
        AuthorizationPath(
            path_id="LNDLC-ORC-01",
            subsystem="protocols/ln_dlc",
            name="3-of-5 SHRINCS Stateful PQ Oracle Confederation & Hashlock Preimage Matrix",
            source_file="protocols/ln_dlc/oracle.py",
            symbol="PqOracleConfederation.attest_price",
            related_symbols=(
                "derive_release_secret",
                "release_commitment",
                "PqOracleAnnouncement.verify_matrix",
                "PqOracleMemberNode.sign_vote_honest",
                "PqOracleMemberNode.sign_vote_malicious_reuse_leaf",
                "PqOracleConfederation.announce_contract_event",
                "verify_pq_oracle_vote",
                "verify_pq_oracle_attestation",
                "verify_oracle_equivocation",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="3-of-5 CONTRACT_BITVM_600 SHRINCS stateful oracle quorum (DurableStateWAL + crash-reserve escalation, 564-596 B sigs) releasing HMAC-SHA256 CET hashlock preimages with equivocation detection.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native PQ oracle attestation replacing classical Schnorr adaptor signatures.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; 14/14 oracle signatures verified in 564-596 B against upstream shrincs_verify.",
        ),
        AuthorizationPath(
            path_id="LNDLC-CH-01",
            subsystem="protocols/ln_dlc",
            name="Off-Chain Two-Party SHRINCS Channel Commitments, Revocations & Equivocation Detection",
            source_file="protocols/ln_dlc/channel.py",
            symbol="PeerChannelSigner.sign_state_message",
            related_symbols=(
                "derive_revocation_pair",
                "PeerChannelSigner.sign_malicious_reuse_leaf",
                "LnDlcChannel.fund",
                "LnDlcChannel.open_embedded_dlc",
                "LnDlcChannel.cooperative_rollover_dlc",
                "LnDlcChannel.cooperative_close_off_chain",
                "LnDlcChannel.unilateral_force_close_and_settle_cet",
                "LnDlcChannel.catch_revoked_broadcast",
                "detect_channel_shrincs_equivocation",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="WAL-guarded stateful SHRINCS channel commitment signing, SHA-256 per-commitment revocation preimage disclosure, embedded DLC lifecycle, and peer SHRINCS leaf-reuse detection.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native off-chain Lightning-DLC state channel engine.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC in off-chain state signing; on-chain funding/split/CET/close scripts are separately classified in scripts.py.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-01",
            subsystem="protocols/ln_dlc",
            name="Pure 3-of-5 OP_SHA256 CET Hash-Quorum Tapscript Predicate",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="compile_cet_hash_quorum_pure",
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="tapscript",
            mechanism="Pure BIP-342 Tapscript checking >= t-of-n SHA-256 oracle preimage openings via OP_SHA256 + OP_EQUAL + OP_ADD + OP_WITHIN (ZERO OP_CHECKSIG).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS",),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native PQ oracle settlement predicate (pair directly with OP_CTV/OP_TEMPLATEHASH CET output inside BIP-360 P2MR).",
            campaign_origin="SHRINCVM-07",
            notes="Eliminates classical Schnorr adaptor signatures for DLC outcome selection.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-02",
            subsystem="protocols/ln_dlc",
            name="On-Chain CET Hash-Quorum + 2-of-2 Presigned Schnorr Tapscript Leaf (344 vB)",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="compile_cet_hash_quorum_leaf",
            auth_class=AuthorizationClass.HYBRID,
            category="tapscript",
            mechanism="CLTV(maturity) + 3-of-5 OP_SHA256 PQ oracle hash-quorum gate + 2-of-2 presigned BIP-340 Schnorr CET authorization.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-BIP65-CLTV",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Oracle outcome selection is pure OP_SHA256, but binding each CET to exact long/short payout outputs requires 2-of-2 presigned Schnorr on Core 31.1.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="CLTV + 3-of-5 OP_SHA256 + OP_CTV/OP_TEMPLATEHASH CET payout commitment inside BIP-360 P2MR (zero Schnorr).",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 344 vB on isolated Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-03",
            subsystem="protocols/ln_dlc",
            name="LN-DLC Immediate Revocation Penalty Tapscript Leaf (154 vB)",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="compile_revocation_penalty_leaf",
            auth_class=AuthorizationClass.HYBRID,
            category="dispute_slashing",
            mechanism="0-delay OP_SHA256 <rev_hash> OP_EQUALVERIFY <honest_pk> OP_CHECKSIG sweeping revoked Lightning commitment outputs.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP342-TAPSCRIPT-LIMITS", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Revocation secret check is PQ-safe OP_SHA256, but honest-peer sweep authorization uses BIP-340 Schnorr.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="OP_SHA256 revocation preimage + BIP-363 OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Placed at depth 1 (65 B CB, 154 vB) on Commitment Local TapTree.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-04",
            subsystem="protocols/ln_dlc",
            name="326-Leaf DLC Buffer BIP-341 TapTree (Compressed CETs + CLTV Refund)",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="build_dlc_buffer_taptree",
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="BIP-341 NUMS TapTree hosting arbitrarily many compressed PQ hash-quorum CET leaves plus CLTV refund fallback.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP65-CLTV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="BIP-341 P2TR buffer container exposes CRQC key-path bypass and CET/refund leaves require 2-of-2 Schnorr presigning.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Keypath-less BIP-360 P2MR buffer tree over covenant-locked CET leaves.",
            campaign_origin="SHRINCVM-07",
            notes="Eliminates legacy 4-CET P2WSH capacity ceiling.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-05",
            subsystem="protocols/ln_dlc",
            name="LN-DLC Commitment Local Skewed BIP-341 TapTree",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="build_commitment_local_taptree",
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="Skewed BIP-341 NUMS TapTree pairing depth-1 OP_SHA256+Schnorr REVOCATION_PENALTY with CSV+Schnorr DELAYED_TO_LOCAL.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
            ),
            migration_blocker="BIP-341 P2TR output retains CRQC key-path residual and both leaves authenticate via BIP-340 Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="BIP-360 P2MR commitment tree with OP_CHECKSHRINCS.",
            campaign_origin="SHRINCVM-07",
            notes="Depth-1 penalty leaf verified on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-06",
            subsystem="protocols/ln_dlc",
            name="LN-DLC Oracle/Peer SHRINCS Equivocation Bond TapTrees (65,422 vB)",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="build_equivocation_bond_trees",
            auth_class=AuthorizationClass.HYBRID,
            category="dispute_slashing",
            mechanism="BitVM2 ASSERT_WOTS (WOTS+Schnorr) + skewed Assert TapTree pairing depth-1 TAKE_TIMELOCK (CSV+Schnorr) with permissionless 64-round SHA-256 DISPROVE_SHRINCS_EQUIVOCATION.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Equivocation slash leaf is pure OP_SHA256, but bond output container uses BIP-341 P2TR and Assert/Take require Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH equivocation bond hosting unchanged DISPROVE_SHRINCS_EQUIVOCATION.",
            campaign_origin="SHRINCVM-07",
            notes="Slashes equivocating PQ oracle member on Core 31.1 regtest at 65,422 vB.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-07",
            subsystem="protocols/ln_dlc",
            name="LN-DLC Cooperative 2-of-2 Mutual Close / Split Schnorr Tapscript Leaf (196 vB)",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="compile_coop_2of2_leaf",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<pk0> OP_CHECKSIGVERIFY <pk1> OP_CHECKSIG for channel split and cooperative close.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="2-of-2 channel split and mutual close directly require BIP-340 Schnorr OP_CHECKSIG on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="2-of-2 BIP-363 OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 196 vB for both Split and Coop Close on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-08",
            subsystem="protocols/ln_dlc",
            name="LN-DLC Unattested Oracle CLTV Refund 2-of-2 Schnorr Tapscript Leaf (230 vB)",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="compile_refund_cltv_leaf",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<refund_height> OP_CHECKLOCKTIMEVERIFY OP_DROP <pk0> OP_CHECKSIGVERIFY <pk1> OP_CHECKSIG.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP65-CLTV", "CA-MISSING-COVENANTS"),
            migration_blocker="Presigned CLTV refund fallback enforces 2-of-2 BIP-340 Schnorr on Core 31.1.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="CLTV + OP_CTV/OP_TEMPLATEHASH refund covenant inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 230 vB on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-09",
            subsystem="protocols/ln_dlc",
            name="LN-DLC Delayed Force-Close Local Output CSV + Schnorr Tapscript Leaf",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="compile_delayed_to_local_leaf",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<csv_delay> OP_CHECKSEQUENCEVERIFY OP_DROP <local_pk> OP_CHECKSIG delaying unilateral force-close self-claim.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP68-CSV", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Delayed self-claim directly validates BIP-340 Schnorr OP_CHECKSIG on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="CSV + BIP-363 OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Paired with immediate revocation penalty leaf in commitment TapTree.",
        ),
        AuthorizationPath(
            path_id="LNDLC-SCR-10",
            subsystem="protocols/ln_dlc",
            name="LN-DLC 2-of-2 Channel Funding BIP-341 TapTree",
            source_file="protocols/ln_dlc/scripts.py",
            symbol="build_channel_funding_taptree",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="taptree_output",
            mechanism="Depth-0 BIP-341 NUMS P2TR funding output wrapping 2-of-2 Schnorr COOP_2OF2.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP341-KEYPATH-CRQC", "CA-MISSING-BIP360-P2MR", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Channel funding UTXO relies exclusively on BIP-341 P2TR + 2-of-2 BIP-340 Schnorr.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="BIP-360 P2MR 2-of-2 OP_CHECKSHRINCS channel funding output.",
            campaign_origin="SHRINCVM-07",
            notes="Root L1 anchor for all off-chain SHRINCS channel states.",
        ),
        AuthorizationPath(
            path_id="LNDLC-REG-01",
            subsystem="protocols/ln_dlc",
            name="Live Core 31.1 LN-DLC Regtest Suite (Flows 1-5, 16 Tx Checks)",
            source_file="protocols/ln_dlc/regtest.py",
            symbol="run_ln_dlc_regtest",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Executes live Core 31.1 Channel Split (196 vB), 3-of-5 PQ Oracle CET (344 vB), Coop Close (196 vB), 0-delay Penalty Sweep (154 vB), Oracle SHRINCS Equivocation Slash (65,422 vB), and CLTV Refund (230 vB).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP65-CLTV",
                "CA-BIP68-CSV",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Combines PQ oracle hash-quorum and SHRINCS equivocation slashing with classical 2-of-2 Schnorr channel funding/CET presigning.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="P2MR + covenant CET templates + native OP_CHECKSHRINCS channel funding.",
            campaign_origin="SHRINCVM-07",
            notes="16/16 checks passed (8 positive mined, 8 negative controls rejected).",
        ),
        # =====================================================================
        # SUBSYSTEM 6: protocols/utxoref/ (UTXORef V1 Sweep + V2 BitVM Referee)
        # =====================================================================
        AuthorizationPath(
            path_id="UTXOREF-V1-01",
            subsystem="protocols/utxoref",
            name="UTXORef V1 Payout Merkle Proof & Anti-Double-Claim Sweep Verifier",
            source_file="protocols/utxoref/types_v1.py",
            symbol="verify_sweep",
            related_symbols=("PayoutMerkleTree.verify_proof",),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="verification",
            mechanism="Pure SHA-256 domain-separated Merkle inclusion proof and conservation verifier for UTXORef V1 sweep payouts.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-only payout inclusion verifier.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; rejects duplicate leaves, conservation violations, and forged Merkle paths.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-V2-01",
            subsystem="protocols/utxoref",
            name="Outpoint-Scoped SHRINCS Checkpoint Signer, Verifier, Commitment & 304 B Statement",
            source_file="protocols/utxoref/checkpoint_v2.py",
            symbol="OutpointScopedUtxoRefSigner.sign_state_checkpoint",
            related_symbols=(
                "verify_signed_state_checkpoint_v2",
                "build_utxoref_commitment_v2",
                "OutpointScopedUtxoRefSigner.commit_lineage_batch",
                "OutpointScopedUtxoRefSigner.audit_lineage",
                "encode_settlement_statement_v0",
                "state_checkpoint_signing_bytes",
                "build_unsigned_settlement_tx_hex",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="signing",
            mechanism="Per-outpoint DurableStateWAL + upstream-verified SHRINCS stateful checkpoint signing (CONTRACT_BITVM_600 / WALLET_SINGLE_UTXO_600), ShrincsStateBatchV1 lineage, SHA-256 V2 commitment, and 304 B SettlementStatementV0.",
            evidence_class="executed",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY", "CA-WOTS-2R-MULTITARGET-FLOOR"),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native off-chain checkpoint authorization and deterministic settlement statement.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; enforces monotonic freshness and spent-outpoint revocation.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-01",
            subsystem="protocols/utxoref",
            name="UTXORef V2 SHA-256 BitVM Wire Secrets, Public Trace Verification & Watcher Fraud Detection",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="verify_public_trace_v2",
            related_symbols=(
                "build_wire_secret_set_v2",
                "build_public_trace_v2",
                "find_fraud_evidence_v2",
                "build_trace_commitment_script",
                "build_settlement_trace_binding_v2",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Pure SHA-256 BitVM wire bit-commitments, BVM-1 bound-predicate trace verification, secret-safe public trace auditing, and OP_RETURN trace commitment script.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-committed BitVM referee trace verification.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; detects gate fraud, input-binding fraud, and wire equivocation.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-02",
            subsystem="protocols/utxoref",
            name="UTXORef V2 Gate/Input Reveal Disprove Tapscript (SHA-256 Preimages + Challenger Schnorr)",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="build_reveal_disprove_script",
            auth_class=AuthorizationClass.HYBRID,
            category="dispute_slashing",
            mechanism="Verifies SHA-256 wire bit preimages proving an invalid BVM-1 gate or input-binding row AND authenticates challenger payout via <challenger_xonly> OP_CHECKSIG (186-244 vB mined).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP342-TAPSCRIPT-LIMITS", "CA-MISSING-COVENANTS"),
            migration_blocker="Wire fraud predicate is pure OP_SHA256, but challenger payout routing enforces BIP-340 Schnorr OP_CHECKSIG.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Pure OP_SHA256 fraud disprove + permissionless payout / OP_CTV slash routing inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 244 vB (gate fraud) and 186 vB (input-binding fraud) on Core 31.1.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-03",
            subsystem="protocols/utxoref",
            name="UTXORef V2 Wire Equivocation Disprove Tapscript (Dual SHA-256 + Challenger Schnorr)",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="build_wire_equivocation_script",
            auth_class=AuthorizationClass.HYBRID,
            category="dispute_slashing",
            mechanism="Verifies both SHA-256 preimages (bit=0 and bit=1) for a single equivocated BitVM wire AND enforces <challenger_xonly> OP_CHECKSIG (235 vB mined).",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP342-TAPSCRIPT-LIMITS", "CA-MISSING-COVENANTS"),
            migration_blocker="Equivocation check is pure OP_SHA256, but challenger authorization enforces BIP-340 Schnorr OP_CHECKSIG.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="Permissionless dual-preimage slash inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 235 vB on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-04",
            subsystem="protocols/utxoref",
            name="UTXORef V2 Skewed Assertion TapTree, Graph Builder & Disprove Spend Builder",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="build_bitvm_assertion_template_v2",
            related_symbols=("build_unsigned_assertion_graph_v2", "build_disprove_spend_tx_v2"),
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="NUMS BIP-341 assertion TapTree combining 2-of-2 Schnorr coop settlement, CSV recovery, hybrid gate/wire disproves, and permissionless 65,437 vB DISPROVE_SHRINCS_EQUIVOCATION.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Assertion output container uses BIP-341 NUMS P2TR (CRQC key-path residual) and settlement graph relies on presigned Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="BIP-360 P2MR assertion container + OP_CTV/OP_TEMPLATEHASH settlement & permissionless hash-only disproves.",
            campaign_origin="SHRINCVM-07",
            notes="Hosts permissionless DISPROVE_SHRINCS_EQUIVOCATION alongside BVM-1 gate/wire disproves.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-05",
            subsystem="protocols/utxoref",
            name="UTXORef V2 Hash-to-Curve secp256k1 NUMS Internal Key Derivation",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="derive_assertion_nums_xonly",
            related_symbols=("derive_reserve_vault_nums_xonly",),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="key_management",
            mechanism="Deterministically derives secp256k1 x-only NUMS internal keys via SHA-256 try-and-increment on-curve lift_x for BIP-341 Taproot outputs.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP341-KEYPATH-CRQC", "CA-MISSING-BIP360-P2MR"),
            migration_blocker="Only required because BIP-341 mandates a secp256k1 internal key P; still leaves tweaked Q = P + H(P||m)*G vulnerable to CRQC.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Eliminate NUMS internal keys entirely via keypath-less BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Prevents classical key-path spend, but NOT quantum key-path spend.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-06",
            subsystem="protocols/utxoref",
            name="UTXORef V2 Cooperative 2-of-2 Schnorr Settlement Tapscript Leaf (205 vB)",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="build_cooperative_settlement_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<operator_xonly> OP_CHECKSIGVERIFY <challenger_xonly> OP_CHECKSIG for mutual settlement.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Cooperative settlement directly enforces 2-of-2 BIP-340 Schnorr OP_CHECKSIG on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="2-of-2 BIP-363 OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 205 vB on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-07",
            subsystem="protocols/utxoref",
            name="UTXORef V2 Emergency Recovery CSV + Schnorr Tapscript Leaf (146 vB)",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="build_emergency_recovery_script",
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="tapscript",
            mechanism="<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <recovery_xonly> OP_CHECKSIG.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-BIP68-CSV", "CA-MISSING-OP-CHECKSHRINCS"),
            migration_blocker="Emergency recovery branch enforces BIP-340 Schnorr OP_CHECKSIG on Core 31.1.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="CSV + BIP-363 OP_CHECKSHRINCS inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Mined at 146 vB on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-08",
            subsystem="protocols/utxoref",
            name="UTXORef V2 BVM-4 Bilateral Schnorr Presigning Ceremony (Challenger + Operator)",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="challenger_sign_assertion_graph_v2",
            related_symbols=("operator_finalize_assertion_graph_v2",),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="covenant_presigning",
            mechanism="Two-round BIP-340 Schnorr presigning ceremony binding settlement transaction outputs prior to assertion funding.",
            evidence_class="executed",
            consensus_assumptions=("CA-BIP340-SCHNORR", "CA-MISSING-COVENANTS"),
            migration_blocker="Interactive BVM-4 presigning requires BIP-340 Schnorr because Core 31.1 lacks OP_CTV / OP_TEMPLATEHASH.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Eliminate BVM-4 presigning ceremony with OP_CTV / OP_TEMPLATEHASH settlement covenants inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="Exact classical presigning boundary inherited from UTXORef V2.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-BVM-09",
            subsystem="protocols/utxoref",
            name="UTXORef V2 TaprootReserveVault Template & On-Chain Verification (Guardian + Recovery)",
            source_file="protocols/utxoref/bitvm_graph.py",
            symbol="build_reserve_vault_template",
            related_symbols=("verify_reserve_vault_on_chain",),
            auth_class=AuthorizationClass.CLASSICAL_REQUIRED,
            category="taptree_output",
            mechanism="NUMS BIP-341 Taproot vault with Schnorr guardian spend (170 vB) and CSV + Schnorr emergency recovery (146 vB).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-OP-CHECKSHRINCS",
            ),
            migration_blocker="Reserve vault output container, guardian authorization, and recovery path are exclusively secp256k1 ECC.",
            blocker_code="BIP340_SCHNORR_AUTH_REQUIRED",
            target_architecture="BIP-360 P2MR reserve vault with OP_CHECKSHRINCS guardian/recovery + OP_CTV vault covenants.",
            campaign_origin="SHRINCVM-07",
            notes="Both guardian (170 vB) and CSV recovery (146 vB) verified on Core 31.1 regtest.",
        ),
        AuthorizationPath(
            path_id="UTXOREF-REG-01",
            subsystem="protocols/utxoref",
            name="Live Core 31.1 UTXORef V2 Regtest Suite (17 Tx Checks)",
            source_file="protocols/utxoref/regtest_runner.py",
            symbol="run_utxoref_regtest_suite",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Executes live Core 31.1 cooperative settlement (205 vB), gate/input/wire fraud slashes (186-244 vB), 65,437 vB SHRINCS equivocation slash, and TaprootReserveVault guardian/recovery spends.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP68-CSV",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="Combines PQ SHRINCS checkpoints and equivocation slashing with BIP-340 BVM-4 presigning and BIP-341 NUMS outputs.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Keypath-less BIP-360 P2MR + covenant-native settlement graph.",
            campaign_origin="SHRINCVM-07",
            notes="17/17 checks passed (8 positive mined, 9 negative controls rejected).",
        ),
        # =====================================================================
        # SUBSYSTEM 7: protocols/whir_verifier/ (WHIR IOPP + BitVM2/3 Bridge)
        # =====================================================================
        AuthorizationPath(
            path_id="WHIR-CORE-01",
            subsystem="protocols/whir_verifier",
            name="Zero-Dependency KoalaBear + Quintic + Poseidon2 WHIR IOPP & Spartan-WHIR Verifier",
            source_file="protocols/whir_verifier/whir.py",
            symbol="verify_whir_opening_core",
            related_symbols=(
                "verify_spartan_whir_lvsw",
                "prove_whir_iopp",
                "verify_whir_iopp",
            ),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="Pure algebraic + hash-based post-quantum WHIR IOPP and Spartan-WHIR verifier over KoalaBear (p = 2^31 - 2^24 + 1), Quintic extension F_{p^5}, and Plonky3 Poseidon2 Fiat-Shamir transcript.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native PQ SNARK/IOPP verifier (zero elliptic-curve pairings or discrete-log commitments).",
            campaign_origin="SHRINCVM-07",
            notes="Differentially matched pinned ethereum/spartan-whir@14d6da42 proof (1,896 B, 215 Fiat-Shamir events, 24/24 accepted, 14/14 mutations rejected).",
        ),
        AuthorizationPath(
            path_id="WHIR-POSEIDON-01",
            subsystem="protocols/whir_verifier",
            name="Plonky3 Poseidon2 Pruned Merkle Multiproof & SHA-256 WHIR Commitment Tree",
            source_file="protocols/whir_verifier/merkle.py",
            symbol="verify_pruned_merkle_multiproof",
            related_symbols=("sha256_whir_node", "build_sha256_commitment_tree"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="Hash-based pruned Poseidon2 MerkleTreeMmcs batch multiproof verifier (widths 16/24) paired with SHA-256 WHIR commitment tree.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native PQ Merkle proof verification.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC; verified against Plonky3 test vectors and Spartan-WHIR control proof.",
        ),
        AuthorizationPath(
            path_id="WHIR-POSEIDON-02",
            subsystem="protocols/whir_verifier",
            name="Poseidon2 Permutation & DuplexChallenger Fiat-Shamir PoW Grinding/Checking",
            source_file="protocols/whir_verifier/poseidon2.py",
            symbol="DuplexChallenger.check_witness",
            related_symbols=("DuplexChallenger.grind_witness", "poseidon2_permute"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="proof_verification",
            mechanism="Hash-based Plonky3 Poseidon2 permutation and Fiat-Shamir DuplexChallenger proof-of-work grinding/checking over KoalaBear field elements.",
            evidence_class="executed",
            consensus_assumptions=(),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native hash-based Fiat-Shamir PoW check.",
            campaign_origin="SHRINCVM-07",
            notes="Zero ECC.",
        ),
        AuthorizationPath(
            path_id="WHIR-BVM-01",
            subsystem="protocols/whir_verifier",
            name="Permissionless WHIR KoalaBear Sumcheck-Add Disprove Tapscript & BitVM3 Garbled Circuit",
            source_file="protocols/whir_verifier/bitvm_bridge.py",
            symbol="compile_disprove_whir_sumcheck_add",
            related_symbols=("run_garbled_whir_sumcheck_demo",),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Permissionless pure OP_SHA256 WOTS Tapscript (ZERO OP_CHECKSIG) slashing non-canonical (h0==P, 1,716 vB) or forged (1,717 vB) KoalaBear sumcheck additions plus 226-AND BitVM3 garbled sumcheck.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-WOTS-2R-MULTITARGET-FLOOR",
            ),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native WHIR BitVM2/3 sumcheck verification predicate hosted under BIP-360 P2MR.",
            campaign_origin="SHRINCVM-07",
            notes="32 B WOTS security audited at 244.016 b classical / 122.008 b Grover.",
        ),
        AuthorizationPath(
            path_id="WHIR-BVM-02",
            subsystem="protocols/whir_verifier",
            name="Permissionless WHIR 64-Round SHA-256 Merkle Disprove Tapscript & BitVM2 DAG Audit",
            source_file="protocols/whir_verifier/bitvm_bridge.py",
            symbol="compile_disprove_whir_merkle_sha256",
            related_symbols=("WhirBitVMOperator.build_assert", "WhirBitVMWatcher.audit"),
            auth_class=AuthorizationClass.SHRINCS_NATIVE,
            category="dispute_slashing",
            mechanism="Permissionless pure OP_SHA256 WOTS + 64-round u4 SHA-256 Tapscript (68,940 vB mined, ZERO OP_CHECKSIG) slashing forged WHIR SHA-256 Merkle parents plus 25-chunk WHIR+CONTRACT_BITVM_600 SHRINCS operator/watcher audit.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-WOTS-2R-MULTITARGET-FLOOR",
            ),
            migration_blocker=None,
            blocker_code="NONE",
            target_architecture="SHRINCS-native WHIR Merkle disprove leaf (compactable via OP_CAT; hosted directly under BIP-360 P2MR).",
            campaign_origin="SHRINCVM-07",
            notes="Poseidon2-in-Tapscript tracked separately as UNSUP-05.",
        ),
        AuthorizationPath(
            path_id="WHIR-BVM-03",
            subsystem="protocols/whir_verifier",
            name="64-Leaf Skewed WHIR-BitVM2 BIP-341 TapTree",
            source_file="protocols/whir_verifier/bitvm_bridge.py",
            symbol="build_whir_skewed_taptree",
            auth_class=AuthorizationClass.HYBRID,
            category="taptree_output",
            mechanism="Certified 64-leaf skewed BIP-341 NUMS TapTree combining depth-1 TAKE_TIMELOCK (CSV + committee Schnorr, 137 vB) with permissionless WHIR sumcheck and SHA-256 Merkle disprove leaves.",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-BIP342-TAPSCRIPT-LIMITS",
                "CA-BIP68-CSV",
                "CA-MISSING-BIP360-P2MR",
                "CA-MISSING-COVENANTS",
            ),
            migration_blocker="BIP-341 NUMS output retains key-path CRQC residual (S5, 111 vB) and depth-1 TAKE_TIMELOCK requires presigned committee Schnorr.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Keypath-less BIP-360 P2MR TapTree with OP_CTV/OP_TEMPLATEHASH Take leaf.",
            campaign_origin="SHRINCVM-07",
            notes="All 64 leaves pass Core 31.1 compile-time resource certification.",
        ),
        AuthorizationPath(
            path_id="WHIR-REG-01",
            subsystem="protocols/whir_verifier",
            name="Live Core 31.1 WHIR-BitVM-SHRINCS Regtest Campaign (14 Tx Checks incl. S5 Keypath Control)",
            source_file="protocols/whir_verifier/regtest.py",
            symbol="run_whir_regtest_campaign",
            auth_class=AuthorizationClass.HYBRID,
            category="settlement",
            mechanism="Executes live Core 31.1 depth-1 Take (137 vB), forged sumcheck slash (1,717 vB), non-canonical h0==P slash (1,716 vB), 64-round SHA-256 Merkle slash (68,940 vB), 4 negative rejections, and explicit S5 BIP-341 key-path bypass (111 vB).",
            evidence_class="executed",
            consensus_assumptions=(
                "CA-BIP340-SCHNORR",
                "CA-BIP341-KEYPATH-CRQC",
                "CA-CORE31-MEMPOOL-STANDARDNESS",
                "CA-BIP68-CSV",
            ),
            migration_blocker="Requires classical Take Schnorr presigning and BIP-341 P2TR output container (CRQC bypass demonstrated in S5 at 111 vB).",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH WHIR-BitVM verifier.",
            campaign_origin="SHRINCVM-07",
            notes="14/14 checks passed on isolated Bitcoin Core 31.1.0 regtest.",
        ),
        # =====================================================================
        # UNSUPPORTED / CONSENSUS-BLOCKED & UNBUILT CAPABILITIES
        # =====================================================================
        AuthorizationPath(
            path_id="UNSUP-01",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Native L1 OP_CHECKSHRINCS / BIP-363 Consensus Opcode Verification",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Single-opcode L1 verification of 548-660 B stateful FXMSS and 5,777 B stateless SLH-DSA SHRINCS signatures directly inside Bitcoin consensus script.",
            evidence_class="open",
            consensus_assumptions=("CA-MISSING-OP-CHECKSHRINCS", "CA-BIP342-TAPSCRIPT-LIMITS"),
            migration_blocker="Unmodified Bitcoin Core 31.1 has no OP_CHECKSHRINCS opcode and enforces a 520 B single-push Tapscript limit.",
            blocker_code="NO_OP_CHECKSHRINCS",
            target_architecture="Activate BIP-363 OP_CHECKSHRINCS soft fork (with relaxed witness item sizing for SHRINCS signatures) inside BIP-360 P2MR.",
            campaign_origin="SHRINCVM-03",
            notes="Note: Full PQ BitVM2 settlement does NOT strictly require OP_CHECKSHRINCS if BIP-360 P2MR + OP_CTV/OP_TEMPLATEHASH activate, but direct wallet/channel spends do.",
        ),
        AuthorizationPath(
            path_id="UNSUP-02",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Keypath-Less BIP-360 Pay-to-Merkle-Root (P2MR) Output Class",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="SegWit output committing directly to the TapTree Merkle root with zero secp256k1 internal/output key Q.",
            evidence_class="open",
            consensus_assumptions=("CA-BIP341-KEYPATH-CRQC", "CA-MISSING-BIP360-P2MR"),
            migration_blocker="BIP-360 P2MR is not activated in unmodified Bitcoin Core 31.1.0.",
            blocker_code="BIP341_KEYPATH_CRQC_RESIDUAL",
            target_architecture="Activate BIP-360 P2MR soft fork so every skewed TapTree in SHRINCVM eliminates the 111 vB CRQC key-path bypass.",
            campaign_origin="SHRINCVM-05",
            notes="Highest-leverage single consensus upgrade: closes the BIP-341 CRQC residual across all 5 protocols simultaneously.",
        ),
        AuthorizationPath(
            path_id="UNSUP-03",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Covenant-Native Transaction Introspection (OP_CTV / OP_TEMPLATEHASH / OP_CSFS)",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Non-interactive covenant template commitments replacing presigned 1-of-N, 2-of-2, and N-of-N secp256k1 Schnorr transaction graphs.",
            evidence_class="open",
            consensus_assumptions=("CA-MISSING-COVENANTS", "CA-BIP340-SCHNORR"),
            migration_blocker="Bitcoin Core 31.1 lacks OP_CTV, OP_TEMPLATEHASH, OP_TXHASH, and OP_CSFS.",
            blocker_code="NO_COVENANT_PRESIGNING_REQUIRED",
            target_architecture="Activate OP_CTV / OP_TEMPLATEHASH (+ optional OP_CSFS) with BIP-360 P2MR to retire presigned BitVM2 Take/Assert, Ark VTXO trees, Rubin state bindings, LN-DLC CETs, and UTXORef BVM-4 graphs.",
            campaign_origin="SHRINCVM-05",
            notes="Together with BIP-360 P2MR, removes 100% of ECC assumptions from BitVM2 dispute and settlement graphs.",
        ),
        AuthorizationPath(
            path_id="UNSUP-04",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="OP_CAT Tweaked WOTS+C / Lamport Chains & Compact Native Merkle Folding in Tapscript",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Domain-separated hash chains H(pk_seed || ADRS || x) and native 2-input OP_SHA256 Merkle proofs in Tapscript.",
            evidence_class="open",
            consensus_assumptions=("CA-MISSING-OP-CAT", "CA-WOTS-2R-MULTITARGET-FLOOR", "CA-CORE31-MEMPOOL-STANDARDNESS"),
            migration_blocker="OP_CAT (BIP-347) is disabled in Bitcoin Core 31.1, forcing untweaked 32 B WOTS and ~65-69 kvB 64-round u4 SHA-256 Tapscripts.",
            blocker_code="NO_OP_CAT_TWEAKED_HASH",
            target_architecture="Activate BIP-347 OP_CAT to cut SHA-256 disprove scripts by >50x and eliminate untweaked multi-target WOTS security loss.",
            campaign_origin="SHRINCVM-06",
            notes="Directly unlocks compact tweaked WOTS chains that are currently rejected as unsafe under untweaked 16 B truncation.",
        ),
        AuthorizationPath(
            path_id="UNSUP-05",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Full Multi-Round Poseidon2 & Quintic Extension WHIR Verifier Inside Bitcoin Tapscript",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="On-chain Tapscript verification of full Plonky3 Poseidon2 permutations (widths 16/24) and F_{p^5} Quintic WHIR folding/query checks.",
            evidence_class="open",
            consensus_assumptions=("CA-BIP342-TAPSCRIPT-LIMITS", "CA-CORE31-MEMPOOL-STANDARDNESS"),
            migration_blocker="BIP-342 4-byte signed CScriptNum lacks OP_MUL / 31-bit field multiplication and standardness caps single txs at 100 kvB.",
            blocker_code="NO_TAPSCRIPT_POSEIDON2_ARITH",
            target_architecture="Either BitVM2/BitVM3 chunked garbled Poseidon2 sub-circuits (with cut-and-choose DV-SNARK) or future 64-bit arithmetic + OP_MUL/OP_CAT Tapscript upgrade.",
            campaign_origin="SHRINCVM-07",
            notes="Currently Poseidon2 runs off-chain in protocols/whir_verifier/poseidon2.py while BitVM2 Tapscript verifies KoalaBear sumcheck add and SHA-256 Merkle nodes.",
        ),
        AuthorizationPath(
            path_id="UNSUP-06",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Hardware Secure-Element / TPM Monotonic NV Counter Qualification for Stateful SHRINCS",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Physical tamper-resistant non-volatile monotonic counter & flash-wear qualification backing DurableStateWAL and StreamingHardwareStateAnchor against whole-disk VM/snapshot rollback.",
            evidence_class="open",
            consensus_assumptions=("CA-SIGNER-FRESHNESS-NV-BOUNDARY",),
            migration_blocker="Current WAL and 32 B streaming anchor are host-software implementations without physical secure-element / TPM hardware qualification.",
            blocker_code="NO_HARDWARE_MONOTONIC_NV",
            target_architecture="Hardware enclave / HSM monotonic NV counter paired with authenticated multi-site quorum and on-chain equivocation slashing.",
            campaign_origin="SHRINCVM-06",
            notes="Explicit open gate across SHRINCVM-01, SHRINCVM-05, SHRINCVM-06, and SHRINCVM-07.",
        ),
        AuthorizationPath(
            path_id="UNSUP-07",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Cut-and-Choose / DV-SNARK BitVM3 Garbler-Cheating Soundness Amplification",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Multi-instance cut-and-choose or succinct garbler-honesty proof preventing malicious garbler tables across the 216.14 MiB BitVM3 SHRINCS verifier.",
            evidence_class="open",
            consensus_assumptions=("CA-CORE31-MEMPOOL-STANDARDNESS",),
            migration_blocker="Single-shot Free-XOR/Half-Gates garbler fixture in src/shrincvm/bitvm/garble.py and state/bitvm_bridge.py lacks full cut-and-choose or DV-SNARK setup protocol.",
            blocker_code="UNBUILT_BITVM3_AMPLIFICATION",
            target_architecture="N-instance cut-and-choose or SNARK-attested garbled-circuit setup protocol anchored on P2MR + covenants.",
            campaign_origin="SHRINCVM-05",
            notes="Explicitly bounded in SHRINCVM-05 (SVM05-C09-BITVM3-GARBLING) and SHRINCVM-06 (SVM06-BITVM3-240-OBLIVIOUS-VERIFIER).",
        ),
        AuthorizationPath(
            path_id="UNSUP-08",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Formal QROM Multi-User Security Proofs & Production Mainnet Custody Deployment",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Formal QROM multi-user/preprocessing cryptographic proofs for asymmetric FXMSS/SHRINCS v0.2.0, adversarial mainnet fee-market/censorship economics, and real-value custody hardening.",
            evidence_class="open",
            consensus_assumptions=(
                "CA-WOTS-2R-MULTITARGET-FLOOR",
                "CA-BIP68-CSV",
                "CA-SIGNER-FRESHNESS-NV-BOUNDARY",
            ),
            migration_blocker="All SHRINCVM keys, proofs, and regtest transactions are unfunded synthetic research fixtures without formal QROM proof or mainnet fee/censorship qualification.",
            blocker_code="UNQUALIFIED_MAINNET_CUSTODY",
            target_architecture="Formal peer-reviewed QROM proofs + adversarial fee-bumping/anchor economics + hardware-backed custody audit.",
            campaign_origin="SHRINCVM-01",
            notes="Mandatory non-custody boundary per docs/SECURITY_ASSUMPTIONS.md and AGENTS.md.",
        ),
        AuthorizationPath(
            path_id="UNSUP-09",
            subsystem=UNSUPPORTED_SUBSYSTEM,
            name="Multi-Party Threshold SHRINCS (MuSig-Equivalent), BIP-448 Rebinding & Non-BTC LN-DLC Collateral",
            source_file=None,
            symbol=None,
            auth_class=AuthorizationClass.UNSUPPORTED,
            category="consensus_blocked",
            mechanism="Non-interactive PQ threshold/aggregated signatures, BIP-448 rebinding, and Taproot Assets / RGB collateral in LN-DLC v0 (explicitly disabled in protocols/ln_dlc/payoff.py).",
            evidence_class="open",
            consensus_assumptions=("CA-MISSING-OP-CHECKSHRINCS",),
            migration_blocker="Hash-based SHRINCS signatures are non-aggregatable; BIP-448 rebinding and Taproot Assets/RGB collateral are out of scope / explicitly rejected in v0.",
            blocker_code="DEFERRED_THRESHOLD_AND_ASSETS",
            target_architecture="Multi-signature PQ policy via OP_CHECKSHRINCS or succinct PQ proof aggregation (WHIR/lattice) plus dedicated asset-protocol integration.",
            campaign_origin="SHRINCVM-07",
            notes="CollateralAsset.validate_v0_funding explicitly rejects Taproot Assets and RGB in protocols/ln_dlc/payoff.py.",
        ),
    ]


def _extract_python_ast_symbols(py_path: Path) -> set[str]:
    """Parse a Python source file via AST and return all defined functions, classes, and methods."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.add(node.name)
        elif isinstance(node, ast.ClassDef):
            symbols.add(node.name)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    symbols.add(f"{node.name}.{item.name}")
    return symbols


def _scan_subsystem_entry_points(repo_root: Path) -> tuple[int, list[tuple[str, str]]]:
    """Scan all Python files across REQUIRED_SUBSYSTEMS for security-relevant public entry points."""
    scanned_files = 0
    found: list[tuple[str, str]] = []
    for sub in REQUIRED_SUBSYSTEMS:
        sub_dir = repo_root / sub
        if not sub_dir.is_dir():
            continue
        for py_path in sorted(sub_dir.rglob("*.py")):
            if py_path.name in ("__init__.py", "__main__.py"):
                continue
            scanned_files += 1
            rel = py_path.relative_to(repo_root).as_posix()
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=rel)
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not node.name.startswith("_") and ENTRY_POINT_SCAN_PATTERN.search(node.name):
                        if (rel, node.name) not in NON_AUTHORIZATION_AST_HELPERS:
                            found.append((rel, node.name))
                elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if not item.name.startswith("_") and ENTRY_POINT_SCAN_PATTERN.search(item.name):
                                qual = f"{node.name}.{item.name}"
                                if (rel, qual) not in NON_AUTHORIZATION_AST_HELPERS:
                                    found.append((rel, qual))
    return scanned_files, sorted(found)


def verify_inventory_against_codebase(
    repo_root: Path | str,
    paths: Sequence[AuthorizationPath] | None = None,
    assumptions: Sequence[ConsensusAssumption] | None = None,
) -> dict[str, Any]:
    """AST-verify every inventory path against the repository and check zero uncataloged entry points."""
    root = Path(repo_root).resolve()
    inv_paths = list(paths) if paths is not None else build_authorization_inventory()
    inv_assumptions = list(assumptions) if assumptions is not None else build_consensus_assumptions()
    valid_assumption_ids = {a.assumption_id for a in inv_assumptions}

    seen_ids: set[str] = set()
    duplicate_path_ids: list[str] = []
    missing_files: list[dict[str, str]] = []
    missing_symbols: list[dict[str, str]] = []
    missing_migration_metadata: list[str] = []
    unknown_assumption_refs: list[dict[str, str]] = []
    invalid_classes: list[str] = []

    ast_cache: dict[str, set[str]] = {}
    cataloged_symbols: set[tuple[str, str]] = set()
    checked_symbols_count = 0
    subsystems_seen: set[str] = set()

    for p in inv_paths:
        if p.path_id in seen_ids:
            duplicate_path_ids.append(p.path_id)
        seen_ids.add(p.path_id)

        if not isinstance(p.auth_class, AuthorizationClass):
            invalid_classes.append(p.path_id)

        for aid in p.consensus_assumptions:
            if aid not in valid_assumption_ids:
                unknown_assumption_refs.append({"path_id": p.path_id, "assumption_id": aid})

        if p.auth_class != AuthorizationClass.SHRINCS_NATIVE:
            if (
                not p.migration_blocker
                or not p.migration_blocker.strip()
                or not p.blocker_code
                or p.blocker_code == "NONE"
                or not p.target_architecture
                or not p.target_architecture.strip()
            ):
                missing_migration_metadata.append(p.path_id)

        if p.auth_class == AuthorizationClass.UNSUPPORTED:
            continue

        if p.subsystem in REQUIRED_SUBSYSTEMS:
            subsystems_seen.add(p.subsystem)

        if not p.source_file or not p.symbol:
            missing_files.append(
                {
                    "path_id": p.path_id,
                    "source_file": str(p.source_file),
                    "reason": "NON_UNSUPPORTED_MISSING_FILE_OR_SYMBOL",
                }
            )
            continue

        rel_posix = Path(p.source_file).as_posix()
        full_path = root / rel_posix
        if not full_path.is_file():
            missing_files.append({"path_id": p.path_id, "source_file": rel_posix, "reason": "FILE_NOT_FOUND"})
            continue

        if rel_posix not in ast_cache:
            ast_cache[rel_posix] = _extract_python_ast_symbols(full_path)
        defined = ast_cache[rel_posix]

        all_syms = (p.symbol,) + tuple(p.related_symbols)
        for sym in all_syms:
            checked_symbols_count += 1
            if sym not in defined:
                missing_symbols.append(
                    {"path_id": p.path_id, "source_file": rel_posix, "symbol": sym}
                )
            else:
                cataloged_symbols.add((rel_posix, sym))

    missing_subsystems = [s for s in REQUIRED_SUBSYSTEMS if s not in subsystems_seen]
    scanned_files_count, discovered_entry_points = _scan_subsystem_entry_points(root)
    uncataloged_entry_points = [
        {"source_file": rel, "symbol": sym}
        for rel, sym in discovered_entry_points
        if (rel, sym) not in cataloged_symbols
    ]

    passed = (
        not duplicate_path_ids
        and not invalid_classes
        and not missing_files
        and not missing_symbols
        and not missing_subsystems
        and not uncataloged_entry_points
        and not missing_migration_metadata
        and not unknown_assumption_refs
    )

    return {
        "passed": passed,
        "checked_files_count": len(ast_cache),
        "checked_symbols_count": checked_symbols_count,
        "scanned_python_files_count": scanned_files_count,
        "scanned_entry_points_count": len(discovered_entry_points),
        "subsystems_covered": sorted(subsystems_seen),
        "missing_subsystems": missing_subsystems,
        "duplicate_path_ids": duplicate_path_ids,
        "invalid_classes": invalid_classes,
        "missing_files": missing_files,
        "missing_symbols": missing_symbols,
        "uncataloged_entry_points": uncataloged_entry_points,
        "missing_migration_metadata": missing_migration_metadata,
        "unknown_assumption_refs": unknown_assumption_refs,
    }


def summarize_inventory(
    paths: Sequence[AuthorizationPath] | None = None,
    assumptions: Sequence[ConsensusAssumption] | None = None,
    verification: dict[str, Any] | None = None,
) -> InventorySummary:
    """Compute aggregate class counts, subsystem coverage matrix, and blocker totals."""
    inv_paths = list(paths) if paths is not None else build_authorization_inventory()
    inv_assumptions = list(assumptions) if assumptions is not None else build_consensus_assumptions()

    counts_by_class: dict[str, int] = {cls.value: 0 for cls in AuthorizationClass}
    counts_by_subsystem: dict[str, int] = {}
    class_by_subsystem: dict[str, dict[str, int]] = {}
    blocker_counts: dict[str, int] = {}

    non_native_count = 0
    all_non_native_have_blockers = True
    all_non_native_have_target_architecture = True

    for p in inv_paths:
        cls_val = p.auth_class.value
        counts_by_class[cls_val] = counts_by_class.get(cls_val, 0) + 1
        counts_by_subsystem[p.subsystem] = counts_by_subsystem.get(p.subsystem, 0) + 1

        if p.subsystem not in class_by_subsystem:
            class_by_subsystem[p.subsystem] = {c.value: 0 for c in AuthorizationClass}
        class_by_subsystem[p.subsystem][cls_val] += 1

        if p.auth_class != AuthorizationClass.SHRINCS_NATIVE:
            non_native_count += 1
            if not p.migration_blocker or not p.migration_blocker.strip() or p.blocker_code == "NONE":
                all_non_native_have_blockers = False
            if not p.target_architecture or not p.target_architecture.strip():
                all_non_native_have_target_architecture = False
            blocker_counts[p.blocker_code] = blocker_counts.get(p.blocker_code, 0) + 1

    total = len(inv_paths)
    implemented = total - counts_by_class[AuthorizationClass.UNSUPPORTED.value]
    percentages_by_class = {
        k: round((v / total) * 100.0, 2) if total else 0.0
        for k, v in counts_by_class.items()
    }
    subsystems_covered = tuple(
        s for s in REQUIRED_SUBSYSTEMS if s in counts_by_subsystem and counts_by_subsystem[s] > 0
    )

    return InventorySummary(
        total_paths=total,
        implemented_path_count=implemented,
        non_native_path_count=non_native_count,
        counts_by_class=counts_by_class,
        percentages_by_class=percentages_by_class,
        counts_by_subsystem=dict(sorted(counts_by_subsystem.items())),
        class_by_subsystem=dict(sorted(class_by_subsystem.items())),
        blocker_counts=dict(sorted(blocker_counts.items())),
        assumption_count=len(inv_assumptions),
        subsystems_covered=subsystems_covered,
        all_non_native_have_blockers=all_non_native_have_blockers,
        all_non_native_have_target_architecture=all_non_native_have_target_architecture,
        verification_passed=verification["passed"] if verification is not None else None,
    )


def historical_campaign_traceability() -> list[dict[str, str]]:
    """Summarize authorization-boundary progression across SHRINCVM-01..07."""
    return [
        {
            "campaign": "SHRINCVM-01",
            "scope": "Pinned SHRINCS v0.2.0 reference, single-process burn journal, TraceTree dispute model, PQ-OR-ECC negative control.",
            "key_authorization_finding": "Established that PQ-OR-ECC spend policies preserve classical ECC bypass; native Bitcoin consensus remained open.",
            "evidence_ref": "research/shrincvm01/claims.json",
        },
        {
            "campaign": "SHRINCVM-02",
            "scope": "GuardedSigner + AdmissionGate binding real SHRINCS signatures to canonical 20-field transcript.",
            "key_authorization_finding": "All 20 transcript field mutations rejected under real stateful & stateless SHRINCS signatures; L1 enforcement remained open.",
            "evidence_ref": "research/shrincvm02/claims.json",
        },
        {
            "campaign": "SHRINCVM-03",
            "scope": "P2WSH comparator scripts (cooperative ECC CHECKSIG + delayed bearer hashlock).",
            "key_authorization_finding": "Decision BLOCKED_CONSENSUS_AUTHORITY: stock P2WSH comparator lacked dispute enforcement and TX binding for SHRINCS.",
            "evidence_ref": "research/shrincvm03/REPORT.md",
        },
        {
            "campaign": "SHRINCVM-04",
            "scope": "Boolean SHA-256 component host composition over 6 real SHRINCS vectors (6/6 accept, 48/48 reject).",
            "key_authorization_finding": "Quantified exact 501-block stateful & 2,872-block stateless SHA-256 cached-midstate fixed envelopes; full circuit and L1 scripts remained open.",
            "evidence_ref": "research/shrincvm04/REPORT.md",
        },
        {
            "campaign": "SHRINCVM-05",
            "scope": "Full 11.43M-AND Boolean stateful SHRINCS verifier, BitVM3 garbling, 507-chunk BitVM2 DAG, and native Bitcoin Core 31.1 regtest (23 tx checks).",
            "key_authorization_finding": "6 pure OP_SHA256 BitVM2 Disprove leaves mined on unmodified Core 31.1 (<100 kvB); Scenario 7 proved 111 vB BIP-341 key-path CRQC residual.",
            "evidence_ref": "research/shrincvm05/claims.json",
        },
        {
            "campaign": "SHRINCVM-06",
            "scope": "Zero-dep /state ~600 B asymmetric FXMSS wallet, fsync WAL, 3-site quorum, height-27 Merkle offload, active-240 compaction, skewed TapTree certifier, and on-chain SHRINCS equivocation slash.",
            "key_authorization_finding": "Cut BitVM3 garbled table to 216.14 MiB (-38.06%), mined 65.4 kvB permissionless SHRINCS equivocation slash on Core 31.1, and quantified WOTS 2/R + untweaked multi-target floor.",
            "evidence_ref": "research/shrincvm06/claims.json",
        },
        {
            "campaign": "SHRINCVM-07",
            "scope": "Five native Core 31.1 protocol suites: Rubin Taproot state scripts, Ark VTXO/OOR/VHTLC, SatsHedgeZero LN-DLC + 3-of-5 PQ oracles, UTXORef V1/V2, and WHIR IOPP verifier + BitVM2/3.",
            "key_authorization_finding": "88 live regtest tx checks passed across all 5 protocols while explicitly surfacing BIP-341 key-path and presigned Schnorr/covenant residuals.",
            "evidence_ref": "research/shrincvm07/claims.json",
        },
    ]


def write_inventory_receipt(repo_root: Path | str, out_path: Path | str) -> dict[str, Any]:
    """Run AST codebase verification and write a deterministic JSON receipt to ``out_path``."""
    root = Path(repo_root).resolve()
    out = Path(out_path)
    paths = build_authorization_inventory()
    assumptions = build_consensus_assumptions()
    verification = verify_inventory_against_codebase(root, paths=paths, assumptions=assumptions)
    summary = summarize_inventory(paths=paths, assumptions=assumptions, verification=verification)

    payload: dict[str, Any] = {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "campaign": "SHRINCVM-08",
        "module": "wt1_authorization_inventory",
        "required_subsystems": list(REQUIRED_SUBSYSTEMS),
        "summary": summary.to_dict(),
        "verification": verification,
        "consensus_assumptions": [a.to_dict() for a in assumptions],
        "authorization_paths": [p.to_dict() for p in paths],
        "historical_campaign_traceability": historical_campaign_traceability(),
    }

    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt = dict(payload)
    receipt["content_sha256"] = hashlib.sha256(canonical_bytes).hexdigest()

    rendered = json.dumps(receipt, sort_keys=True, indent=2) + "\n"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rendered, encoding="utf-8", newline="\n")
    return receipt


if __name__ == "__main__":
    default_root = Path(__file__).resolve().parent.parent
    default_out = default_root / "research" / "shrincvm08" / "results" / "authorization_inventory.json"
    result = write_inventory_receipt(default_root, default_out)
    print(
        json.dumps(
            {
                "passed": result["verification"]["passed"],
                "total_paths": result["summary"]["total_paths"],
                "counts_by_class": result["summary"]["counts_by_class"],
                "blocker_counts": result["summary"]["blocker_counts"],
                "checked_files_count": result["verification"]["checked_files_count"],
                "checked_symbols_count": result["verification"]["checked_symbols_count"],
                "scanned_entry_points_count": result["verification"]["scanned_entry_points_count"],
                "uncataloged_entry_points": result["verification"]["uncataloged_entry_points"],
                "missing_symbols": result["verification"]["missing_symbols"],
                "content_sha256": result["content_sha256"],
            },
            indent=2,
        )
    )
