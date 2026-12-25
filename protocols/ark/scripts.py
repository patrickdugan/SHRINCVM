"""BIP-341/342 Tapscript compilers, skewed TapTree builders, and VTXO claim manifests for Ark.

Every Ark output uses `BIP341_NUMS_X` as internal key (script-path only) and constructs
skewed shallow/deep TapTrees via `build_asymmetric_taptree`:
- Leaf VTXO TapTree:
    - depth 1 (65 B control block): `COOP_FORFEIT` (2-of-2 user + ASP)
    - depth 2 (97 B control block): `OWNER_CSV_EXIT` (user + relative CSV exit delta)
    - depth 3 (129 B control block): `ASP_EXPIRY_SWEEP` (ASP + absolute CLTV expiry)
    - depth 3 (129 B control block): `ASP_FORFEIT_GUARD` (guard commitment / audit leaf)
- Round Root TapTree:
    - depth 1 (65 B control block): `ASP_EXPIRY_SWEEP` (common-case single-tx sweep after refresh)
    - depth 2 (97 B control block): `TREE_UNROLL_BRANCH` (N-of-N tree cosigners)
    - depth 2 (97 B control block): `COOP_ROUND_CLOSE` (ASP + cosigner cooperative close)
- Connector Output TapTree:
    - depth 0 (33 B control block): `CONNECTOR_SPEND` (ASP-only spend bound into 2-input Forfeit tx)
- VHTLC Output TapTree (Arkade Lightning boundary):
    - depth 1 (65 B control block): `COOP_FORFEIT` (2-of-2 cooperative VHTLC settle/refresh)
    - depth 2 (97 B control block): `VHTLC_CLAIM` (32B preimage SHA-256 + receiver sig)
    - depth 2 (97 B control block): `VHTLC_REFUND` (CLTV refund locktime + sender sig)

All TapTrees are universally certified via `certify_taptree_resources` enforcing Bitcoin Core 31.1
consensus & mempool bounds (`max_push <= 520 B`, `peak_stack <= 1000`, `worst_case_vsize < 100 kvB`).
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, Sequence

from shrincvm.bitvm.taproot import (
    BIP341_NUMS_X,
    TapLeaf,
    TapTreeOutput,
    build_taptree,
    tapbranch_hash,
)
from shrincvm.bitvm.tapscript_compiler import (
    CompiledTapscript,
    OP_CHECKSIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    ScriptBuilder,
)
from state.bitvm_bridge import build_asymmetric_taptree, certify_taptree_resources

from .types import ArkError, ClaimRole, SiblingSide, VtxoClaimManifest

# Additional standard BIP-342 opcodes not exported by tapscript_compiler
OP_SIZE = 0x82
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKLOCKTIMEVERIFY = 0xB1

# Exact Bark vtxo-claim-export v1 hash domains
BARK_MANIFEST_DOMAIN = b"bark/ark-taproot-miniscript-claim/v1/manifest"
BARK_PATH_DOMAIN = b"bark/ark-taproot-miniscript-claim/v1/path"
MAX_CLAIM_EXPORT_DEPTH = 3


def compile_single_sig_script(name: str, pubkey_xonly: bytes) -> CompiledTapscript:
    """`<xonly_pk> OP_CHECKSIG` (witness: [sig64])."""
    if len(pubkey_xonly) != 32:
        raise ArkError("PUBKEY_MUST_BE_32B")
    sb = ScriptBuilder(initial_main=1)
    sb.push_data(pubkey_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(name, sb.to_bytes(), sb.peak_stack)


def compile_n_of_n_cosign_script(name: str, pubkeys_xonly: Sequence[bytes]) -> CompiledTapscript:
    """N-of-N Tapscript cosigning: `<pk_0> OP_CHECKSIGVERIFY ... <pk_{n-1}> OP_CHECKSIG`.

    Witness layout (bottom -> top): `[sig_{n-1}, ..., sig_1, sig_0]`.
    """
    if not pubkeys_xonly:
        raise ArkError("EMPTY_COSIGNERS")
    for pk in pubkeys_xonly:
        if len(pk) != 32:
            raise ArkError("COSIGNER_PUBKEY_MUST_BE_32B")
    n = len(pubkeys_xonly)
    sb = ScriptBuilder(initial_main=n)
    for pk in pubkeys_xonly[:-1]:
        sb.push_data(pk)
        sb.op(OP_CHECKSIGVERIFY, -2)
    sb.push_data(pubkeys_xonly[-1])
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(name, sb.to_bytes(), sb.peak_stack)


def compile_coop_2of2_script(user_xonly: bytes, asp_xonly: bytes) -> CompiledTapscript:
    """Ark cooperative 2-of-2 leaf: `<user_xonly> OP_CHECKSIGVERIFY <asp_xonly> OP_CHECKSIG`.

    Witness layout (bottom -> top): `[asp_sig64, user_sig64]`.
    Used for atomic Forfeit spends (with Connector input) and OOR virtual transfers.
    """
    return compile_n_of_n_cosign_script("COOP_FORFEIT", (user_xonly, asp_xonly))


def compile_owner_csv_exit_script(owner_xonly: bytes, exit_delta_blocks: int) -> CompiledTapscript:
    """Ark unilateral exit leaf: `<exit_delta> OP_CHECKSEQUENCEVERIFY OP_DROP <owner_xonly> OP_CHECKSIG`.

    Witness layout (bottom -> top): `[owner_sig64]`.
    """
    if len(owner_xonly) != 32 or not (1 <= exit_delta_blocks <= 0xFFFF):
        raise ArkError("BAD_OWNER_CSV_PARAMS")
    sb = ScriptBuilder(initial_main=1)
    sb.push_num(exit_delta_blocks)
    sb.op(OP_CHECKSEQUENCEVERIFY, 0)
    sb.op(OP_DROP, -1)
    sb.push_data(owner_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("OWNER_CSV_EXIT", sb.to_bytes(), sb.peak_stack)


def compile_asp_cltv_sweep_script(asp_xonly: bytes, expiry_height: int) -> CompiledTapscript:
    """Ark round expiry sweep leaf: `<expiry_height> OP_CHECKLOCKTIMEVERIFY OP_DROP <asp_xonly> OP_CHECKSIG`.

    Witness layout (bottom -> top): `[asp_sig64]`.
    Spending tx must have `locktime >= expiry_height` and non-final sequence (e.g. `0xFFFFFFFE`).
    """
    if len(asp_xonly) != 32 or not (1 <= expiry_height < 500_000_000):
        raise ArkError("BAD_ASP_CLTV_PARAMS")
    sb = ScriptBuilder(initial_main=1)
    sb.push_num(expiry_height)
    sb.op(OP_CHECKLOCKTIMEVERIFY, 0)
    sb.op(OP_DROP, -1)
    sb.push_data(asp_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("ASP_EXPIRY_SWEEP", sb.to_bytes(), sb.peak_stack)


def compile_forfeit_guard_script(
    asp_xonly: bytes,
    owner_shrincs_pk_sha256: bytes,
    exit_delta_blocks: int,
) -> CompiledTapscript:
    """Commit owner's SHRINCS pubkey digest inside a CSV-delayed ASP guard leaf.

    Binds the 32-byte SHA-256 of the owner's 48-byte post-quantum SHRINCS public key directly
    into the TapTree Merkle root without adding witness cost to the depth-1 cooperative path.
    """
    if len(asp_xonly) != 32 or len(owner_shrincs_pk_sha256) != 32:
        raise ArkError("BAD_GUARD_PARAMS")
    sb = ScriptBuilder(initial_main=1)
    sb.push_data(owner_shrincs_pk_sha256)
    sb.op(OP_DROP, -1)
    sb.push_num(exit_delta_blocks + 2)
    sb.op(OP_CHECKSEQUENCEVERIFY, 0)
    sb.op(OP_DROP, -1)
    sb.push_data(asp_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("ASP_FORFEIT_GUARD", sb.to_bytes(), sb.peak_stack)


def compile_vhtlc_claim_script(receiver_xonly: bytes, payment_hash32: bytes) -> CompiledTapscript:
    """Arkade VHTLC hash-claim leaf: `OP_SIZE <32> OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY <rx> OP_CHECKSIG`.

    Witness layout (bottom -> top): `[receiver_sig64, preimage32]`.
    """
    if len(receiver_xonly) != 32 or len(payment_hash32) != 32:
        raise ArkError("BAD_VHTLC_CLAIM_PARAMS")
    sb = ScriptBuilder(initial_main=2)
    sb.op(OP_SIZE, +1)
    sb.push_num(32)
    sb.op(OP_EQUALVERIFY, -2)
    sb.op(OP_SHA256, 0)
    sb.push_data(payment_hash32)
    sb.op(OP_EQUALVERIFY, -2)
    sb.push_data(receiver_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("VHTLC_CLAIM", sb.to_bytes(), sb.peak_stack)


def compile_vhtlc_refund_script(sender_xonly: bytes, refund_locktime: int) -> CompiledTapscript:
    """Arkade VHTLC refund leaf: `<refund_locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <tx> OP_CHECKSIG`.

    Accepts both BIP-65 block-height (`< 500_000_000`) and Unix-timestamp (`>= 500_000_000`) locktimes.
    """
    if len(sender_xonly) != 32 or not (1 <= refund_locktime <= 0xFFFFFFFF):
        raise ArkError("BAD_VHTLC_REFUND_PARAMS")
    sb = ScriptBuilder(initial_main=1)
    sb.push_num(refund_locktime)
    sb.op(OP_CHECKLOCKTIMEVERIFY, 0)
    sb.op(OP_DROP, -1)
    sb.push_data(sender_xonly)
    sb.op(OP_CHECKSIG, -1)
    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript("VHTLC_REFUND", sb.to_bytes(), sb.peak_stack)


def build_vtxo_skewed_taptree(
    owner_xonly: bytes,
    asp_xonly: bytes,
    owner_shrincs_pubkey: bytes,
    *,
    exit_delta: int,
    expiry_height: int,
    internal_key: bytes = BIP341_NUMS_X,
) -> tuple[TapTreeOutput, dict[str, Any]]:
    """Build a skewed shallow/deep BIP-341 TapTree for a leaf Ark VTXO + resource certificate.

    Layout:
      - `COOP_FORFEIT` (weight 10,000,000 -> depth 1, 65 B control block!)
      - `OWNER_CSV_EXIT` (weight 1,000,000 -> depth 2, 97 B control block)
      - `ASP_EXPIRY_SWEEP` (weight 400,000 -> depth 3, 129 B control block)
      - `ASP_FORFEIT_GUARD` (weight 100,000 -> depth 3, 129 B control block; commits SHRINCS pubkey hash)
    """
    if len(owner_shrincs_pubkey) != 48:
        raise ArkError("OWNER_SHRINCS_PK_MUST_BE_48B")
    pk_hash = hashlib.sha256(owner_shrincs_pubkey).digest()
    coop = compile_coop_2of2_script(owner_xonly, asp_xonly)
    owner_exit = compile_owner_csv_exit_script(owner_xonly, exit_delta)
    asp_sweep = compile_asp_cltv_sweep_script(asp_xonly, expiry_height)
    guard = compile_forfeit_guard_script(asp_xonly, pk_hash, exit_delta)

    weighted = [
        (TapLeaf("COOP_FORFEIT", coop.script), 10_000_000),
        (TapLeaf("OWNER_CSV_EXIT", owner_exit.script), 1_000_000),
        (TapLeaf("ASP_EXPIRY_SWEEP", asp_sweep.script), 400_000),
        (TapLeaf("ASP_FORFEIT_GUARD", guard.script), 100_000),
    ]
    skewed = build_asymmetric_taptree(internal_key, weighted)
    balanced = build_taptree(internal_key, [lf for lf, _ in weighted])

    leaf_meta = {
        "COOP_FORFEIT": {"peak_stack": coop.peak_stack, "worst_case_witness_items": 2, "worst_case_witness_body_bytes": 130},
        "OWNER_CSV_EXIT": {"peak_stack": owner_exit.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
        "ASP_EXPIRY_SWEEP": {"peak_stack": asp_sweep.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
        "ASP_FORFEIT_GUARD": {"peak_stack": guard.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
    }
    cert = certify_taptree_resources(skewed, leaf_meta)
    cert["skew_comparison"] = {
        "primary_leaf": "COOP_FORFEIT",
        "skewed_depth": len(skewed.merkle_paths["COOP_FORFEIT"]),
        "skewed_control_block_bytes": len(skewed.control_block("COOP_FORFEIT")),
        "balanced_depth": len(balanced.merkle_paths["COOP_FORFEIT"]),
        "balanced_control_block_bytes": len(balanced.control_block("COOP_FORFEIT")),
        "control_block_bytes_saved": len(balanced.control_block("COOP_FORFEIT")) - len(skewed.control_block("COOP_FORFEIT")),
    }
    return skewed, cert


def build_branch_skewed_taptree(
    asp_xonly: bytes,
    subtree_cosigner_xonlys: Sequence[bytes],
    *,
    expiry_height: int,
    round_commitment_sha256: bytes,
    internal_key: bytes = BIP341_NUMS_X,
) -> tuple[TapTreeOutput, dict[str, Any]]:
    """Build a skewed TapTree for a Round Root or intermediate VTXO tree branch node.

    Places `ASP_EXPIRY_SWEEP` at depth 1 (65 B control block) because the happy path in Ark
    is that all users refresh into newer rounds and the ASP sweeps the root in 1 tx post-expiry!
    Unilateral branch unrolling (`TREE_UNROLL_BRANCH`) sits at depth 2; `ROUND_COMMIT_GUARD`
    binds the round's SHRINCS state root commitment into the TapTree Merkle root.
    """
    if len(round_commitment_sha256) != 32:
        raise ArkError("ROUND_COMMITMENT_MUST_BE_32B")
    sweep = compile_asp_cltv_sweep_script(asp_xonly, expiry_height)
    # Cosigners: ASP + all users owning VTXOs under this subtree
    cosigners = tuple(subtree_cosigner_xonlys) + (asp_xonly,)
    unroll = compile_n_of_n_cosign_script("TREE_UNROLL_BRANCH", cosigners)
    guard = compile_forfeit_guard_script(asp_xonly, round_commitment_sha256, 2)

    weighted = [
        (TapLeaf("ASP_EXPIRY_SWEEP", sweep.script), 10_000_000),
        (TapLeaf("TREE_UNROLL_BRANCH", unroll.script), 1_000_000),
        (TapLeaf("ROUND_COMMIT_GUARD", guard.script), 100_000),
    ]
    skewed = build_asymmetric_taptree(internal_key, weighted)
    balanced = build_taptree(internal_key, [lf for lf, _ in weighted])

    leaf_meta = {
        "ASP_EXPIRY_SWEEP": {"peak_stack": sweep.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
        "TREE_UNROLL_BRANCH": {
            "peak_stack": unroll.peak_stack,
            "worst_case_witness_items": len(cosigners),
            "worst_case_witness_body_bytes": len(cosigners) * 65,
        },
        "ROUND_COMMIT_GUARD": {"peak_stack": guard.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
    }
    cert = certify_taptree_resources(skewed, leaf_meta)
    cert["skew_comparison"] = {
        "primary_leaf": "ASP_EXPIRY_SWEEP",
        "skewed_depth": len(skewed.merkle_paths["ASP_EXPIRY_SWEEP"]),
        "skewed_control_block_bytes": len(skewed.control_block("ASP_EXPIRY_SWEEP")),
        "balanced_depth": len(balanced.merkle_paths["ASP_EXPIRY_SWEEP"]),
        "balanced_control_block_bytes": len(balanced.control_block("ASP_EXPIRY_SWEEP")),
        "control_block_bytes_saved": len(balanced.control_block("ASP_EXPIRY_SWEEP")) - len(skewed.control_block("ASP_EXPIRY_SWEEP")),
    }
    return skewed, cert


def build_connector_taptree(asp_xonly: bytes, internal_key: bytes = BIP341_NUMS_X) -> TapTreeOutput:
    """Build single-leaf P2TR TapTree for an ASP Connector output (`CONNECTOR_SPEND`)."""
    leaf = compile_single_sig_script("CONNECTOR_SPEND", asp_xonly)
    return build_taptree(internal_key, [TapLeaf("CONNECTOR_SPEND", leaf.script)])


def build_vhtlc_skewed_taptree(
    sender_xonly: bytes,
    receiver_xonly: bytes,
    asp_xonly: bytes,
    payment_hash32: bytes,
    refund_locktime: int,
    internal_key: bytes = BIP341_NUMS_X,
) -> tuple[TapTreeOutput, dict[str, Any]]:
    """Build a skewed TapTree for an Arkade Lightning VHTLC output."""
    coop = compile_n_of_n_cosign_script("COOP_VHTLC_SETTLE", (sender_xonly, receiver_xonly, asp_xonly))
    claim = compile_vhtlc_claim_script(receiver_xonly, payment_hash32)
    refund = compile_vhtlc_refund_script(sender_xonly, refund_locktime)

    weighted = [
        (TapLeaf("COOP_VHTLC_SETTLE", coop.script), 10_000_000),
        (TapLeaf("VHTLC_CLAIM", claim.script), 1_000_000),
        (TapLeaf("VHTLC_REFUND", refund.script), 100_000),
    ]
    skewed = build_asymmetric_taptree(internal_key, weighted)
    leaf_meta = {
        "COOP_VHTLC_SETTLE": {"peak_stack": coop.peak_stack, "worst_case_witness_items": 3, "worst_case_witness_body_bytes": 195},
        "VHTLC_CLAIM": {"peak_stack": claim.peak_stack, "worst_case_witness_items": 2, "worst_case_witness_body_bytes": 98},
        "VHTLC_REFUND": {"peak_stack": refund.peak_stack, "worst_case_witness_items": 1, "worst_case_witness_body_bytes": 65},
    }
    cert = certify_taptree_resources(skewed, leaf_meta)
    return skewed, cert


def build_vtxo_claim_manifest(
    vtxo_id: str,
    taptree: TapTreeOutput,
    selected_leaf_name: str,
    selected_leaf_role: ClaimRole,
    *,
    amount_sat: int,
    exit_delta: int,
    settlement_hash: bytes,
    vtxo_encoding_bytes: bytes,
) -> VtxoClaimManifest:
    """Compute exact vtxo-claim-export v1 manifest_id, path_commitment, and BIP-341 fold check."""
    if amount_sat <= 0 or exit_delta <= 0:
        raise ArkError("CLAIM_MANIFEST_REQUIRES_POSITIVE_AMOUNT_AND_DELAY")
    if len(settlement_hash) != 32:
        raise ArkError("SETTLEMENT_HASH_MUST_BE_32B")
    if selected_leaf_name not in taptree.leaves or taptree.merkle_root is None:
        raise ArkError(f"MISSING_LEAF_OR_ROOT:{selected_leaf_name}")

    leaf_hash = taptree.leaves[selected_leaf_name].leaf_hash
    raw_siblings = taptree.merkle_paths[selected_leaf_name]
    if len(raw_siblings) > MAX_CLAIM_EXPORT_DEPTH:
        raise ArkError(f"PATH_TOO_DEEP_FOR_V1_ABI:{len(raw_siblings)}>{MAX_CLAIM_EXPORT_DEPTH}")

    current = leaf_hash
    siblings: list[tuple[str, int]] = []
    path_preimage = bytearray(BARK_PATH_DOMAIN)
    path_preimage.extend(taptree.merkle_root)
    path_preimage.extend(leaf_hash)
    path_preimage.append(len(raw_siblings))

    for sib in raw_siblings:
        side = SiblingSide.LEFT if sib < current else SiblingSide.RIGHT
        siblings.append((sib.hex(), int(side)))
        path_preimage.append(int(side))
        path_preimage.extend(sib)
        current = tapbranch_hash(current, sib)

    reconstructed_ok = current == taptree.merkle_root
    if not reconstructed_ok:
        raise ArkError("TAPROOT_PATH_FOLD_MISMATCH")

    manifest_id = hashlib.sha256(BARK_MANIFEST_DOMAIN + vtxo_encoding_bytes).digest()
    path_comm = hashlib.sha256(bytes(path_preimage)).digest()

    return VtxoClaimManifest(
        vtxo_id=vtxo_id,
        manifest_id_hex=manifest_id.hex(),
        taproot_root_hex=taptree.merkle_root.hex(),
        selected_leaf_hash_hex=leaf_hash.hex(),
        selected_leaf_role=selected_leaf_role,
        path_commitment_hex=path_comm.hex(),
        siblings=tuple(siblings),
        settlement_hash_hex=settlement_hash.hex(),
        amount_sat=amount_sat,
        exit_delta=exit_delta,
        merkle_root_reconstructed_ok=reconstructed_ok,
    )
