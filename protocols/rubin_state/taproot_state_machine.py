"""Rubin Taproot State-Script Machine upgraded to SHRINCS stateful PQ authorization.

Combines Jeremy Rubin's Taproot state-script architecture:
- Bitwise OP_SHA256 Lamport state scripts & dual-preimage equivocation bonds
  (https://rubin.io/blog/2021/07/02/signing-5-bytes/, 2021-07-02)
- Taproot script-tree one-time key nesting & explicit BIP-341 key-path quantum residual
  (https://rubin.io/blog/2021/07/06/quantum-bitcoin/, 2021-07-06)
- Monotonic Taproot state transitions `update(n) -> update(m > n)` vs `settlement(n)`,
  deterministic state-key derivation, and dual-commitment anti-replay inequality
  (`2DUP EQUAL NOT VERIFY`, laddering without OP_CAT)
  (https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/, 2024-12-02)
- NUMS-keypath Irreplaceable Irreusable Taproot Addresses & permissionless equivocation bonds
  (https://rubin.io/bitcoin/2025/03/05/csfs-fun/, 2025-03-05)

Upgraded natively onto SHRINCVM:
- Asymmetric ~600-byte SHRINCS FXMSS profiles (`CONTRACT_BITVM_600` & `WALLET_SINGLE_UTXO_600`)
  managed via fsync'd `DurableStateWAL` + `ContractScope` (crash-reserve leaf escalation,
  zero leaf reuse, 100% compatible with pinned upstream `shrincs_verify`).
- Bitcoin-native `OP_SHA256` Winternitz (`w = 16`, 32-byte untweaked chains) multi-variable
  laddered state transition Tapscript enforcing:
    1. Exact prior state continuity (`prev_state == cur_state`)
    2. Strict forward monotonicity (`cur_state < next_state <= max_state`, rejecting rollback/stale)
    3. Exact balance conservation (`bal_a + bal_b == capacity_sat`, both in `[0, capacity_sat]`)
    4. Rubin's 2024-12-02 anti-replay domain inequality (`update_tag != settle_tag`)
- Skewed shallow/deep BIP-341 TapTree (`SETTLE_STATE_CSV` at exact depth 1 -> 65 B control block)
  with permissionless WOTS equivocation, Lamport equivocation, and SHRINCS WOTS+C 1-step
  preimage equivocation slashing (`~67 kvB < 100 kvB` standard on unmodified Bitcoin Core 31.1).
"""

from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(_REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from shrincvm.bitvm.bool_verifier import pk_seed_midstate  # noqa: E402
from shrincvm.bitvm.chunked_protocol import (  # noqa: E402
    WotsKeypair,
    WotsPublicKey,
    WotsSignature,
    verify_wots_signature,
)
from shrincvm.bitvm.taproot import (  # noqa: E402
    BIP341_NUMS_X,
    TapLeaf,
    TapTreeOutput,
    build_taptree,
)
from shrincvm.bitvm.tapscript_compiler import (  # noqa: E402
    CompiledTapscript,
    OP_0,
    OP_ADD,
    OP_BOOLOR,
    OP_CHECKSIG,
    OP_DUP,
    OP_NUMEQUALVERIFY,
    OP_NUMNOTEQUAL,
    OP_ROLL,
    OP_VERIFY,
    OP_WITHIN,
    ScriptBuilder,
    compile_disprove_equivocation,
    compile_take_timelock_script,
    emit_wots_verify,
    wots_witness_items,
)
from state.bitvm_bridge import (  # noqa: E402
    build_asymmetric_taptree,
    certify_taptree_resources,
    compile_disprove_shrincs_equivocation,
    worst_case_wots_witness_bytes,
)
from state.profiles import (  # noqa: E402
    AsymmetricKeypair,
    CONTRACT_BITVM_600,
    FxmssProfile,
    WALLET_SINGLE_UTXO_600,
    fxmss_profile_keygen,
    fxmss_profile_sign_stateful,
    fxmss_profile_verify_stateful,
)
from state.storage import ContractScope, DurableStateWAL, StorageError  # noqa: E402

from .lamport_state import (  # noqa: E402
    LamportStateKeypair,
    LamportStatePublicKey,
    compile_rubin_lamport_equivocation_slash,
    compile_rubin_lamport_state_script,
)

MAX_UINT28 = (1 << 28) - 1  # 268,435,455 sat (~2.68 BTC), ensuring bal_a + bal_b < 2^31 - 1


@dataclass(frozen=True)
class TaprootStateRecord:
    """Immutable state snapshot carried through a Rubin-SHRINCS Taproot state machine."""

    contract_id: str
    state_num: int
    capacity_sat: int
    balance_a_sat: int
    balance_b_sat: int
    prev_state_hash: bytes  # 32B hash chain anchor (bytes(32) for genesis state 0)
    update_tag: bytes       # 4B update commitment tag (distinct from settle_tag)
    settle_tag: bytes       # 4B settlement commitment tag

    def __post_init__(self) -> None:
        if not (0 <= self.state_num <= 65535):
            raise ValueError("state_num must fit uint16 (0..65535)")
        if not (1 <= self.capacity_sat <= MAX_UINT28):
            raise ValueError(f"capacity_sat must be in 1..{MAX_UINT28}")
        if self.balance_a_sat < 0 or self.balance_b_sat < 0:
            raise ValueError("balances must be non-negative")
        if self.balance_a_sat + self.balance_b_sat != self.capacity_sat:
            raise ValueError("balance conservation violated")
        if len(self.prev_state_hash) != 32:
            raise ValueError("prev_state_hash must be 32 bytes")
        if len(self.update_tag) != 4 or len(self.settle_tag) != 4:
            raise ValueError("update_tag and settle_tag must be 4 bytes each")
        if self.update_tag == self.settle_tag:
            raise ValueError("RUBIN_ANTI_REPLAY_VIOLATION:update_tag==settle_tag")

    @property
    def state_digest(self) -> bytes:
        payload = (
            b"SHRINCVM/RUBIN-TAPROOT-STATE/v1\x00"
            + self.contract_id.encode("ascii")
            + b"\x00"
            + struct.pack(">HIII", self.state_num, self.capacity_sat, self.balance_a_sat, self.balance_b_sat)
            + self.prev_state_hash
            + self.update_tag
            + self.settle_tag
        )
        return hashlib.sha256(payload).digest()

    @property
    def settlement_hash(self) -> bytes:
        return hashlib.sha256(
            b"SHRINCVM/RUBIN-SETTLE-TEMPLATE/v1\x00"
            + self.state_digest
            + self.settle_tag
            + struct.pack(">II", self.balance_a_sat, self.balance_b_sat)
        ).digest()

    @property
    def update_hash(self) -> bytes:
        return hashlib.sha256(
            b"SHRINCVM/RUBIN-UPDATE-TEMPLATE/v1\x00"
            + self.state_digest
            + self.update_tag
            + struct.pack(">H", self.state_num)
        ).digest()

    def derive_next_state(
        self,
        next_state_num: int,
        new_balance_a_sat: int,
        new_balance_b_sat: int,
    ) -> "TaprootStateRecord":
        if next_state_num <= self.state_num:
            raise ValueError(f"NON_MONOTONIC_STATE:{next_state_num}<={self.state_num}")
        u_tag = hashlib.sha256(
            b"SHRINCVM/RUBIN-TAG/UPDATE\x00" + self.state_digest + struct.pack(">H", next_state_num)
        ).digest()[:4]
        s_tag = hashlib.sha256(
            b"SHRINCVM/RUBIN-TAG/SETTLE\x00" + self.state_digest + struct.pack(">H", next_state_num)
        ).digest()[:4]
        if u_tag == s_tag:
            s_tag = bytes([s_tag[0] ^ 0xFF]) + s_tag[1:]
        return TaprootStateRecord(
            contract_id=self.contract_id,
            state_num=next_state_num,
            capacity_sat=self.capacity_sat,
            balance_a_sat=new_balance_a_sat,
            balance_b_sat=new_balance_b_sat,
            prev_state_hash=self.state_digest,
            update_tag=u_tag,
            settle_tag=s_tag,
        )


def make_genesis_state(
    contract_id: str,
    capacity_sat: int,
    balance_a_sat: int,
    balance_b_sat: int,
    *,
    state_num: int = 1,
) -> TaprootStateRecord:
    """Create a canonical genesis state snapshot for a Rubin-SHRINCS Taproot state channel/vault."""
    u_tag = hashlib.sha256(b"SHRINCVM/RUBIN-GENESIS/UPDATE\x00" + contract_id.encode("ascii")).digest()[:4]
    s_tag = hashlib.sha256(b"SHRINCVM/RUBIN-GENESIS/SETTLE\x00" + contract_id.encode("ascii")).digest()[:4]
    if u_tag == s_tag:
        s_tag = bytes([s_tag[0] ^ 0xFF]) + s_tag[1:]
    return TaprootStateRecord(
        contract_id=contract_id,
        state_num=state_num,
        capacity_sat=capacity_sat,
        balance_a_sat=balance_a_sat,
        balance_b_sat=balance_b_sat,
        prev_state_hash=bytes(32),
        update_tag=u_tag,
        settle_tag=s_tag,
    )


# ---------------------------------------------------------------------------
# Tapscript Decoders & Multi-Variable OP_SHA256 WOTS State Transition Compiler
# ---------------------------------------------------------------------------

def _emit_decode_uint16_nibbles(sb: ScriptBuilder) -> None:
    """Decode top 4 nibbles `[n_3 (deep), n_2, n_1, n_0 (top)]` to unsigned 16-bit CScriptNum."""
    for _ in range(3):
        for _ in range(4):
            sb.op(OP_DUP, +1)
            sb.op(OP_ADD, -1)
        sb.op(OP_ADD, -1)


def _emit_decode_uint28_nibbles(sb: ScriptBuilder) -> None:
    """Decode top 8 nibbles `[n_7 (deep) .. n_0 (top)]` to unsigned 28-bit CScriptNum (enforcing n_0 == 0)."""
    sb.op(OP_0, +1)
    sb.op(OP_NUMEQUALVERIFY, -2)
    for _ in range(6):
        for _ in range(4):
            sb.op(OP_DUP, +1)
            sb.op(OP_ADD, -1)
        sb.op(OP_ADD, -1)


@dataclass(frozen=True)
class WotsStateTransitionKeys:
    """Six 32-byte OP_SHA256 WOTS public keys committing one Rubin-SHRINCS state transition tuple."""

    pk_prev_state: WotsPublicKey   # 2B uint16
    pk_next_state: WotsPublicKey   # 2B uint16
    pk_bal_a: WotsPublicKey        # 4B uint28
    pk_bal_b: WotsPublicKey        # 4B uint28
    pk_update_tag: WotsPublicKey   # 4B tag
    pk_settle_tag: WotsPublicKey   # 4B tag

    def ordered_pks(self) -> tuple[WotsPublicKey, ...]:
        return (
            self.pk_prev_state,
            self.pk_next_state,
            self.pk_bal_a,
            self.pk_bal_b,
            self.pk_update_tag,
            self.pk_settle_tag,
        )


@dataclass(frozen=True)
class WotsStateTransitionSignatures:
    """Corresponding six OP_SHA256 WOTS openings for a single state transition."""

    sig_prev_state: WotsSignature
    sig_next_state: WotsSignature
    sig_bal_a: WotsSignature
    sig_bal_b: WotsSignature
    sig_update_tag: WotsSignature
    sig_settle_tag: WotsSignature

    def witness_items(self) -> list[bytes]:
        """Witness items bottom-to-top `[settle_tag, update_tag, bal_b, bal_a, next_state, prev_state]`."""
        return (
            wots_witness_items(self.sig_settle_tag)
            + wots_witness_items(self.sig_update_tag)
            + wots_witness_items(self.sig_bal_b)
            + wots_witness_items(self.sig_bal_a)
            + wots_witness_items(self.sig_next_state)
            + wots_witness_items(self.sig_prev_state)
        )


class WotsStateTransitionSigner:
    """Operator-side WOTS state-commitment signer for Rubin-SHRINCS Taproot transitions."""

    def __init__(self, wots_seed: bytes, transition_label: str) -> None:
        self.transition_label = transition_label
        self.kp_prev = WotsKeypair(wots_seed, f"{transition_label}:prev_state", 2)
        self.kp_next = WotsKeypair(wots_seed, f"{transition_label}:next_state", 2)
        self.kp_bal_a = WotsKeypair(wots_seed, f"{transition_label}:bal_a", 4)
        self.kp_bal_b = WotsKeypair(wots_seed, f"{transition_label}:bal_b", 4)
        self.kp_update = WotsKeypair(wots_seed, f"{transition_label}:update_tag", 4)
        self.kp_settle = WotsKeypair(wots_seed, f"{transition_label}:settle_tag", 4)
        self.public_keys = WotsStateTransitionKeys(
            pk_prev_state=self.kp_prev.public_key,
            pk_next_state=self.kp_next.public_key,
            pk_bal_a=self.kp_bal_a.public_key,
            pk_bal_b=self.kp_bal_b.public_key,
            pk_update_tag=self.kp_update.public_key,
            pk_settle_tag=self.kp_settle.public_key,
        )

    def sign_transition(
        self,
        *,
        prev_state_num: int,
        next_state_num: int,
        bal_a_sat: int,
        bal_b_sat: int,
        update_tag: bytes,
        settle_tag: bytes,
    ) -> WotsStateTransitionSignatures:
        return WotsStateTransitionSignatures(
            sig_prev_state=self.kp_prev.sign(struct.pack(">H", prev_state_num)),
            sig_next_state=self.kp_next.sign(struct.pack(">H", next_state_num)),
            sig_bal_a=self.kp_bal_a.sign(struct.pack(">I", bal_a_sat)),
            sig_bal_b=self.kp_bal_b.sign(struct.pack(">I", bal_b_sat)),
            sig_update_tag=self.kp_update.sign(update_tag),
            sig_settle_tag=self.kp_settle.sign(settle_tag),
        )


def verify_wots_transition_signatures(
    keys: WotsStateTransitionKeys,
    sigs: WotsStateTransitionSignatures,
) -> bool:
    return all(
        verify_wots_signature(pk, sig)
        for pk, sig in zip(
            keys.ordered_pks(),
            (
                sigs.sig_prev_state,
                sigs.sig_next_state,
                sigs.sig_bal_a,
                sigs.sig_bal_b,
                sigs.sig_update_tag,
                sigs.sig_settle_tag,
            ),
        )
    )


def compile_wots_state_transition_script(
    keys: WotsStateTransitionKeys,
    *,
    expected_prev_state: int,
    max_state: int,
    capacity_sat: int,
    auth_xonly: bytes | None = None,
    leaf_name: str = "UPDATE_WOTS_MONOTONIC_STATE",
) -> CompiledTapscript:
    """Compile unmodified Core 31.1 Tapscript enforcing a Rubin-SHRINCS WOTS state transition.

    Enforces ALL four state-machine invariants directly in stock BIP-342 Tapscript:
      1. `prev_state == expected_prev_state` (state-chain continuity)
      2. `expected_prev_state < next_state <= max_state` (strict monotonicity, anti-rollback)
      3. `0 <= bal_a <= capacity_sat`, `0 <= bal_b <= capacity_sat`, `bal_a + bal_b == capacity_sat`
      4. `update_tag != settle_tag` (Rubin 2024-12-02 anti-replay domain inequality)
      5. Optional `<auth_xonly> OP_CHECKSIG` for TX-output binding on regtest (omitted for pure eval_tapscript).

    Witness layout (bottom -> top):
      ([auth_sig] if auth_xonly else []) + sigs.witness_items()
    """
    if not (0 <= expected_prev_state < max_state <= 65534):
        raise ValueError("invalid expected_prev_state/max_state bounds")
    if not (1 <= capacity_sat <= MAX_UINT28):
        raise ValueError(f"capacity_sat must be in 1..{MAX_UINT28}")
    if auth_xonly is not None and len(auth_xonly) != 32:
        raise ValueError("auth_xonly must be 32 bytes")

    wots_items = sum(2 * len(pk.pub_hashes) for pk in keys.ordered_pks())
    sb = ScriptBuilder(initial_main=wots_items + (1 if auth_xonly is not None else 0))

    # 1. prev_state == expected_prev_state
    emit_wots_verify(sb, keys.pk_prev_state, keep_nibbles_on_alt=False)
    _emit_decode_uint16_nibbles(sb)
    sb.push_num(expected_prev_state)
    sb.op(OP_NUMEQUALVERIFY, -2)

    # 2. expected_prev_state < next_state <= max_state
    emit_wots_verify(sb, keys.pk_next_state, keep_nibbles_on_alt=False)
    _emit_decode_uint16_nibbles(sb)
    sb.push_num(expected_prev_state + 1)
    sb.push_num(max_state + 1)
    sb.op(OP_WITHIN, -2)
    sb.op(OP_VERIFY, -1)

    # 3. bal_a in [0, capacity_sat], bal_b in [0, capacity_sat], bal_a + bal_b == capacity_sat
    emit_wots_verify(sb, keys.pk_bal_a, keep_nibbles_on_alt=False)
    _emit_decode_uint28_nibbles(sb)
    sb.op(OP_DUP, +1)
    sb.push_num(0)
    sb.push_num(capacity_sat + 1)
    sb.op(OP_WITHIN, -2)
    sb.op(OP_VERIFY, -1)
    sb.to_alt()  # altstack: [bal_a]

    emit_wots_verify(sb, keys.pk_bal_b, keep_nibbles_on_alt=False)
    _emit_decode_uint28_nibbles(sb)
    sb.op(OP_DUP, +1)
    sb.push_num(0)
    sb.push_num(capacity_sat + 1)
    sb.op(OP_WITHIN, -2)
    sb.op(OP_VERIFY, -1)
    sb.from_alt()  # main top: [..., bal_b, bal_a]
    sb.op(OP_ADD, -1)
    sb.push_num(capacity_sat)
    sb.op(OP_NUMEQUALVERIFY, -2)

    # 4. Anti-replay domain inequality: update_tag != settle_tag (8 nibbles compared)
    emit_wots_verify(sb, keys.pk_update_tag, keep_nibbles_on_alt=True)  # alt: [u_0 .. u_7]
    emit_wots_verify(sb, keys.pk_settle_tag, keep_nibbles_on_alt=False)  # main: [..., s_7 .. s_0]
    sb.push_num(0)  # diff_acc = 0
    for rem in range(7, -1, -1):
        sb.push_num(rem + 1)
        sb.op(OP_ROLL, -1)  # brings s_{rem} to top
        sb.from_alt()       # pops u_{rem}
        sb.op(OP_NUMNOTEQUAL, -1)
        sb.op(OP_BOOLOR, -1)

    # 5. Finalize (optional Schnorr TX binding)
    if auth_xonly is not None:
        sb.op(OP_VERIFY, -1)
        sb.push_data(auth_xonly)
        sb.op(OP_CHECKSIG, -1)

    assert sb.main == 1 and sb.alt == 0
    return CompiledTapscript(leaf_name, sb.to_bytes(), sb.peak_stack)


# ---------------------------------------------------------------------------
# SHRINCS Stateful PQ State-Transition Engine + Skewed TapTree Builder
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuthorizedStateTransition:
    """Durable Store-then-Sign SHRINCS receipt authorizing `prev_state -> next_state`."""

    prev_state: TaprootStateRecord
    next_state: TaprootStateRecord
    profile_name: str
    shrincs_pubkey_hex: str
    shrincs_slot: int
    shrincs_tier: str
    shrincs_signature: bytes
    shrincs_signature_bytes: int
    wal_sequence: int
    wal_digest: str
    transcript_bytes: bytes


class RubinShrincsStateController:
    """Stateful PQ state-transition authority backed by Asymmetric FXMSS + fsync'd DurableStateWAL.

    Uses `CONTRACT_BITVM_600` (all 10 leaves < 600 B: 2 primary 564 B + 8 crash-reserve 596 B)
    or `WALLET_SINGLE_UTXO_600` (4 hot 548..596 B + 16 reserve 660 B). Enforces Store-then-Sign
    monotonic leaf consumption, strict forward state ordering, and crash-reserve escalation.
    """

    def __init__(
        self,
        seed48: bytes,
        wal_dir: Path,
        scope: ContractScope,
        genesis_state: TaprootStateRecord,
        *,
        profile: FxmssProfile = CONTRACT_BITVM_600,
        ctx: bytes = b"SHRINCVM07:rubin-state:v1",
        reference_module: Any = None,
    ) -> None:
        self.profile = profile
        self.scope = scope
        self.ctx = ctx
        self.reference_module = reference_module
        self.keypair: AsymmetricKeypair = fxmss_profile_keygen(
            seed48,
            profile,
            reference_module=reference_module,
            enable_stateless=False,
        )
        self.wal = DurableStateWAL(wal_dir, self.keypair.key_id, profile, scope)
        self.current_state: TaprootStateRecord = genesis_state
        self.history: list[AuthorizedStateTransition] = []

    @staticmethod
    def transition_transcript(prev_state: TaprootStateRecord, next_state: TaprootStateRecord, scope: ContractScope) -> bytes:
        """Canonical 128-byte transition transcript signed by SHRINCS stateful leaf."""
        return (
            b"SHRINCVM07/RUBIN-TRANSITION/v1\x00\x00"  # 32B domain
            + bytes.fromhex(scope.scope_digest)       # 32B scope binding
            + prev_state.state_digest                 # 32B pre-state
            + next_state.state_digest                 # 32B post-state
        )

    def simulate_crash_before_release(self, attempted_next_state: TaprootStateRecord) -> int:
        """Simulate a crash after Store-then-Sign WAL reserve: permanently strands one leaf."""
        transcript = self.transition_transcript(self.current_state, attempted_next_state, self.scope)
        lease = self.wal.reserve_for_sign(transcript, self.ctx, self.scope, allow_stateless_fallback=False)
        # Re-open WAL from disk with trusted checkpoint to simulate process restart
        ckpt = self.wal.checkpoint
        self.wal = DurableStateWAL(
            self.wal.wal_dir,
            self.keypair.key_id,
            self.profile,
            self.scope,
            trusted_checkpoint=ckpt,
        )
        return lease.slot

    def advance_state(
        self,
        next_state_num: int,
        new_balance_a_sat: int,
        new_balance_b_sat: int,
    ) -> AuthorizedStateTransition:
        """Atomically advance state under Store-then-Sign SHRINCS authorization."""
        prev = self.current_state
        nxt = prev.derive_next_state(next_state_num, new_balance_a_sat, new_balance_b_sat)
        transcript = self.transition_transcript(prev, nxt, self.scope)
        lease = self.wal.reserve_for_sign(transcript, self.ctx, self.scope, allow_stateless_fallback=False)
        if lease.reused_cached_signature is not None:
            sig = lease.reused_cached_signature
            ckpt = lease.checkpoint
        else:
            sig = fxmss_profile_sign_stateful(self.keypair, lease.slot, transcript, self.ctx)
            assert fxmss_profile_verify_stateful(transcript, sig, self.ctx, self.keypair.public_key)
            if self.reference_module is not None:
                assert self.reference_module.shrincs_verify(transcript, sig, self.ctx, self.keypair.public_key)
            ckpt = self.wal.commit_release(lease, sig)

        rec = AuthorizedStateTransition(
            prev_state=prev,
            next_state=nxt,
            profile_name=self.profile.name,
            shrincs_pubkey_hex=self.keypair.public_key.hex(),
            shrincs_slot=lease.slot,
            shrincs_tier=lease.tier,
            shrincs_signature=sig,
            shrincs_signature_bytes=len(sig),
            wal_sequence=ckpt.sequence,
            wal_digest=ckpt.digest,
            transcript_bytes=transcript,
        )
        self.current_state = nxt
        self.history.append(rec)
        return rec


@dataclass(frozen=True)
class RubinTaprootStateTreeBundle:
    """Complete Skewed BIP-341 TapTree + Resource Certificate for a Rubin-SHRINCS State UTXO."""

    skewed_tree: TapTreeOutput
    balanced_reference_tree: TapTreeOutput
    compiled_leaves: dict[str, CompiledTapscript]
    resource_certificate: dict[str, Any]
    depth_comparison: dict[str, Any]


def build_rubin_shrincs_state_taptree(
    *,
    current_state: TaprootStateRecord,
    max_state: int,
    lamport_pk: LamportStatePublicKey,
    wots_keys: WotsStateTransitionKeys,
    settle_xonly: bytes,
    update_auth_xonly: bytes | None,
    csv_blocks: int = 10,
    internal_key32: bytes = BIP341_NUMS_X,
    shrincs_equiv_spec: dict[str, Any] | None = None,
) -> RubinTaprootStateTreeBundle:
    """Assemble the complete Skewed BIP-341 TapTree uniting Rubin's state scripts + SHRINCS slashing.

    Tree layout (Huffman/weight-skewed):
    - `SETTLE_STATE_CSV` (weight 10,000,000 -> exact depth 1, 65 B control block!)
    - `UPDATE_WOTS_MONOTONIC_STATE` (weight 1,000,000 -> depth 2, 97 B control block)
    - `UPDATE_RUBIN_LAMPORT_STATE` (weight 500,000 -> depth 3)
    - `SLASH_WOTS_EQUIVOCATION` (weight 100,000 -> permissionless WOTS double-sign slash)
    - `SLASH_SHRINCS_EQUIVOCATION` (optional, when bonded `shrincs_equiv_spec` is provided)
    - `SLASH_LAMPORT_BIT_00 .. SLASH_LAMPORT_BIT_{n-1}` (permissionless Rubin Lamport equivocation bonds)
    """
    settle_leaf = compile_take_timelock_script(settle_xonly, csv_blocks)
    wots_upd_leaf = compile_wots_state_transition_script(
        wots_keys,
        expected_prev_state=current_state.state_num,
        max_state=max_state,
        capacity_sat=current_state.capacity_sat,
        auth_xonly=update_auth_xonly,
        leaf_name="UPDATE_WOTS_MONOTONIC_STATE",
    )
    lamport_upd_leaf = compile_rubin_lamport_state_script(
        lamport_pk,
        min_state=current_state.state_num + 1,
        max_state=max_state,
        require_csv=False,
        auth_xonly=update_auth_xonly,
        leaf_name="UPDATE_RUBIN_LAMPORT_STATE",
    )
    wots_equiv_leaf = compile_disprove_equivocation(wots_keys.pk_next_state)

    compiled: dict[str, CompiledTapscript] = {
        "SETTLE_STATE_CSV": settle_leaf,
        "UPDATE_WOTS_MONOTONIC_STATE": wots_upd_leaf,
        "UPDATE_RUBIN_LAMPORT_STATE": lamport_upd_leaf,
        "SLASH_WOTS_EQUIVOCATION": wots_equiv_leaf,
    }
    weighted: list[tuple[TapLeaf, int]] = [
        (TapLeaf("SETTLE_STATE_CSV", settle_leaf.script), 10_000_000),
        (TapLeaf("UPDATE_WOTS_MONOTONIC_STATE", wots_upd_leaf.script), 1_000_000),
        (TapLeaf("UPDATE_RUBIN_LAMPORT_STATE", lamport_upd_leaf.script), 500_000),
        (TapLeaf("SLASH_WOTS_EQUIVOCATION", wots_equiv_leaf.script), 100_000),
    ]

    wots_upd_items, wots_upd_bytes = worst_case_wots_witness_bytes(wots_keys.ordered_pks())
    wots_eq_items, wots_eq_bytes = worst_case_wots_witness_bytes([wots_keys.pk_next_state, wots_keys.pk_next_state])
    leaf_meta: dict[str, dict[str, Any]] = {
        "SETTLE_STATE_CSV": {
            "peak_stack": settle_leaf.peak_stack,
            "worst_case_witness_items": 1,
            "worst_case_witness_body_bytes": 65,
        },
        "UPDATE_WOTS_MONOTONIC_STATE": {
            "peak_stack": wots_upd_leaf.peak_stack,
            "worst_case_witness_items": wots_upd_items + (1 if update_auth_xonly else 0),
            "worst_case_witness_body_bytes": wots_upd_bytes + (65 if update_auth_xonly else 0),
        },
        "UPDATE_RUBIN_LAMPORT_STATE": {
            "peak_stack": lamport_upd_leaf.peak_stack,
            "worst_case_witness_items": lamport_pk.n_bits + (1 if update_auth_xonly else 0),
            "worst_case_witness_body_bytes": lamport_pk.n_bits * 33 + (65 if update_auth_xonly else 0),
        },
        "SLASH_WOTS_EQUIVOCATION": {
            "peak_stack": wots_equiv_leaf.peak_stack,
            "worst_case_witness_items": wots_eq_items,
            "worst_case_witness_body_bytes": wots_eq_bytes,
        },
    }

    if shrincs_equiv_spec is not None:
        shr_eq_leaf = compile_disprove_shrincs_equivocation(
            shrincs_equiv_spec["pk_seed_mid"],
            shrincs_equiv_spec["leaf_height"],
            shrincs_equiv_spec["leaf_index"],
            shrincs_equiv_spec["chain_index"],
            shrincs_equiv_spec["step_prev"],
            shrincs_equiv_spec["wots_pk_node_a"],
        )
        compiled["SLASH_SHRINCS_EQUIVOCATION"] = shr_eq_leaf
        weighted.append((TapLeaf("SLASH_SHRINCS_EQUIVOCATION", shr_eq_leaf.script), 50_000))
        eq_w_items, eq_w_bytes = worst_case_wots_witness_bytes([shrincs_equiv_spec["wots_pk_node_a"]])
        leaf_meta["SLASH_SHRINCS_EQUIVOCATION"] = {
            "peak_stack": shr_eq_leaf.peak_stack,
            "worst_case_witness_items": 32 + eq_w_items,
            "worst_case_witness_body_bytes": 32 * 2 + eq_w_bytes,
        }

    for bit_i in range(lamport_pk.n_bits):
        lname = f"SLASH_LAMPORT_BIT_{bit_i:02d}"
        sleaf = compile_rubin_lamport_equivocation_slash(lamport_pk, bit_i, leaf_name=lname)
        compiled[lname] = sleaf
        weighted.append((TapLeaf(lname, sleaf.script), 100))
        leaf_meta[lname] = {
            "peak_stack": sleaf.peak_stack,
            "worst_case_witness_items": 2,
            "worst_case_witness_body_bytes": 66,
        }

    skewed = build_asymmetric_taptree(internal_key32, weighted)
    balanced = build_taptree(internal_key32, [lf for lf, _ in weighted])
    cert = certify_taptree_resources(skewed, leaf_meta)

    depth_cmp = {
        "total_leaves": len(weighted),
        "skewed_settle_depth": len(skewed.merkle_paths["SETTLE_STATE_CSV"]),
        "skewed_settle_cb_bytes": len(skewed.control_block("SETTLE_STATE_CSV")),
        "balanced_settle_depth": len(balanced.merkle_paths["SETTLE_STATE_CSV"]),
        "balanced_settle_cb_bytes": len(balanced.control_block("SETTLE_STATE_CSV")),
        "skewed_wots_update_depth": len(skewed.merkle_paths["UPDATE_WOTS_MONOTONIC_STATE"]),
        "skewed_lamport_update_depth": len(skewed.merkle_paths["UPDATE_RUBIN_LAMPORT_STATE"]),
        "internal_key_is_nums": internal_key32 == BIP341_NUMS_X,
    }
    return RubinTaprootStateTreeBundle(
        skewed_tree=skewed,
        balanced_reference_tree=balanced,
        compiled_leaves=compiled,
        resource_certificate=cert,
        depth_comparison=depth_cmp,
    )
