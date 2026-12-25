# SHRINCVM-08 Unified Authorization & State Lifecycle (`unified/`)

Single domain-separated, crash-safe, rollback-resistant authorization and state-transition
layer uniting SHRINCVM's wallet primitives (`state/*`), pinned upstream BIP-363 SHRINCS
verifier (`.deps/shrincs-bip`), and all five Wave 2 protocol adapters (`rubin_state`, `ark`,
`ln_dlc`, `utxoref`, `whir`) plus `core_vm` and `wallet`.

Zero external dependencies (Python 3.11+ stdlib + `src/shrincvm` + `state` only).

---

## Module Map

| Module | Responsibility | Key Exports |
| --- | --- | --- |
| `unified/errors.py` | Structured typed exception hierarchy (`code`, `message`, `details`, `to_dict()`) | `UnifiedStateError`, `DomainSeparationError`, `RollbackDetectedError`, `ConcurrencyFenceError`, `LeafExhaustionError`, `EquivocationDetectedError`, `InvariantViolationError`, `QuorumFailureError`, `PolicyViolationError` |
| `unified/domain.py` | Injective cross-protocol domain separation (`<= 128 B` ASCII wire context) and length-prefixed SHA-256 digests | `ProtocolId`, `DomainTag`, `LEGACY_SHRINCVM_CONTEXTS`, `is_legacy_context` |
| `unified/lifecycle.py` | Unified Store-then-Sign authority, WAL + file-lock + `RLock` + fencing-epoch concurrency, crash-reserve escalation, 3-site quorum sync, sparse Merkle anchor, tamper-evident ledger, equivocation preimage extraction, and INV-1..INV-7 checker | `UnifiedAuthority`, `UnifiedKeyHandle`, `UnifiedSignRequest`, `UnifiedSignReceipt`, `PersistentKeyStateLedger`, `UnifiedStateTransition`, `StateTransitionInvariantChecker`, `StateTransitionBatchReceipt`, `INVARIANT_IDS`, `compute_genesis_state_root`, `compute_next_state_root` |

---

## Canonical Domain Separation (`unified/domain.py`)

Every SHRINCVM-08 signature uses an immutable `DomainTag` with exact wire context bytes:

```text
SHRINCVM:<version>:<protocol>:<role>:<network>:<contract_id>
```

- **Protocol namespaces (`ProtocolId`):** `core_vm`, `rubin_state`, `ark`, `ln_dlc`, `utxoref`, `whir`, `wallet`.
- **Validation rules:**
  - `version`: `v8` (or higher integer version `v8..v999`; strictly disjoint from SHRINCVM-01..07 legacy contexts).
  - `role`: `1..32` chars matching `^[a-z0-9][a-z0-9._-]*$` (no `:`, `/`, `\`, `..`, NUL, uppercase, or whitespace).
  - `network`: one of `mainnet`, `testnet`, `signet`, `regtest`.
  - `contract_id`: `1..64` chars matching `^[a-z0-9][a-z0-9._-]*$` (no separator injection).
  - Total wire length strictly `<= 128 B`.
- **Injective digest:** `domain.scoped_digest(payload, purpose="")` frames `len(ctx) || ctx || len(purpose) || purpose || len(payload) || payload` under `SHRINCVM/DOMAIN-SCOPED-DIGEST/v8\x00` before SHA-256. Both `ctx = domain.to_bytes()` and `msg = domain.scoped_digest(payload)` are bound into BIP-363 SHRINCS signing and verification.

---

## Quick Start for Wave 2 Protocol Adapters

```python
from pathlib import Path
from state.profiles import CONTRACT_BITVM_600
from unified.domain import DomainTag, ProtocolId
from unified.lifecycle import (
    StateTransitionInvariantChecker,
    UnifiedAuthority,
    UnifiedSignRequest,
)

authority = UnifiedAuthority(Path("state_dir"))
domain = DomainTag(
    protocol=ProtocolId.ARK,
    role="asp",
    network="regtest",
    contract_id="round-001",
)
handle = authority.register_contract(
    domain=domain,
    funding_txid="11" * 32,
    funding_vout=0,
    profile=CONTRACT_BITVM_600,
    component_policy="stateful_only",
    quorum_sites=3,
)

# Direct Store-then-Sign authorization (< 600 B, upstream shrincs_verify checked)
receipt = authority.sign(
    UnifiedSignRequest(
        contract_key=handle.contract_key,
        domain=domain,
        payload=b"ark-round-001-commitment",
        fencing_epoch=handle.fencing_epoch,
    )
)
assert authority.verify(receipt, require_upstream=True, expected_domain=domain)

# Multi-protocol state-transition chain with formal invariants INV-1..INV-7
checker = StateTransitionInvariantChecker(authority, chain_id="wave2-journey")
tr = checker.propose_transition(
    handle.contract_key,
    domain,
    b"ark-vtxo-transition-1",
    inputs_sat=(100_000,),
    outputs_sat=(99_500,),
    fee_sat=500,
)
checker.apply_transition(tr)
batch_receipt = checker.export_batch_receipt()
assert batch_receipt.audit_result["ok"] is True
```

---

## Lifecycle Guarantees & Failure Semantics

| Operation | Guarantee | Failure Exception |
| --- | --- | --- |
| `register_contract(...)` | Enforces unique `DomainTag`, valid `ContractScope`, unique `sf_root` across contracts, verified `FxmsTreeCache`, `DurableStateWAL`, optional 3-site `RedundantStateQuorum`, optional `PackedSparseMerkleState` index, and ledger genesis entry. | `DomainSeparationError`, `PolicyViolationError` |
| `sign(request)` | Store-then-Sign under per-contract `threading.RLock` + `ExclusiveFileLock` + `fencing_epoch` check; idempotent exact-message retry returns cached receipt with zero new leaf burn; escalates cleanly from primary slots (`564 B`) to crash-reserve slots (`596 B`) on `CONTRACT_BITVM_600`; appends fsync'd record to `key_state_ledger.jsonl`. | `DomainSeparationError`, `ConcurrencyFenceError`, `RollbackDetectedError`, `QuorumFailureError`, `LeafExhaustionError`, `EquivocationDetectedError` |
| `simulate_crash_after_reserve(key)` | Durably burns the next leaf in WAL/Merkle/quorum without signing or releasing, records `crash_strand` in ledger, drops in-memory WAL handle, and marks contract requiring explicit recovery. | `ConcurrencyFenceError`, `LeafExhaustionError`, `QuorumFailureError` |
| `recover(key, checkpoint_seq=...)` | Verifies WAL hash chain against trusted monotonic checkpoint and quorum counters, rejects stale `checkpoint_seq` or disk rollback, bumps `fencing_epoch` (invalidating pre-crash zombie callers), preserves stranded slots permanently, and reports reserve escalation. | `RollbackDetectedError`, `ConcurrencyFenceError`, `QuorumFailureError` |
| `verify(receipt, require_upstream=True)` | Verifies canonical `DomainTag` round-trip, context/contract/key/sf_root/signature digest integrity, optional `expected_domain` & `expected_payload`, local `fxmss_profile_verify_stateful`, and pinned upstream `shrincs_verify`. | Returns `False` on any mismatch or corruption |
| `check_equivocation(a, b)` | Detects any reuse of `(sf_root, leaf_height, leaf_index)` on distinct `(domain, signing_message)`, extracts the exact 1-step WOTS+C preimage witness (`extract_equivocation_preimage_from_sigs`), logs to ledger, and optionally raises `EquivocationDetectedError` ready for `compile_disprove_shrincs_equivocation` + `eval_tapscript`. | `EquivocationDetectedError` (when `raise_on_equivocation=True` or via `audit_receipt`) |

---

## Protocol-Independent State-Transition Invariant Contract (`INV-1` .. `INV-7`)

`StateTransitionInvariantChecker.apply_transition` validates all 7 invariants atomically
before mutating state or appending to `ShrincsStateBatchV1`:

| Invariant ID | Formal Rule | Enforced Check |
| --- | --- | --- |
| `INV-1_MONOTONIC_EPOCH` | Strictly increasing integer epoch (`epoch > current_epoch`) | Rejects zero, negative, non-int, duplicate, or rolled-back epochs |
| `INV-2_CONSERVATION_OF_VALUE` | `sum(outputs_sat) + fee_sat == sum(inputs_sat)`, all amounts `>= 0` | Rejects inflation, unallocated burn, or negative input/output/fee amounts |
| `INV-3_UNIQUE_STATEFUL_LEAF` | Every stateful `(sf_root, leaf_height, leaf_index)` used at most once | Rejects any leaf reuse across messages or protocol domains |
| `INV-4_CANONICAL_DOMAIN_SEPARATION` | Valid canonical `DomainTag` (`<= 128 B`, non-legacy) bound to receipt & contract | Rejects cross-domain, cross-protocol, cross-contract, or legacy context substitution |
| `INV-5_PARENT_STATE_CONTINUITY` | `prev_state_root == current_head_root`, deterministic distinct `next_state_root` | Verified with `compute_next_state_root` and audited via `ShrincsStateBatchV1` (`audit_state_batch`) |
| `INV-6_NO_SILENT_STATELESS_CLIFF` | Hot-path signatures remain stateful (`< 600 B` for `CONTRACT_BITVM_600`) | Rejects `5,777 B` stateless fallback or oversized signatures unless `delayed_recovery=True` on both transition and receipt |
| `INV-7_CRYPTOGRAPHIC_AUTHORIZATION` | Valid SHRINCS signature verified against local FXMSS and pinned upstream `shrincs_verify` | Rejects mutated signatures, wrong keys, payload tampering, or unverified claims |

---

## Wave 2 Protocol Role Mapping

| Protocol (`ProtocolId`) | Recommended Profile | Typical `role` Values | Component Policy |
| --- | --- | --- | --- |
| `rubin_state` | `CONTRACT_BITVM_600` | `state_operator`, `watcher` | `stateful_only` |
| `ark` | `CONTRACT_BITVM_600` (ASP) / `WALLET_SINGLE_UTXO_600` (user) | `asp`, `user`, `vhtlc` | `stateful_only` |
| `ln_dlc` | `CONTRACT_BITVM_600` | `channel_long`, `channel_short`, `oracle_member` | `stateful_only` |
| `utxoref` | `CONTRACT_BITVM_600` | `checkpoint_signer`, `referee` | `stateful_only` |
| `whir` | `CONTRACT_BITVM_600` | `prover_operator`, `verifier_watcher` | `stateful_only` |
| `core_vm` / `wallet` | `CONTRACT_BITVM_600` / `WALLET_SINGLE_UTXO_600` | `claimant`, `wallet_spend`, `recovery` | `stateful_only` or `stateful_or_stateless` |
