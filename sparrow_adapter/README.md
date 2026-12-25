# Sparrow Wallet Adaptation of Stateful SHRINCS + SHRINCVM App Host (`sparrow_adapter/`)

**Campaign:** `SHRINCVM-10`  
**Status:** Research & regtest qualification software only (`custody_authorized=false`, `mainnet_allowed=false`, `testnet4_deployment_approved=false`, `stock_consensus_verifies_whir_proof=false`).

## Architecture: With vs. Without ZK (`FSM_ONLY` vs. `ZK_BOUND` vs. `HYBRID_ESCALATING`)

`sparrow_adapter/` adapts Sparrow Wallet's vault/PSBT architecture to **Stateful ~600 B SHRINCS** and integrates all five SHRINCVM-09 SDK applications (`rubin_state`, `ark`, `utxoref`, `ln_settlement`, `lightninger_beta`) behind ONE dual-mode state-management controller:

| Mode | Cryptographic Proof Layer | Hot-Path Latency & Proof Size | Missed-State Gap (`seq 0 -> K`) | Unenumerated Cross-App Predicate |
| --- | --- | --- | --- | --- |
| **`FSM_ONLY`** | Deterministic edge table + fsync WAL + 3-site HMAC quorum + `32 B` sparse Merkle NV anchor + BitVM2 `DISPROVE_SHRINCS_EQUIVOCATION` | `0 ms` ZK proving, `< 0.1 ms` verify, `0 B` ZK proof bytes (`548–596 B` SHRINCS sig) | **Fails closed** (`FSM_MISSED_STATE_GAP`); requires `O(K)` full linear history replay | **Fails closed** (`FSM_UNENUMERATED_PREDICATE`); requires statically pre-enumerating branches |
| **`ZK_BOUND`** | `ProofAdmissionGate` over WHIR IOPP (`r1_f6_4_p16`, `JohnsonBound`, `L1 = 100.36 b`, `K in {1, 2, 4}`) + optional BitVM3 Free-XOR Half-Gates `state_leaf_increment` (`45,918` AND / `1.67 MB`) | **Expensive:** hundreds of ms proving (WHIR) to multi-second (WHIR + BitVM3), KiB–MiB proof/DA envelopes | **Unlocks in O(1)** (`ZK_GAP_CONTINUITY_ADMITTED`); 1-bit tamper fails closed | **Unlocks dynamically** via canonical `statement_digest_hex` |
| **`HYBRID_ESCALATING`** | Cheap `FSM_ONLY` on routine 1-step enumerated spends; auto-escalates to `ZK_BOUND` on missed-state gaps (`delta > 1`), composite predicates, or value thresholds | `0 ms` proving on routine spends; ZK cost paid only on escalated transitions | **Unlocks in O(1)** via auto-escalated ZK checkpoint | **Auto-escalates to `ZK_BOUND`** |

## Key Components

- [`state_modes.py`](state_modes.py): `DualModeStateController`, `FiniteStateMachineSpec`, `WatchOnlyVerificationResult`, and `run_head_to_head_mode_comparison`.
- [`psbt.py`](psbt.py): Real BIP-174 binary PSBT encoder/decoder with proprietary `0xFC` + `"SHRN"` keys (`0x01..0x03` global, `0x10..0x19` input) byte-for-byte compatible with Drongo's `PSBT` / `PSBTInput` (`com.sparrowwallet.drongo.shrincs.ShrincsPsbtFields`), plus Delving #3864 all-or-none preflight (`0` leaves burned on rejected PSBTs).
- [`vault.py`](vault.py): `SparrowShrincsVault` — atomic `.shrincs.json` persistence, `< 600 B` asymmetric FXMSS profiles (`WALLET_SINGLE_UTXO_600`, `CONTRACT_BITVM_600`, `WALLET_ACTIVE_600`, `BXMSS_4`), RBF leaf progression (`548 B -> 564 B`), crash-reserve escalation (`596 B`, zero `5,777 B` stateless cliff), stale backup anti-rollback rejection, and Delving #3666 44 B masked HMAC `OP_RETURN` + 6-conf receive gate.
- [`app_host.py`](app_host.py): `SparrowShrincsAppHost` — binds a Sparrow Vault to `sdk.runtime.ShrincsAppVm` (`AppWal`, `DurableDaStore`, `INV-1`..`INV-9`) and dispatches all five SHRINCVM apps (`rubin_state`, `ark`, `utxoref`, `ln_settlement`, `lightninger_beta`).
- [`cli.py`](cli.py): Deterministic JSON CLI bridge consumed directly by Sparrow/Drongo's `ShrincsVmBridge` (`create-vault`, `sign-psbt`, `dispatch-app`, `compare-modes`, `verify-psbt`).
- [`regtest.py`](regtest.py): Isolated offline pinned Bitcoin Core `31.1.0` regtest qualification across all 4 tracks.

## Quick Commands

```bash
# Head-to-head FSM_ONLY vs ZK_BOUND (WHIR & WHIR+BitVM3) vs HYBRID_ESCALATING
python -B -m sparrow_adapter.cli compare-modes

# Live isolated Bitcoin Core 31.1.0 regtest qualification
python -B -m sparrow_adapter.regtest --write-receipt --rpc-port 19412
python -B -m sparrow_adapter.regtest --verify-receipt

# Unit & bundle tests
python -B -m unittest tests/test_shrincvm10_sparrow.py tests/test_bundle10.py -v
```

## Residual Security & Consensus Boundaries

1. **`stock_consensus_verifies_whir_proof = false`**: Stock Bitcoin Core `31.1.0` enforces compiled BitVM2 Tapscript disprove leaves (`< 100 kvB`) and CSV/CLTV/hashlocks, NOT native WHIR IOPP verification.
2. **BIP-341 `111 vB` CRQC key-path residual**: Stock Taproot retains a `111 vB` secp256k1 key-path spend capability for a CRQC even with NUMS internal keys until keypath-less covenants (e.g., BIP-360 P2MR).
3. **Hardware monotonic NV state**: Production custody requires attested monotonic NV storage for the `32 B` sparse Merkle anchor (`custody_authorized=false`, `mainnet_allowed=false`).
