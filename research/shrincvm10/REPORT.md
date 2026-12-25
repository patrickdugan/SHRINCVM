# SHRINCVM-10: Sparrow Wallet Adaptation of Stateful SHRINCS & Dual-Mode (`FSM_ONLY` vs. `ZK_BOUND`) SHRINCVM State Management

- **Baseline Commit:** `275fca7c9560cc8ab9f06f8c3a378562269c4290` (`research/shrincvm-09-app-sdk`)
- **Qualification Receipt:** [`research/shrincvm10/results/sparrow_shrincs_regtest.json`](results/sparrow_shrincs_regtest.json) (`receipt_sha256: 97873548b31212d3abc409f531acba739af19011b7b7ae291d1dc0333c8f60d2`, `12/12` checks PASS, `79,985.89 ms`)
- **Pinned Bitcoin Core Binary:** `31.1.0` (`/Satoshi:31.1.0/`, offline isolated regtest `-listen=0 -networkactive=0`, Windows `bitcoind.exe` SHA-256 `f79eeb94e1379986df9f7be4c78c8fc8e18dc9be64a31cbaa8acad249d3db77a`)
- **Boundary Flags (hard-enforced across Python & Java):** `custody_authorized=false`, `mainnet_allowed=false`, `testnet4_deployment_approved=false`, `stock_consensus_verifies_whir_proof=false`

## 1. Executive Summary

`SHRINCVM-10` adapts Sparrow Wallet (both the Python `sparrow_adapter/` SHRINCVM host/bridge and a real compiling JDK 25 Drongo + Sparrow Wallet branch `stateful-shrincs-vm` extending `patrickdugan/drongo` and `patrickdugan/sparrow`) from single-use PQSB locks to **Stateful ~600-byte SHRINCS** with full **SHRINCVM-09 5-application integration** (`rubin_state`, `ark`, `utxoref`, `ln_settlement`, `lightninger_beta`) and **dual-mode state management**:

1. **Without ZK (`FSM_ONLY`)**: Deterministic finite-state machine over an explicit allowed-edge table, fsync'd Store-then-Sign WAL, 3-site HMAC quorum, height-27 packed sparse Merkle `32 B` NV anchor, Delving #3864 all-or-none PSBT preflight, Delving #3666 `44 B` masked HMAC `OP_RETURN` + 6-conf receive gate, and live on-chain BitVM2 `DISPROVE_SHRINCS_EQUIVOCATION` (`65,414 vB`). **Fast and cheap (`0.000 ms` proving, `0.056 ms` 4-step verify, `0 B` ZK proofs)**, but structurally **can miss state**: a watch-only or recovering wallet encountering a missed-state gap (`seq 0 -> 4`) fails closed (`FSM_MISSED_STATE_GAP`) unless full `O(K)` intermediate history is downloaded and linearly replayed, and unenumerated cross-app composite predicates fail closed (`FSM_UNENUMERATED_PREDICATE`).
2. **With ZK (`ZK_BOUND`)**: Every single-step advance, `K`-step missed-state gap checkpoint (`K in {1, 2, 4}`), and cross-app composite predicate carries a `ProofAdmissionGate`-verified **WHIR IOPP proof** (`r1_f6_4_p16`, `JohnsonBound`, `L1 = 100.36 b`) and optionally **BitVM3 Free-XOR Half-Gates garbled `state_leaf_increment`** (`45,918` AND gates / `1,667,189 B` envelope). **Unlocks state you cannot miss**: watch-only nodes verify a `K=4` missed-state jump or composite cross-app predicate in one O(1) `cold_replay_verify` call (`ZK_GAP_CONTINUITY_ADMITTED`), rejecting 1-bit tamper fail-closed (`REJECTED_ZK_COLD_REPLAY_FAILED`), at a measured **`29,558.88×` latency multiplier (WHIR-only)** and KiB–MiB proof/DA cost.
3. **Hybrid Policy (`HYBRID_ESCALATING`)**: Runs cheap `FSM_ONLY` on routine single-step enumerated UTXO spends (`0 ms` proving, `0 B` ZK overhead) and automatically escalates to `ZK_BOUND` on missed-state gaps (`delta > 1`), composite cross-app predicates, or spends `>= zk_escalation_threshold_sat`. On the 4-step workload, `HYBRID_ESCALATING` cuts latency to **`0.239×` of always-ZK** and saves **`6,709 B` (`-75.4%`)** proof bytes while preserving 100% of ZK's gap-unlock and composite-predicate capabilities.

## 2. Head-to-Head Dual-Mode Comparison (`executed`)

Measured verbatim on the identical `sparrow_shrincs_4step_plus_k4_gap_plus_composite` workload inside [`sparrow_shrincs_regtest.json`](results/sparrow_shrincs_regtest.json):

| Metric | `FSM_ONLY` (No ZK) | `ZK_BOUND` (WHIR `r1_f6_4_p16`) | `ZK_BOUND` (WHIR + BitVM3 `state_leaf_increment`) | `HYBRID_ESCALATING` |
| --- | ---: | ---: | ---: | ---: |
| Uses ZK Prover | `false` | `true` | `true` | `true` (auto-escalated) |
| 4-Step Sequential Prove (`ms`) | `0.000` | `1,522.367` | — (checkpoint mode) | `375.087` (`1` ZK / `3` FSM) |
| 4-Step Sequential Verify (`ms`) | `0.056` | `132.930` | — | `20.093` |
| 4-Step Proof / DA Bytes (`B`) | `0` | `8,901` | — | `2,192` (`-6,709 B` vs always-ZK) |
| `K=4` Gap Checkpoint Prove (`ms`) | N/A (fails O(1)) | `629.142` | `5,134.545` | Auto-escalates to `ZK_BOUND` |
| `K=4` Gap Checkpoint Verify (`ms`) | `0.081` (`O(K)` linear replay) | `39.270` (`O(1)` cold replay) | `2,730.231` (`O(1)` + Half-Gates) | Auto-escalates to `ZK_BOUND` |
| `K=4` Gap Proof Bytes (`B`) | `0` (requires full `O(K)` log) | `3,416` | `1,670,292` (`45,918` AND gates) | Auto-escalates to `ZK_BOUND` |
| Missed-State Gap O(1) Unlock | **FAIL CLOSED (`FSM_MISSED_STATE_GAP`)** | **UNLOCKED (`ZK_GAP_CONTINUITY_ADMITTED`)** | **UNLOCKED (`ZK_GAP_CONTINUITY_ADMITTED`)** | **UNLOCKED** |
| Unenumerated Cross-App Predicate | **FAIL CLOSED (`FSM_UNENUMERATED_PREDICATE`)** | **UNLOCKED** | **UNLOCKED** | **UNLOCKED (auto-escalated)** |
| 1-Bit Proof Tamper Rejected | N/A (no ZK proof) | **YES (`REJECTED_ZK_COLD_REPLAY_FAILED`)** | **YES** | **YES** |
| Process RSS (`KiB`) | `38,128` | `38,416` | `47,252` | `48,284` |

## 3. Executed Live Bitcoin Core `31.1.0` Regtest Qualification (`12/12` PASS)

| Check ID | Result | Executed Core 31.1 / Protocol Measurements |
| --- | :---: | --- |
| `T1_ALL_OR_NONE_PREFLIGHT_ZERO_LEAVES_BURNED` | PASS | 4 hostile PSBTs (`PSBT_DUST_OUTPUT`, `PSBT_FEE_EXCEEDS_POLICY_CEILING`, `PSBT_OUTPUTS_EXCEED_INPUTS`, `PSBT_UNSUPPORTED_SIGNING_METHOD`) rejected; `vault_seq_unchanged = 1` (`0` leaves burned) |
| `T1_FSM_SPEND_AND_RBF_PROGRESSION` | PASS | Leaf #0 `548 B` -> RBF Leaf #1 `564 B`; BIP-174 proprietary `"SHRN"` PSBT `1,266 B` |
| `T1_PREMATURE_CSV_TAKE_REJECTED_CORE31` | PASS | Core 31.1 mempool rejected premature `CSV(6)` spend (`non-BIP68-final`) |
| `T1_LIVE_RBF_AND_DEPTH1_TAKE_MINED_CORE31` | PASS | Live BIP-125 RBF replacement mined on Core 31.1 (`137 vB`, `548 WU`, `65 B` depth-1 control block) |
| `T1_ZK_BOUND_SPARROW_PSBT_WITH_WHIR_RECEIPT` | PASS | `1,289 B` PSBT binding `548 B` SHRINCS sig + `2,328 B` WHIR receipt (`672.452 ms` prove, `41.952 ms` verify) in proprietary key `0x18` |
| `T2_FSM_FAILS_GAP_AND_COMPOSITE_ZK_UNLOCKS_BOTH` | PASS | `zk_whir_over_fsm_latency_x = 29,558.88`, `hybrid_over_zk_whir_latency_ratio = 0.239`, `hybrid_4step_proof_bytes_savings_vs_always_zk = 6,709 B` |
| `T3_CRASH_RESERVE_596B_ZERO_STATELESS_CLIFF` | PASS | Abrupt crash after WAL reserve recovered cleanly on `reserve` leaf #2 (`596 B`, zero `5,777 B` stateless cliff) |
| `T3_STALE_SPARROW_BACKUP_ROLLBACK_REJECTED` | PASS | Importing stale `seq=1` backup against live `seq=2` vault rejected (`SPARROW_VAULT_BACKUP_ROLLBACK_REJECTED`) |
| `T3_DELVING_3666_44B_OP_RETURN_6CONF_MINED_CORE31` | PASS | `44 B` seed-masked HMAC `OP_RETURN` mined on Core 31.1 (`166 vB`, `664 WU`, `6` confs); 5-conf receive blocked, 6-conf stateful receive unlocked |
| `T3_LIVE_DISPROVE_SHRINCS_EQUIVOCATION_SLASH_CORE31` | PASS | Forged preimage rejected; live 64-round `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION` mined on Core 31.1 (`65,414 vB`, `261,656 WU`, `259,921 B` Tapscript `< 100 kvB`) |
| `T4_ALL_5_SHRINCVM_APPS_DISPATCHED_FSM_AND_HYBRID_ZK` | PASS | All 5 SDK apps dispatched on `ShrincsAppVm` (`564 B` VM sigs, `564–596 B` Sparrow sigs, `1,308–1,400 B` PSBTs) under both `FSM_ONLY` and `HYBRID_ESCALATING` (`2/5` auto-escalated to `ZK_BOUND`) |
| `T4_EXPLICIT_BIP341_CRQC_KEYPATH_RESIDUAL_CONTROL_CORE31` | PASS | `111 vB` (`444 WU`) BIP-341 key-path spend mined on Core 31.1 quantifying residual secp256k1 CRQC exposure until BIP-360 P2MR |

## 4. Per-Application Sparrow Integration Matrix (`executed`)

| SHRINCVM App | Dispatched Action | `FSM_ONLY` (Sig / Proof / Verify / PSBT) | `HYBRID_ESCALATING` (Mode / Trigger / Proof / Prove ms / PSBT) |
| --- | --- | --- | --- |
| `rubin_state` | `wots_laddered_update` | `564 B` / `0 B` / `0.007 ms` / `1,316 B` | `fsm_only` (`200k sat < 400k`) / `0 B` / `0.000 ms` / `1,322 B` |
| `ark` | `board_user` | `564 B` / `0 B` / `0.012 ms` / `1,308 B` | `zk_bound` (`value_threshold_450000_ge_400000`) / `2,061 B` / `3,411.875 ms` / `1,355 B` |
| `utxoref` | `sign_checkpoint_v2` | `596 B` / `0 B` / `0.007 ms` / `1,344 B` | `fsm_only` (`200k sat < 400k`) / `0 B` / `0.000 ms` / `1,350 B` |
| `ln_settlement` | `coop_rollover` | `596 B` / `0 B` / `0.008 ms` / `1,350 B` | `fsm_only` (`200k sat < 400k`) / `0 B` / `0.000 ms` / `1,356 B` |
| `lightninger_beta` | `channel_update` | `596 B` / `0 B` / `0.007 ms` / `1,353 B` | `zk_bound` (`predicate_composite_cross_app_vm`) / `2,170 B` / `404.623 ms` / `1,400 B` |

## 5. Sparrow Wallet & Drongo Java 25 Integration (`stateful-shrincs-vm`)

In addition to `sparrow_adapter/` inside `SHRINCVM`, the companion user-controlled Sparrow/Drongo fork branch `stateful-shrincs-vm` (`patrickdugan/drongo` + `patrickdugan/sparrow`) implements native JDK 25 support with zero new dependencies:

- **`com.sparrowwallet.drongo.shrincs`** (exported in `module-info.java`): `ShrincsStateMode`, `ShrincsProfile`, `ShrincsAppId`, `ShrincsVault` (Argon2id + AES-256-GCM `.shrincs` encrypted persistence, native FSM validator, anti-rollback check, watch-only gap verdict), `ShrincsPsbtFields` (byte-for-byte BIP-174 proprietary `"SHRN"` parser & verifier hooked into `PSBTInput.verifyFinalizedSignatures()`), and `ShrincsVmBridge` (live `ProcessBuilder` JSON bridge invoking `python -B -m sparrow_adapter.cli`).
- **`com.sparrowwallet.sparrow`**: `ShrincsVaultFile` (atomic temp-file + monotonic anti-rollback persistence), `ShrincsVmVaultDialog` (`Tools -> Stateful SHRINCS VM Vault`, 5 tabs: Create Vault, Spend & RBF, SHRINCVM Apps, FSM vs. ZK, Verify PSBT), `AppController` / `app.fxml`, and `InputController` recognition.
- **Cross-Language Round-Trip Verification:** JUnit 5 `ShrincsDualModeAndBridgeTest` executes live Python `sparrow_adapter.cli` signing in both `FSM_ONLY` (leaf #0 `548 B` spend + leaf #1 `564 B` RBF bump) and `ZK_BOUND` (WHIR receipt bound in proprietary key `0x18`), parses the raw BIP-174 bytes directly inside Drongo `new PSBT(bytes)`, and verifies all 5 SHRINCVM apps through `ShrincsVmBridge`.

## 6. Explicit Residual Security & Open Gates

1. **`stock_consensus_verifies_whir_proof = false`**: Stock Bitcoin Core `31.1.0` enforces compiled BitVM2 Tapscript disprove leaves (`< 100 kvB`) and CSV/CLTV/hashlock conditions, NOT native WHIR IOPP proofs.
2. **BIP-341 `111 vB` CRQC Key-Path Exposure**: Mined directly in `T4_EXPLICIT_BIP341_CRQC_KEYPATH_RESIDUAL_CONTROL_CORE31`; full post-quantum L1 settlement requires keypath-less outputs (e.g., BIP-360 P2MR).
3. **Hardware Monotonic NV Anchor (`open`)**: Production custody requires attested hardware monotonic NV storage for the `32 B` sparse Merkle root (`custody_authorized=false`, `mainnet_allowed=false`, `testnet4_deployment_approved=false`).
4. **Prior Replay Bundles Preserved**: `bundle01`, `bundle02`, `bundle05`, `bundle06`, `bundle07`, `bundle08`, `bundle09`, and `tools/replay.py` (`34/34`) remain 100% untouched and byte-identical.
