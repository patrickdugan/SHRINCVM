# SHRINCVM-08 Exhaustive Authorization Inventory

- **Campaign / Module:** `SHRINCVM-08` / `wt1_authorization_inventory`
- **Programmatic Verifier:** `unified/inventory.py`
- **Deterministic Receipt:** `research/shrincvm08/results/authorization_inventory.json` (`content_sha256`: `a95bd4f00a449d41c69b996d420e14b64142f82f6805fe3437c0538f33e24664`)
- **Pinned Baseline Stack:** Bitcoin Core `31.1.0` (`310100`, unmodified isolated regtest) & upstream `shrincs-bip@9a04e765` (BIP-363 SHRINCS v0.2.0 draft)
- **AST Verification Status:** `PASSED` (`39` Python files AST-parsed across all `7` implementation subsystems, `206` AST-verified symbols, `192` security-critical public entry points scanned across `46` Python files, `0` missing files, `0` missing symbols, `0` uncataloged entry points)

> **Evidence & Scope Boundary (`AGENTS.md` / `docs/SECURITY_ASSUMPTIONS.md`):** All keys, wallets, proofs, and Bitcoin Core 31.1 regtest transactions referenced across SHRINCVM are public unfunded synthetic research fixtures with zero custody value. Every claim below distinguishes `executed`, `derived`, `model-only`, and `open` evidence classes.

---

## 1. Executive Summary & 4-Class Partition

Every signing, verification, key-management, state-management, Tapscript, TapTree output, covenant/presigning, dispute/slashing, proof-verification, and settlement path across the SHRINCVM repository is partitioned into **strictly one** of four authorization classes:

| Authorization Class | Count | Share of Total (105) | Share of Implemented (96) | Definition |
|---|---:|---:|---:|---|
| **`SHRINCS-native`** | **43** | `40.95%` | `44.79%` | Pure post-quantum SHRINCS stateful/stateless signatures or pure `OP_SHA256` hash-based (WOTS/Lamport/SHA-256 preimage/Merkle/WHIR) paths with zero classical ECC assumption. |
| **`hybrid`** | **30** | `28.57%` | `31.25%` | Combines SHRINCS stateful PQ signatures or `OP_SHA256` hashlock/fraud/equivocation leaves with BIP-341 Taproot output tweaking (`Q = P + H(P\|\|m)G`), Schnorr committee/cooperative paths, or ECC output anchors. |
| **`classical-required`** | **23** | `21.90%` | `23.96%` | Directly requires secp256k1 BIP-340 Schnorr, BIP-341 key-path/NUMS output tweaking, or `OP_CHECKSIG` under unmodified Bitcoin Core 31.1 consensus. |
| **`unsupported`** | **9** | `8.57%` | — | Capabilities blocked by unmodified Bitcoin Core 31.1 consensus or not yet built/qualified. |
| **Total** | **105** | **100.00%** | **100.00% (96)** | **100% of non-`SHRINCS-native` paths (`62/62`) carry explicit `migration_blocker`, `blocker_code`, and `target_architecture`.** |

### Subsystem Coverage Matrix

| Subsystem | `SHRINCS-native` | `hybrid` | `classical-required` | `unsupported` | Total |
|---|---:|---:|---:|---:|---:|
| `src/shrincvm` | 16 | 3 | 4 | 0 | **23** |
| `state` | 11 | 2 | 0 | 0 | **13** |
| `protocols/rubin_state` | 4 | 4 | 0* | 0 | **8** |
| `protocols/ark` | 1 | 9 | 10 | 0 | **20** |
| `protocols/ln_dlc` | 3 | 6 | 4 | 0 | **13** |
| `protocols/utxoref` | 3 | 4 | 5 | 0 | **12** |
| `protocols/whir_verifier` | 5 | 2 | 0* | 0 | **7** |
| `consensus_and_deployment` | 0 | 0 | 0 | 9 | **9** |
| **Total** | **43** | **30** | **23** | **9** | **105** |

*\*Note on imported classical leaves:* `protocols/rubin_state` and `protocols/whir_verifier` reuse `compile_take_timelock_script` (`SRC-BVM-TS-08`, `classical-required`) for their depth-1 CSV settlement leaves (`137 vB`) and `tweak_seckey`/`schnorr_sign` (`SRC-BVM-TAP-01`, `SRC-BVM-TAP-02`, `classical-required`) for their BIP-341 key-path CRQC residual control scenarios (`111 vB`). Their enclosing TapTrees and regtest suites are consequently classified `hybrid`.

---

## 2. Migration Blocker Quantification

Across all **62 non-`SHRINCS-native` paths** (`30 hybrid + 23 classical-required + 9 unsupported`), **53/53 implemented non-native paths (100%)** and **55/62 total non-native paths (88.7%)** trace back to just **three unmodified Bitcoin Core 31.1 consensus limitations**:

| Primary `blocker_code` | Path Count | Share of Non-Native (62) | Consensus / Engineering Root Cause | Target Resolution |
|---|---:|---:|---|---|
| `BIP340_SCHNORR_AUTH_REQUIRED` | **24** | `38.71%` | Direct `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` spend authorization (Ark exits/forfeits/sweeps/connectors, LN-DLC funding/close/delayed local, UTXORef coop/recovery/vault/disprove routing, Taproot sighash, hybrid PSBT). | BIP-363 `OP_CHECKSHRINCS` (+ BIP-360 `P2MR`) or covenant-only BitVM2 routing. |
| `BIP341_KEYPATH_CRQC_RESIDUAL` | **17** | `27.42%` | BIP-341 P2TR output key `Q = P + H(P\|\|m)*G` permits a `111 vB` CRQC key-path bypass even under `BIP341_NUMS_X` or hash-to-curve NUMS. | Keypath-less **BIP-360 Pay-to-Merkle-Root (`P2MR`)** soft fork. |
| `NO_COVENANT_PRESIGNING_REQUIRED` | **14** | `22.58%` | Lack of transaction-template introspection forces 1-of-N, 2-of-2, or N-of-N presigned Schnorr graphs (BitVM2 Assert/Take, Rubin TX output binding, Ark VTXO fanout/forfeits, LN-DLC CETs/refunds, UTXORef BVM-4). | **`OP_CTV` / `OP_TEMPLATEHASH` (+ optional `OP_CSFS`)** combined with BIP-360 `P2MR`. |
| `NO_OP_CHECKSHRINCS` | **1** | `1.61%` | No native L1 SHRINCS verification opcode; BIP-342 caps single stack pushes at `520 B` vs `548-5,777 B` signatures. | BIP-363 `OP_CHECKSHRINCS` soft fork. |
| `NO_OP_CAT_TWEAKED_HASH` | **1** | `1.61%` | Disabled `OP_CAT` prevents tweaked WOTS+C chains and native 2-input `OP_SHA256` Merkle folding (`~65-69 kvB` `u4` SHA-256 scripts required). | BIP-347 `OP_CAT` soft fork. |
| `NO_TAPSCRIPT_POSEIDON2_ARITH` | **1** | `1.61%` | BIP-342 4-byte signed `CScriptNum` lacks `OP_MUL`/31-bit field mul; `<100 kvB` standardness caps single-tx Poseidon2 scripts. | Garbled/chunked BitVM2-3 Poseidon2 sub-circuits or 64-bit arithmetic + `OP_MUL`/`OP_CAT`. |
| `NO_HARDWARE_MONOTONIC_NV` | **1** | `1.61%` | Software `fsync` WAL and 32 B streaming Merkle anchor lack physical secure-element / TPM hardware rollback qualification. | Certified HSM / secure-element monotonic NV counter + multi-site quorum. |
| `UNBUILT_BITVM3_AMPLIFICATION` | **1** | `1.61%` | Single-shot Free-XOR / Half-Gates garbler lacks full N-instance cut-and-choose or DV-SNARK garbler honesty amplification. | Cut-and-choose / DV-SNARK garbled-circuit setup protocol. |
| `UNQUALIFIED_MAINNET_CUSTODY` | **1** | `1.61%` | Synthetic unfunded regtest research only; lacks formal QROM multi-user proofs and mainnet fee-market/censorship hardening. | Peer-reviewed QROM proofs + adversarial fee/censorship audit + hardware custody qualification. |
| `DEFERRED_THRESHOLD_AND_ASSETS` | **1** | `1.61%` | Non-aggregatable hash signatures (no MuSig-equivalent), no BIP-448 rebinding, Taproot Assets/RGB disabled in LN-DLC v0. | Multi-sig `OP_CHECKSHRINCS` / PQ proof aggregation + dedicated asset integration. |

### Key Architectural Takeaway for Migration Planning
- **Minimal Soft-Fork Pair for 100% ECC-Free BitVM2 / Dispute Settlement (`BIP-360 P2MR` + `OP_CTV`/`OP_TEMPLATEHASH`):** Immediately closes all `BIP341_KEYPATH_CRQC_RESIDUAL` and `NO_COVENANT_PRESIGNING_REQUIRED` blockers (**31 paths**) — making BitVM2-SHRINCS, WHIR-BitVM, Rubin state machines, and DLC CET settlement **100% post-quantum on L1 without requiring `OP_CHECKSHRINCS`**.
- **Full Native L1 Wallet / Channel / Ark / Vault PQ Migration (`+ BIP-363 OP_CHECKSHRINCS`):** Retires all **24** `BIP340_SCHNORR_AUTH_REQUIRED` paths (channel funding/close, unilateral Ark exits, ASP sweeps, VHTLCs, UTXORef cooperative/guardian/recovery spends).
- **Script Compression & Security-Margin Upgrade (`+ BIP-347 OP_CAT`):** Collapses `~65-69 kvB` `u4` SHA-256 disprove Tapscripts by `>50x` and enables domain-separated tweaked WOTS chains.

---

## 3. Inherited Bitcoin Core 31.1 Consensus & Security Assumptions (`12` Cataloged)

| Assumption ID | Spec / Rule | Concrete Core 31.1 Bound / Behavior | Quantum & Security Impact | Evidence Class |
|---|---|---|---|---|
| `CA-BIP340-SCHNORR` | `BIP-340` | 64 B secp256k1 x-only Schnorr (`OP_CHECKSIG` / `OP_CHECKSIGVERIFY` / key-path). | **CRQC-broken** via Shor's algorithm. | `executed` |
| `CA-BIP341-KEYPATH-CRQC` | `BIP-341` | P2TR output commits `Q = P + H_TapTweak(P\|\|m)*G` with unconditional key-path spend even under `BIP341_NUMS_X` or custom hash-to-curve NUMS. | **CRQC-bypassable**: Shor extracts `dlog_G(Q)` directly (`111 vB` bypass executed natively in SHRINCVM-05, SHRINCVM-06, `rubin_state`, and `whir_verifier`). | `executed` |
| `CA-BIP342-TAPSCRIPT-LIMITS` | `BIP-342` | Push `<= 520 B`, stack+altstack `<= 1000`, `MINIMALIF`, 4-byte signed `CScriptNum`, no `OP_MUL`/`OP_CAT`/`OP_XOR`, `OP_SUCCESS` reserved. | Non-cryptographic VM bound; all SHRINCVM TapTrees certified `max_push = 32 <= 520`, `peak_stack = 725 <= 1000`. | `executed` |
| `CA-CORE31-MEMPOOL-STANDARDNESS` | Core `31.1.0` policy | `MAX_STANDARD_TX_WEIGHT = 400,000 WU` (`< 100,000 vB`), `4:1` witness discount, dust & minrelaytxfee enforced via `testmempoolaccept`. | Single-leaf SHA-256 disproves (`65,420-69,143 vB`) pass standardness; 240-chunk Assert requires 23 chained txs (`491,782 vB` total, peak `21,408 vB`). | `executed` |
| `CA-BIP65-CLTV` | `BIP-65` | `OP_CHECKLOCKTIMEVERIFY` requiring `nLockTime >= height` and non-final `nSequence`. | Post-quantum neutral timelock rule (Ark expiry, VHTLC refund, LN-DLC CET/refund). | `executed` |
| `CA-BIP68-CSV` | `BIP-68` / `BIP-112` | `OP_CHECKSEQUENCEVERIFY` enforcing relative confirmation depth (`nVersion >= 2`). | Post-quantum neutral liveness window; requires honest watcher inclusion before expiry under censorship bounds. | `executed` |
| `CA-WOTS-2R-MULTITARGET-FLOOR` | SHRINCS v0.2.0 / Yukon ROM | Untweaked 32 B `OP_SHA256` WOTS yields `237.710 b` classical / `118.855 b` Grover (safe; WHIR 25-chunk: `244.016 b` / `122.008 b`); 16 B truncation drops to `109.710 b` / `54.855 b` (**rejected**). | Grover-safe only at full 32 B untweaked digests until `OP_CAT` allows domain tweaks. | `derived` |
| `CA-MISSING-BIP360-P2MR` | `BIP-360` (draft) | Absent in Core 31.1.0; no keypath-less SegWit script-tree output class exists. | Blocks removal of BIP-341 CRQC key-path bypass on L1. | `open` |
| `CA-MISSING-COVENANTS` | `BIP-119` / `OP_TEMPLATEHASH` / `BIP-348` | Absent in Core 31.1.0; no transaction-template introspection opcode. | Forces presigned Schnorr graphs across all 5 protocols. | `open` |
| `CA-MISSING-OP-CAT` | `BIP-347` (draft) | Disabled in Core 31.1.0; cannot concatenate tweaks or sibling hashes inside `OP_SHA256`. | Forces untweaked 32 B WOTS and `~65-69 kvB` `u4` SHA-256 Tapscripts. | `open` |
| `CA-MISSING-OP-CHECKSHRINCS` | `BIP-363` (draft) | Absent in Core 31.1.0; L1 cannot natively verify 548-5,777 B SHRINCS signatures. | Forces BitVM2 optimistic verification or off-chain attestation for SHRINCS. | `open` |
| `CA-SIGNER-FRESHNESS-NV-BOUNDARY` | Store-then-Sign / Delving `#3583/#3666/#3810` | Leaf reuse across distinct messages enables forgery & permissionless on-chain equivocation slashing. | Whole-disk VM/snapshot rollback hazard orthogonal to CRQC; requires physical secure-element monotonic NV + multi-site quorum. | `open` |

---

## 4. Exhaustive Per-Subsystem Path Catalog (`105` Paths)

### 4.1 `src/shrincvm` (`23` paths: `16 SHRINCS-native`, `3 hybrid`, `4 classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `SRC-REF-01` | `src/shrincvm/reference.py` :: `verify_reference` | `SHRINCS-native` | `executed` | `NONE` | Host PQ reference oracle (`shrincs-bip@9a04e765`). |
| `SRC-TRANS-01` | `src/shrincvm/transcript.py` :: `Transcript.encode` | `SHRINCS-native` | `executed` | `NONE` | Frozen 20-field canonical SHRINCS signing transcript. |
| `SRC-AUTH-01` | `src/shrincvm/authority.py` :: `LeafJournal.burn` | `SHRINCS-native` | `model-only` | `NONE` | Hash-chained burn journal (superseded by `DurableStateWAL`). |
| `SRC-SIGN-01` | `src/shrincvm/signing.py` :: `GuardedSigner.sign` | `SHRINCS-native` | `executed` | `NONE` | Store-then-Sign reference wrapper (`state/wallet.py` successor). |
| `SRC-INT-01` | `src/shrincvm/integration.py` :: `AdmissionGate.admit` | `SHRINCS-native` | `executed` | `NONE` | Host SHRINCS transcript admission gate. |
| `SRC-DISP-01` | `src/shrincvm/dispute.py` :: `Dispute.challenge_step` | `SHRINCS-native` | `model-only` | `NONE` | Pure SHA-256 `TraceTree` dispute verifier. |
| `SRC-DISP-02` | `src/shrincvm/dispute.py` :: `accepts_spend` | `hybrid` | `model-only` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Strict `pq_required` consensus policy via BIP-360 `P2MR`. |
| `SRC-EXP02-01` | `src/shrincvm/experiment02.py` :: `run_campaign` | `SHRINCS-native` | `executed` | `NONE` | Host SHRINCS transcript/dispute regression runner. |
| `SRC-BVM-BOOL-01` | `src/shrincvm/bitvm/bool_verifier.py` :: `verify_stateful_boolean` | `SHRINCS-native` | `executed` | `NONE` | 11.43M-AND static Boolean verifier (compacted in `state`). |
| `SRC-BVM-GARB-01` | `src/shrincvm/bitvm/garble.py` :: `Garbler.garble` | `SHRINCS-native` | `executed` | `NONE` | Pure SHA-256 BitVM3 Free-XOR + Half-Gates garbler/evaluator. |
| `SRC-BVM-CHUNK-01` | `src/shrincvm/bitvm/chunked_protocol.py` :: `WotsKeypair.sign` | `SHRINCS-native` | `executed` | `NONE` | 32 B untweaked `OP_SHA256` WOTS 507-chunk BitVM2 DAG & watcher. |
| `SRC-BVM-TAP-01` | `src/shrincvm/bitvm/taproot.py` :: `schnorr_sign` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Retire via `P2MR` + covenants and/or `OP_CHECKSHRINCS`. |
| `SRC-BVM-TAP-02` | `src/shrincvm/bitvm/taproot.py` :: `tweak_pubkey` | `classical-required` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Replace BIP-341 output tweaking with keypath-less BIP-360 `P2MR`. |
| `SRC-BVM-TAP-03` | `src/shrincvm/bitvm/taproot.py` :: `taproot_sighash` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Bind sighash to `OP_CHECKSHRINCS` or replace with `OP_CTV`. |
| `SRC-BVM-TS-01` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_disprove_shrincs_f` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `67,146 vB` SHA-256 WOTS+C F disprove leaf. |
| `SRC-BVM-TS-02` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_disprove_shrincs_h` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `68,944 vB` SHA-256 FXMSS H disprove leaf. |
| `SRC-BVM-TS-03` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_disprove_shrincs_grind_sum` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `69,143 vB` SHA-256 `H_grind+sum240` disprove leaf. |
| `SRC-BVM-TS-04` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_disprove_shrincs_root` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `1,932 vB` `sf_root` disprove leaf. |
| `SRC-BVM-TS-05` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_disprove_exec_step` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `1,999 vB` execution step disprove leaf. |
| `SRC-BVM-TS-06` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_disprove_equivocation` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `3,717 vB` WOTS equivocation slash leaf. |
| `SRC-BVM-TS-07` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_assert_wots_script` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Replace operator Schnorr with `OP_CTV`/`OP_TEMPLATEHASH` under `P2MR`. |
| `SRC-BVM-TS-08` | `src/shrincvm/bitvm/tapscript_compiler.py` :: `compile_take_timelock_script` | `classical-required` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Replace presigned committee Schnorr with `CSV + OP_CTV` under `P2MR`. |
| `SRC-BVM-NAT-01` | `src/shrincvm/bitvm/native_bitvm.py` :: `run_native_bitvm_suite` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | `P2MR` + covenant graph over existing pure-SHA-256 disprove leaves. |

### 4.2 `state` (`13` paths: `11 SHRINCS-native`, `2 hybrid`, `0 classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `STATE-PROF-01` | `state/profiles.py` :: `fxmss_profile_keygen` | `SHRINCS-native` | `executed` | `NONE` | Curated ~600 B asymmetric FXMSS signing engine (upstream-compatible). |
| `STATE-PROF-02` | `state/profiles.py` :: `audit_configuration_safety` | `SHRINCS-native` | `executed` | `NONE` | Yukon `2/R` + untweaked multi-target parameter safety gate. |
| `STATE-DERIV-01` | `state/derivation.py` :: `DeterministicKeyDeriver.derive_seed48` | `SHRINCS-native` | `executed` | `NONE` | Seed-bound derivation, Feistel `O(1)` lookup & masked `OP_RETURN` recovery. |
| `STATE-STOR-01` | `state/storage.py` :: `DurableStateWAL.reserve_for_sign` | `SHRINCS-native` | `executed` | `NONE` | Contract-scoped fsync WAL + reserve escalation (+ future HSM NV). |
| `STATE-STOR-02` | `state/storage.py` :: `RedundantStateQuorum.commit_all_sites` | `SHRINCS-native` | `executed` | `NONE` | HMAC-SHA256 `n`-site state freshness quorum. |
| `STATE-CACHE-01` | `state/caching.py` :: `FxmsTreeCache.verify_cache_integrity` | `SHRINCS-native` | `executed` | `NONE` | Public-only FXMSS tree cache & `O(h)` BDS auth-path traversal. |
| `STATE-OFFLOAD-01` | `state/merkle_offload.py` :: `StreamingHardwareStateAnchor.verify_and_advance_stream` | `SHRINCS-native` | `executed` | `NONE` | Height-27 packed sparse Merkle offload with 32 B streaming root anchor. |
| `STATE-WAL-01` | `state/wallet.py` :: `ShrincsWalletStateManager.sign_spend` | `SHRINCS-native` | `executed` | `NONE` | Turnkey ~600 B SHRINCS wallet lifecycle + equivocation detection. |
| `STATE-WAL-02` | `state/wallet.py` :: `PsbtAllOrNoneCoordinator.preflight_validate` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Pure PQ PSBT coordinator once classical spend inputs retire. |
| `STATE-BVM-01` | `state/bitvm_bridge.py` :: `commit_state_batch` | `SHRINCS-native` | `executed` | `NONE` | `ShrincsStateBatchV1` lineage & 45,918-AND garbled increment proof. |
| `STATE-BVM-02` | `state/bitvm_bridge.py` :: `BooleanShrincs240Verifier.verify` | `SHRINCS-native` | `executed` | `NONE` | Active-240 DAG (-47.14%) & 7.08M-AND oblivious verifier (`216.14 MiB`). |
| `STATE-BVM-03` | `state/bitvm_bridge.py` :: `compile_disprove_shrincs_equivocation` | `SHRINCS-native` | `executed` | `NONE` | Universal permissionless ~65.4 kvB SHA-256 SHRINCS equivocation slash. |
| `STATE-BVM-04` | `state/bitvm_bridge.py` :: `build_asymmetric_taptree` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Retain identical Huffman-skewed Merkle tree over BIP-360 `P2MR`. |

### 4.3 `protocols/rubin_state` (`8` paths: `4 SHRINCS-native`, `4 hybrid`, `0` local `classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `RUBIN-LAMP-01` | `protocols/rubin_state/lamport_state.py` :: `LamportStateKeypair.sign` | `SHRINCS-native` | `executed` | `NONE` | Bitwise `OP_SHA256` 16-bit Lamport state signing & reuse detection. |
| `RUBIN-LAMP-02` | `protocols/rubin_state/lamport_state.py` :: `compile_rubin_lamport_equivocation_slash` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `202 vB` dual-preimage Lamport slash leaf (`P2MR`). |
| `RUBIN-LAMP-03` | `protocols/rubin_state/lamport_state.py` :: `compile_rubin_lamport_state_script` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Lamport `OP_SHA256` decode + `OP_CTV`/`OP_TEMPLATEHASH` under `P2MR`. |
| `RUBIN-SM-01` | `protocols/rubin_state/taproot_state_machine.py` :: `WotsStateTransitionSigner.sign_transition` | `SHRINCS-native` | `executed` | `NONE` | 6-key `OP_SHA256` WOTS monotonic state-transition signatures. |
| `RUBIN-SM-02` | `protocols/rubin_state/taproot_state_machine.py` :: `RubinShrincsStateController.advance_state` | `SHRINCS-native` | `executed` | `NONE` | WAL-guarded stateful SHRINCS state controller. |
| `RUBIN-SM-03` | `protocols/rubin_state/taproot_state_machine.py` :: `compile_wots_state_transition_script` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | 6-key WOTS monotonic script + `OP_CTV`/`OP_TEMPLATEHASH` under `P2MR`. |
| `RUBIN-SM-04` | `protocols/rubin_state/taproot_state_machine.py` :: `build_rubin_shrincs_state_taptree` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | 21-leaf skewed BIP-360 `P2MR` state tree with covenant settlement. |
| `RUBIN-REG-01` | `protocols/rubin_state/regtest_runner.py` :: `run_rubin_state_regtest` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Live Core 31.1 suite (17 checks incl. `137 vB` CSV & `111 vB` S7 keypath). |

### 4.4 `protocols/ark` (`20` paths: `1 SHRINCS-native`, `9 hybrid`, `10 classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `ARK-SIGN-01` | `protocols/ark/engine.py` :: `ArkShrincsSigner.sign_scoped` | `SHRINCS-native` | `executed` | `NONE` | WAL-guarded SHRINCS boarding intents & `ShrincsStateBatchV1` lineage. |
| `ARK-SCR-01` | `protocols/ark/scripts.py` :: `compile_single_sig_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Retire connectors via covenants or `OP_CHECKSHRINCS` under `P2MR`. |
| `ARK-SCR-02` | `protocols/ark/scripts.py` :: `compile_n_of_n_cosign_script` | `classical-required` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Non-interactive `OP_CTV`/`OP_TEMPLATEHASH` VTXO fanout under `P2MR`. |
| `ARK-SCR-03` | `protocols/ark/scripts.py` :: `compile_coop_2of2_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | 2-of-2 `OP_CHECKSHRINCS` cooperative forfeit/OOR under `P2MR`. |
| `ARK-SCR-04` | `protocols/ark/scripts.py` :: `compile_owner_csv_exit_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `CSV + OP_CHECKSHRINCS` unilateral exit under `P2MR`. |
| `ARK-SCR-05` | `protocols/ark/scripts.py` :: `compile_asp_cltv_sweep_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `CLTV + OP_CHECKSHRINCS` round expiry sweep under `P2MR`. |
| `ARK-SCR-06` | `protocols/ark/scripts.py` :: `compile_vhtlc_refund_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `CLTV + OP_CHECKSHRINCS` VHTLC timeout refund under `P2MR`. |
| `ARK-SCR-07` | `protocols/ark/scripts.py` :: `build_branch_skewed_taptree` | `classical-required` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | `P2MR` + `OP_CTV`/`OP_TEMPLATEHASH` round branch tree. |
| `ARK-SCR-08` | `protocols/ark/scripts.py` :: `build_connector_taptree` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Retire connector chain via covenant-native Ark. |
| `ARK-SCR-09` | `protocols/ark/scripts.py` :: `compile_forfeit_guard_script` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Replace `OP_DROP` key-digest anchor + Schnorr with `OP_CHECKSHRINCS`. |
| `ARK-SCR-10` | `protocols/ark/scripts.py` :: `build_vtxo_skewed_taptree` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | `P2MR` leaf VTXO tree with `OP_CHECKSHRINCS` + covenant exits. |
| `ARK-SCR-11` | `protocols/ark/scripts.py` :: `compile_vhtlc_claim_script` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `OP_SHA256` hashlock + `OP_CHECKSHRINCS` receiver claim under `P2MR`. |
| `ARK-ENG-01` | `protocols/ark/engine.py` :: `ArkProtocolEngine.finalize_round_from_anchor` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Non-interactive covenant VTXO tree construction under `P2MR`. |
| `ARK-ENG-02` | `protocols/ark/engine.py` :: `ArkProtocolEngine.create_atomic_forfeit` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Covenant-bound `OP_CHECKSHRINCS` forfeit transactions under `P2MR`. |
| `ARK-ENG-03` | `protocols/ark/engine.py` :: `ArkProtocolEngine.spend_oor` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | 2-of-2 `OP_CHECKSHRINCS` OOR virtual spends under `P2MR`. |
| `ARK-ENG-04` | `protocols/ark/engine.py` :: `ArkProtocolEngine.build_double_forfeit_slash_bundle` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Host unchanged `65,420 vB` SHRINCS slash leaf inside `P2MR` bond. |
| `ARK-ENG-05` | `protocols/ark/engine.py` :: `ArkProtocolEngine.build_vhtlc_claim_tx` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `OP_SHA256` preimage + `OP_CHECKSHRINCS` claim tx under `P2MR`. |
| `ARK-ENG-06` | `protocols/ark/engine.py` :: `ArkProtocolEngine.build_unilateral_exit_claim_tx` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `P2MR` + covenant exit chain + `OP_CHECKSHRINCS` claim. |
| `ARK-ENG-07` | `protocols/ark/engine.py` :: `ArkProtocolEngine.build_expiry_sweep_tx` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `P2MR` + `CLTV` + `OP_CHECKSHRINCS` ASP sweep. |
| `ARK-REG-01` | `protocols/ark/regtest.py` :: `run_ark_regtest` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Covenant-native `P2MR` Ark regtest suite (24 checks executed today). |

### 4.5 `protocols/ln_dlc` (`13` paths: `3 SHRINCS-native`, `6 hybrid`, `4 classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `LNDLC-ORC-01` | `protocols/ln_dlc/oracle.py` :: `PqOracleConfederation.attest_price` | `SHRINCS-native` | `executed` | `NONE` | 3-of-5 SHRINCS stateful oracle quorum (`564-596 B`) + HMAC hashlocks. |
| `LNDLC-CH-01` | `protocols/ln_dlc/channel.py` :: `PeerChannelSigner.sign_state_message` | `SHRINCS-native` | `executed` | `NONE` | Off-chain 2-party SHRINCS commitments + SHA-256 revocations. |
| `LNDLC-SCR-01` | `protocols/ln_dlc/scripts.py` :: `compile_cet_hash_quorum_pure` | `SHRINCS-native` | `executed` | `NONE` | Pure 3-of-5 `OP_SHA256` CET hash-quorum leaf (zero `OP_CHECKSIG`). |
| `LNDLC-SCR-02` | `protocols/ln_dlc/scripts.py` :: `compile_cet_hash_quorum_leaf` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | `CLTV + 3-of-5 OP_SHA256 + OP_CTV` CET payout under `P2MR` (zero ECC). |
| `LNDLC-SCR-03` | `protocols/ln_dlc/scripts.py` :: `compile_revocation_penalty_leaf` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `OP_SHA256` revocation + `OP_CHECKSHRINCS` sweep under `P2MR`. |
| `LNDLC-SCR-04` | `protocols/ln_dlc/scripts.py` :: `build_dlc_buffer_taptree` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | 326-leaf `P2MR` buffer tree over covenant-locked CET leaves. |
| `LNDLC-SCR-05` | `protocols/ln_dlc/scripts.py` :: `build_commitment_local_taptree` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Skewed `P2MR` commitment tree with `OP_CHECKSHRINCS`. |
| `LNDLC-SCR-06` | `protocols/ln_dlc/scripts.py` :: `build_equivocation_bond_trees` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | `P2MR` + `OP_CTV` bond hosting `65,422 vB` oracle slash leaf. |
| `LNDLC-SCR-07` | `protocols/ln_dlc/scripts.py` :: `compile_coop_2of2_leaf` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | 2-of-2 `OP_CHECKSHRINCS` split & mutual close under `P2MR`. |
| `LNDLC-SCR-08` | `protocols/ln_dlc/scripts.py` :: `compile_refund_cltv_leaf` | `classical-required` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | `CLTV + OP_CTV` refund covenant under `P2MR`. |
| `LNDLC-SCR-09` | `protocols/ln_dlc/scripts.py` :: `compile_delayed_to_local_leaf` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `CSV + OP_CHECKSHRINCS` delayed self-claim under `P2MR`. |
| `LNDLC-SCR-10` | `protocols/ln_dlc/scripts.py` :: `build_channel_funding_taptree` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `P2MR` 2-of-2 `OP_CHECKSHRINCS` channel funding output. |
| `LNDLC-REG-01` | `protocols/ln_dlc/regtest.py` :: `run_ln_dlc_regtest` | `hybrid` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Live Core 31.1 suite (16 checks across Flows 1-5). |

### 4.6 `protocols/utxoref` (`12` paths: `3 SHRINCS-native`, `4 hybrid`, `5 classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `UTXOREF-V1-01` | `protocols/utxoref/types_v1.py` :: `verify_sweep` | `SHRINCS-native` | `executed` | `NONE` | Pure SHA-256 V1 payout Merkle inclusion & conservation verifier. |
| `UTXOREF-V2-01` | `protocols/utxoref/checkpoint_v2.py` :: `OutpointScopedUtxoRefSigner.sign_state_checkpoint` | `SHRINCS-native` | `executed` | `NONE` | Outpoint-scoped SHRINCS checkpoint, lineage & 304 B statement. |
| `UTXOREF-BVM-01` | `protocols/utxoref/bitvm_graph.py` :: `verify_public_trace_v2` | `SHRINCS-native` | `executed` | `NONE` | Pure SHA-256 BitVM wire secrets, BVM-1 trace & watcher fraud check. |
| `UTXOREF-BVM-02` | `protocols/utxoref/bitvm_graph.py` :: `build_reveal_disprove_script` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Pure `OP_SHA256` gate/input disprove + `OP_CTV`/permissionless payout (`P2MR`). |
| `UTXOREF-BVM-03` | `protocols/utxoref/bitvm_graph.py` :: `build_wire_equivocation_script` | `hybrid` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | Permissionless dual-preimage wire slash inside `P2MR`. |
| `UTXOREF-BVM-04` | `protocols/utxoref/bitvm_graph.py` :: `build_bitvm_assertion_template_v2` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | `P2MR` assertion tree + covenant settlement + `65,437 vB` SHRINCS slash. |
| `UTXOREF-BVM-05` | `protocols/utxoref/bitvm_graph.py` :: `derive_assertion_nums_xonly` | `classical-required` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Eliminate hash-to-curve NUMS keys via keypath-less BIP-360 `P2MR`. |
| `UTXOREF-BVM-06` | `protocols/utxoref/bitvm_graph.py` :: `build_cooperative_settlement_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | 2-of-2 `OP_CHECKSHRINCS` cooperative settlement under `P2MR`. |
| `UTXOREF-BVM-07` | `protocols/utxoref/bitvm_graph.py` :: `build_emergency_recovery_script` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `CSV + OP_CHECKSHRINCS` emergency recovery under `P2MR`. |
| `UTXOREF-BVM-08` | `protocols/utxoref/bitvm_graph.py` :: `challenger_sign_assertion_graph_v2` | `classical-required` | `executed` | `NO_COVENANT_PRESIGNING_REQUIRED` | Replace BVM-4 bilateral Schnorr presigning with `OP_CTV`/`OP_TEMPLATEHASH`. |
| `UTXOREF-BVM-09` | `protocols/utxoref/bitvm_graph.py` :: `build_reserve_vault_template` | `classical-required` | `executed` | `BIP340_SCHNORR_AUTH_REQUIRED` | `P2MR` reserve vault with `OP_CHECKSHRINCS` + `OP_CTV` covenants. |
| `UTXOREF-REG-01` | `protocols/utxoref/regtest_runner.py` :: `run_utxoref_regtest_suite` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Live Core 31.1 suite (17 checks executed today). |

### 4.7 `protocols/whir_verifier` (`7` paths: `5 SHRINCS-native`, `2 hybrid`, `0` local `classical-required`)

| Path ID | Source File & Primary Symbol | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `WHIR-CORE-01` | `protocols/whir_verifier/whir.py` :: `verify_whir_opening_core` | `SHRINCS-native` | `executed` | `NONE` | Zero-dep KoalaBear + Quintic + Poseidon2 WHIR/Spartan-WHIR verifier. |
| `WHIR-POSEIDON-01` | `protocols/whir_verifier/merkle.py` :: `verify_pruned_merkle_multiproof` | `SHRINCS-native` | `executed` | `NONE` | Pruned Poseidon2 `MerkleTreeMmcs` & SHA-256 WHIR commitment tree. |
| `WHIR-POSEIDON-02` | `protocols/whir_verifier/poseidon2.py` :: `DuplexChallenger.check_witness` | `SHRINCS-native` | `executed` | `NONE` | Plonky3 Poseidon2 permutation & Fiat-Shamir PoW grinding/checking. |
| `WHIR-BVM-01` | `protocols/whir_verifier/bitvm_bridge.py` :: `compile_disprove_whir_sumcheck_add` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `1,716-1,717 vB` KoalaBear sumcheck disprove + 226-AND garbled circuit. |
| `WHIR-BVM-02` | `protocols/whir_verifier/bitvm_bridge.py` :: `compile_disprove_whir_merkle_sha256` | `SHRINCS-native` | `executed` | `NONE` | Permissionless `68,940 vB` 64-round SHA-256 Merkle disprove & 25-chunk DAG audit. |
| `WHIR-BVM-03` | `protocols/whir_verifier/bitvm_bridge.py` :: `build_whir_skewed_taptree` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | 64-leaf skewed `P2MR` tree with `OP_CTV`/`OP_TEMPLATEHASH` Take leaf. |
| `WHIR-REG-01` | `protocols/whir_verifier/regtest.py` :: `run_whir_regtest_campaign` | `hybrid` | `executed` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Live Core 31.1 suite (14 checks incl. `137 vB` Take & `111 vB` S5 keypath). |

### 4.8 Consensus-Blocked & Unbuilt Capabilities (`9` `unsupported` paths)

| Path ID | Capability | Class | Evidence | Blocker Code | Target Architecture |
|---|---|---|---|---|---|
| `UNSUP-01` | Native L1 `OP_CHECKSHRINCS` / BIP-363 consensus opcode | `unsupported` | `open` | `NO_OP_CHECKSHRINCS` | BIP-363 `OP_CHECKSHRINCS` soft fork inside BIP-360 `P2MR`. |
| `UNSUP-02` | Keypath-less BIP-360 Pay-to-Merkle-Root (`P2MR`) output class | `unsupported` | `open` | `BIP341_KEYPATH_CRQC_RESIDUAL` | Activate BIP-360 `P2MR` soft fork eliminating all `111 vB` key-path bypasses. |
| `UNSUP-03` | Covenant-native introspection (`OP_CTV` / `OP_TEMPLATEHASH` / `OP_CSFS`) | `unsupported` | `open` | `NO_COVENANT_PRESIGNING_REQUIRED` | Activate `OP_CTV` / `OP_TEMPLATEHASH` with `P2MR` retiring all presigning. |
| `UNSUP-04` | `OP_CAT` tweaked WOTS+C / Lamport chains & native Merkle folding | `unsupported` | `open` | `NO_OP_CAT_TWEAKED_HASH` | Activate BIP-347 `OP_CAT` soft fork (`>50x` script compaction + tweaked WOTS). |
| `UNSUP-05` | Full multi-round Poseidon2 & Quintic WHIR verifier in Tapscript | `unsupported` | `open` | `NO_TAPSCRIPT_POSEIDON2_ARITH` | Garbled/chunked BitVM2-3 Poseidon2 sub-circuits or 64-bit `OP_MUL`/`OP_CAT` upgrade. |
| `UNSUP-06` | Hardware secure-element / TPM monotonic NV counter qualification | `unsupported` | `open` | `NO_HARDWARE_MONOTONIC_NV` | Physical HSM monotonic NV counter + authenticated multi-site quorum. |
| `UNSUP-07` | Cut-and-choose / DV-SNARK BitVM3 garbler-cheating amplification | `unsupported` | `open` | `UNBUILT_BITVM3_AMPLIFICATION` | N-instance cut-and-choose or SNARK-attested garbled setup on `P2MR` + covenants. |
| `UNSUP-08` | Formal QROM multi-user proofs & production mainnet custody | `unsupported` | `open` | `UNQUALIFIED_MAINNET_CUSTODY` | Peer-reviewed QROM proofs + mainnet fee/censorship audit + custody hardening. |
| `UNSUP-09` | Threshold SHRINCS (MuSig-equiv), BIP-448 rebinding & Taproot Assets/RGB | `unsupported` | `open` | `DEFERRED_THRESHOLD_AND_ASSETS` | Multi-sig `OP_CHECKSHRINCS` / PQ proof aggregation + dedicated asset layer. |

---

## 5. Historical Campaign Progression (`SHRINCVM-01` through `SHRINCVM-07`)

| Campaign | Scope | Authorization Boundary Outcome | Evidence Anchor |
|---|---|---|---|
| `SHRINCVM-01` | Pinned SHRINCS reference, single-process burn journal, TraceTree model, PQ-OR-ECC control | Proved PQ-OR-ECC retains classical bypass; native Bitcoin consensus remained open. | `research/shrincvm01/claims.json` |
| `SHRINCVM-02` | `GuardedSigner` + `AdmissionGate` over frozen 20-field canonical transcript | 20/20 transcript mutations rejected under real stateful & stateless SHRINCS sigs. | `research/shrincvm02/claims.json` |
| `SHRINCVM-03` | Stock P2WSH comparator (`replay.cjs`: ECC `CHECKSIG` + bearer hashlock) | Decision `BLOCKED_CONSENSUS_AUTHORITY`: stock P2WSH lacked SHRINCS & dispute enforcement. | `research/shrincvm03/REPORT.md` |
| `SHRINCVM-04` | Boolean SHA-256 component host composition (`circuit.py`, 6/6 accept, 48/48 reject) | Quantified 501-block stateful & 2,872-block stateless cached-midstate SHA-256 envelopes. | `research/shrincvm04/REPORT.md` |
| `SHRINCVM-05` | Full 11.43M-AND Boolean verifier, BitVM3 garbling, 507-chunk BitVM2 DAG, Core 31.1 regtest (23 checks) | 6 pure `OP_SHA256` Disprove leaves mined `<100 kvB`; Scenario 7 proved `111 vB` BIP-341 CRQC residual. | `research/shrincvm05/claims.json` |
| `SHRINCVM-06` | Zero-dep `state/` ~600 B asymmetric FXMSS, WAL, quorum, Merkle offload, active-240 compaction, skewed TapTree | Cut BitVM3 to `216.14 MiB` (-38.06%), mined `65.4 kvB` SHRINCS equivocation slash, quantified `2/R` floor. | `research/shrincvm06/claims.json` |
| `SHRINCVM-07` | 5 native Core 31.1 suites: Rubin state, Ark VTXO/OOR/VHTLC, LN-DLC + 3-of-5 PQ oracles, UTXORef V1/V2, WHIR IOPP | 88 live Core 31.1 regtest tx checks passed while documenting BIP-341 and Schnorr presigning residuals. | `research/shrincvm07/claims.json` |

---

## 6. Reproducibility & Verification Commands

```bash
python -B unified/inventory.py
python -B -m unittest tests/test_shrincvm08_inventory.py -v
```
