# SHRINCVM-09 Independent Assurance, Hosted Core 31.1 CI & Classical-Security Quantification Report

- **Campaign / Module:** `SHRINCVM-09` / `wt4_sdk_assurance_ci_and_classical_quantification`
- **Audit Verdict:** **`PASS_SHRINCVM09_SDK_ASSURANCE`** (`all_gates_passed: true`)
- **Boundary Flags (Hard-Enforced `False` Across All SDK Modules & Receipts):**
  - `custody_authorized: false`
  - `mainnet_allowed: false`
  - `testnet4_deployment_approved: false`
  - `stock_consensus_verifies_whir_proof: false`
- **Assurance Engine & CLI:** `sdk/assurance.py` (`python -B -m sdk.assurance --write | --check`)
- **Hosted CI Workflow:** `.github/workflows/shrincvm09.yml` (`ubuntu-latest`, `timeout-minutes: 35`, zero test suppression)
- **Assurance Test Suite:** `tests/test_shrincvm09_assurance.py` (live Core `31.1.0` regtest on port `19322`, zero skipped tests)
- **Deterministic Assurance Receipt:** `research/shrincvm09/results/sdk_assurance.json`
  - Deterministic `content_sha256`: `8ab3a37377d7baa8fc0567d1324c752d8b9a4f01e90fd1cee70e4ac4dd04abea`

> **Evidence & Scope Boundary (`AGENTS.md` / `docs/SECURITY_ASSUMPTIONS.md`):** This report distinguishes `executed`, `derived`, `model-only`, `proposed`, and `open` evidence classes. All keys, signatures, WHIR proofs, BitVM2/3 circuits, and Bitcoin Core `31.1.0` regtest transactions are public unfunded synthetic research artifacts with zero custody value. Unmodified Bitcoin Core `31.1.0` does **not** natively verify WHIR IOPP proofs on L1 and retains the `111 vB` BIP-341 secp256k1 key-path CRQC residual on all P2TR outputs until keypath-less outputs (`BIP-360 P2MR`) activate.

---

## 1. Executive Summary of Assurance Gates

| Assurance Gate | Verdict | Executed Quantitative Evidence | Evidence Class |
|---|---|---|---|
| **5-App SDK Conformance & Classical Matrix** | **PASS** | `5/5` apps (`rubin_state`, `ark`, `utxoref`, `ln_settlement`, `lightninger_beta`) conform to `TransitionHandler`, `TypedStateSchema`, `INV-1`..`INV-9`, `< 600 B` SHRINCS, `ProofAdmissionGate`, and `4/4 False` boundary flags | `executed` |
| **Live Cross-App Core `31.1.0` Integration (Port `19322`)** | **PASS** | Single `ShrincsAppVm` hosted all `5` handlers (`5` distinct `DomainTag` wires, `5` commits `< 600 B`, `ShrincsStateBatchV1` OK); `137 vB` depth-1 Take + premature CSV rejected; `65,414 vB` cross-app SHRINCS equivocation slash (`< 100 kvB`) + forged preimage rejected; `111 vB` BIP-341 residual control mined | `executed` |
| **Prior Frozen Replay Bundles (`01/02/05/06/07/08`)** | **PASS** | `6/6` archives verified exact SHA-256 & file counts (`bundle01/02/07` via `verify_archive`; `bundle05/06/08` rebuilt byte-identical from live tree); `tools/replay.py`: `34/34` matched | `executed` |
| **SHRINCVM-09 Campaign Receipts (WT1–WT3)** | **PASS** | `3/3` receipts verified (`sdk_core_vm.json`, `sdk_proof_backend.json` canonical SHA-256, `sdk_applications_regtest.json` via `sdk.demos --verify-receipt`: `47` L1 txs mined, `59` negatives rejected, Lightninger BETA-01 `17/17` controls) | `executed` |
| **Hosted Core `31.1.0` CI & Zero Suppression** | **PASS** | `tools/fetch_core31.py --check` PASS (`version_int=310100`); `.github/workflows/shrincvm09.yml` checks clean-tree bundles first, provisions pinned SHRINCS + Core `31.1.0`, runs all `4` SDK suites with `0` suppression patterns | `executed` |
| **Overclaim, Closed-Trap & Hardened Scrub Audit** | **PASS** | `0` overclaims, `0` closed-trap endorsements (`16 B` untweaked WOTS, `M!=2^B`, `L in {2,4}`, `U<16`, `SmGrid`, `r2_f6_4_p24`, `K=8/16` cold-swap all strictly rejected), `0` raw or JSON-escaped double-backslash scrub leaks | `executed` |

---

## 2. Per-Application SDK Conformance & Live Core `31.1.0` Coverage Matrix

All five migrated applications execute on the single shared SHRINCVM-09 runtime (`ShrincsAppVm` + `AppWal` + `DurableDaStore`) and `ProofAdmissionGate` (`WhirProofBackend` + `BitVmProofBackend`, `32 B` untweaked WOTS floor, `JohnsonBound` `L1 >= 100 b`):

| Application (`AppId`) | Handler & `ProtocolId` | `INV-1..9` & SHRINCS Sig Bytes (`< 600 B`) | Proof Gate Modes & Soundness (`L1`) | Live Core `31.1.0` Txs Mined | Negatives Rejected (`L1` / `SDK`) | L1 vSize Range (`min..max`, Total vB / WU) | Special Executed Conformance |
|---|---|---|---|---:|---:|---|---|
| **`rubin_state`** | `RubinStateApp` (`rubin_state`) | `9/9`; `548..564 B` (`4` sigs, 100% upstream) | `whir_multiround_pow` (`100.0 b`), `bitvm2_dispute_dag` (`32 B` WOTS) | **7** | **11** (`9` / `2`) | `137..65,445 vB` (`71,877 vB` / `287,502 WU`) | Depth-1 CSV settle (`137 vB`, `65 B` CB), Lamport/WOTS/SHRINCS (`65,445 vB`) slashes |
| **`ark`** | `ArkApp` (`ark`) | `9/9`; `548..580 B` (`7` sigs, 100% upstream) | `whir_multiround_pow` (`100.0 b`), `bitvm2_dispute_dag` (`32 B` WOTS) | **15** | **9** (`8` / `1`) | `129..65,413 vB` (`69,829 vB` / `279,300 WU`) | Atomic 2-in Forfeit (`236 vB`), 3-hop OOR exit (`145 vB`), depth-1 sweep (`138 vB`), double-forfeit slash (`65,413 vB`) |
| **`utxoref`** | `UtxoRefApp` (`utxoref`) | `9/9`; `564 B` (`3` sigs, 100% upstream) | `whir_control_spartan` (`100.0 b`), `whir_multiround_pow`, `bitvm2_dispute_dag` | **7** | **11** (`7` / `4`) | `146..65,436 vB` (`68,292 vB` / `273,153 WU`) | `304 B` `SettlementStatementV0`, depth-1 CSV(6) settle (`205 vB`), gate/input disproves, NUMS vault (`170 vB`), slash (`65,436 vB`) |
| **`ln_settlement`** | `LnSettlementApp` (`ln_dlc`) | `9/9`; `564..596 B` (`7` sigs, 100% upstream) | `whir_multiround_pow` (`100.0 b`), `bitvm3_garbled_circuit`, `bitvm2_dispute_dag` | **8** | **10** (`8` / `2`) | `153..65,421 vB` (`68,599 vB` / `274,385 WU`) | `596 B` crash-reserve escalation, `325` CETs, 3-of-5 PQ CET (`344 vB`), 0-delay penalty (`154 vB`), oracle slash (`65,421 vB`) |
| **`lightninger_beta`** | `LightningerBetaApp` (`whir`) | `9/9`; `564..596 B` (`49` sigs, 100% upstream) | `whir_batch_ladder` `r1_f6_4_p16` (`100.36 b >= 100 b`, `K={1,2,4}`) | **10** | **18** (`1` / `17`) | `153..193 vB` (`1,877 vB` / `7,508 WU`) | `LIGHTNINGER-BETA-01 @ beb17f4`: **`17/17`** controls (`SVC1`–`SVC8`, `AB1`–`AB7C`), `CH_BETA_SEQ_01` `seq 0->8`, `596 B` recovery, `3/3` cold replay, `4.0x` L1 vByte amortization |
| **WT3 Totals** | **`5/5` Conformant** | **`70/70` sigs `< 600 B`, 100% upstream** | **All `5` SDK proof modes verified + cold replay** | **47** | **59** (`33` / `26`) | **`129..65,445 vB` (`+ 111 vB` BIP-341 control)** | **All `4` boundary flags `False` across all `5` apps** |

---

## 3. Exact Quantified Residual Classical-Security Assumptions (Per Application)

Cross-linked directly to the AST-verified `105`-path authorization inventory (`unified/inventory.py`: `43 SHRINCS-native`, `30 hybrid`, `23 classical-required`, `9 unsupported`) plus Lightninger BETA-01's `9`-operation catalog (4 atomic settlement predicates `BETA-PRED-01..04`, `OP_RETURN` anchoring `BETA-L1-OPRET-01`, TapTree `BETA-L1-TREE-01`, presigning `BETA-L1-PRESIGN-01`, 2-of-2 funding `BETA-L1-FUND-01`, and optimistic `CSV(6)` close `BETA-L1-CSV6-01`):

### 3.1 Per-Application Operation Classification & Share Table

| Application | Inventory Cross-Link | `SHRINCS-native` (Impl / Total) | `hybrid` (Impl / Total) | `classical-required` (Impl / Total) | Implemented Ops | Blocked `unsupported` Gates (`UNSUP-*`) | Total Ops (`Impl + Unsup`) |
|---|---|---:|---:|---:|---:|---:|---:|
| **`rubin_state`** | `protocols/rubin_state` | **4** (`50.00%` / `26.67%`) | **4** (`50.00%` / `26.67%`) | **0** (`0.00%` / `0.00%`) | **8** | **7** (`UNSUP-01,02,03,04,05,06,08`) | **15** |
| **`ark`** | `protocols/ark` | **1** (`5.00%` / `3.57%`) | **9** (`45.00%` / `32.14%`) | **10** (`50.00%` / `35.71%`) | **20** | **8** (`UNSUP-01,02,03,04,05,06,08,09`) | **28** |
| **`utxoref`** | `protocols/utxoref` | **3** (`25.00%` / `15.79%`) | **4** (`33.33%` / `21.05%`) | **5** (`41.67%` / `26.32%`) | **12** | **7** (`UNSUP-01,02,03,04,05,06,08`) | **19** |
| **`ln_settlement`** | `protocols/ln_dlc` | **3** (`23.08%` / `13.64%`) | **6** (`46.15%` / `27.27%`) | **4** (`30.77%` / `18.18%`) | **13** | **9** (`UNSUP-01..UNSUP-09`) | **22** |
| **`lightninger_beta`** | `protocols/whir_verifier` + `protocols/ln_dlc` + BETA-01 | **4** (`44.44%` / `25.00%`) | **3** (`33.33%` / `18.75%`) | **2** (`22.22%` / `12.50%`) | **9** | **7** (`UNSUP-01,02,03,05,06,08,09`) | **16** |
| **5-App Aggregate** | **All `5` SDK Apps (`105`-path cross-checked)** | **15** (`24.19%` impl) | **26** (`41.94%` impl) | **21** (`33.87%` impl) | **62** | **9 distinct repo gates** (`UNSUP-01..09`) | — |

### 3.2 Six Mandatory Classical-Security Dimensions & Soft-Fork Unlock Deltas (`(a)`–`(f)`)

| Application | (a) BIP-341 CRQC Key-Path (`111 vB`, `Q=P+H(P\|\|m)G`) Primary / Affected | (b) BIP-340 Schnorr Direct L1 Spend Primary / Affected | (c) Covenant-Less Presigning Primary / Affected | (d) Off-Chain WHIR vs L1 (`stock_consensus_verifies_whir_proof`) | (e) Hardware Monotonic NV Qualified (`UNSUP-06`) | (f) Tier 1 Unlock (`BIP-360 P2MR + OP_CTV/TEMPLATEHASH`) | (f) Tier 2 Unlock (`+ BIP-363 OP_CHECKSHRINCS`) |
|---|---|---|---|---|---|---|---|
| **`rubin_state`** | **2** / 2 (`111 vB` live) | **0** / 4 | **2** / 3 | `False` (L1 enforces Lamport/WOTS/BitVM2) | `False` (software WAL + DA + bond slash) | Retires **4** (`2+2`) -> **8/8** (`100.00%`, **`+50.00 pp`**) | Retires **0** primary (`8/8` `100.00%`; collapses `65.4 kvB` disprove) |
| **`ark`** | **2** / 10 (`111 vB` live) | **12** / 18 | **5** / 7 | `False` (L1 enforces tree/forfeit/VHTLC/slash) | `False` (software WAL + DA + bond slash) | Retires **7** (`2+5`) -> **8/20** (`40.00%`, **`+35.00 pp`**) | Retires **12** Schnorr -> **20/20** (`100.00%`, **`+60.00 pp`**) |
| **`utxoref`** | **3** / 4 (`111 vB` live) | **5** / 8 | **1** / 5 | `False` (L1 enforces CSV(6)/disproves/vault/slash) | `False` (software WAL + DA + bond slash) | Retires **4** (`3+1`) -> **7/12** (`58.33%`, **`+33.33 pp`**) | Retires **5** Schnorr -> **12/12** (`100.00%`, **`+41.67 pp`**) |
| **`ln_settlement`** | **3** / 5 (`111 vB` live) | **4** / 10 | **3** / 5 | `False` (L1 enforces 3-of-5 CET/penalty/slash) | `False` (software WAL + `596 B` reserve + slash) | Retires **6** (`3+3`) -> **9/13** (`69.23%`, **`+46.15 pp`**) | Retires **4** Schnorr -> **13/13** (`100.00%`, **`+30.77 pp`**) |
| **`lightninger_beta`** | **1** / 4 (`111 vB` live) | **3** / 4 | **1** / 1 | `False` (L1 enforces `193 vB` `OP_RETURN` + `CSV(6)`) | `False` (software WAL + `596 B` reserve + DA) | Retires **2** (`1+1`) -> **6/9** (`66.67%`, **`+22.23 pp`**) | Retires **3** Schnorr -> **9/9** (`100.00%`, **`+33.33 pp`**) |
| **5-App Aggregate** | **11** primary / `25` refs | **24** primary / `44` refs | **12** primary / `21` refs | **`False` across 5/5 apps (`UNSUP-05`)** | **`False` across 5/5 apps (`UNSUP-06`)** | Retires **23** (`11+12`) -> **38/62** (`61.29%`, **`+37.10 pp`**) | Retires **24** Schnorr -> **62/62** (`100.00%`, **`+38.71 pp`**; cum. **`+75.81 pp`**) |

> **Important Technical Distinction on Tier 2:** Reaching `62/62` (`100.00%`) implemented PQ authorization after Tier 1 + Tier 2 eliminates all BIP-340/341 secp256k1 and covenant-less presigning residuals across the 5 SDK applications. Independent non-authorization gates remain explicitly open (`UNSUP-05` native L1 WHIR arithmetic, `UNSUP-06` physical secure-element/TPM monotonic NV qualification, `UNSUP-07` BitVM3 cut-and-choose/DV-SNARK amplification for `ln_settlement`, `UNSUP-08` formal QROM multi-user proofs & mainnet custody economics, and `UNSUP-09` threshold SHRINCS/asset layers).

---

## 4. End-to-End Live Cross-Application Core `31.1.0` Regtest Qualification (Port `19322`)

Executed live on isolated, offline Bitcoin Core `31.1.0` (`version_int = 310100`, `rpcport = 19322`, `-listen=0 -networkactive=0 -maxconnections=0`, `networkactive = false`, `connections = 0` before and after, temp datadir cleaned up unconditionally in `finally:`):

1. **Single `ShrincsAppVm` Hosting All 5 Handlers Simultaneously:**
   - Registered `RubinStateApp`, `ArkApp`, `UtxoRefApp`, `LnSettlementApp`, and `LightningerBetaApp` on one `ShrincsAppVm` instance (`5` distinct `DomainTag` wires, `5` distinct `ProtocolId`s, `0` cross-app domain collisions).
   - Committed `5` chained typed transitions (`epochs 1..5`), all `< 600 B` (`564 B`) and `100%` verified by pinned upstream `shrincs_verify`, with `ShrincsStateBatchV1` audit PASS (`batch_merkle_root_hex = dbe560b597e9eab2...`) and `10/10` `DurableDaStore` blobs verified byte-for-byte.
2. **Live `137 vB` Skewed Depth-1 `TAKE_TIMELOCK` Settlement + Premature CSV Negative Control:**
   - Compiled Huffman-skewed TapTree (`TAKE_TIMELOCK` depth `1`, `65 B` control block, `CERTIFIED_ALL_LEAVES_WITHIN_CORE31_BOUNDS`).
   - Premature Take at `+5` blocks rejected (`non-BIP68-final`); mature Take at `+10` blocks mined at exact **`137 vB`** (`548 WU`, `txid = a81c8e185af02093...`).
3. **Live Cross-Application SHRINCS Leaf-Reuse Equivocation Slash (`65,414 vB < 100 kvB`):**
   - Simulated illegal stateful slot-0 leaf reuse across **two different SDK applications** (`SHRINCVM:v8:ark:asp:regtest:int09-ark` vs `SHRINCVM:v8:ln_dlc:rogue_cross_app_reuse:regtest:int09-cross-domain-equiv`, `cross_domain = true`).
   - Mined `ASSERT_WOTS` bond transaction (`1,905 vB`, `txid = 7d964db997b1bb58...`), verified forged preimage slash rejected by Core `31.1.0` mempool, and mined honest `DISPROVE_SHRINCS_EQUIVOCATION` slash at **`65,414 vB`** (`261,655 WU < 100 kvB`, `txid = 9a17dde1385bb249...`).
4. **Live Explicit `111 vB` BIP-341 secp256k1 ECC Key-Path Residual Control:**
   - Mined `ASSURANCE_CTRL_BIP341_KEYPATH_RESIDUAL_BYPASS` at exact **`111 vB`** (`444 WU`, `txid = 6a7711cd00dd11d6...`), demonstrating that CRQC discrete-log compromise of $Q = P + H(P \parallel m)G$ bypasses all Tapscript constraints until `BIP-360 P2MR`.

---

## 5. Frozen Bundles (`01/02/05/06/07/08`), Offline Replays & Hosted Core `31.1.0` CI

### 5.1 Prior Frozen Replay Bundles (`6/6` Verified)

| Bundle | Verification Mode | Files | Verified Archive `SHA-256` | Status |
|---|---|---:|---|---|
| `bundle01` | `verify_archive` | 36 | `d840f39764d2c8f81c148b0301a56456b99585d4008c065d317e0b0c475c9888` | **PASS** |
| `bundle02` | `verify_archive` | 57 | `d3c3f877dbd4e51ab3a05c94d522a7c922db18d141a5609af76c13429f7dd618` | **PASS** |
| `bundle05` | `check_tree` | 28 | `94fa7a8295fe305575bcf5a8b184c3938a6a91b4242295f95a2ba373b5f30288` | **PASS** |
| `bundle06` | `check_tree` | 28 | `24b67498e0e6ce84cd3326b39a53fa79f076769f2f555fe2183929545ec67734` | **PASS** |
| `bundle07` | `verify_archive` | 51 | `cc01367c73d5366877249c2256ee901b06a3f54784b3281d85202013328ae531` | **PASS** |
| `bundle08` | `check_tree` | 37 | `444f1311f499c68391889da45893b4f1f5eb8af3e114dd9988480c4df12fbecb` | **PASS** |

- `tools/replay.py --check`: **`34/34`** offline model cases matched byte-for-byte.
- `tools/fetch_core31.py --check`: **PASS** (`version_int = 310100`, pinned archive & binary SHA-256 verified offline).
- SHRINCVM-09 campaign receipts (`3/3` PASS): `sdk_core_vm.json` (`b2aa41ccc0ba1ce5`), `sdk_proof_backend.json` (`fff36ffc13941c42`), `sdk_applications_regtest.json` (`1550e36cddecff6c`, `sdk.demos --verify-receipt` PASS).

### 5.2 Hosted CI Workflow (`.github/workflows/shrincvm09.yml`)

- Runs on `ubuntu-latest` (`timeout-minutes: 35`) for `push` (`research/shrincvm-09*`) and `pull_request` with `permissions: contents: read`.
- **Order enforced:** verifies clean-tree `replay.py --check` and all prior frozen bundles (`01/02/05/06/07/08` + conditional `bundle09.py --check`) **first**, provisions pinned SHRINCS (`fetch_reference.py`) and Bitcoin Core `31.1.0` (`fetch_core31.py` + `--check`), executes all 4 SHRINCVM-09 suites (`core_vm`, `proof_backend`, `applications`, `assurance`) live with **zero skipped tests** and **zero suppression patterns**, and runs `sdk.demos --verify-receipt` and `sdk.assurance --check`.
- Zero edits made to frozen `.github/workflows/{curriculum,shrincvm08,bitvm05}.yml` or `tools/fetch_core31.py`.

---

## 6. Overclaim, Closed-Trap & Hardened Scrub Hygiene Audit

Audited all SHRINCVM-09 Python modules (`12` files), workflow/documentation artifacts (`4` files), and JSON receipts (`3` prior + `sdk_assurance.json`):

1. **Boundary Flag Integrity:** `custody_authorized=False`, `mainnet_allowed=False`, `testnet4_deployment_approved=False`, and `stock_consensus_verifies_whir_proof=False` verified across all receipts (`0` violations).
2. **Closed Parameter Traps Permanently Rejected (`0` Endorsements):** Verified zero endorsement of `16 B` untweaked `OP_SHA256` WOTS, `M != 2^B` (e.g., `M=640`), `L in {2, 4}`, `U < 16` (e.g., `U=8`), `SmGrid-in-WOTS`, relaxed WHIR `r2_f6_4_p24` (`93.11 b < 96 b`), or cold-swap rungs `K=8`/`K=16` on `10 GiB` hosts.
3. **Hardened Scrub Hygiene:** Verified `0` leaks across raw single-backslash Windows paths, JSON-escaped double-backslash Windows paths, forward-slash Windows paths, POSIX `/home/...` paths, macOS `/Users/...` paths, GitHub/HF tokens, external contributor handles, and opted-out handles.

---

## 7. Reproducibility Commands

```bash
python -B tools/fetch_core31.py --check
python -B -m sdk.demos --verify-receipt
python -B -m sdk.assurance --check
python -B -m unittest tests/test_shrincvm09_assurance.py -v
python -B tools/replay.py --check
python -B tools/bundle05.py --check
python -B tools/bundle06.py --check
python -B tools/bundle07.py --check
python -B tools/bundle08.py --check
```
