# SHRINCVM-08 Independent Red-Team Assurance Audit & Core 31.1 CI Provisioning Report

- **Campaign / Module:** `SHRINCVM-08` / `wt5_independent_assurance`
- **Audit Status:** **`PASS_INDEPENDENT_ASSURANCE_AUDIT`** (`all_gates_passed: true`)
- **Production Custody Status:** **`production_custody_qualified: false`** (explicitly NOT qualified for mainnet custody; open gates `UNSUP-01`–`UNSUP-09` documented below)
- **Assurance Engine & CLI:** `unified/assurance.py` (`python -B -m unified.assurance --check`)
- **CI Core 31.1 Provisioner:** `tools/fetch_core31.py` (`python -B tools/fetch_core31.py --check`)
- **Adversarial Test Suite:** `tests/test_shrincvm08_assurance.py` (zero skipped tests)
- **Deterministic Audit Receipt:** `research/shrincvm08/results/assurance_audit.json`
  - `content_sha256`: `5194c4f3e33c88fb52f8d31951c4d6834dc3cebad3dd5c9fc093139c13be61e6`
  - File `SHA-256`: `f61721c640f930c4f036302916b760e4e351b4d613c5c198bef84e0297bfa621` (`193,999` bytes)

> **Evidence & Scope Boundary (`AGENTS.md` / `docs/SECURITY_ASSUMPTIONS.md`):** This audit independently verifies first-party code, formal inventory/spec boundaries, frozen replay archives (`bundle01`–`bundle07`), offline deterministic replays, `178` live isolated Bitcoin Core `31.1.0` regtest transaction checks, and CI reproducibility. All keys, signatures, proofs, and transactions are public unfunded synthetic research artifacts with zero custody value. Every claim distinguishes `executed`, `derived`, `model-only`, `proposed`, and `open` evidence classes.

---

## 1. Executive Summary of Assurance Gates

| Assurance Gate | Outcome | Exact Quantitative Verification | Evidence Class |
|---|---|---|---|
| **105-Path Conformance Audit** | **PASS** | `105/105` paths classified (`43` native, `30` hybrid, `23` classical boundary, `9` blocked unsupported); `0` unclassified; `0` missing evidence/blocker | `executed` |
| **Frozen Historical Bundles (`01/02/05/06/07`)** | **PASS** | `5/5` archives verified byte-exact (`bundle05/06/07` rebuilt from live working tree with `0` drift) | `executed` |
| **Offline Deterministic Replays** | **PASS** | `tools/replay.py`: `34/34` matched; `research/shrincvm06/run_campaign.py --check`: `3/3` receipts matched | `executed` |
| **Core 31.1.0 Isolated Regtest Ledger** | **PASS** | `9/9` receipts verified (`version_int=310100`, pinned SHA-256, `networkactive=false`, `connections=0`), **`178`** executed tx checks (`23+12+88+38+17`), `6` live `111 vB` BIP-341 CRQC controls | `executed` |
| **SHRINCVM-08 WT1–WT4 Receipts** | **PASS** | `4/4` receipts (`authorization_inventory`, `unified_lifecycle`, `unified_journey_regtest`, `proof_economics`) verified including canonical digests & `unified.demo --verify-receipt` | `executed` |
| **Claims, Overclaim & Closed-Trap Audit** | **PASS** | `38/38` historical claims (`shrincvm01/02/05/06/07`) + `9` SHRINCVM-08 deliverables audited: `0` overclaims, `0` invalid classes, `0` missing evidence paths, `0` closed-trap endorsements, `0` scrub violations | `executed` |
| **Reproducible Core 31.1 CI Provisioning** | **PASS** | `tools/fetch_core31.py --check` PASS; `.github/workflows/curriculum.yml` & `.github/workflows/shrincvm08.yml` provision pinned Core `31.1.0` with **zero test suppression** | `executed` |

---

## 2. Exhaustive 105-Path Conformance Verdicts

Every single one of the `105` AST-verified authorization and settlement paths in `unified/inventory.py` receives an explicit conformance verdict backed by verified repository receipt and test artifacts (`0` unclassified paths, `0` paths lacking evidence or blocker justification):

| Conformance Verdict | Count | Share (`105`) | Assurance Meaning & Mandatory Disclosure |
|---|---:|---:|---|
| **`CONFORMANT_SHRINCS_NATIVE`** | **43** | `40.95%` | Pure post-quantum SHRINCS stateful/stateless or pure `OP_SHA256` hash-based path (`0` ECC/secp256k1 dependency), backed by executed tests and receipts. |
| **`CONFORMANT_HYBRID_WITH_ECC_RESIDUAL`** | **30** | `28.57%` | Combines PQ SHRINCS or `OP_SHA256` fraud/hashlock leaves with explicit classical residual assumptions (`CA-BIP341-KEYPATH-CRQC`, `CA-BIP340-SCHNORR`, or presigning) — explicitly cross-linked to the `111 vB` demonstrated CRQC key-path control across `6` live Core 31.1 receipts. |
| **`CONFORMANT_CLASSICAL_BOUNDARY`** | **23** | `21.90%` | Explicitly bounded classical secp256k1/BIP-340/BIP-341 path required by unmodified Bitcoin Core `31.1.0` consensus (`BIP340_SCHNORR_AUTH_REQUIRED`, `BIP341_KEYPATH_CRQC_RESIDUAL`, or `NO_COVENANT_PRESIGNING_REQUIRED`), with concrete target PQ migration architecture. |
| **`NON_CONFORMANT_BLOCKED_UNSUPPORTED`** | **9** | `8.57%` | Explicitly blocked/non-conformant on unmodified Core `31.1.0` or unqualified for custody; each carries a quantified blocker metric and required soft-fork / hardware / proof gate (`UNSUP-01`–`UNSUP-09`). |
| **Total** | **105** | **100.00%** | **1:1 match with `unified/inventory.py` (`ast_inventory_passed: true`).** |

### Per-Subsystem Verdict Breakdown

| Subsystem | `CONFORMANT_SHRINCS_NATIVE` | `CONFORMANT_HYBRID_WITH_ECC_RESIDUAL` | `CONFORMANT_CLASSICAL_BOUNDARY` | `NON_CONFORMANT_BLOCKED_UNSUPPORTED` | Total |
|---|---:|---:|---:|---:|---:|
| `src/shrincvm` | 16 | 3 | 4 | 0 | **23** |
| `state` | 11 | 2 | 0 | 0 | **13** |
| `protocols/rubin_state` | 4 | 4 | 0 | 0 | **8** |
| `protocols/ark` | 1 | 9 | 10 | 0 | **20** |
| `protocols/ln_dlc` | 3 | 6 | 4 | 0 | **13** |
| `protocols/utxoref` | 3 | 4 | 5 | 0 | **12** |
| `protocols/whir_verifier` | 5 | 2 | 0 | 0 | **7** |
| `consensus_and_deployment` | 0 | 0 | 0 | 9 | **9** |
| **Total** | **43** | **30** | **23** | **9** | **105** |

### Quantified Non-Conformant / Blocked Gates (`UNSUP-01` through `UNSUP-09`)

| Path ID | Gate Category | Primary Blocker Code | Quantified Blocker Metric | Required Gate for Promotion |
|---|---|---|---|---|
| `UNSUP-01` | `soft_fork` | `NO_OP_CHECKSHRINCS` | BIP-342 `520 B` push cap `< 548-5,777 B` SHRINCS sigs; `0` native SHRINCS opcodes in Core `31.1` | Activate BIP-363 `OP_CHECKSHRINCS` inside BIP-360 `P2MR`. |
| `UNSUP-02` | `soft_fork` | `BIP341_KEYPATH_CRQC_RESIDUAL` | `111 vB` CRQC key-path bypass demonstrated on all Core `31.1` P2TR outputs (even under NUMS) | Activate keypath-less BIP-360 Pay-to-Merkle-Root (`P2MR`). |
| `UNSUP-03` | `soft_fork` | `NO_COVENANT_PRESIGNING_REQUIRED` | `14` non-native paths require presigned secp256k1 Schnorr graphs due to zero introspection opcodes | Activate `OP_CTV` / `OP_TEMPLATEHASH` (+ optional `OP_CSFS`) with `P2MR`. |
| `UNSUP-04` | `soft_fork` | `NO_OP_CAT_TWEAKED_HASH` | `65,420-69,143 vB` `u4` SHA-256 Tapscripts & untweaked `32 B` WOTS floor required without `OP_CAT` | Activate BIP-347 `OP_CAT` for tweaked WOTS+C & `>50x` script compaction. |
| `UNSUP-05` | `soft_fork_or_bitvm_circuit` | `NO_TAPSCRIPT_POSEIDON2_ARITH` | BIP-342 4-byte `CScriptNum` lacks `OP_MUL`/31-bit field mul; `100 kvB` standardness cap | Chunked BitVM2/3 Poseidon2 sub-circuits or 64-bit arithmetic + `OP_MUL`/`OP_CAT`. |
| `UNSUP-06` | `hardware_qualification` | `NO_HARDWARE_MONOTONIC_NV` | `32 B` streaming Merkle anchor & `fsync` WAL are host-software primitives; whole-disk snapshot rollback open | Qualify physical secure-element / TPM monotonic NV counters & flash-wear resilience. |
| `UNSUP-07` | `proof_and_security_gate` | `UNBUILT_BITVM3_AMPLIFICATION` | Single-shot `216.14 MiB` Free-XOR + Half-Gates table lacks N-instance cut-and-choose / DV-SNARK soundness | Implement & verify cut-and-choose or DV-SNARK garbler honesty amplification. |
| `UNSUP-08` | `proof_and_security_gate` | `UNQUALIFIED_MAINNET_CUSTODY` | `0` mainnet satoshis custodied; synthetic regtest fixtures only; formal QROM multi-user proofs open | Peer-reviewed QROM proofs, mainnet fee/censorship audit & hardware custody qualification. |
| `UNSUP-09` | `protocol_deferred` | `DEFERRED_THRESHOLD_AND_ASSETS` | Non-aggregatable hash signatures (no MuSig-equiv); BIP-448 rebinding & Taproot Assets/RGB deferred | Multi-sig `OP_CHECKSHRINCS` / PQ proof aggregation & dedicated asset-layer integration. |

The complete per-path conformance table for all `105` paths (including source file, symbol, evidence receipts, evidence test suites, residual assumptions, and target architectures) is committed verbatim in `research/shrincvm08/results/assurance_audit.json`.

---

## 3. Reproducible Bitcoin Core 31.1.0 CI Provisioning (Zero Test Suppression)

Previously, `.github/workflows/curriculum.yml` ran `python -B -m unittest discover -s tests -v` in the `replay` job without provisioning `.deps/core31`, causing `test_shrincvm07_whir_verifier.py` to fail on Linux CI and causing `bundle07` regtest tests to skip when `bitcoind.exe` was absent. Rather than suppressing or skipping tests, SHRINCVM-08 WT5 resolves this through reproducible, fail-closed dependency provisioning:

1. **Zero-Dependency Pinned Provisioner (`tools/fetch_core31.py`):**
   - **Linux x86_64:** `bitcoin-31.1-x86_64-linux-gnu.tar.gz`
     - Archive `SHA-256`: `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e`
     - Binary `bitcoin-31.1/bin/bitcoind` `SHA-256`: `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08`
   - **Windows x86_64:** `bitcoin-31.1-win64.zip`
     - Archive `SHA-256`: `c99ef173471c58e6766d9eebd12e6c35349082eeed3939bc99eed58ef57db587`
     - Binary `bitcoin-31.1/bin/bitcoind.exe` `SHA-256`: `f79eeb94e1379986df9f7be4c78c8fc8e18dc9be64a31cbaa8acad249d3db77a`
   - **Two-Pass Safe Archive Extraction:** Validates every ZIP and `.tar.gz` member against `..` traversal, absolute/drive paths, special files, ZIP symlinks, and escaping tar links before extracting any file.
   - **POSIX Compatibility Bridge (Zero Frozen-Bundle Edits):** On POSIX hosts (`os.name != "nt"`), after verifying `bitcoin-31.1/bin/bitcoind` matches `986e63b3...`, creates a relative symlink `bitcoin-31.1/bin/bitcoind.exe -> bitcoind`. Because `src/shrincvm/bitvm/native_bitvm.py::verify_core_binary_pin` accepts both pinned Linux and Windows SHA-256 hashes, frozen `bundle07` tests (`test_shrincvm07_{rubin_state,ln_dlc,utxoref}.py`) execute **live** on Linux GitHub Actions with **zero** frozen-file modifications and **zero** suppressed tests.
   - **Fail-Closed Offline Verification (`--check`):** Exits non-zero with structured JSON error if the binary is missing, corrupted, mismatched, non-executable on POSIX, or missing its verified POSIX bridge. Verified locally: `python -B tools/fetch_core31.py --check` PASS (`version_int: 310100`, archive & binary SHA-256 verified).
2. **CI Workflow Verification:**
   - **`.github/workflows/curriculum.yml`** (verified outside `bundle05/06/07`): Provisions `python -B tools/fetch_core31.py` and `python -B tools/fetch_core31.py --check` right after `fetch_reference.py`, bumps `replay` timeout from `10` to `25` minutes, preserves all existing `replay` steps and `native03`, and contains `0` test-suppression patterns.
   - **`.github/workflows/shrincvm08.yml`**: Runs on `push` (`research/shrincvm-08*`) and `pull_request` on `ubuntu-latest`, provisions both `fetch_reference.py` and `fetch_core31.py` (`--check`), executes all 5 SHRINCVM-08 test suites (`inventory`, `lifecycle`, `composition`, `economics`, `assurance`) live with zero skips, verifies `unified.demo --verify-receipt`, `unified.assurance --check`, `replay.py --check`, `bundle01/02/05/06/07`, and `bundle08.py --check` when present.
   - **`.github/workflows/bitvm05.yml`**: Preserved byte-identical (`bundle05.py --check` PASS).

---

## 4. Historical & Campaign-08 Replay Verification Ledger

### 4.1 Frozen Replay Archives (`5/5` Verified)

| Bundle | Archive Path | Verification Mode | Manifested Files | Verified Archive `SHA-256` | Status |
|---|---|---|---:|---|---|
| `bundle01` | `research/shrincvm01/bundle/shrincvm01-replay.zip` | `verify_archive` | 36 | `d840f39764d2c8f81c148b0301a56456b99585d4008c065d317e0b0c475c9888` | **PASS** |
| `bundle02` | `research/shrincvm02/bundle/shrincvm02-replay.zip` | `verify_archive` | 57 | `d3c3f877dbd4e51ab3a05c94d522a7c922db18d141a5609af76c13429f7dd618` | **PASS** |
| `bundle05` | `research/shrincvm05/bundle/shrincvm05-replay.zip` | `check_tree` | 28 | `94fa7a8295fe305575bcf5a8b184c3938a6a91b4242295f95a2ba373b5f30288` | **PASS** |
| `bundle06` | `research/shrincvm06/bundle/shrincvm06-replay.zip` | `check_tree` | 28 | `24b67498e0e6ce84cd3326b39a53fa79f076769f2f555fe2183929545ec67734` | **PASS** |
| `bundle07` | `research/shrincvm07/bundle/shrincvm07-replay.zip` | `check_tree` | 51 | `cc01367c73d5366877249c2256ee901b06a3f54784b3281d85202013328ae531` | **PASS** |

### 4.2 Offline Deterministic Replays

- **`tools/replay.py --check`:** **`34/34`** offline model cases passed (`authority.json`, `dispute.json`, `resources.json`, `summary.json` matched byte-for-byte).
- **`research/shrincvm06/run_campaign.py --check`:** **`3/3`** receipts matched byte-for-byte (`state_wallet_suite.json`, `bitvm_compaction_and_circuits.json`, `taptree_certificate.json`).

### 4.3 Bitcoin Core 31.1.0 Isolated Regtest Transaction Ledger (`178` Executed Checks Across `9` Receipts)

Every receipt independently verified `version_int == 310100`, pinned `bitcoind_sha256`, `networkactive_before == false`, `networkactive_after == false`, `connections_before == 0`, and `connections_after == 0`:

| Campaign | Receipt Path | Tx Checks | `111 vB` BIP-341 Control? | Receipt `SHA-256` (prefix) | Status |
|---|---|---:|---|---|---|
| `SHRINCVM-05` | `research/shrincvm05/results/native_core31_receipt.json` | **23** | Yes (Scenario 7) | `09f2682bb9c2e7f8` | **PASS** |
| `SHRINCVM-06` | `research/shrincvm06/results/native_core31_shrincvm06.json` | **12** | Yes (Scenario 4) | `9dd6a5cf04875e84` | **PASS** |
| `SHRINCVM-07` | `research/shrincvm07/results/rubin_state.json` | **17** | Yes (Scenario 7) | `327c0850aa9b1a72` | **PASS** |
| `SHRINCVM-07` | `research/shrincvm07/results/ark.json` | **24** | — | `fbfaa771ed7d7a89` | **PASS** |
| `SHRINCVM-07` | `research/shrincvm07/results/ln_dlc.json` | **16** | — | `e3d97d817304d679` | **PASS** |
| `SHRINCVM-07` | `research/shrincvm07/results/utxoref.json` | **17** | — | `bde82ab07d9dc8a3` | **PASS** |
| `SHRINCVM-07` | `research/shrincvm07/results/whir_verifier.json` | **14** | Yes (Scenario 5) | `fea2fe06554485ab` | **PASS** |
| `SHRINCVM-08 (WT3)` | `research/shrincvm08/results/unified_journey_regtest.json` | **38** | Yes (Journey B7) | `667a0f8ab03bba34` | **PASS** |
| `SHRINCVM-08 (WT4)` | `research/shrincvm08/results/proof_economics.json` (Dim 8) | **17** | Yes (Dim 8) | `698893bb82ccad6a` | **PASS** |
| **Totals** | **`SHRINCVM-05 (23) + 06 (12) + 07 (88) + 08 (38 + 17)`** | **178** | **`6` independent controls** | **All `9/9` verified** | **PASS** |

### 4.4 SHRINCVM-08 Receipts (`4/4` Deep-Verified)

- `research/shrincvm08/results/authorization_inventory.json` (`e0d5d965556a5d74`): AST inventory verified (`105` paths, canonical `content_sha256` match).
- `research/shrincvm08/results/unified_lifecycle.json` (`17adbf8fc8b81283`): `status=PASS`, `upstream_shrincs_verified=true`, 5/5 protocols `< 600 B`, `0` duplicate leaf allocations, slot `2` (`596 B`) crash-reserve escalation, pure-Tapscript equivocation slash positive accept + forged preimage reject, `7/7` invariants (`INV-1`..`INV-7`) & batch audit verified.
- `research/shrincvm08/results/unified_journey_regtest.json` (`667a0f8ab03bba34`): `verify_journey_receipt` PASS (`38` tx checks, `23` positive mined, `14` negative rejected, `1` explicit `111 vB` BIP-341 residual control).
- `research/shrincvm08/results/proof_economics.json` (`698893bb82ccad6a`): `status=PASS_ALL_8_DIMENSIONS_EXECUTED_ON_PINNED_CORE31_AND_SHRINCS`, deterministic consensus digest verified, `linear_shadow_price_extrapolation=false`, all `8` benchmark dimensions present.

---

## 5. Overclaim, Spec-Guarantee Boundary & Closed-Trap Audit

Audited all **`38`** historical claims across `research/shrincvm01/claims.json` (`9`), `research/shrincvm02/claims.json` (`6`), `research/shrincvm05/claims.json` (`8`), `research/shrincvm06/claims.json` (`9`), and `research/shrincvm07/claims.json` (`6`) — distributed as `22 executed`, `4 derived`, `5 model-only`, `7 open`, `0 proposed` — plus all `9` SHRINCVM-08 markdown reports and JSON receipts:

1. **Evidence Class Discipline:** `38/38` claims use strictly valid `AGENTS.md` evidence classes; `0` invalid classes.
2. **Evidence Path Integrity:** `100%` of cited evidence paths resolve inside the repository and exist on disk (`0` broken or absolute paths).
3. **Production / Mainnet Custody Boundaries:** `0` claims assert production or mainnet custody readiness; every campaign explicitly records open gates and synthetic zero-custody fixture scope.
4. **BIP-341 ECC Key-Path Residual Transparency:** `0` claims hide or misrepresent BIP-341 P2TR key-path residuals; `AUTHORIZATION_INVENTORY.md`, `BENCHMARK_FRONTIER.md`, and `unified_journey_regtest.json` all explicitly disclose the `111 vB` CRQC key-path bypass and BIP-360 `P2MR` requirement.
5. **Closed Parameter Traps Permanently Rejected (`0` Endorsements):** Verified zero endorsement of any closed Yukon / Delving / SHRINCVM-06 parameter trap:
   - Rejected: `16 B` untweaked `OP_SHA256` WOTS (`109.710 b` classical / `54.855 b` Grover — below `128/64` safety floor)
   - Rejected: non-power-of-two `M != 2^B` (e.g., `M=640`)
   - Rejected: low chain lengths `L in {2, 4}`
   - Rejected: low unit size `U < 16` (e.g., `U=8`)
   - Rejected: `SmGrid-in-WOTS`
6. **Scrub Hygiene:** `0` local filesystem paths (checked in both raw and JSON-escaped double-backslash forms), `0` credentials or tokens, `0` external contributor handles across all audited files and all WT5 deliverables. *(Red-team hardening note: `unified/journey.py::verify_journey_receipt` checks single-backslash Windows path substrings against raw JSON text, which misses JSON-escaped double backslashes; `unified/assurance.py::audit_text_for_scrub_hygiene` explicitly checks both raw and JSON-escaped forms and confirms `0` leaks in `unified_journey_regtest.json` and all other receipts.)*

---

## 6. Adversarial Failure-Handling Verification (`tests/test_shrincvm08_assurance.py`)

All adversarial failure paths are verified with live automated negative controls (zero skipped tests):

| Adversarial Scenario | Target Under Test | Verified Fail-Closed Behavior |
|---|---|---|
| Missing Core 31.1 binary (`linux` & `windows`) | `tools/fetch_core31.py --check` | Exits non-zero with `MISSING_BINARY` |
| Corrupted / tampered `bitcoind` binary | `tools/fetch_core31.py --check` | Exits non-zero with `BINARY_SHA256_MISMATCH` |
| Malicious ZIP (`../escape`, `/etc/passwd`, drive path, ZIP symlink) | `fetch_core31.safe_extract_zip` | Raises `Core31ProvisionError` before touching disk (`0` partial files extracted) |
| Malicious `.tar.gz` (`../escape`, `/tmp/evil`, escaping symlink) | `fetch_core31.safe_extract_tar_gz` | Raises `Core31ProvisionError` before touching disk (`0` partial files extracted) |
| Truncated, JSON-corrupted, or hash-tampered `DurableStateWAL` | `UnifiedAuthority.recover` | Raises `RollbackDetectedError` (recovers cleanly only after intact WAL restored) |
| Payload-tampered or truncated `PersistentKeyStateLedger` | `UnifiedAuthority.verify_ledger_integrity` & reload | Raises `RollbackDetectedError` on both live check and fresh authority initialization |
| Tampered `unified_journey_regtest.json` (offline flag, pin, negative control, payout, path leak) | `unified.demo --verify-receipt` | Exits `1` reporting exact violation codes (`CORE_NOT_OFFLINE`, `CORE_SHA256_NOT_PINNED`, `NEGATIVE_CONTROL_ACCEPTED`, `LNDLC_PAYOUT_MISMATCH`, `SCRUB_VIOLATION`) |
| Rejected synthetic overclaims (`production custody qualified`, invalid class, missing evidence, hidden BIP-341, all 5 closed traps) | `unified.assurance.audit_claim_entry` & `audit_claims_and_boundaries` | Rejects and flags all `9` injected violation classes and fails overall audit gate |
| Synthetic CI test suppression (`continue-on-error: true`, `\|\| true`, `skipTest`, `-k 'not'`, `SKIP_REGTEST`) | `unified.assurance.CI_SUPPRESSION_PATTERNS` | Flags `5/5` suppression patterns while real `curriculum.yml` & `shrincvm08.yml` pass with `0` hits |

---

## 7. Reproducibility & Verification Commands

```bash
python -B tools/fetch_core31.py --check
python -B -m unified.assurance --check
python -B -m unittest tests/test_shrincvm08_assurance.py -v
python -B tools/replay.py --check
python -B tools/bundle05.py --check
python -B tools/bundle06.py --check
python -B tools/bundle07.py --check
```
