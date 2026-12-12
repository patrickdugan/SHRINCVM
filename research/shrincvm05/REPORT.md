# SHRINCVM-05 Report: End-to-End SHRINCS-BitVM (C08–C11)

Baseline commit: `11383d44a9116eea665332e8e474b27823c83363` (`research/shrincvm-04-circuit`).
Status: **`PASS_SHRINCVM_BITVM_END_TO_END_WITH_EXPLICIT_BIP341_BOUNDARY`** (unfunded regtest research prototype; not production custody qualified).

## Overview

SHRINCVM-05 completes curriculum modules **C08 (Stage 2), C09, C10, and C11**, turning SHRINCVM into a working **BitVM variant authorized by real upstream SHRINCS signatures** (`shrincs-bip@9a04e765`) and **natively adjudicated on unmodified Bitcoin Core 31.1.0 regtest**.

The key architectural bridge is SHRINCS's 64-byte block-aligned public seed prefix (`pk_seed || zeros(48)`). Precomputing the public SHA-256 midstate `M_seed = SHA256_compress(IV, pk_seed || 0^48)` collapses every SHRINCS `F` (WOTS+C chain link), `H` (FXMSS/XMSS/FORS Merkle parent), and `H_grind` call into **a single 64-byte SHA-256 compression block**. As a result:

- **BitVM2 Track (Native Bitcoin Core 31.1)**: Full balanced depth-2 stateful SHRINCS verification (`501` chunks) + program execution (`6` chunks) decomposes into **`507` micro-chunks** (`2^9` Taproot tree, 321-byte control block; or `3,379` chunks / `2^12` Taproot tree when including the `2,872`-block stateless SLH-DSA fallback). Every chunk compiles to **pure stock BIP 342 Tapscript** (`OP_SHA256` Winternitz OTS + branch-free `u4` 64-round SHA-256 compression) at **`~67–69 kvB` witness weight**, passing **default Bitcoin Core 31.1 mempool policy (`< 100 kvB`) and block consensus** with zero soft forks.
- **BitVM3 Track (Static Boolean Circuit + Free-XOR Half-Gates)**: Replacing C08's 352-AND prefix adder with a 1-AND-per-bit ripple-carry full adder (`22,696` AND / `98,976` XOR per SHA-256 block) plus cached `pk_seed` midstate reduces the **zero-host-shortcut** full stateful SHRINCS verifier from `213,930,668` AND gates to **`11,434,868` AND gates** (**18.709x reduction**; only `64,172` AND = `0.56%` control overhead), corresponding to a **`365,915,776`-byte (~349.0 MiB)** Half-Gates garbled table.

## 1. C08 Stage 2: Zero-Host-Shortcut Full Boolean Stateful Verifier

Executed receipt: [c08_boolean_verifier.json](results/c08_boolean_verifier.json).

| Profile / Comparator | SHA blocks | SHA AND | Control AND | Total AND | Total XOR | Half-Gates Table (32 B/AND) | Status |
|---|---:|---:|---:|---:|---:|---:|---|
| C08 comparator (prefix adder, uncached, 264B claim) | 984 | 213,866,496 | 64,172 | 213,930,668 | 154,543,739 | 6,845,781,376 B (6.38 GiB) | Executed |
| **C08 Stage 2 optimized (ripple adder, cached midstate, 264B claim)** | **501** | **11,370,696** | **64,172** | **11,434,868** | **49,713,563** | **365,915,776 B (349.0 MiB)** | **Executed** |
| C08 Stage 2 recovery profile (172B recovery) | 500 | 11,348,000 | 64,172 | 11,412,172 | 49,614,587 | 365,189,504 B (348.3 MiB) | Executed |
| Stateless SLH-DSA fallback (5,777B, cached midstate, SHA-only) | 2,872 | 65,182,912 | — | 65,182,912 | 284,259,072 | 2,085,853,184 B (1.94 GiB) | Derived |

- **4/4 real stateful leaves (`counter = 0..3`, claim + recovery)** verified with **zero host shortcuts** (marker `== 253`, `leaf_index < 4`, `H_msg_sf`, `H_grind`, 32x4-bit adder-tree WOTS+C sum `== 240`, all 480 fixed WOTS+C chain slots with Boolean `digit <= j` comparators & 128-bit muxes, `T_sf`, 2-level FXMSS swap muxes & `H`, 128-bit `sf_root` equality).
- **16/16 adversarial negatives** rejected strictly via the final Boolean `AND` while obliviously evaluating all `501` blocks (`11,434,868` AND gates) with zero early returns.
- **8 modular Bristol-Fashion static netlists** (`adder32_ripple`, `sha256_compress_ripple`, `wots_c_sum240_check`, `wots_c_slot_c00_j08`, `fxmss_merkle_level_0/1`, `header_and_root_check`, `exec_step32_mul_2`) compiled and matched 1:1 against both `BooleanGateMachine` and upstream `shrincs.py`.

## 2. C09: Witness Ownership (BitVM3 Garbling & BitVM2 Chunked Protocol)

Executed receipt: [c09_witness_protocols.json](results/c09_witness_protocols.json).

- **BitVM3 Free-XOR + Half-Gates Garbling (6 executed cases)**:
  - Garbled and evaluated real SHRINCS subcircuits under strict `Garbler` / `Evaluator` isolation: `wots_c_slot_c00_j08` (`22,828` AND, `730,496 B` table), `fxmss_merkle_level_0` (`22,952` AND, `734,464 B` table), `wots_c_sum240_check` (`5,056 B`), and `exec_step32_mul_2` (`1,984 B`, returning `step_valid = 0` on `5 * 2 = 11`).
  - Verified adversarial garbler defenses: corrupted Half-Gates ciphertexts fail output-label commitments (`MALFORMED_TABLE_OR_COMMIT`), tampered input labels reject prior to evaluation (`BAD_INPUT_COMMIT`), and dual input openings on any wire expose global offset `delta` (`EQUIVOCATION_SLASH`).
- **BitVM2 507-Chunk Winternitz Protocol**:
  - Uses Bitcoin-native `OP_SHA256` Winternitz OTS (`w = 16`, 32-byte SHA-256 chains, 128-bit quantum preimage target).
  - Zero-secret `BitVMWatcher` audits all `507` chunks from public `AssertBundle` data alone, accepting the honest run and pinpointing exact fraud witnesses for forged `WOTS_F`, forged `FXMSS_H_0`, invalid `H_GRIND_AND_SUM`, valid-SHRINCS-on-false-execution (`EXEC_STEP_1`), and WOTS equivocation.

## 3. C10: Native Bitcoin Core 31.1.0 Regtest Execution

Executed receipt: [native_core31_receipt.json](results/native_core31_receipt.json) (isolated `-networkactive=0`, `connections = 0` before and after; pinned `bitcoind` v31.1.0 `310100`).

**23/23 transaction checks passed across 8 scenarios** (8 Asserts mined, 1 Honest Take mined, 6 Disprove slashes mined, 7 negative controls rejected natively, 1 explicit BIP 341 ECC key-path residual control mined):

| Scenario / Control | vSize (vB) | Weight (WU) | Mempool (`testmempoolaccept`) | Block (`generateblock`) | Outcome |
|---|---:|---:|---|---|---|
| `S1_HONEST:ASSERT` (on-chain WOTS reveal) | 18,076 | 72,304 | Allowed (standard) | Mined | Honest SHRINCS + trace asserted |
| `S1_CTRL_PREMATURE_TAKE` (+5 blocks < 10 CSV) | 153 | 612 | Rejected (`non-BIP68-final`) | — | Timelock enforced |
| `S1_CTRL_FALSE_DISPROVE_SHRINCS_F` | 67,146 | 268,584 | Rejected (`false/empty top stack`) | — | Honest `F` protected by Tapscript SHA-256 |
| `S1_CTRL_FALSE_DISPROVE_GRIND_SUM` | 69,142 | 276,568 | Rejected (`false/empty top stack`) | — | Honest `H_grind` + sum=240 protected |
| `S1_CTRL_FALSE_DISPROVE_EXEC_STEP` | 1,999 | 7,993 | Rejected (`false/empty top stack`) | — | Honest `MUL 2` protected |
| `S1_CTRL_FALSE_DISPROVE_SHRINCS_ROOT` | 1,933 | 7,730 | Rejected (`false/empty top stack`) | — | Honest `sf_root` protected |
| `S1_CTRL_TAKE_DEST_SUBSTITUTION` | 153 | 612 | Rejected (`Invalid Schnorr signature`) | — | Destination bound |
| `S1_HONEST_TAKE_SETTLED` (+10 CSV blocks) | 153 | 612 | Allowed | Mined | Claimant paid |
| **`S2_DISPROVE_SHRINCS_F_SLASH`** (64-rd SHA-256) | **67,146** | **268,584** | **Allowed (standard)** | **Mined** | **Forged WOTS+C `F` link slashed** |
| **`S3_DISPROVE_SHRINCS_H_SLASH`** (64-rd SHA-256) | **68,944** | **275,773** | **Allowed (standard)** | **Mined** | **Forged FXMSS `H` node slashed** |
| **`S4_DISPROVE_GRIND_SUM_SLASH`** (64-rd SHA-256 + sum!=240) | **69,143** | **276,570** | **Allowed (standard)** | **Mined** | **Invalid grinding counter slashed** |
| `S5_CTRL_VALID_SHRINCS_F_REJECTS` | 67,145 | 268,580 | Rejected (`false/empty top stack`) | — | Valid SHRINCS sig cannot be falsely disproved |
| **`S5_DISPROVE_EXEC_STEP_SLASH`** (`5 * 2 = 11`) | **1,999** | **7,993** | **Allowed (standard)** | **Mined** | **Valid SHRINCS + false computation slashed** |
| **`S6_DISPROVE_EQUIVOCATION_SLASH`** | **3,717** | **14,865** | **Allowed (standard)** | **Mined** | **Dual WOTS opening slashed** |
| **`S6B_DISPROVE_SHRINCS_ROOT_SLASH`** | **1,932** | **7,728** | **Allowed (standard)** | **Mined** | **Mismatched `sf_root` slashed** |
| `S7_CTRL_BIP341_KEYPATH_BYPASS` (CRQC residual) | 111 | 444 | Allowed | Mined | Explicit BIP 341 key-path boundary |

Every Watcher `Disprove` witness in Scenarios 1–6B was extracted directly from Bitcoin Core's confirmed `Assert` transaction via `getrawtransaction` (`txinwitness`), never read from Operator memory.

## 4. C11: Security Review & Remaining Open Gates

Machine-readable ledger: [claims.json](claims.json).

1. **What unmodified Bitcoin Core 31.1 natively enforces today (`executed`)**:
   - Every cryptographic step of SHRINCS verification (`F`, `H`, `H_grind + sum==240`, `sf_root`) and SHRINCVM execution (`ADD`, `MUL`) via permissionless pure-Tapscript fraud proofs and `OP_SHA256` Winternitz commitments, all within default `< 100 kvB` mempool standardness and `< 725` stack elements.
   - Challenge windows (`CSV = 10`), honest-operator protection (false Disprove rejection), and presigned destination binding under BitVM2's 1-of-N setup ceremony.
2. **Exact consensus boundary (`executed` via Scenario 7)**:
   - Any BIP 341 P2TR output exposes a secp256k1 output key (`dlog` attackable by a CRQC even with a NUMS internal key), and presigned graph linking (`Funding -> Assert -> Take`) relies on `OP_CHECKSIG` setup keys.
   - **Key insight**: A keypath-less covenant output class (e.g., `OP_CTV` / `OP_TEMPLATEHASH` with no ECC key-path) eliminates **both** ECC residuals completely — making SHRINCVM-BitVM 100% post-quantum **without** adding a native `OP_CHECKSHRINCS` opcode.
3. **Open obligations before production custody (`open`)**:
   - Hardware/rollback-resistant stateful SHRINCS leaf counter freshness (see `SHRINCS_STATE`).
   - Independent formal QROM multi-user security reduction for SHRINCS v0.2.0 draft parameters (`SHRINCS_ANALYSIS`).
   - Full chained multi-tx `Assert` splitting across all 507 stateful + 2,872 stateless chunks, fee-bumping / CPFP / censorship economics, and BitVM3 cut-and-choose amplification.
   - Complexity boundary: under a hypothetical `P = NP` world, any classical polynomial-time public spending predicate admits polynomial-time witness recovery (constants unspecified); `KQT_2025` oracle separations remain non-constructive.

## 5. Reproduce

```sh
python -B tools/fetch_reference.py
python -B -m unittest discover -s tests -v
python -B research/shrincvm05/run_campaign.py --check
python -B tools/bundle05.py --check
python -B research/shrincvm05/run_native_core31.py /path/to/pinned/bitcoind /tmp/native_core31.json
```

All prior campaign receipts and replay archives (`shrincvm01`, `shrincvm02`, `shrincvm03`, `shrincvm04`) remain untouched and verified.
