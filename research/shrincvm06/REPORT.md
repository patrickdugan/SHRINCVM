# SHRINCVM-06 Report: SHRINCS State Management (`/state`) & BitVM2/BitVM3 Compaction

Baseline handoff commit: `1c79ec7daf1ec27fcbb5d4042ab3ea16397d08d5` (`research/shrincvm-06-state-management-handoff`, branched from `research/shrincvm-05-bitvm` @ `40fa08d1`).
Status: **`PASS_SHRINCVM06_STATE_AND_BITVM_WITH_EXPLICIT_BIP341_BOUNDARY`** (zero-dependency wallet utilities + unfunded regtest research prototype; not production custody qualified).

## Overview

SHRINCVM-06 translates three lines of work into a unified, general-purpose **`/state`** package (`state/`) and verified **BitVM2/BitVM3** upgrades under `research/shrincvm06/`:

1. **Yukon challenge engineering lessons (`patrickdugan/shrincs.golf@c3d4f57b`)**: asymmetric shallow/deep FXMSS leaf trees, exact-`240` active-slot WOTS+C compaction, `32 B` untweaked `OP_SHA256` WOTS chain retention (`2/R` + multi-target floor), discrete frontier evaluation (no linear shadow-price extrapolation), and explicit exclusion of closed traps (`M != 2^B`, `L in {2, 4}`, `U < 16`, `SmGrid` in WOTS, `BXMSS` depth DoS).
2. **BitVM ZK & garbled-circuit engineering (`SHRINCVM-05`, `whir-bitvm`)**: ordered state-continuity chains (`WHIR-SHARD-02` pattern), pigeonhole-windowed 240-step oblivious BitVM3 verification, Free-XOR Half-Gates monotonic state-leaf increment circuits, skewed depth-1 `TAKE_TIMELOCK` TapTrees with full-tree worst-case resource certificates, and permissionless on-chain `Disprove_SHRINCS_EQUIVOCATION` slashing on unmodified Bitcoin Core 31.1.0.
3. **Collated state-of-the-art literature survey (`state/SURVEY.md`, `state/bibliography.json`)**: primary Delving Bitcoin threads (`#2158`, `#2355`, `#2514`, `#2795`, `#3128`, `#3139`, `#3454`, `#3583`, `#3666`, `#3748`, `#3754`, `#3808`, `#3809`, `#3810`, `#3833`, `#3864`, `#3881`, `#3977`), Blockstream Research publications (`ePrint 2025/2203`, `SHRINCS`, `SHRIMPS`, `OP_CHECKSHRINCS`, `Searching for SHRINCS Parameters`, `libshrincs`, `shrincspl.us`, Hardware Wallets Aug & Dec 2026 `361x`, Liquid Simplicity & BitVM roadmap, `Script State From Lamport Signatures`), and BIP-363 v0.2.0 (`SHRINCS/shrincs-bip@9a04e765` `SHRINCS.md` & `docs/state.md`).

All 28 files manifested in `tools/bundle05.py` and all prior `shrincvm01`–`shrincvm05` receipts remain untouched and byte-identical.

## 1. General-Purpose Wallet `/state` Subfolder (~600 B Stateful Signatures)

Executed receipt: [state_wallet_suite.json](results/state_wallet_suite.json). Documentation: [`state/README.md`](../../state/README.md), [`state/SURVEY.md`](../../state/SURVEY.md), [`state/bibliography.json`](../../state/bibliography.json).

### Curated Asymmetric Shallow/Deep FXMSS Profiles (`state/profiles.py`)

Unmodified upstream `shrincs_verify` (`BIP-363 v0.2.0 @ 9a04e765`) inspects only `(leaf_height, leaf_index)` and `sf_root`, never tree symmetry. Domain-separating signer keys via `FXMSS_SHAPE_ASYMMETRIC = 2` enables asymmetric shallow primary leaves + deeper crash-reserve subtrees with **100% upstream wire compatibility**:

| Profile | Primary Leaves | Reserve Leaves | Signature Range (B) | P2MR vSize (`468+S` WU) | Verified Tree Cache | Signing Speedup | Upstream `shrincs_verify` |
|---|---:|---:|---:|---:|---:|---:|---|
| `wallet-single-utxo-600` | 4 (`548–596 B`) | 16 (`660 B`) | `548–660` | `254–282 vB` | `624 B` | `35.44x` | PASS (all tested slots) |
| `contract-bitvm-600` | 2 (`564 B`) | 8 (`596 B`) | `564–596` (all `< 600 B`) | `258–266 vB` | `304 B` | `17.31x` | PASS (all tested slots) |
| `wallet-active-600` | 4 (`580 B`) | 32 (`628 B`) | `580–628` | `262–274 vB` | `1,136 B` | `64.44x` | PASS (all tested slots) |

### Wallet State-Management Primitives Verified (`executed`)

- **Durable Store-then-Sign WAL & Crash Escalation (`state/storage.py`)**: Contract-scoped `fsync` append-only WAL + `O_CREAT|O_EXCL` lockfile. Crash-stranding primary leaves `[0, 1]` on `contract-bitvm-600` cleanly escalates to reserve slot `2` (`596 B`) without touching the `5,777 B` stateless fallback; negative controls block cross-contract reuse, stale-checkpoint rollback, and concurrent double-open while honoring idempotent exact-message retry.
- **Seed-Bound Derivation, `OP_RETURN` Recovery & `O(1)` Lookup (`state/derivation.py`)**: `sf_structure`-bound derivation (Delving #3583), 44 B masked HMAC-authenticated `OP_RETURN` announcement with forged-packet rejection and 6-confirmation stateful readiness gate (Delving #3666; legacy spends force `5,777 B` stateless, post-6-conf resumes `548 B` stateful), and 6-round Feistel `pk_seed` reverse lookup with zero witness overhead and adversarial `BXMSS` depth-24 DoS rejection (Delving #3810).
- **Hardware Merkle Offload, BDS Traversal & Compression (`state/merkle_offload.py`, `state/caching.py`)**: `p = 32` packed counters/leaf, `height = 27` (`2^32` keys) anchored in **`32 B`** device NV RAM (`100 B` initial proof with `27` sparse zero pointers, stale host proofs rejected); `10,000`-counter sparse bitmap compresses `10,000 B -> 52 B` (`192.31x`); `O(h)` BDS traversal on `BXMSS-4` uses **`92 B`** state (`max 3` leaf ops/advance, `16/16` auth paths bit-exact).
- **Quorum, PSBT Preflight, Continuity Chain & SHRIMPS Advisor (`state/storage.py`, `state/wallet.py`, `state/bitvm_bridge.py`)**: 3-site authenticated quorum (`docs/state.md`) survives 1 rollback + 1 forged DoS site; PSBT all-or-none preflight rejects partial bundles and unsupported methods before burning any leaf (Delving #3864); `ShrincsStateBatchV1` catches `6/6` continuity tamper modes (`WHIR-SHARD-02` pattern); derived SHRIMPS 3-tier advisor (Delving #2355) prices Tier 1 (`548–596 B`) / Tier 2 (`2,708 B`, `1 bit/key/device`, `q10` overrun decay) / Tier 3 (`5,777 B`).

## 2. BitVM2 Compaction, BitVM3 240-Step Oblivious Verifier & Discrete Frontier

Executed receipt: [bitvm_compaction_and_circuits.json](results/bitvm_compaction_and_circuits.json).

### BitVM2 & BitVM3 Comparison vs. SHRINCVM-05

| Track / Metric | SHRINCVM-05 Baseline | SHRINCVM-06 (`state/bitvm_bridge.py`) | Delta | Class |
|---|---:|---:|---:|---|
| BitVM2 stateful `WOTS_F` slots | `480` | **`240`** (+ `WOTS_SCHEDULE_240`) | `-50.00%` | `executed` |
| BitVM2 stateful DAG total chunks | `507` | **`268`** | **`-47.14%`** | `executed` |
| BitVM2 chained Assert txs (`w=16, 32 B`) | `37` txs (`809,378 vB`) | **`23` txs (`491,782 vB`)** | **`-39.24% vB`** | `derived` |
| BitVM3 SHA-256 blocks (full stateful verifier) | `501` | **`260`** | `-48.10%` | `executed` |
| BitVM3 total AND gates (zero host shortcuts) | `11,434,868` | **`7,082,362`** (`5,900,960` SHA + `1,181,402` ctrl) | **`-38.06%`** | `executed` |
| BitVM3 Half-Gates table (`32 B/AND`) | `348.96 MiB` (`365.9 MB`) | **`216.14 MiB` (`226.6 MB`)** | **`-132.83 MiB`** | `derived` |
| BitVM3 garbled monotonic state-leaf increment | — | **`45,918` AND (`1,469,376 B`)** | New (`76.25 MiB` h27 est.) | `executed` / `derived` |

- **Pigeonhole Window Invariant**: Under `sum(15 - d_c) = 240` with `0 <= 15 - d_c <= 15`, active step `t in 0..239` MUST map to chain `c in [t // 15, 31 - (239 - t) // 15]` (window width `<= 17` instead of `32`). `BooleanShrincs240Verifier` verifies `4/4` real stateful leaves and rejects `8/8` oblivious negatives with zero early returns.
- **Discrete Parameter Frontier (`derived`, zero linear extrapolation)**:

| Config ID | `w` | Chain B | Assert Txs | Peak Tx (vB) | Total Assert (vB) | Classical / Grover Security | Audit |
|---|---:|---:|---:|---:|---:|---:|---|
| `unpruned_480_w16_32B_checksum` | 16 | 32 | 37 | `21,885` | `809,378` | `236.99 b` / `118.49 b` | SAFE |
| **`compacted_240_w16_32B_checksum`** | **16** | **32** | **23** | **`21,408`** | **`491,782`** | **`237.71 b` / `118.86 b`** | **SAFE** |
| `compacted_240_w16_32B_salted_root` | 16 | 32 | 23 | `21,407` | `491,566` | `237.70 b` / `118.85 b` | SAFE |
| `compacted_240_w4_32B_checksum` | 4 | 32 | 43 | `16,020` | `688,699` | `239.09 b` / `119.54 b` | SAFE |
| `NEGATIVE_CTRL_compacted_240_w16_16B_untweaked` | 16 | 16 | 23 | `19,280` | `442,898` | `109.71 b` / `54.86 b` | **REJECTED** |

All 6 closed traps (`M=640`, `L=2`, `L=4`, `U=8`, `SmGrid`-in-WOTS, `BXMSS` depth 20) are rejected by `audit_parameter_security`.

## 3. Skewed TapTree Certificate & Native Bitcoin Core 31.1.0 Regtest Execution

Executed receipts: [taptree_certificate.json](results/taptree_certificate.json), [native_core31_shrincvm06.json](results/native_core31_shrincvm06.json) (isolated `-networkactive=0`, `0` peers, pinned `bitcoind` v31.1.0 `310100`).

- **Universal 267-Leaf TapTree Certificate**: `267/267` leaves pass (`global_max_push_bytes = 32 <= 520`, `global_max_peak_stack = 725 <= 1000`, `global_max_worst_case_vsize = 69,170 < 100,000 vB`). Skewed depth-1 `TAKE_TIMELOCK` control block drops from `321 B` (depth 9) to **`65 B`** (`-256 B` witness / **`-64 vB`** saved on happy-path settlement across both 267-leaf and 507-leaf trees).
- **1-Block `Disprove_SHRINCS_EQUIVOCATION` via Constant-Sum `240` Theorem**: Two distinct signatures reusing `(sf_root, leaf_height, leaf_index)` satisfy `sum(d_A) = 240 = sum(d_B)` and `d_A != d_B`, guaranteeing `exists c* : d_B[c*] < d_A[c*]`. Walking `node_B[c*]` off-chain `d_A[c*] - 1 - d_B[c*]` steps yields an exact 1-step preimage verified in **one** 64-round `u4` SHA-256 Tapscript leaf while protecting honest operators by SHA-256 preimage resistance.
- **Native Bitcoin Core 31.1.0 Regtest (`12/12` checks PASS)**:

| Scenario / Control | vSize (vB) | Weight (WU) | Mempool (`testmempoolaccept`) | Block | Outcome |
|---|---:|---:|---|---|---|
| `S1_HONEST_SKEWED:ASSERT` (reserve slot 2, `596 B` sig) | `1,905` | `7,619` | Allowed | Mined (`#107`) | Crash-escalated reserve sig asserted |
| `S1_CTRL_PREMATURE_TAKE` (+5 < 10 CSV) | `137` | `548` | Rejected (`non-BIP68-final`) | — | Timelock enforced |
| `S1_CTRL_FALSE_SHRINCS_EQUIV_FORGED_PREIMAGE` | `65,422` | `261,686` | Rejected (`false/empty top stack`) | — | Honest operator protected |
| `S1_CTRL_FALSE_SHRINCS_EQUIV_REPLAY_NODE` | `65,422` | `261,687` | Rejected (`false/empty top stack`) | — | Node replay rejected |
| `S1_CTRL_TAKE_DEST_SUBSTITUTION` | `137` | `548` | Rejected (`Invalid Schnorr signature`) | — | Destination bound |
| **`S1_HONEST_SKEWED_DEPTH1_TAKE_SETTLED`** (`65 B` CB) | **`137`** | **`548`** | **Allowed** | **Mined (`#118`)** | **Happy-path settled (`-64 vB` vs balanced)** |
| **`S2_DISPROVE_SHRINCS_EQUIVOCATION_SLASH`** (leaf-0 reuse) | **`65,421`** | **`261,684`** | **Allowed (standard)** | **Mined (`#121`)** | **Real SHRINCS leaf reuse slashed in 1 block** |
| **`S3_DISPROVE_WOTS_ACTIVE_000_SLASH`** (compacted 240) | **`67,130`** | **`268,517`** | **Allowed (standard)** | **Mined (`#124`)** | **Forged active-240 `WOTS_F` link slashed** |
| `S4_CTRL_BIP341_KEYPATH_BYPASS` (CRQC residual) | `111` | `444` | Allowed | Mined (`#127`) | Explicit BIP-341 ECC key-path boundary |

## 4. Explicit Security Boundaries & Open Obligations

Machine-readable ledger: [claims.json](claims.json).

1. **On-chain equivocation slashing is economic defense-in-depth**, not a substitute for durable Store-then-Sign state (`state/storage.py`) against unbonded forgery before confirmation.
2. **BIP-341 ECC residual (`S4_CTRL_BIP341_KEYPATH_BYPASS`)** persists until keypath-less outputs (e.g., BIP-360 P2MR) and keypath-less covenants (`OP_CTV` / `OP_TEMPLATEHASH`) retire secp256k1 key-paths and presigned setup keys.
3. **Open gates (`open`)**: Hardware monotonic NV / flash-wear qualification, formal QROM multi-user proofs for BIP-363 v0.2.0 and asymmetric FXMSS parameters, live mainnet fee-market / censorship economics, and BitVM3 cut-and-choose amplification.

## 5. Reproduce

```sh
python -B tools/fetch_reference.py
python -B -m unittest discover -s tests -v
python -B research/shrincvm06/run_campaign.py --check
python -B tools/bundle05.py --check
python -B tools/bundle06.py --check
python -B tools/replay.py --check
python -B -m state profiles
python -B -m state demo-wallet
python -B research/shrincvm06/run_native_core31.py /path/to/pinned/bitcoind /tmp/native_core31_shrincvm06.json
```
