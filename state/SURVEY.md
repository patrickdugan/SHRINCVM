# State of the Art: SHRINCS State Management for Bitcoin Wallets and BitVM Protocols

**Last collated:** 2026-12-25  
**Target profile:** SHRINCS BIP v0.2.0 (`BIP-363`, pinned `SHRINCS/shrincs-bip@9a04e765197b8699ba694a9e4be7e29d257aae34`), `48 B` public key (`pk_seed || sl_root || sf_root`), **`548–612 B` (~600 B)** shallow stateful signatures (`FXMSS` + `WOTS+C`, `w = 16`, constant sum `240`), `5,777 B` stateless `SLH-DSA` (`2^40` budget) fallback, NIST Category 1 (`128` classical / `64` quantum target).  
**Companion artifacts:** [`bibliography.json`](bibliography.json), [`README.md`](README.md), [`HANDOFF_FROM_SHRINCS_GOLF.md`](../research/shrincvm06/HANDOFF_FROM_SHRINCS_GOLF.md), [`SECURITY_ASSUMPTIONS.md`](../docs/SECURITY_ASSUMPTIONS.md).

---

## 1. Executive Synthesis: Why ~600-Byte Stateful Signatures Need Dedicated State Engineering

Hash-based signatures rely solely on SHA-256 — the same cryptographic assumption Bitcoin already trusts for Proof-of-Work and address commitments — avoiding newer lattice or isogeny assumptions. However, pure stateless hash-based signatures severely compress Bitcoin throughput:

| Scheme / Spending Path | Signature Size | Weight (1-in 1-out P2MR spend, `W = 468 + S`) | vSize | Block-Capacity TPS (`2.27` in / `2.64` out) | State Requirement |
|---|---:|---:|---:|---:|---|
| BIP-340 Schnorr (classical baseline) | 64 B | ~230 WU (P2TR keypath) | ~58 vB | ~6.55 TPS | Stateless (ECC vulnerable to CRQC) |
| SHRINCS-B v0.1 (`w = 256`, `q = 1`, Dec 2025) | 324 B | — | — | ~2.9+ TPS | Single-device monotonic counter |
| **SHRINCS BIP-363 v0.2 stateful (`depth 1..4`)** | **548–596 B** | **1,016–1,064 WU** | **254–266 vB** | **~2.3–2.5 TPS** | **Per-key monotonic counter + Store-then-Sign** |
| **SHRINCS Asymmetric Wallet Profile (`depth 2 / 4`)** | **564 B hot / 596 B reserve** | **1,032–1,064 WU** | **258–266 vB** | **~2.3–2.4 TPS** | **Per-key monotonic counter + crash-reserve subtree** |
| SHRINCS BIP-363 v0.2 (`BXMSS-8` / `BXMSS-10`) | 660 B / 693 B | 1,128 / 1,161 WU | 282 / 291 vB | ~2.0–2.1 TPS | Per-key counter + optional BDS cache (`749 B`) |
| SHRIMPS multi-device compact (`n_dev = 2^10`, `n_dsig = 1`) | 2,564 B | 3,032 WU | 758 vB | ~0.95 TPS | 1-bit per-key spent flag per device (up to `n_dev` devices) |
| Stateless reduced `2^20` mixed-layers research (Delving #3454) | 3,607 B | 4,075 WU | 1,019 vB | ~0.68 TPS | Soft `2^20` lifetime count |
| SHRINCS BIP-363 v0.2 stateless fallback (`2^40` SLH-DSA) | 5,777 B | 6,245 WU | 1,562 vB | ~0.47 TPS | Stateless (static seed restore safe) |
| NIST FIPS-205 `SLH-DSA-SHA2-128s` (`2^64`) | 7,856 B | 8,324 WU | 2,081 vB | ~0.36 TPS | Stateless |

*Sources: Blockstream Research `OP_CHECKSHRINCS` (May 2026), `Searching for SHRINCS Parameters` (Aug 2026), `SHRIMPS` (Mar 2026), SHRINCS BIP v0.2.0 (`9a04e765`), Delving Bitcoin #3454 & #3977 (Dec 2026).*

**The central wallet engineering tension:** Stateful SHRINCS (`548–612 B`) delivers an **`~10×` size reduction** and **`5.49×` lower worst-case verification cost** (`<= 509` vs `2,792` SHA-256 compressions) over its stateless fallback (`5,777 B`), while keeping verification cost per byte (`<= 0.465` C/B) well below BIP-340 (`~1.98` equiv. C/B). Yet **reusing a single WOTS+C leaf on two distinct messages breaks unforgeability**. Every major publication across Blockstream Research, Delving Bitcoin, the Yukon `shrincs.golf` challenge, and BitVM ZK research addresses one facet of making ~600-byte stateful signatures **safe by construction** for real wallets.

---

## 2. Collated Literature Taxonomy

### 2.1 Foundational SHRINCS & Parameter Engineering (Blockstream Research & SHRINCS BIP)

1. **Hash-based Signature Schemes for Bitcoin** (*IACR ePrint 2025/2203*, Dec 2025; Blockstream Research): Establishes the SHA-256 hash-based design space for Bitcoin, analyzes NIST Category 1 Grover depth barriers (`2^14` SHA-256 circuit depth, `sqrt(k)` parallelization limit), and sketches the stateful+stateless hybrid construction in its appendix.
2. **SHRINCS: 324-byte stateful post-quantum signatures with static backups** (*Delving Bitcoin #2158*, Dec 11, 2025; *Blockstream Blog*, Dec 20, 2025): Introduces SHRINCS under one public key (`PK = H(pk_sf, pk_sl)` in v0.1, later `pk_seed || sl_root || sf_root` in v0.2). Replaces balanced XMSS with **Unbalanced XMSS (UXMSS)** so the first signature sits at depth `1` (`324 B` at `w = 256` in v0.1; `548 B` at `w = 16` in v0.2) while restoring from a static seed sets `state = LOST` and safely falls back to the stateless component.
3. **OP_CHECKSHRINCS: A Hash-Based Signature Opcode for Post-Quantum Bitcoin** (*Blockstream Blog*, May 12, 2026): Surveys post-quantum failure modes (throughput collapse, verification CPU, hardware-wallet signing, immature assumptions, adoption friction, consensus complexity) and compares Schnorr (`6.5` TPS), ML-DSA (`~0.5` TPS), SLH-DSA (`0.36` TPS), Falcon^WS, SQIsign, SNARK aggregation (BitZip/LeanVM), SHRINCS, and SHRIMPS.
4. **Searching for SHRINCS Parameters** (*Blockstream Blog*, Aug 6, 2026; `blockstreamresearch.github.io/SPHINCS-Parameters`): Sweeps `25,935` SLH-DSA candidates (`9,182` surviving 128-bit / `>= 2^40` budget / `< 7,856 B` filters) to select Candidate `C1 (h=45, d=5, k=10, a=13, w=16)` yielding `5,776 B + 1 B = 5,777 B` (`26%` smaller, `23%` cheaper signing, `28%` cheaper worst-case verification than `SLH-DSA-SHA2-128s`).
5. **SHRINCS BIP v0.2.0 (`BIP-363`) & State Management Guide (`docs/state.md`)** (*`SHRINCS/shrincs-bip@9a04e765`*, Dec 10, 2026):
   - **Tree-Shape-Agnostic FXMSS Verifier:** `shrincs_verify` and `fxmss_pubkey_from_sig` take `(leaf_height, leaf_index)` directly from the signature and verify against `sf_root` without committing to `tree_shape` or `tree_depth` in the public key — enabling arbitrary binary Merkle shapes (including asymmetric shallow/deep trees) while remaining 100% compatible with the canonical verifier.
   - **Mandatory Invariants (`SHRINCS.md`):** Never back up/restore counters; never store counters in unprotected shared memory; never export/import counters; never allow concurrent signing; **Store-then-Sign** (persist incremented counter or exhaustion marker BEFORE secret-key operations); fail closed to stateless (`state_ctr = None`) whenever state is uncertain; reject unvalidated adversarial `sf_structure` depths to prevent keygen DoS.
   - **Practical Wallet Architecture (`docs/state.md`):**
     - *Robust Storage:* Secure elements, TPM monotonic counters, or dedicated signing hardware; never bare filesystems/cloud/blockchain alone.
     - *State Offloading via Packed Sparse Merkle Trees:* Hardware device stores ONLY a single `32 B` Merkle root; untrusted host holds packed leaves (`p = 32` counters/leaf -> height `27` for `2^32` keys) and streams sibling hashes + zero-subtree pointers `Z[i]`, allowing `O(log(n/p))` hash updates in `O(1)` device RAM.
     - *Authenticated `n`-Site Redundancy:* Replicate AEAD/HMAC-authenticated state across `n` media; up to `n - 1` compromised/rolled-back sites cannot cause reuse; use highest authentic counter (`EXHAUSTED` always takes precedence).
     - *Fresh Addresses & Counter Compression:* Avoid address reuse (most UXMSS counters stay in `{0, 1, 2}`); compress counter blocks via Huffman/GZip (`>= 3×` reduction).
6. **libshrincs: A C Implementation with a Machine-Checked Security Proof** (*Delving Bitcoin #2795*, Aug 11, 2026; *Blockstream Blog*, Dec 14, 2026): Proves WOTS+C functional correctness (VST) and unforgeability (Rocq/SSProve), while highlighting in discussion that SHRINCS composition crucially depends on **digest binding before WOTS PK exposure and non-rollback of state**.
7. **shrincspl.us: Help Shrink Bitcoin's Post-Quantum Signatures** (*Blockstream Blog*, Dec 3, 2026): Launches the public Yukon (`shrincs.golf`) formal-verification leaderboard for compact stateless hash-based signatures under Lean 4 + RISC-V resource gates.

---

### 2.2 Wallet Lifecycle, Seed Restore, Multi-Device & Protocol Integration (Delving Bitcoin 2026)

1. **SHRIMPS: 2.5 KB Post-Quantum Signatures Across Multiple Stateful Devices** (*Delving Bitcoin #2355* & *Blockstream Blog*, Mar 27, 2026):
   - Combines a compact SPHINCS+ instance parameterized for `q_s = n_dev * n_dsig` (e.g., `n_dev = 2^10 = 1,024` device initializations, `n_dsig = 1` -> `2,564 B` with WOTS+C + PORS+FP) with a high-budget fallback under one public key.
   - Tracks `ceil(log2(n_dsig + 1))` bits per key per device (just 1 bit when `n_dsig = 1`).
   - Exhibits **graceful security degradation** if `q_s` is mildly exceeded (`2^10 -> 128.0 b`, `2^11 -> 128.0 b`, `2^12 -> 125.1 b`, `2^13 -> 120.4 b`, `2^14 -> 115.0 b`), unlike hard catastrophic OTS breakage.
   - **Three-tier composition (`SHRINCS + SHRIMPS`):** Primary device uses SHRINCS stateful (`~564 B`); secondary/restored devices use SHRIMPS compact (`~2,564 B`); emergency/exhausted devices use full stateless fallback (`5,777 B`).
2. **Deriving SHRINCS Keys from a BIP-39 Seed Phrase** (*Delving Bitcoin #3583*, Dec 12, 2026):
   - Identifies three core departures from BIP-32: (i) restoring seed material NEVER restores state counters (restored keys must sign statelessly); (ii) `sf_structure` (shape + depth) is part of the public key identity and must be deterministically bound to the derivation path; (iii) ESP32-P4 keygen takes `0.70 s` (`UXMSS-5`), `0.72 s` (`UXMSS-31`), and `1.94 s` (`BXMSS-10`) — orders of magnitude slower than microsecond ECC BIP-32, requiring gap-limit discipline and caching.
3. **SHRINCS: Subaccounts for Stateful Signatures After a Seed Restore** (*Delving Bitcoin #3666*, Dec 14, 2026):
   - Solves the post-restore trap where a restored wallet is doomed to `5,777 B` stateless signatures forever unless the user rotates to a brand-new seed phrase.
   - Original device uses genesis subaccount (`0'/0'`). Any restored device generates a **fresh random subaccount identifier** locally, signs **statelessly** (`5,777 B`) for coins outside its own subaccount, sends change into its new subaccount, publishes a **masked `OP_RETURN` announcement** (using seed-derived mask so only restoring wallets can detect it while chain observers cannot link it), and waits **6 confirmations** before handing out receive addresses in the new stateful (~600 B) subaccount.
   - **Critical review hardening from #3666:** (a) A 62-bit (`g1'/g2'`) identifier is too narrow against birthday collisions across many restores (`b - 1 + 2 log2(n)` bits -> use a **256-bit signer-generated random wallet ID** where protocol permits, while optionally projecting to hardened paths for HWI compatibility); (b) wallet IDs MUST be generated by the signer itself (never accepted from untrusted hosts/third parties, which could force state reuse); (c) a genesis constant provides a deterministic discovery root for scratch restores; (d) announcements should be authenticated, not merely XOR-masked, and reorg-aware (`>= 6` confirmations).
4. **SHRINCS/SLH-DSA: How to 'Splain Your RandGen** (*Delving Bitcoin #3810*, Dec 18, 2026):
   - Because `pk_seed` (16 B) sits verbatim inside `PK = pk_seed || sl_root || sf_root`, encrypting `(account[16b] || change[1b] || child[31b] || shape[8b] || depth[8b] || zeros[64b])` with a keyed 128-bit block cipher (`K_loc`) into `pk_seed` enables **`O(1)` reverse lookup of derivation path and tree structure from any public key at zero extra witness bytes**.
   - **Mandatory DoS guard (from #3810 discussion):** Signers MUST validate decoded `(shape, depth)` against strict local policy (e.g. `BXMSS depth <= 12`) BEFORE running `shrincs_keygen`, and rate-limit unknown keygen trials against dusting/replay of valid `pk_seed` prefixes with garbage roots.
5. **SHRINCS SF+SL Key Review** (*Delving Bitcoin #3808*, Dec 18, 2026):
   - Analyzes real-world wallet behavior: enterprise/custodial K8s fleets already maintain durable transactional databases and lease locks for deposit-address non-reuse and can enforce `Store-then-Sign` for stateful ~600 B SHRINCS; offline cold-storage HSMs that restore from static backups naturally default to stateless SL-only.
6. **Hardware Wallet Acceleration & Tree Caching** (*Blockstream Blog*, Aug 19 & Dec 11, 2026; *Delving Bitcoin #3809*, Dec 18, 2026):
   - **Blockstream Jade Plus (ESP32-S3, Dec 2026):** Combining midstate caching (`M_seed`), held SHA-256 hardware peripheral, dual-core parallelization, and persistent caching speeds signing by up to **`361.6×`**:
     - `SHRINCS-BIP` unbalanced (`depth 255`): `3,260 ms` -> **`64 ms`** (`50.9×`, `4,112 B` leaf cache).
     - `SHRINCS-BIP` balanced (`depth 10`): `13,680 ms` -> **`101 ms`** (`135.5×`, **`749 B` BDS state!**).
     - `XMSS 2^10`: `43,030 ms` -> **`119 ms`** (`361.6×`, `737 B` BDS state).
     - Stateless `SHRINCS-BIP`: `41,100 ms` -> `8,420 ms` (`4.88×`, `8,208 B` top-layer cache).
   - **Foundation Passport Prime (ARM NEON ×4, Delving #3809):** Full public Merkle tree caching (`24.7 KB` at depth 8, `49.3 KB` at depth 10) achieves **`2.55–2.61 ms` stateful signing** (**`701×` speedup** over `1,789 ms` uncached!) vs `4,652 ms` stateless signing.
7. **Adjacent Ecosystem & Wallet Standards (Delving Bitcoin Nov–Dec 2026):**
   - *PSBT: Sign All Methods or None* (`#3864`): Requires atomic all-or-none multi-method signing per device fingerprint so hybrid ECC+SHRINCS spends never partially burn stateful slots without completing the transaction.
   - *Fixed-SHRINCS-key with HD-ECC keys* (`#3881`): Pairs salted P2MR SHRINCS leaves with HD ECC keys for watch-only unlinkability until quantum migration, noting cross-input stateful reuse hazards when spending multiple UTXOs sharing a fixed SHRINCS key.
   - *CRABS / KLL / PRAWNS / SHRINCS-MPC* (`#3754`): Coalition/threshold SHRINCS signing via partitioned OTS pools (KLL), quorum-intersecting threshold PRFs (`2t > n + f`, PRAWNS), or MPC.
   - *SoK: Waystone, Hashcover, and HSM Support* (`#3833`): Documents legacy HSM BIP-340 lag and the need for custom HSM code modules (VaultCode/CodeSafe) or NIST SP 800-208 monotonic-counter hardware.
   - *Handling PQ Signatures on the Stack* (`#3128`): Addresses BIP-342's `520 B` stack-element ceiling (below SHRINCS's `548 B` minimum) via leaf version `0xC2`, varops budget, or chunking.
   - *Stateless Size Reduction & UTXO Economics* (`#3454`, `#3977`): Prices exact Waystone/BIP-360 P2MR spend weights (`W = 468 + S`, `254 vB` for `548 B` stateful vs `1,562 vB` for `5,777 B` stateless), showing why ~600 B stateful adoption is economically decisive for small/medium UTXOs.
   - *BitVM Watchtower Proofs & Taproot Annex* (`#3748`): Demonstrates why PQ proof growth pressures Winternitz commitments (`8,914 vB` for 128 B Groth16) and motivates compact stateful commitments.

---

### 2.3 Engineering Lessons from the Yukon Challenge (`shrincs.golf`)

From `patrickdugan/shrincs.golf` (`c3d4f57b`, `632fa12c`, `cdd599f4`, imported in [`HANDOFF_FROM_SHRINCS_GOLF.md`](../research/shrincvm06/HANDOFF_FROM_SHRINCS_GOLF.md)):

1. **Statelessness Tax Quantified:** Supporting `2^40` stateless positions consumes **64.8%** of signing work and **67.5%** of wire bits in `Paired2753`, and causes a **`5.6×–6.7×`** verification/garbled-circuit explosion in `SHRINCVM-05`. Wallets and bounded-lifetime contracts should isolate stateful subtrees per UTXO/contract and treat stateless fallback strictly as an emergency/restore branch.
2. **Asymmetric Shallow/Deep Trees (`deep/2 + (N - deep) = 2^{ht-1}`):** Partitioning a binary Merkle tree into shallow hot leaves (`depth 1..3`, **`548–580 B`**) and a deeper crash-reserve/RBF subtree (`depth 4..8`, **`596–660 B`**) eliminates the single-crash stateless-fallback cliff while staying 100% wire-compatible with upstream BIP-363 `shrincs_verify` (via FXMSS tree-shape agnosticism!).
3. **WOTS+C Constant-Sum Invariant (`sum(15 - d_c) = 240`):** Every valid SHRINCS stateful signature evaluates **exactly `240`** active `F` chain steps (not `480`!). Exploiting this invariant halves BitVM2 `WOTS_F` intermediate commitments (`480 -> 240` active slots) and cuts BitVM3 garbled tables by `~40%`.
4. **Exact `2/R` ROM Chain Floor + Untweaked Multi-Target Loss:** Exposed 1-call hash chains lose `1` full bit vs 2-input Merkle nodes (`baseGuess + outBound = 2/R - 1/R^2`). Without `OP_CAT`, Bitcoin Script `OP_SHA256` Winternitz chains share one untweaked hash function across `~142k–269k` chain links (`~17–18` bits classical / `~8.5–9` bits Grover loss). Truncating untweaked BitVM WOTS chains to `16 B` drops security to `~109` classical / `~54.5` Grover bits (unsafe!). **Mandatory rule:** keep untweaked `OP_SHA256` WOTS chains at full `32 B` (`~237` classical / `~118.5` Grover bits).
5. **Closed Traps Explicitly Excluded:** Non-power-of-two FTS rings (`M != 2^B`, including `M = 64*K`), `L in {2, 4}` middle rounds, `U < 16`, `SmGrid` inside WOTS chains, deep `PkChain` metadata packing (`k > 5`), and linear shadow-price extrapolation (must optimize on the exact discrete frontier).
6. **Universal Worst-Case Resource Certificates (`FRAMEUP-05 Gate 4`, `SHRINCS-LOWERBOUND-01`):** Bound verifier resources across ALL inputs (including `d_i = 0` worst-case WOTS witnesses and malformed rejection paths), strictly separating deterministic gate/consensus bounds from empirical hardware or fee-market calibrations.

---

### 2.4 Synthesis with BitVM ZK Proof Engineering (`SHRINCVM-05`, `whir-bitvm`, `garbled-snark-verifier`, `blossom-storage-bonds-zk`)

Combining our BitVM2/BitVM3 ZK proof systems with SHRINCS wallet state yields four concrete defense-in-depth mechanisms:

1. **Verifiable Monotonic State-Root Transitions (BitVM3 Garbled Circuit):** The hardware-wallet packed sparse Merkle state root from `docs/state.md` can be proven monotonically advancing (`old_root -> new_root` with `new_ctr == old_ctr + 1`, `old_ctr < 255`) inside a compact static Bristol-Fashion Boolean circuit and garbled via Free-XOR + Half-Gates (`~2.0M` AND gates for an 8-level proof, `~64 MiB` — or `O(1)` per-level bisected steps via `WHIR-BITVM-TRACE-03` style bisection!).
2. **Ordered State Continuity Chains (`WHIR-SHARD-02` pattern):** Chaining `(prev_state_root, key_id, old_ctr, new_ctr, msg_digest, sig_sha256) -> next_state_root` into a deterministic `ShrincsStateBatchV1` commitment catches omission, duplication, rollback, reordering, and cross-wallet substitution in `O(1)` without monolithic proving.
3. **Permissionless On-Chain Equivocation Slashing (`Disprove_SHRINCS_EQUIVOCATION`):** Coupling per-UTXO/per-contract stateful subtrees with a pure-Tapscript slashing leaf (`< 100 kvB` on unmodified Bitcoin Core 31.1!) converts bonded `(sf_root, leaf_height, leaf_index)` reuse from silent compromise into an economically slashable predicate — explicitly keeping durable off-chain storage (`SHRINCS_STATE`) and economic slashing distinct in the security ledger.
4. **Skewed Shallow/Deep BitVM2 TapTrees + Exact-`240` Active-Slot Compaction:** Placing `TAKE_TIMELOCK` at depth `1` (`65 B` control block vs `321 B` balanced depth `9`, saving `64 vB` per honest settlement) and compacting `480 -> 240` active `WOTS_F` slots makes full-DAG chained `Assert-1..Assert-K` graphs dramatically smaller without weakening `32 B` WOTS security.

---

## 3. Mapping Literature & Research Lessons Directly to `/state` Utilities

| Wallet / Protocol Requirement | Primary Source(s) | Implemented Module in `/state` |
|---|---|---|
| ~600 B asymmetric shallow/deep FXMSS trees (100% `shrincs_verify`-compatible) | `SHRINCS.md`, `shrincs.golf@c3d4f57b`, Delving #3977 | [`state/profiles.py`](profiles.py) |
| Deterministic derivation, `sf_structure` binding, 256-bit recovery subaccounts, masked `OP_RETURN`, 6-conf gate, `pk_seed` reverse lookup | Delving #3583, #3666, #3810 | [`state/derivation.py`](derivation.py) |
| Packed sparse Merkle state offloading (`p=32`, `Z[i]`), streaming `O(1)`-RAM device anchor, UXMSS counter compression | `SHRINCS/docs/state.md` | [`state/merkle_offload.py`](merkle_offload.py) |
| `fsync` Store-then-Sign WAL, file lock, authenticated `n`-site redundancy, crash-reserve escalation, per-UTXO scoping | `SHRINCS.md`, `docs/state.md`, Delving #3808, `SHRINCVM-02` | [`state/storage.py`](storage.py) |
| `pk_seed` midstate cache, UXMSS/asymmetric full-tree cache, `O(h)` BDS traversal | Blockstream Aug/Dec 2026 (`361×`), Delving #3809 (`701×`) | [`state/caching.py`](caching.py) |
| Turnkey wallet manager, PSBT all-or-none batch signing, SHRIMPS multi-device tier advisor, WOTS+C equivocation detector | Delving #2355, #3864, #3666, `SHRINCVM-05` | [`state/wallet.py`](wallet.py) |
| BitVM3 monotonic state-increment garbled circuit, ordered continuity batch, exact-`240` compaction, skewed TapTree + worst-case certificate, Core 31.1 `Disprove_SHRINCS_EQUIVOCATION` | `SHRINCVM-05`, `HANDOFF_FROM_SHRINCS_GOLF.md`, `whir-bitvm`, `garbled-snark-verifier` | [`state/bitvm_bridge.py`](bitvm_bridge.py) |
