# Cross-Repository Technical Handoff: `shrincs.golf` Lessons for SHRINCS-BitVM State Management (`SHRINCVM-06`)

- **Target Repository / Baseline:** `patrickdugan/SHRINCVM` at [`40fa08d1fbc5c744c146b5dc82355185da3e5ddb`](https://github.com/patrickdugan/SHRINCVM/commit/40fa08d1fbc5c744c146b5dc82355185da3e5ddb) (`research/shrincvm-05-bitvm`, SHRINCVM-05 C08–C11).
- **Upstream Signature Pin (SHRINCVM):** `SHRINCS/shrincs-bip@9a04e765197b8699ba694a9e4be7e29d257aae34` (v0.2.0 draft; 48 B PK, 564 B balanced depth-2 stateful sig, 5,777 B stateless SLH-DSA fallback, 16 B internal hashes).
- **Source Research Receipts Imported (kept under their originating project names per `AGENTS.md`):**
  - `patrickdugan/shrincs.golf` — `research/crossing-2752b-exhaustion` at [`c3d4f57b0f047b59801f08a1523634cdf4b6c99b`](https://github.com/patrickdugan/shrincs.golf/blob/c3d4f57b0f047b59801f08a1523634cdf4b6c99b/research/crossing-2752b-exhaustion/README.md) (5-gate quantitative exhaustion audit of crossing `<= 2,752 B` below `Paired2753`, `Layr-Labs/shrincs.golf@eab8f72c`).
  - `patrickdugan/shrincs.golf` — `research/shrincs-lowerbound-01` at [`632fa12c540c93bc32adbe28a7c4919e7cfed9ec`](https://github.com/patrickdugan/shrincs.golf/tree/632fa12c540c93bc32adbe28a7c4919e7cfed9ec) (Lean-verified schedule-independent work lower bounds for restricted verification models, strictly separating mathematical bounds from empirical hardware calibration).
  - `patrickdugan/shrincs.golf` — `research/frameup-05-gate4` at [`cdd599f474b8172a03273c382eb3035523e3bac2`](https://github.com/patrickdugan/shrincs.golf/tree/cdd599f474b8172a03273c382eb3035523e3bac2) and `research/frameup-05-comparison-proved` / `research/frameup-05-gate2-v734-audit` at [`12c57bbd`](https://github.com/patrickdugan/shrincs.golf/tree/12c57bbd6b475588018de64a0ef612a0d0ebbeee) / [`1a9c2f8b`](https://github.com/patrickdugan/shrincs.golf/tree/1a9c2f8bfdb968ce22a109dab09352dc51478ef6) (universal worst-case verifier bounds `verify_cycles` / `verify_compressions` covering malformed/early-reject paths, plus Track 1/2 formal proof obstructions under non-power-of-two FTS rings).
- **Scope & Evidence Discipline:** Every claim below carries an explicit `AGENTS.md` evidence class (`executed`, `model-only`, `derived`, `proposed`, `open`). Imported `shrincs.golf` measurements belong to their own signature profiles (`Paired2753` stateless 127-bit contest profile and `FRAMEUP-05` research profile) and do not automatically transfer security proofs to `SHRINCVM`'s `shrincs-v0.2.0-9a04e765-balanced2` profile without fresh SHRINCVM receipts.

---

## 1. Executive Summary: Why `shrincs.golf` Changes How We Structure SHRINCS-BitVM State

`SHRINCVM-05` ([`REPORT.md`](../shrincvm05/REPORT.md), `executed`) established that balanced depth-2 stateful SHRINCS verification compiles to `501` single-block SHA-256 chunks (`11,434,868` AND / `349.0 MiB` BitVM3 Half-Gates table; `~67–69 kvB` native Bitcoin Core 31.1 Tapscript fraud proofs). Its remaining bottlenecks ([`claims.json`](../shrincvm05/claims.json), `open`) are **state-management problems** at three coupled layers:

1. **Signer leaf-state lifecycle (`src/shrincvm/authority.py`, `src/shrincvm/signing.py`):** Currently only `4` balanced stateful leaves backed by a `5,777 B` / `2,872`-block stateless fallback (`6.7x` more TapTree leaves, `5.6x` larger garbled table) and an assumed external rollback-resistant `TrustedAnchor`.
2. **On-chain BitVM2 intermediate-state commitments (`src/shrincvm/bitvm/chunked_protocol.py`, `tapscript_compiler.py`, `native_bitvm.py`):** Currently `11` representative WOTS-committed fields already produce an `18,076 vB` `Assert` transaction using classical checksummed `OP_SHA256` WOTS over all `480` fixed `WOTS_F` slots, leaving full-DAG `Assert` splitting and TapTree optimization open.
3. **Verification & security accounting across fallback and rejection paths (`docs/SECURITY_ASSUMPTIONS.md`, `src/shrincvm/bitvm/taproot.py`).**

Our completed `shrincs.golf` exhaustion campaign (`c3d4f57b`, `executed` in `shrincs.golf`) mapped the exact structural, algebraic, and information-theoretic walls of stateless hash-based signatures. Translating those results into **stateful, bounded-lifetime BitVM contracts** yields seven concrete architectural takeaways:

| # | `shrincs.golf` Finding (`executed`/`derived` in `shrincs.golf`) | Direct `SHRINCVM` BitVM State-Management Action | Class |
|---|---|---|---|
| 1 | Statelessness (`2^40` positions) eats **64.8%** of signing work (`2,428k/3,745k` comps) and **67.5%** of wire bits (`14,855/22,024` bits) in `Paired2753`; stateless fallback costs `5.6x–6.7x` in `SHRINCVM-05`. | Replace the 4-leaf + stateless-fallback default with **per-contract / epoch-scoped stateful FXMSS subtrees** (isolated per funded UTXO, `component_policy = "stateful_only"` on hot BitVM paths; reserve stateless fallback strictly for delayed emergency recovery). | `proposed` |
| 2 | **Shallow/Deep Asymmetric Trees** (`deep/2 + (N - deep) = 2^{ht-1}`, `lw = (5, 6)` optimal in `c3d4f57b`) save auth-path depth on hot routes without growing worst-case root width. | Apply asymmetric shallow/deep routing to **both** (a) SHRINCS FXMSS leaf allocation (shallow leaves for normal assertions, deeper reserve subtrees for crash-stranded retries) and (b) BitVM2 `Assert` TapTrees (`taproot.py:build_taptree`: put `TAKE_TIMELOCK` and cheap `ROOT`/`EXEC`/`EQUIV` disproves shallow, `501` SHA-256 chunks deep). | `proposed` |
| 3 | **WOTS+C constant-sum (`sum(d_c) = 240`) + Schur-concavity** (`c3d4f57b`): equal widths maximize codebook; fixed sum fixes active chain evaluations to exactly **`240`** (not `480`) and eliminates checksum chains on ground commitments. | Compact `SHRINCVM`'s `480` fixed `WOTS_F` slots to **`240` exact active-step slots** in both BitVM2 (generic `(c_t, j_t)`-parameterized `WOTS_F` slots: `~2x` fewer Assert commitments & TapTree leaves) and BitVM3 (sequential-cursor oblivious `240`-block pipeline: `~43%` smaller garbled table, `~349 MiB -> ~208 MiB` derived envelope). | `proposed` / `derived` |
| 4 | **Exact `2/R` vs `1/R` ROM chain floor (`c3d4f57b`)**: exposed 1-call chain links lose `1` full bit vs 2-input Merkle nodes (`baseGuess + outBound = 2/R - 1/R^2`); untweaked `OP_SHA256` across `~18k` chains / `~269k` steps adds `~14–18` bits of classical multi-target loss without `OP_CAT`. | **Keep BitVM2 `OP_SHA256` WOTS chains at `32 B` (`256` bits)** under unmodified Bitcoin Core (zero `OP_CAT`). Do **not** shrink `Assert` vSize by truncating untweaked WOTS chains to `16 B` (`128` bits drops to `~109` classical / `~54.5` quantum bits). Shrink `Assert` via **active-slot pruning + Merkle-committed/chained Assert splitting**, not chain truncation. | `derived` |
| 5 | **Non-power-of-two FTS rings (`M != 2^B`), `L = 2/4`, and `U < 16` are closed traps (`c3d4f57b`, `12c57bbd`, `1a9c2f8b`)**: Event-B proof explosions, `+254b..+647b` discrete cost loss on `M = 64*K`, `41.9x..28,430x` load blowup on `L = 2`, `+23.5b..+57b` on `L = 4`, `halfBad` collapse on `U < 16`. | Never adopt compact non-power-of-two / FTS schemes for single-use BitVM state transitions. Where an FTS escape hatch is retained (`sl_root`), keep strictly power-of-two rings (`M = 2^B`, `L = 3`, `U >= 16`) or standard SLH-DSA with finite-state bounds. | `derived` / `proposed` |
| 6 | **Equivocation & UTXO-coupled leaf state**: `LeafJournal` currently relies solely on an off-chain `TrustedAnchor`; Bitcoin UTXO spends are consensus single-use, and `SHRINCVM-05` already proves native `Disprove_EQUIVOCATION` (`3,717 vB`). | Couple **`LeafJournal` per-UTXO deterministic leaf/subtree scoping** with an on-chain **`Disprove_SHRINCS_EQUIVOCATION` leaf** that slashes operator collateral on any two distinct transcripts signed with the same `(sf_root, leaf_index)`, converting silent leaf-reuse into an economically slashable predicate (explicitly retaining the non-bonded cross-UTXO security boundary). | `proposed` |
| 7 | **Discrete convexity & universal rejection-path resource certificates (`c3d4f57b`, `632fa12c`, `cdd599f4`)**: linear shadow prices broke down by `2x–3.5x`; `verify_cycles` / `verify_compressions` bound every malformed input; mathematical lower bounds stay separate from empirical hardware timings. | Optimize BitVM2 `Assert` splits, WOTS width `w`, and chunk grouping on the **exact discrete Bitcoin Core frontier** (`vsize <= 100 kvB`, `peak_stack <= 1000`, `push <= 520 B`), emit compile-time worst-case certificates covering **all** TapTree leaves including malformed witnesses, and separate verified script/gate bounds from fee-market/hardware calibrations. | `proposed` |

---

## 2. Detailed Technical Findings & Direct Mapping to `SHRINCVM`

### 2.1 Statelessness Tax vs. Bounded-State BitVM Contracts

- **Imported evidence (`shrincs.golf@c3d4f57b`, `executed`):**
  - `Paired2753` (`2,753 B = 22,024 bits`, `VERIFY_COMPS = 2,258`, `BUDGET_SIGN = 3,744,996`) spends **`2,428k` comps (`64.8%`)** on 4-layer WOTS hypertrees (`HT0..HT3`: `564k + 915k + 569k + 381k`), **`795k` (`21.2%`)** on FTS `clC` guards/merges, **`224k` (`6.0%`)** on `Sr[0..3]` counter search, **`182k` (`4.9%`)** on Wagner `X[0..6]`, and **`117k` (`3.1%`)** on `H_MSG` rejection (`1/newAcc = 98,957`).
  - On the wire, the 4-layer WOTS hypertree consumes `86` WOTS chains + `32` HT auth-path nodes (`14,855 / 22,024 bits = 67.5%`), all purely to provide `Z = 2.83 x 10^12` stateless tree positions for `2^40` lifetime signatures.
  - Meanwhile, `SHRINCVM-05` (`executed` / `derived` in `research/shrincvm05/REPORT.md`) shows that the `5,777 B` stateless SLH-DSA fallback explodes verification from `501` blocks (`11.43M` AND / `349.0 MiB`, `2^9` TapTree) to `2,872` blocks (`65.18M` AND / `1.94 GiB`, `2^12` TapTree).
- **Architectural consequence for `SHRINCVM` (`proposed`):**
  - A BitVM peg-in / dispute session (`Funding -> Assert -> Take | Disprove`) authorizes a **small, finite number of statements** (`1` primary claim + bounded retries/re-assertions), never `2^40` stateless messages.
  - **Recommended structure (`Per-Contract Ephemeral FXMSS Subtree`):**
    1. Derive a **contract-scoped stateful SHRINCS key/subtree** bound to `(funding_txid, funding_vout, contract_id)` with `N = 8..32` leaves (or depth-0 single-leaf WOTS+C for single-shot non-reusable BitVM instances where the funding ceremony itself binds the exact contract UTXO).
    2. Set `component_policy = "stateful_only"` (`src/shrincvm/transcript.py:67`) on the BitVM `Assert` path, removing all `2,872` stateless fallback chunks from the dispute TapTree and BitVM3 circuit.
    3. If long-lived custody recovery is required, route the stateless root (`sl_root`) exclusively to a **separate timelocked emergency recovery branch** (e.g., long CSV delay), never co-mingled into the hot `Assert` / `Disprove` dispute circuit.

### 2.2 Asymmetric Shallow/Deep Tree Routing for FXMSS State & BitVM2 TapTrees

- **Imported evidence (`shrincs.golf@c3d4f57b`, `executed`):**
  - `Paired2753` uses exact shallow/deep asymmetric hypertree packing (`htDeep` vs `htN`, invariant `deep / 2 + (N - deep) = 2^{ht-1}`) and route-weighted leaf slots (`lw = (5, 6)`, verified optimal against `(4,5)`, `(3,4)`, `(5,7)`, `(2,3)` in `audit_caps_and_wagner_2752.py`).
- **Architectural consequence for `SHRINCVM` (`proposed`):**
  1. **Asymmetric FXMSS state trees (replacing flat balanced depth-2 in `GuardedSigner`):**
     - Partition a signer's stateful tree into **shallow primary leaves** (depth `1..2`, used for expected sequential `Assert` claims; minimum `FXMSS_H` chunks on-chain) and **deeper crash-reserve subtrees** (depth `4..6`, consumed only after an interrupted burn in `LeafJournal` strands a leaf).
     - Crash-stranding a leaf during an interrupted write (`authority.py:87-102`) now falls back to a reserve stateful leaf (`+2..4` `FXMSS_H` chunks = `+45k..91k` AND gates) rather than triggering the `5,777 B` stateless fallback (`+2,371` SHA blocks = `+53.8M` AND gates!).
  2. **Frequency-weighted BitVM2 `Assert` TapTree (`src/shrincvm/bitvm/taproot.py:build_taptree`):**
     - Currently `build_taptree` builds a uniform balanced tree (`depth = 9` for `507` leaves = `321 B` control block on every spend).
     - Restructuring `Assert` into a **skewed shallow/deep TapTree** places:
       - Depth `1`: `TAKE_TIMELOCK` (happy-path honest settlement -> `65 B` control block instead of `321 B`, saving `256 B` witness / `64 vB` on every normal close; `derived`).
       - Depth `3..4`: `DISPROVE_SHRINCS_ROOT`, `DISPROVE_EQUIVOCATION`, `DISPROVE_SHRINCS_EQUIVOCATION`, and `EXEC_STEP` leaves.
       - Depth `10..11`: the `240` (or `480`) heavy `WOTS_F` SHA-256 disprove leaves (`+1..2` sibling hashes = `+32..64 B` = `+8..16 vB` on a `67,146 vB` disprove tx — negligible `< 0.03%` relative cost).

### 2.3 Exploiting WOTS+C Constant-Sum (`sum = 240`) to Halve Active `WOTS_F` Chunks & Garbled Table Size

- **Current `SHRINCVM-05` bottleneck (`executed` in `src/shrincvm/bitvm/bool_verifier.py` & `chunked_protocol.py:301-333`):**
  - `SHRINCVM-05` allocates `32 x 15 = 480` fixed `WOTS_F` slots (out of `501` total SHA-256 blocks = **95.8%** of total verifier work).
  - In `bool_verifier.py`, `480` SHA-256 blocks consume `480 x 22,696 = 10,894,080` AND gates (`~332.5 MiB` of the `349.0 MiB` Half-Gates table).
  - In `tapscript_compiler.py:774`, `compile_disprove_shrincs_f` hardcodes `(leaf_index, chain_index, step_j)` as constants, forcing `480` separate Taproot leaves and `480` `WOTS_F` intermediate-state commitments if fully unrolled into `Assert`.
- **Key structural invariant (`derived`, reinforced by `shrincs.golf` WOTS+C Schur-concavity analysis):**
  - Every valid SHRINCS stateful signature satisfies `sum_{c=0..31} digits[c] == 240` (`WOTS_C_CONSTANT_SUM`).
  - Therefore, the exact number of **active** `F` chain evaluations is a **data-independent constant**:
    $$\sum_{c=0}^{31} (15 - d_c) = 32 \times 15 - 240 = 240.$$
- **Two concrete compaction structures (`proposed` / `derived`):**
  1. **BitVM2 Generic `240`-Slot Active-Step `WOTS_F` Pipeline:**
     - Instead of `480` hardcoded `(c, j)` slots (half of which are no-op pass-throughs!), define **`240` ordered active-step slots `t = 0..239`** walking chains `c = 0..31` in canonical ascending `(c, j)` order.
     - Each slot commits `(c_t, j_t, node_in_t, node_out_t)` where `c_t` (5 bits) and `j_t` (4 bits) are 1-byte WOTS fields (only `2` message nibbles + checksum, or packed into a single 1-byte `(c_t << 4) | j_t` / 2-byte header), plus a lightweight schedule-consistency check linking `(c_t, j_t)` to `H_GRIND_AND_SUM` digits (disprovable in `< 3 kvB` without SHA-256!).
     - **Impact (`derived`):** Cuts `WOTS_F` chunks from **`480` -> `240`** (`507 -> 267` total chunks, `2^9` TapTree still holds all leaves with room for schedule checks), cutting full-DAG `Assert` intermediate-state WOTS bytes by **nearly `2x`**!
  2. **BitVM3 Exact-`240` Oblivious Sequential-Cursor Verifier:**
     - Replace the `480`-block static `WOTS_F` array in `bool_verifier.py` with **`240` SHA-256 blocks** fed by an oblivious cursor/mux driven by verified `digits[0..31]` (`sum == 240` already verified by `wots_c_sum240_check`).
     - **Derived envelope:** Eliminates `240 x 22,696 = 5,447,040` SHA-256 AND gates (`-174,305,280 B ≈ -166.2 MiB` Half-Gates table). Even budgeting `~1.0M` AND gates (`~32 MiB`) for oblivious `32`-way chain load/store + `(c_t, j_t)` schedule expansion, total verifier size drops from `11.43M` AND (`349.0 MiB`) to **`~6.5–7.0M` AND (`~200–215 MiB`)** — a **`~40%` reduction** (`derived`; requires explicit Bristol netlist compilation & differential verification in SHRINCVM-06).
- **WOTS+C vs. Checksummed WOTS for Operator Commitments (`proposed`):**
  - `chunked_protocol.py:71-140` uses classical checksummed WOTS (`w = 16`), adding `3` checksum chains (`+96 B` witness + `+99 B` pubkey pushes + shift-add script) per `16 B` or `32 B` committed value (`35` chains for `16 B`, `67` chains for `32 B`).
  - For **freely-grindeable commitment roots** (such as a Merkle `chunk_trace_root` salted with a 16-bit counter `ctr` in a 2-phase or batched `Assert`), grinding `ctr` off-chain so `sum(nibbles) == V` eliminates checksum chains and fixes exact `OP_SHA256` count to `V`. For raw deterministic intermediate SHA outputs that cannot be salted, keep checksummed WOTS (or evaluate discrete `w = 16` vs `w = 256` / mixed-width `cut` via Schur-concavity on exact Bitcoin vSize).

### 2.4 Security Floor for BitVM2 `OP_SHA256` WOTS Commitments: Why `32 B` Chains Must NOT Be Truncated Without `OP_CAT`

- **Imported evidence (`shrincs.golf@c3d4f57b`, `derived`/`verified` in Lean ROM):**
  - Any 1-call hash chain step `H: R -> R` exposed at an arbitrary offset `d_c` obeys an exact information-theoretic ROM lower bound:
    $$\mathrm{baseGuess} + \mathrm{outBound} = \frac{2}{R} - \frac{1}{R^2} \le c_E,$$
    costing **`1` full security bit** relative to 2-input Merkle nodes (`baseGuess = 1/R^2`, floor `1/R <= c_E`). Any internal Merkle node feeding step `0` of a subsequent chain also inherits the `2/R` floor.
- **Critical interaction with `SHRINCVM-05`'s stock Tapscript WOTS (`chunked_protocol.py:51-55`, `tapscript_compiler.py:257`, `derived`):**
  - Because unmodified Bitcoin Core 31.1 lacks `OP_CAT`, `emit_wots_verify` iterates **bare, untweaked `OP_SHA256`** (`SHA256^(15 - d_i)(pre_i)`).
  - Across a full `507`-chunk DAG (`~512` committed `16 B` nodes x `35` chains x `15` steps ≈ `268,800` intermediate chain links ≈ `2^{18.04}` targets, or `~142,800` links ≈ `2^{17.12}` targets after `240`-slot pruning), all WOTS chains share **one untweaked hash function**.
  - Combining untweaked multi-target inversion loss (`~17–18` bits classical, `~8.5–9` bits Grover) with the `1`-bit `2/R` chain floor:
    - **`32 B` (`256`-bit) `OP_SHA256` chains (current `SHRINCVM-05`):** `~237` classical / `~118.5` Grover bits (`derived` ideal-model margin — comfortably above `128 / 64` even with zero `OP_CAT`!).
    - **`20 B` (`160`-bit) `OP_HASH160` / truncated chains:** `~141` classical / `~70` Grover bits (tight margin, and RIPEMD-160 adds a second assumption).
    - **`16 B` (`128`-bit) truncated untweaked chains:** `~109` classical / `~54.5` Grover bits — **breaks 128/64-bit target**!
- **Architectural rule (`derived`):**
  - Under unmodified Bitcoin Core (no `OP_CAT`), **keep BitVM2 WOTS chains at full `32 B` `OP_SHA256`**. Solve `Assert` transaction size (`18,076 vB` for `11` fields -> needs splitting for `267` / `507` chunks) via **active-slot pruning (`480 -> 240`), chained `Assert-1..Assert-K` transactions, or Merkle-root trace commitments**, never by truncating untweaked WOTS chains to `16 B`.
  - If a future covenant/script soft fork adds `OP_CAT`, per-link `(contract_id, chunk_id, chain, step)` domain separation restores single-target security (still paying the `1`-bit `2/R` chain floor), making `17–20 B` chains worth re-evaluating with a fresh reduction.

### 2.5 What NOT to Build: Closed Traps from `shrincs.golf`

The `shrincs.golf` exhaustion campaign (`c3d4f57b`, `12c57bbd`, `1a9c2f8b`) empirically and algebraically closed several seductive optimizations that should **not** be re-explored in `SHRINCVM`:

1. **Non-power-of-two FTS rings (`M != 2^B`, including `M = 64 * K` and coprime rings like `M = 2,049`):**
   - Arbitrary non-power-of-two `M` triggers Event-B cross-block state explosions that blocked formal Track 1/2 verification (`FRAMEUP-05`).
   - Even when `64 | M` algebraically eliminates 2-step Event B (`verify_mult64_exact.py`), discrete HT/signing rebalancing makes `M = 640 / 704 / 768` lose **`+254` to `+647` net wire bits** (or `4.09x–177.9x` load blowup under `N_1 -> M` swaps).
2. **Altering FTS middle-round depth (`L = 2` or `L = 4`) or shrinking `U < 16`:**
   - `L = 2` suffers `41.9x..28,430x` collision-load explosion (`exp_2`, `audit_L4_and_ring_exact_smc.py`); `L = 4` loses `+23.45b..+56.95b` (`audit_L4_exact_dp.py`); `U < 16` collapses the `halfBad` exponent (`U/2 = 4` vs `8`) and blows up `1/U` pair variance (`audit_u4_u8_ruthless.py`).
3. **Applying `SmGrid` (`5 -> 8` shared-input synthesis) to WOTS `F` chains or `MERKLE_RADIX` nodes:**
   - `SmGrid` works **only** when `8` sibling calls hash the **exact same** `(tp.1, tp.2)` input with distinct tags under a relaxed `0.8 * cE` budget (`37.5%` prover SHA-256 reduction at `+1` extra verifier call on synthesized lanes).
   - It is **provably obstructed** on WOTS `F` chains (distinct per-step inputs and arbitrary verifier entry offsets `d_c`) and on `MERKLE_RADIX` nodes (`1.6 * cE > cE`). In `SHRINCVM`, reserve `SmGrid`-style batching strictly for off-chain multi-branch setup/garbling fan-in where inputs coincide, never inside WOTS chains.
4. **Over-packing `PkChain` root metadata beyond `k = 3..5` calls:**
   - Packing metadata via `k`-call root chains (`PK_R = floor(k * 256 / 135)`) yields diminishing returns past `k = 5..6` (`~2.3–3.2` total bits saved). Do not grind deep root chains to hide BitVM session metadata; commit explicit fields in canonical `Transcript` bytes instead.
5. **Linear shadow-price extrapolation:**
   - In `Paired2753`, local linear trade-offs (`3,350 comps/bit`) underestimated the discrete `-8`-bit Wagner frontier by **`~2x`** (`5,903 comps/bit` = `+47,227` comps), and `+1` WOTS chain yielded only `968 comps/bit` (`3.5x` worse). Always evaluate BitVM parameter changes (`w`, chunk batching, chained `Assert` counts) on the **exact discrete Bitcoin Core vSize / stack / gate frontier**.

### 2.6 Turning Stateful Leaf Reuse from Silent Compromise into a Slashable BitVM Predicate

- **Current open gap (`SVM05-C11-SIGNER-FRESHNESS-AND-SCHEME-PROOF`, `src/shrincvm/authority.py`, `signing.py`):**
  - `LeafJournal` requires an external monotonic `TrustedAnchor` to prevent snapshot rollback / cloned-signer leaf reuse. If a signer fails this assumption and signs two distinct transcripts `M_1 != M_2` under the same `(sf_root, leaf_index)`, WOTS+C unforgeability is broken silently.
- **Proposed BitVM-native state-management defense (`proposed`, defense-in-depth — does NOT replace durable storage!):**
  1. **Per-UTXO Key / Subtree Isolation:** Bind each SHRINCS stateful subtree (or single-leaf key) to a single funded BitVM contract outpoint `(funding_txid, funding_vout)`. Any leaf-reuse fault is cryptographically isolated to that single contract's collateral, never jeopardizing unrelated UTXOs.
  2. **On-Chain `Disprove_SHRINCS_EQUIVOCATION` Tapleaf:**
     - Add a permissionless disprove leaf on the Operator's bond / `Assert` output: if ANY watcher observes two distinct transcripts `M_1 != M_2` carrying valid SHRINCS stateful signatures with the **same `leaf_index`** under the contract's `sf_root` (or two distinct WOTS+C preimage openings at the same `(leaf_index, chain_c)` with overlapping/conflicting steps), the watcher proves equivocation in pure stock Tapscript and slashes the bond!
     - Because `SHRINCVM-05` already runs `Disprove_EQUIVOCATION` in **`3,717 vB`** (`peak_stack = 143`) and `Disprove_SHRINCS_F` in **`67,146 vB`**, checking two conflicting `WOTS_F` chain nodes under the same `(leaf_index, c)` fits well inside `< 100 kvB` standardness (indeed, if `d_1 < d_2` and `F^{d_2 - d_1}(node_1) != node_2` or two different preimages reach the same chain tip, a single SHA-256 collision/chain-divergence check or dual WOTS opening suffices).
  3. **Explicit Security Boundary (mandatory per `AGENTS.md` & `SECURITY_ASSUMPTIONS.md`):**
     - Economic slashing deters and penalizes **detectable** reuse on bonded contracts; it does **not** prevent an unbonded attacker who obtains two signatures on the same leaf from forging a third signature before slashing confirms, nor does it solve off-chain snapshot rollback by itself. Keep durable state enforcement (`SHRINCS_STATE`) and economic slashing explicitly separate in `claims.json`.

### 2.7 Verification-Resource Hygiene from `SHRINCS-LOWERBOUND-01` & `FRAMEUP-05 Gate 4`

- **Imported receipts (`632fa12c`, `cdd599f4`):**
  - `FRAMEUP-05 Gate 4` (`verify_cycles` / `verify_compressions`) proves worst-case verifier bounds across **all** inputs and oracles, including malformed witnesses and early-rejection paths.
  - `SHRINCS-LOWERBOUND-01` (`632fa12c`) proves schedule-independent work lower bounds for an abstract DAG verification model while strictly keeping hardware throughput / wall-clock calibrations outside mathematical claims.
- **Direct action for `SHRINCVM-06` (`proposed`):**
  - Extend `src/shrincvm/bitvm/tapscript_compiler.py` (`ScriptBuilder`) to emit a machine-readable **universal resource certificate** across **every** leaf in the full TapTree (both `267`-chunk active-pruned and `507`-chunk unpruned): `max_script_bytes`, `max_push_bytes <= 520`, `peak_stack <= 1000`, `max_witness_items`, and worst-case `vsize < 100 kvB` under both valid and adversarially crafted (max-length WOTS nibble `d_i = 0`) witnesses.
  - Maintain strict separation in `claims.json` between deterministic consensus/gate counts (`executed`/`derived`) and fee-market / mempool-relay / hardware-timing estimates (`model-only`/`open`).

---

## 3. Summary Table: Current `SHRINCVM-05` vs. Proposed `SHRINCVM-06` State Structures

| Dimension | `SHRINCVM-05` (`40fa08d1`, `executed`) | Proposed `SHRINCVM-06` (`proposed` / `derived`) |
|---|---|---|
| Stateful key scope | Single 4-leaf balanced depth-2 key + 5,777 B stateless fallback | Per-contract asymmetric shallow/deep FXMSS subtree (`stateful_only` hot path; stateless root isolated to delayed emergency recovery) |
| `WOTS_F` chunk count | `480` fixed `(c, j)` slots (`501` SHRINCS / `507` total chunks) | `240` exact active-step slots exploiting `sum(15 - d_c) = 240` (`~261` SHRINCS / `~267` total chunks) |
| BitVM3 Half-Gates table | `11,434,868` AND (`349.0 MiB` stateful / `1.94 GiB` stateless) | `~6.5–7.0M` AND (`~200–215 MiB` derived envelope via `240`-step oblivious cursor; stateless excluded from hot circuit) |
| `Assert` TapTree layout | Flat balanced binary tree (`depth = 9`, `321 B` control block on `Take`) | Skewed shallow/deep TapTree (`Take` at depth `1` -> `65 B` control block, `-64 vB` on every honest close) |
| BitVM2 WOTS chains | `32 B` untweaked `OP_SHA256`, `w = 16` + checksum nibbles | Keep `32 B` `OP_SHA256` (no `16 B` truncation without `OP_CAT`); test chained `Assert-1..Assert-K` + constant-sum ground root commitments |
| Leaf-reuse handling | Off-chain `LeafJournal` + external `TrustedAnchor` only | Per-UTXO isolation + on-chain `Disprove_SHRINCS_EQUIVOCATION` slashing leaf + retained durable-storage boundary |
| Resource certification | Representative 7-leaf regtest check + stack assertions | Full-tree worst-case certificate (`vsize`, `peak_stack`, `max_push`) across every leaf including `d_i = 0` worst-case witnesses |

---

## 4. Verification Status of Target Repository Before Handoff

Ran offline checks on `patrickdugan/SHRINCVM` at baseline `40fa08d1fbc5c744c146b5dc82355185da3e5ddb` (`executed`):
- `python -B -m unittest discover -s tests -v`: **89 tests discovered, 88 OK, 1 skipped** (Windows symlink privilege check in `test_bundle02.py`).
- `python -B tools/bundle05.py --check`: **PASS** (`28` files, `114,695` bytes, SHA-256 `94fa7a8295fe305575bcf5a8b184c3938a6a91b4242295f95a2ba373b5f30288`).
- All prior campaign bundles (`shrincvm01`..`shrincvm05`) remain byte-identical and untouched.
