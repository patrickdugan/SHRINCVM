# SHRINCVM-08 Proof Economics & Benchmark Frontier

- **Campaign / Module:** `SHRINCVM-08` / `PROOF_ECONOMICS_AND_BENCHMARK_FRONTIER`
- **Harness & CLI Runner:** `unified/benchmarks.py`, `research/shrincvm08/run_benchmarks.py`
- **Machine-Readable Receipt:** `research/shrincvm08/results/proof_economics.json`
- **Deterministic Consensus Digest (`SHA-256`):** `04b50c015037167f8fc9c2439479517376ab3094485d8ea704bf9498ab797a8a`
- **Pinned Baseline Stack:**
  - Bitcoin Core `31.1.0` (`310100`, isolated regtest `-listen=0 -networkactive=0 -maxconnections=0`, `rpcport=19222`, Windows x86_64 `bitcoind.exe` pin `f79eeb94...d3db77a`; Linux x86_64 pin `986e63b3...888a08`)
  - Upstream `shrincs-bip@9a04e765` (`impl/shrincs.py` SHA-256 `37fd6d8a...1e13020`)
  - Upstream `ethereum/spartan-whir@14d6da42` + `Client-Side-Proving/Plonky3@458ef546`

> **Evidence & Scope Separation (`AGENTS.md`):**
> 1. **Deterministic Consensus & Mathematical Invariants (`executed` / `derived`):** Exact byte lengths, Bitcoin witness weights (`WU` / `vB`), discrete 4,000,000-WU block capacities, SHA-256 compression counts, BitVM2 chunk counts, BitVM3 Boolean `AND`/`XOR`/`INV` gate counts, Half-Gates table sizes, and on-disk WAL/ledger/Merkle storage bytes. **Zero linear shadow-price extrapolation** is used anywhere; every multi-parameter trade-off is evaluated at exact discrete points.
> 2. **Host-Calibrated Timings & Memory (`executed`, `host_dependent: true`):** Wall-clock latencies (`ms`, median & p95) and Python heap peaks (`tracemalloc` KiB / MiB) measured on `Windows AMD64 / Python 3.12.10`. Classical BIP-340 Schnorr in `src/shrincvm/bitvm/taproot.py` uses pure-Python secp256k1 point arithmetic (zero external pip dependencies), whereas FXMSS SHA-256 uses stdlib OpenSSL-backed `hashlib.sha256`; wall-clock timings therefore reflect this pure-Python vs C-stdlib implementation split and are strictly separated from consensus invariants. All keys, proofs, and regtest transactions are public synthetic research fixtures with zero custody value.

---

## Executive Frontier Summary: Baseline vs Migrated SHRINCS-Unified Paths

| Economic Axis | Baseline / Unmigrated / Uncompacted | Migrated SHRINCS-Unified / Compacted | Exact Delta / Trade-Off | Evidence Class |
|---|---|---|---|---|
| **Wallet Hot Sign (Uncached vs Cached)** | `WALLET_SINGLE_UTXO_600` uncached: `10,206` comps / `15.54 ms` med | `FxmsTreeCache` (`624 B`): `288` comps / `0.6704 ms` med (`548 B` sig) | **`35.44x`** fewer SHA comps (**`23.17x`** host wall speedup) | `executed` |
| **Crash Recovery vs Stateless Cliff** | Stateless SLH-DSA fallback: `5,777 B` sig (`1,562 vB` P2MR), `16,581.5 ms` sign | `CONTRACT_BITVM_600` reserve escalation: `596 B` sig (`266 vB` P2MR), `2.18 ms` sign | **`9.69x`** smaller sig (**`5.87x`** smaller P2MR tx; **`6.15x`** vs `254 vB` hot) | `executed` / `derived` |
| **Unified Persistence & Safety Overhead** | Raw cached `CONTRACT_BITVM_600` sign: `0.9434 ms` med (`564 B`) | `UnifiedAuthority.sign` (WAL + lock + 3-site quorum + H-27 Merkle + fsync ledger + upstream verify): `37.87 ms` med (`564 B`) | **`+36.93 ms`** (`40.15x`) host I/O + safety overhead; **`0 B`** witness bloat | `executed` |
| **TapTree Happy-Path Close (267 Leaves)** | Balanced depth-9 `TAKE_TIMELOCK` (`321 B` CB): **`806 WU` / `202 vB`** | Huffman-skewed depth-1 `TAKE_TIMELOCK` (`65 B` CB): **`548 WU` / `137 vB`** | **`-258 WU` / `-65 vB` (`-32.18%`)**, incl. `2 WU` CompactSize saving | `executed` (Core 31.1) |
| **BitVM2 Verification DAG & Chained Assert** | Unpruned 480-slot DAG: `507` chunks; `37` Assert txs / `809,378 vB` | Compacted 240-slot DAG: `268` chunks; `23` Assert txs / `491,782 vB` | **`-47.14%`** chunks, **`-39.24%`** Assert vSize (`-317,596 vB`, `-14` txs) | `executed` / `derived` |
| **BitVM3 Oblivious Full Stateful Verifier** | SHRINCVM-05 (501 SHA blks): `11,434,868` AND / `348.96 MiB` (`557.3 ms`) | SHRINCVM-08 (260 SHA blks): `7,082,362` AND / `216.14 MiB` (`341.3 ms`) | **`-38.06%`** AND gates (**`132.82 MiB`** saved; **`-44.4%`** host RAM) | `executed` |
| **Hardware NV State Storage (`N = 1..10,000`)** | Raw 1 B/key counter array: `10,000 B` at `N=10,000` | Height-27 `StreamingHardwareStateAnchor` + `SCZ1` host compression | **`32 B` constant `O(1)`** device NV; **`153.85x–384.62x`** host compression | `executed` |
| **Multi-Tx Batch Continuity (`N = 1 -> 64`)** | Single transition: `32.0 B/tx` root, `3,507 B/tx` durable disk | 64-tx `ShrincsStateBatchV1` chain: `0.5 B/tx` root, `2,982 B/tx` durable disk | **`64x`** root amortization; `100%` sigs `< 600 B`; `7/7` invariants | `executed` |

---

## Dimension 1: Signing Latency & Signature Byte Footprint

Measured over identical deterministic payloads (`BENCH_MSG_32` for raw primitives; `BENCH_MSG_264` hashed via `DomainTag.scoped_digest` inside `UnifiedAuthority`).

### 1A. Deterministic Signature & Cache Invariants (`executed` / `derived`)

| Signing Path | Sig Bytes | Public Cache / State Bytes | Est. SHA-256 Compressions | Compression Speedup | Ratio vs `64 B` Schnorr | Ratio vs `5,777 B` Stateless |
|---|---:|---:|---:|---:|---:|---:|
| Classical BIP-340 Schnorr (`taproot.py`) | `64 B` | `0 B` | — (ECC) | — | `1.00x` | `0.011x` |
| `WALLET_SINGLE_UTXO_600` (uncached, slot 0) | `548 B` | `0 B` | `10,206` | `1.00x` | `8.56x` | `0.095x` |
| `WALLET_SINGLE_UTXO_600` (`FxmsTreeCache`, slot 0) | `548 B` | `624 B` | `288` | **`35.44x`** | `8.56x` | `0.095x` |
| `CONTRACT_BITVM_600` (`FxmsTreeCache`, primary slot 0) | `564 B` | `304 B` | `288` | **`17.31x`** | `8.81x` | `0.098x` |
| `CONTRACT_BITVM_600` (`FxmsTreeCache`, reserve slot 2) | `596 B` | `304 B` | `288` | `17.31x` | `9.31x` | `0.103x` |
| `WALLET_ACTIVE_600` (`FxmsTreeCache`, slot 0) | `580 B` | `1,136 B` | `288` | **`64.44x`** | `9.06x` | `0.100x` |
| `BXMSS_4_PROFILE` (`BdsTraversalState`, 16 leaves) | `596 B` | `140` init / `172` peak / `92` final B (vs `496 B` full) | `O(h)` (`<= 3` leaves/adv) | `O(2^h / h)` | `9.31x` | `0.103x` |
| Migrated `UnifiedAuthority.sign` (`CONTRACT_BITVM_600`) | `564 B` | `304 B` cache + `32 B` NV anchor | `288` + verify + WAL/ledger | `17.31x` (crypto) | `8.81x` | `0.098x` |
| Emergency Stateless SLH-DSA (`shrincs_sign`) | `5,777 B` | `0 B` (stateless) | `~534,000+` | — | `90.27x` | **`1.000x`** |

### 1B. Host-Calibrated Signing Latency (`executed`, `host_dependent: true`)

| Signing Path | Samples | Min (ms) | Median (ms) | p95 (ms) | Mean (ms) | Notes |
|---|---:|---:|---:|---:|---:|---|
| Classical BIP-340 Schnorr (`pure Python`) | 11 | `124.81` | `135.71` | `143.49` | `135.43` | Pure-Python secp256k1 (no C `libsecp256k1`) |
| Uncached `WALLET_SINGLE_UTXO_600` (`548 B`) | 11 | `12.15` | `15.54` | `24.34` | `17.35` | Recomputes all 19 sibling WOTS+C leaves |
| Cached `WALLET_SINGLE_UTXO_600` (`548 B`) | 25 | `0.604` | **`0.670`** | `0.870` | `0.696` | **`23.17x`** faster wall-clock than uncached |
| Cached `CONTRACT_BITVM_600` primary (`564 B`) | 25 | `0.649` | **`0.943`** | `2.218` | `1.168` | Hot BitVM2/protocol signing baseline |
| Cached `CONTRACT_BITVM_600` reserve (`596 B`) | 25 | `1.551` | `2.184` | `4.194` | `2.375` | Crash-reserve escalation (`< 600 B`) |
| Cached `WALLET_ACTIVE_600` (`580 B`) | 25 | `0.543` | `0.659` | `1.075` | `0.702` | 36-leaf active wallet (`1,136 B` cache) |
| `BXMSS_4_PROFILE` BDS sign + `advance()` (`596 B`) | 16 | `1.149` | `2.274` | `4.446` | `2.374` | Includes `O(h)` TreeHash step |
| **Migrated `UnifiedAuthority.sign` (`564 B`)** | 10 | `32.86` | **`37.87`** | `54.59` | `40.22` | **`+36.93 ms` (`40.15x`)** safety/persistence cost |
| Migrated `UnifiedAuthority.sign` idempotent retry | 25 | `12.55` | `16.77` | `27.78` | `19.08` | Lock + quorum check + WAL cache hit (**0 leaves burned**) |
| Emergency Stateless SLH-DSA (`5,777 B`) | 1 | `16,581.5` | **`16,581.5`** | `16,581.5` | `16,581.5` | Executed live via pinned `shrincs_sign`; `17,576x` slower than cached `564 B` |

**Safety-Overhead Attribution:** Moving from raw cached `fxmss_profile_sign_stateful` (`0.943 ms`) to full `UnifiedAuthority.sign` (`37.87 ms`) adds `36.93 ms` median latency—dominated by three synchronous OS disk `fsync` barriers (`ExclusiveFileLock` create/fsync/unlink, `DurableStateWAL` reserve + release `fsync`, and `PersistentKeyStateLedger` `fsync`) plus 3-site HMAC quorum sync, height-27 Merkle root streaming, and local + upstream `shrincs_verify` self-checks—while adding **zero extra signature witness bytes (`564 B` unchanged)**.

---

## Dimension 2: Verification Latency (`executed`, `host_dependent: true` + exact compression counts)

| Verifier Path | Sig Bytes | Exact Verify SHA-256 Comps | Samples | Median (ms) | p95 (ms) | Mean (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Classical BIP-340 `schnorr_verify` (`pure Python`) | `64 B` | — (ECC) | 11 | `196.07` | `367.57` | `212.98` |
| Local `fxmss_profile_verify_stateful` (`WALLET_SINGLE_UTXO_600`) | `548 B` | `253` | 25 | **`0.414`** | `0.472` | `0.418` |
| Local `fxmss_profile_verify_stateful` (`CONTRACT_BITVM_600`) | `564 B` | `254` | 25 | **`0.418`** | `0.470` | `0.393` |
| Pinned Upstream `shrincs_verify` (stateful `548 B`) | `548 B` | `253` | 25 | `2.288` | `2.736` | `2.372` |
| Pinned Upstream `shrincs_verify` (stateful `564 B`) | `564 B` | `254` | 25 | `2.227` | `2.544` | `2.236` |
| Pinned Upstream `shrincs_verify` (stateless `5,777 B`) | `5,777 B` | `~2,872` (`derived`) | 12 | `13.734` | `17.532` | `14.182` |
| **Migrated `UnifiedAuthority.verify` (`564 B` full check)** | `564 B` | `254` (local + upstream) | 25 | **`3.753`** | `9.360` | `5.494` |

`UnifiedAuthority.verify` adds `+1.526 ms` median over raw pinned upstream `shrincs_verify` (`2.227 ms -> 3.753 ms`) because it validates canonical `DomainTag` round-trip, `scoped_digest`, header/hash bindings, local FXMSS verify, and upstream `shrincs_verify` in sequence.

---

## Dimension 3: Proof Generation, Verification & Circuit / Gate Economics

### 3A. WHIR IOPP & Spartan-WHIR Economics (`executed` / `derived`)

| Proof System / Workload | Proof Bytes | Checks Passed | Prover Median (ms) | Verifier Median (ms) | Verifier p95 (ms) | Soundness / Transcript Anchor |
|---|---:|---:|---:|---:|---:|---|
| Pinned `spartan-whir@14d6da42` Control Proof (`LVSW` v1) | `1,896 B` (`474` u32) | `24` (`215` FS events) | — (pinned) | **`42.35`** | `64.28` | `proof_sha256: cdfa3cd3...ffcbda` |
| Multi-Round PoW WHIR IOPP (`num_vars=6`, `pow_bits=8`, `fold_pow=6`) | `1,864 B` proof (`2,036 B` bundle) | `23` (`6` SC, `8` PoW, `2` Merkle, `6` Horner) | **`367.45`** (`p95 384.75`) | **`47.23`** | `141.63` | JohnsonBound: `154.94 b` ext, `123.95 b` P2 classical / `82.64 b` BHT (`derived`) |

### 3B. BitVM2 DAG & Chained Assert Compaction (`executed` + `derived` discrete frontier)

| Configuration | `WOTS_F` Slots | Total DAG Chunks | Build Med (ms) | Watcher Audit Med (ms) | Chained Assert Txs (`derived`) | Total Assert vSize (`derived`) | Peak Single Tx vSize (`derived`) | Security Floor (`derived`) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Unpruned 480-slot (`w=16`, `32 B` untweaked) | `480` | `507` | `67.40` | `62.18` | `37` | `809,378 vB` | `21,885 vB` | `236.99 b` cl / `118.49 b` Gr |
| **Migrated Compacted 240-slot (`w=16`, `32 B`)** | **`240`** | **`268`** (`-47.14%`) | **`56.56`** | **`54.24`** | **`23`** (`-14`) | **`491,782 vB`** (`-39.24%`) | **`21,408 vB`** | **`237.71 b` cl / `118.86 b` Gr** |
| *Negative Control:* Compacted 240-slot (`16 B` untweaked) | `240` | `268` | — | — | `23` | `442,898 vB` | `19,280 vB` | **REJECTED** (`109.71 b` cl / `54.86 b` Gr `< 128/64`) |

### 3C. BitVM3 Oblivious Verifiers & Garbled Sub-Circuits (264 B Canonical Transcript)

| Circuit / Verifier | SHA-256 Blocks | `AND` Gates | `XOR` Gates | `INV` Gates | Half-Gates Table | Host Timing Med (ms) | Evidence Class |
|---|---:|---:|---:|---:|---:|---:|---|
| Baseline SHRINCVM-05 `verify_stateful_boolean` | `501` | `11,434,868` | `49,713,563` | `620` | `348.96 MiB` (`365,915,776 B`) | `557.28` verify | `executed` |
| **Migrated SHRINCVM-08 `BooleanShrincs240Verifier`** | **`260`** | **`7,082,362`** (`-38.06%`) | **`27,995,191`** | `22,806` | **`216.14 MiB`** (**`-132.82 MiB`**) | **`341.35`** verify | `executed` |
| *Reference Ceiling:* Stateless SLH-DSA BitVM3 Envelope | `2,872` | `65,182,912` | — | — | `1,989.22 MiB` (`9.20x` vs 240-step) | — | `derived` |
| Garbled `state_leaf_increment_slot00` | `2` | **`45,918`** | `198,493` | `514` | **`1.40 MiB`** (`1,469,376 B`) | `811.23` garble / `392.70` eval | `executed` |
| Garbled `whir_koalabear_sumcheck_add` | `0` | **`226`** | `500` | `36` | **`7,232 B`** (`0.0069 MiB`) | `3.93` garble / `2.06` eval | `executed` |

---

## Dimension 4: Batching Economics (`N in {1, 4, 16, 64}` Identical Transitions)

Executed through `UnifiedAuthority` (`CONTRACT_BITVM_600`, 3-site quorum, height-27 Merkle offload) + `StateTransitionInvariantChecker` (`INV-1`..`INV-7`) + `ShrincsStateBatchV1`:

| Batch Size `N` | Contracts Used | Total Sig Bytes (Mean B/tx) | `ShrincsStateBatchV1` Root Amortized (`B/tx`) | Height-27 Proof Wire (`B/tx`) | Device NV Anchor | On-Disk Durable (`WAL + Ledger`, `B/tx`) | Total Wall Time (ms) | Per-Transition Wall Time (ms/tx) | Export + Audit (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`1`** | 1 | `564` (`564.0`) | `32.0000` | `100.0` | `32 B` | `3,507.00` | `25.16` | `25.16` | `0.093` |
| **`4`** | 1 | `2,320` (`580.0`) | `8.0000` | `100.0` | `32 B` | `3,067.25` | `97.81` | `24.45` | `0.122` |
| **`16`** | 2 | `9,408` (`588.0`) | `2.0000` | `100.0` | `32 B` | `2,994.12` | `397.98` | `24.87` | `0.348` |
| **`64`** | 7 | `37,696` (`589.0`) | **`0.5000`** | `100.0` | **`32 B`** | **`2,982.02`** | `1,639.85` | `25.62` | `1.195` |

- **Amortization Insight:** The 32-byte `ShrincsStateBatchV1` lineage root amortizes cleanly from `32.0 B/tx` (`N=1`) to **`0.5 B/tx`** (`N=64`), and fixed registration overhead drops durable disk footprint from `3,507 B/tx` to `2,982 B/tx`. Every single transition across all 64 transitions stays strictly `< 600 B` (`564 B` primary / `596 B` reserve) with constant `32 B` hardware NV state and `~25 ms/tx` flat throughput.

---

## Dimension 5: Consensus Witness Weight (`WU` / `vB`) & Discrete Block Capacity

Discrete floor capacity per `4,000,000 WU` Bitcoin block (`floor(4,000,000 / weight_wu)`), zero linear extrapolation:

| Scenario | Category | Auth Class | Txs | Exact Weight (`WU`) | Exact `vSize` (`vB`) | Max Txs / 4M WU Block | `%` of Block | `< 100 kvB` Std? | Evidence Class |
|---|---|---|---:|---:|---:|---:|---:|---|---|
| Classical P2TR Key-Path Spend | Taproot Geometry | `classical-required` | 1 | `444` | **`111`** | `9,009` | `0.0111%` | Yes | `executed` (Dim 8) |
| **Migrated Skewed Depth-1 Take (267 leaves)** | Taproot Geometry | `hybrid` | 1 | **`548`** | **`137`** | **`7,299`** | `0.0137%` | Yes | `executed` (Dim 8) |
| Unmigrated Balanced Depth-9 Take (267 leaves) | Taproot Geometry | `hybrid` | 1 | `806` | **`202`** | `4,962` | `0.0201%` | Yes | `executed` (Dim 8) |
| P2MR `WALLET_SINGLE_UTXO_600` Hot (`548 B`) | L1 Wallet P2MR | `SHRINCS-native` (target) | 1 | `1,016` | **`254`** | `3,937` | `0.0254%` | Yes | `derived` |
| P2MR `CONTRACT_BITVM_600` Primary (`564 B`) | L1 Wallet P2MR | `SHRINCS-native` (target) | 1 | `1,032` | **`258`** | `3,875` | `0.0258%` | Yes | `derived` |
| P2MR `WALLET_ACTIVE_600` Primary (`580 B`) | L1 Wallet P2MR | `SHRINCS-native` (target) | 1 | `1,048` | **`262`** | `3,816` | `0.0262%` | Yes | `derived` |
| P2MR `CONTRACT_BITVM_600` Reserve (`596 B`) | L1 Wallet P2MR | `SHRINCS-native` (target) | 1 | `1,064` | **`266`** | `3,759` | `0.0266%` | Yes | `derived` |
| P2MR `WALLET_SINGLE_UTXO_600` Reserve (`660 B`) | L1 Wallet P2MR | `SHRINCS-native` (target) | 1 | `1,128` | **`282`** | `3,546` | `0.0282%` | Yes | `derived` |
| P2MR Emergency Stateless SLH-DSA (`5,777 B`) | L1 Wallet P2MR | `SHRINCS-native` (target) | 1 | `6,245` | **`1,562`** | `640` | `0.1561%` | Yes | `derived` |
| Ark Unilateral CSV Exit | Protocol Settle | `hybrid` | 1 | `580` | **`145`** | `6,896` | `0.0145%` | Yes | `executed` (`ark.json`) |
| Ark Atomic Forfeit (with Connector) | Protocol Settle | `hybrid` | 1 | `943` | **`236`** | `4,241` | `0.0236%` | Yes | `executed` (`ark.json`) |
| Rubin 16-bit Lamport State Transition | Protocol Settle | `hybrid` | 1 | `2,398` | **`600`** | `1,668` | `0.0599%` | Yes | `executed` (`rubin_state.json`) |
| Rubin 6-Key WOTS Laddered Transition | Protocol Settle | `hybrid` | 1 | `11,352` | **`2,838`** | `352` | `0.2838%` | Yes | `executed` (`rubin_state.json`) |
| SatsHedgeZero LN-DLC Coop Close | Protocol Settle | `classical-required` | 1 | `784` | **`196`** | `5,102` | `0.0196%` | Yes | `executed` (`ln_dlc.json`) |
| SatsHedgeZero LN-DLC PQ 3-of-5 CET | Protocol Settle | `hybrid` | 1 | `1,374` | **`344`** | `2,911` | `0.0343%` | Yes | `executed` (`ln_dlc.json`) |
| SatsHedgeZero LN-DLC 0-Delay Penalty Sweep | Protocol Dispute | `hybrid` | 1 | `613` | **`154`** | `6,525` | `0.0153%` | Yes | `executed` (`ln_dlc.json`) |
| UTXORef Cooperative Settlement | Protocol Settle | `hybrid` | 1 | `819` | **`205`** | `4,884` | `0.0205%` | Yes | `executed` (`utxoref.json`) |
| UTXORef Gate Fraud Disprove | Protocol Dispute | `hybrid` | 1 | `975` | **`244`** | `4,102` | `0.0244%` | Yes | `executed` (`utxoref.json`) |
| **WHIR KoalaBear Sumcheck Disprove** | Protocol Dispute | `SHRINCS-native` | 1 | **`6,868`** | **`1,717`** | **`582`** | `0.1717%` | Yes | `executed` (Dim 8) |
| **64-Rd `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION`** | Protocol Dispute | `SHRINCS-native` | 1 | **`261,687`** | **`65,422`** | **`15`** | `6.5422%` | Yes | `executed` (Dim 8) |
| 64-Rd `u4` SHA-256 `DISPROVE_WHIR_MERKLE_SHA256` | Protocol Dispute | `SHRINCS-native` | 1 | `275,760` | **`68,940`** | `14` | `6.8940%` | Yes | `executed` (`whir_verifier.json`) |
| BitVM2 Chained Assert (Unpruned 480-slot) | BitVM2 Graph | `hybrid` | 37 | `3,237,512` | `809,378` | `1` graph/blk | `80.94%` | Yes (`<=21.9 kvB/tx`) | `derived` |
| **BitVM2 Chained Assert (Compacted 240-slot)** | BitVM2 Graph | `hybrid` | **23** | **`1,967,128`** | **`491,782`** | **`2` graphs/blk** | **`49.18%`** | Yes (`<=21.4 kvB/tx`) | `derived` |

**Exact Consensus Detail on Balanced Depth-9 Take (`202 vB` vs `201 vB` naive estimate):** Moving `TAKE_TIMELOCK` from balanced depth 9 (`321 B` control block) to skewed depth 1 (`65 B` control block) saves not only `256 B` of Merkle sibling hashes, but also **`2 B` of Bitcoin witness CompactSize framing** (`321 > 252` uses a 3-byte `0xfd` varint vs 1-byte varint for `65 <= 252`), yielding **`258 WU` / `65 vB` (`-32.18%`)** live on Bitcoin Core 31.1!

---

## Dimension 6: Peak Host RAM (`tracemalloc`, `executed`, `host_dependent: true`)

| Workload | Peak Bytes | Peak KiB | Peak MiB | Notes |
|---|---:|---:|---:|---|
| `cached_signing_contract_bitvm_600` | `5,983 B` | **`5.84 KiB`** | `0.0057 MiB` | Sub-6 KiB Python heap for cached hot signing |
| `fxmss_keygen_contract_bitvm_600` | `6,733 B` | `6.58 KiB` | `0.0064 MiB` | 10-leaf tree keygen |
| `fxmss_keygen_wallet_single_utxo_600` | `8,063 B` | `7.87 KiB` | `0.0077 MiB` | 20-leaf asymmetric wallet keygen |
| `bitvm2_unpruned_507_watcher_audit_only` | `38,084 B` | `37.19 KiB` | `0.0363 MiB` | Pre-built 507-chunk watcher scan only |
| `bitvm2_compacted_268_watcher_audit_only` | `51,065 B` | `49.87 KiB` | `0.0487 MiB` | Includes `verify_active_240_schedule` expected list |
| **`bitvm3_migrated_240step_oblivious_verify`** | `65,312 B` | **`63.78 KiB`** | `0.0623 MiB` | **`-44.38%`** peak RAM vs 501-block baseline (`114.68 KiB`) |
| `bitvm3_baseline_501blk_oblivious_verify` | `117,437 B` | `114.68 KiB` | `0.1120 MiB` | SHRINCVM-05 fixed 480-slot evaluator |
| `whir_multiround_verify` (`num_vars=6`) | `73,551 B` | `71.83 KiB` | `0.0701 MiB` | Multi-round PoW WHIR IOPP verifier |
| `whir_control_verify` (`1,896 B`) | `99,779 B` | `97.44 KiB` | `0.0952 MiB` | Pinned `spartan-whir@14d6da42` verifier |
| `whir_multiround_prove` (`num_vars=6`) | `170,920 B` | `166.91 KiB` | `0.1630 MiB` | Full pure-Python NTT + Merkle + PoW prover |
| **`unified_authority_64tx_batch`** | `625,482 B` | **`610.82 KiB`** | `0.5965 MiB` | 7 contracts, 64 transitions, WAL, quorum, H-27 Merkle, ledger |
| `bitvm2_unpruned_480_dag_build_and_audit` | `683,737 B` | `667.71 KiB` | `0.6521 MiB` | Full 507-chunk Assert build + watcher audit |
| `bitvm2_compacted_240_dag_build_and_audit` | `770,827 B` | `752.76 KiB` | `0.7351 MiB` | Adapter materializes 507 chunks before compacting to 268 |

*Transparency Note on `bitvm2_compacted_240_dag_build_and_audit`:* `state/bitvm_bridge.py::build_compacted_240_dag` currently wraps `build_honest_chunks` first and then filters to 240 active slots + `ActiveWotsSlot` objects, so Python's temporary peak heap is `752.76 KiB` vs `667.71 KiB` during construction even though the resulting compacted DAG is 47.14% smaller (`268` vs `507` chunks) and saves `317,596 vB` on L1.

---

## Dimension 7: State-Storage Growth Across Discrete Scales (`executed`)

### 7A. Counter & Offload Scaling (`N in {1, 10, 100, 1000, 10000}` Keys)

| Keys `N` | Raw Counters (`B`) | `SCZ1` Sparse 1% (`B` / Ratio) | `SCZ1` Dense UXMSS (`B` / Ratio) | Height-27 Device NV Anchor (`B`) | Height-27 Opening Proof Wire (`B`) | Zero Pointers / Literal Hashes |
|---:|---:|---:|---:|---:|---:|---:|
| `1` | `1 B` | `17 B` (`0.06x`) | `17 B` (`0.06x`) | **`32 B`** | `100 B` | `27` / `0` |
| `10` | `10 B` | `19 B` (`0.53x`) | `19 B` (`0.53x`) | **`32 B`** | `100 B` | `27` / `0` |
| `100` | `100 B` | `19 B` (`5.26x`) | `27 B` (`3.70x`) | **`32 B`** | `100 B` | `27` / `0` |
| `1,000` | `1,000 B` | `24 B` (`41.67x`) | `33 B` (`30.30x`) | **`32 B`** | `224 B` | `23` / `4` |
| `10,000` | `10,000 B` | **`26 B` (`384.62x`)** | **`65 B` (`153.85x`)** | **`32 B` (`O(1)`)** | `348 B` | `19` / `8` |

### 7B. Per-Key Public Cache / Traversal Footprints & Measured Durable WAL/Ledger Slope

- **Public Tree Caches (`FxmsTreeCache`, zero secret material):** `CONTRACT_BITVM_600` = **`304 B`**, `WALLET_SINGLE_UTXO_600` = **`624 B`**, `WALLET_ACTIVE_600` = **`1,136 B`**, `BXMSS_4_PROFILE` full cache = `496 B` vs `BdsTraversalState` = **`140 B` init / `172 B` peak / `92 B` final** (`-65.3%` peak, `-81.5%` final vs full cache).
- **On-Disk Durable Growth (`WALLET_BIPOLAR_DEEP` through `UnifiedAuthority`, `ledger_register_overhead = 620 B`):**

| Signed Transitions | On-Disk `DurableStateWAL` (`B`) | On-Disk `PersistentKeyStateLedger` (`B`) | Combined Durable Disk (`B`) |
|---:|---:|---:|---:|
| `1` | `1,678 B` | `1,801 B` | `3,479 B` |
| `10` | `18,327 B` | `12,455 B` | `30,782 B` |
| `100` | `187,088 B` | `119,339 B` | `306,427 B` |
| **Measured Steady-State Slope (`N=10 -> 100`)** | **`1,875.12 B/tx`** | **`1,187.60 B/tx`** | **`3,062.72 B/tx`** |

---

## Dimension 8: Live Isolated Bitcoin Core 31.1.0 Regtest End-to-End Settlement (`rpcport=19222`)

Executed against pinned `bitcoind` (`version=310100`, `networkactive=False`, `connections=0` before & after, `3` independent funded trials per scenario, `2` live negative controls rejected):

| Settlement Scenario | Consensus Weight (`WU`) | Exact `vSize` (`vB`) | Max Txs / Block | TX Build Med (ms) | `testmempoolaccept` Med (ms) | `generateblock` Med (ms) | **Core 31.1 Node Med (ms)** | End-to-End Med / p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Classical P2TR Key-Path Spend | `444` | **`111`** | `9,009` | `145.13`* | `2.46` | `25.88` | **`28.61`** | `173.64` / `176.97` |
| Unmigrated Balanced Depth-9 Take (267 leaves) | `806` | **`202`** | `4,962` | `130.91`* | `17.20` | `3.43` | **`24.46`** | `155.37` / `157.85` |
| **Migrated Skewed Depth-1 Take (267 leaves)** | **`548`** | **`137`** | **`7,299`** | `127.76`* | `14.28` | `18.29` | **`28.23`** | `155.69` / `155.99` |
| **Migrated WHIR Sumcheck Disprove (64 leaves)** | **`6,868`** | **`1,717`** | **`582`** | **`0.12`** | **`3.04`** | **`4.46`** | **`7.88`** | **`8.06`** / `31.14` |
| **Migrated 64-Rd `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION`** | **`261,687`** | **`65,422`** | **`15`** | **`0.91`** | **`62.37`** | **`17.69`** | **`80.05`** | **`81.42`** / `91.51` |

*\*TX Build Calibration Note:* Scenarios 1–3 invoke pure-Python BIP-340 `schnorr_sign` (`~128–145 ms`), whereas Scenarios 4–5 are **permissionless zero-`OP_CHECKSIG` Watcher disproves** requiring `< 1 ms` transaction assembly (`0.12 ms` and `0.91 ms`). On Bitcoin Core 31.1's native C++ consensus engine (`testmempoolaccept + generateblock`), even the full `260 KB` 64-round `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION` script validates and mines in **`80.05 ms` median** (and WHIR KoalaBear sumcheck disprove in **`7.88 ms` median**), comfortably below Core 31.1's `100 kvB` standardness ceiling.

**Live Negative Controls Verified Rejected on Core 31.1 (`rpcport=19222`):**
1. `CTRL_PREMATURE_CSV_TAKE` (`137 vB`, mined at +4 < 10 CSV blocks): **REJECTED** (`non-BIP68-final`).
2. `CTRL_FORGED_SHRINCS_EQUIV_PREIMAGE` (`65,422 vB`, forged 16 B preimage against real on-chain Assert): **REJECTED** (`mempool-script-verify-flag-failed: Script evaluated without error but finished with a false/empty top stack element`).

---

## Discrete Pareto Trade-Offs & Remaining Consensus Boundaries

1. **Optimistic vs Direct L1 PQ Settlement:** Under unmodified Bitcoin Core 31.1, BitVM2 optimistic settlement keeps the happy path at **`137 vB`** (`7,299` tx/block via skewed depth-1 Take) while isolating worst-case fraud enforcement to rare **`1,717 vB`** (WHIR sumcheck) or **`65,422–68,940 vB`** (64-round `u4` SHA-256 equivocation/Merkle) single-tx disproves—all strictly `< 100 kvB` standard. Direct L1 PQ wallet spends via BIP-360 `P2MR` + BIP-363 `OP_CHECKSHRINCS` occupy the middle Pareto point at **`254–282 vB`** (`2.29x` classical P2TR, `6.15x` smaller than stateless SLH-DSA).
2. **Compaction Pareto Dominance:** Active-240 WOTS+C compaction strictly dominates the unpruned 480-slot design across every consensus and cryptographic metric simultaneously—cutting BitVM2 chunks `-47.14%`, chained Assert vSize `-39.24%` (`-317,596 vB`, doubling block throughput from 1 to 2 Assert graphs per block), BitVM3 `AND` gates `-38.06%` (`-132.82 MiB`), and improving untweaked multi-target security (`237.71 b` vs `236.99 b` classical) without weakening the `32 B` untweaked digest floor.
3. **Explicit Residual Boundaries (`open`):** Eliminating the final classical BIP-341 key-path (`111 vB`) and presigning Schnorr assumptions requires keypath-less L1 output/covenant soft forks (`BIP-360 P2MR` + `OP_CTV`/`OP_TEMPLATEHASH`), while eliminating whole-disk rollback requires hardware monotonic NV counters (`32 B` streaming root anchor) qualified on physical secure elements.
