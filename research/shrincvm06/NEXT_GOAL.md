# SHRINCVM-06: Improved BitVM State-Management Structures with SHRINCS Keys

Read [`AGENTS.md`](../../AGENTS.md), [`research/shrincvm05/REPORT.md`](../shrincvm05/REPORT.md), and [`HANDOFF_FROM_SHRINCS_GOLF.md`](HANDOFF_FROM_SHRINCS_GOLF.md) before changing code. Start from the verified `research/shrincvm-05-bitvm` baseline (`40fa08d1fbc5c744c146b5dc82355185da3e5ddb`) or this handoff branch, keep all `shrincvm01`–`shrincvm05` receipts and replay archives byte-identical, and store new artifacts under `research/shrincvm06/`.

## Mission

Translate the proven cryptographic and cost-frontier lessons from `patrickdugan/shrincs.golf` (`c3d4f57b`, `632fa12c`, `cdd599f4`) into concrete, reproducible **state-management improvements** for SHRINCS-BitVM across signer state, BitVM2 TapTree / `Assert` state commitments, and BitVM3 oblivious verification.

## Prioritized Work Order (Execute in Order)

1. **Per-Contract Asymmetric Stateful Tree & `LeafJournal` Isolation (`src/shrincvm/authority.py`, `signing.py`)**
   - Extend the finite state model to support **contract-scoped asymmetric shallow/deep FXMSS leaf schedules** (shallow primary leaves for expected sequential claims + deeper crash-stranding reserve leaves, avoiding stateless fallback on single-leaf crash stranding).
   - Bind `(funding_txid, funding_vout, contract_id)` into key/subtree scope and enforce `component_policy = "stateful_only"` on hot BitVM dispute sessions while routing `sl_root` strictly to a separate delayed recovery policy.
   - Add negative controls for cross-contract leaf reuse, crash-stranded fallback to reserve leaf (without hitting stateless), and stale-checkpoint rollback.

2. **Exact-`240` Active-Slot WOTS+C Compaction (BitVM2 + BitVM3 Preflight)**
   - Exploit SHRINCS WOTS+C's constant-sum invariant (`sum(15 - d_c) == 240`) to compact the `480` fixed `WOTS_F` slots in `src/shrincvm/bitvm/chunked_protocol.py` into **`240` ordered active-step slots** plus a lightweight schedule-consistency check against `H_GRIND_AND_SUM`.
   - Measure exact BitVM2 `Assert` witness-size reduction (preserving full **`32 B` `OP_SHA256` WOTS chains** — do **not** truncate untweaked chains to `16 B` without `OP_CAT`) and compile a full chained `Assert-1..Assert-K` split plan keeping every transaction `< 100 kvB` standardness.
   - Prototype and differentially test the **BitVM3 `240`-block sequential-cursor oblivious WOTS+C subcircuit** in `bool_verifier.py` (comparing exact AND/XOR/INV counts and derived Half-Gates table bytes against the `11,434,868`-AND / `349.0 MiB` SHRINCVM-05 baseline).

3. **Skewed Shallow/Deep BitVM2 TapTree & Universal Worst-Case Resource Certificate (`taproot.py`, `tapscript_compiler.py`)**
   - Add a weighted/asymmetric `build_asymmetric_taptree` builder placing `TAKE_TIMELOCK` at depth `1` (saving `256 B` control block / `64 vB` on happy-path settlement), cheap `ROOT`/`EXEC`/`EQUIV` disproves shallow, and heavy SHA-256 `Disprove` leaves deep.
   - Emit a deterministic compile-time resource certificate across **every** leaf in the full TapTree checking `max_push <= 520 B`, `peak_stack <= 1000`, and worst-case `vsize < 100 kvB` including worst-case `d_i = 0` WOTS witnesses and malformed rejection paths.

4. **On-Chain `Disprove_SHRINCS_EQUIVOCATION` Slashing Leaf (Native Core 31.1 Regtest)**
   - Compile and test a permissionless pure-Tapscript leaf that slashes operator collateral when given two distinct signed transcripts / conflicting WOTS+C openings reusing the same `(sf_root, leaf_index)`.
   - Exercise positive slash and honest-operator rejection controls on pinned, isolated Bitcoin Core 31.1 regtest (`-networkactive=0`), explicitly documenting the residual security boundary (slashing penalizes detected bonded reuse; it does not eliminate off-chain durable-state requirements or the BIP 341 key-path ECC residual).

5. **Discrete Parameter Frontier Audit (No Linear Extrapolation)**
   - Measure exact discrete vSize / tx-count / stack / gate points across candidate BitVM2 `Assert` chunkings and `w in {4, 16}` WOTS commitments (including constant-sum ground commitments for salted `chunk_trace_root` vs. checksummed WOTS for raw intermediate hashes).
   - Preserve all negative measurements and keep mathematical/consensus bounds strictly separate from fee-market or hardware calibrations in `research/shrincvm06/claims.json`.

## Explicit Exclusions & Resource Bounds

- **Do not** adopt non-power-of-two FTS rings (`M != 2^B`), `L = 2/4` middle rounds, `U < 16`, `SmGrid` inside WOTS chains, or `16 B` untweaked `OP_SHA256` WOTS chain truncation.
- **Compute bounds:** CPU only, at most 2 workers, `<= 2 GiB` RSS, `<= 60` minutes campaign CPU. No funded transactions, no live network peers, no production keys.
- **Acceptance:** All existing `shrincvm01`–`shrincvm05` tests and `bundle05.py --check` remain green; new unit tests, deterministic JSON receipts, `claims.json` with explicit `AGENTS.md` evidence classes, and a verified `shrincvm06-replay.zip` archive pushed to a research branch with commit-pinned GitHub URIs.
