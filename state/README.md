# `/state` — SHRINCS ~600-Byte Post-Quantum Wallet State Management Toolkit

Zero-dependency Python 3.11+ library, CLI, and reference specifications enabling Bitcoin wallets, hardware-wallet hosts, custodians, and BitVM operators to adopt **~548–612 byte (~600 B) stateful SHRINCS signatures** safely (BIP-363 v0.2.0, pinned `SHRINCS/shrincs-bip@9a04e765`).

See [`SURVEY.md`](SURVEY.md) and [`bibliography.json`](bibliography.json) for the complete collated survey of Delving Bitcoin threads, Blockstream Research publications, Yukon (`shrincs.golf`) structural findings, and BitVM2/BitVM3 ZK enforcement proofs.

---

## Why This Folder Exists

In BIP-363 (`SHRINCS v0.2.0`), a single 48-byte public key (`pk_seed || sl_root || sf_root`) supports two paths:

- **Stateful FXMSS (`WOTS+C`):** **`548–596 B`** on shallow leaves (`254–266 vB` under BIP-360 P2MR, `<= 256` cached SHA-256 verify compressions, **`2.6–64 ms`** hardware-wallet signing with tree caching).
- **Stateless SLH-DSA fallback (`2^40` budget):** **`5,777 B`** (`1,562 vB` P2MR, `~10×` larger, `4.65–8.42 s` hardware signing), always available after static seed restoration.

Because reusing a stateful WOTS+C leaf across two distinct messages breaks unforgeability, safe wallet adoption requires coordinated engineering across **tree geometry**, **derivation & seed restore**, **Store-then-Sign persistence**, **hardware state offloading**, **caching**, and **on-chain/BitVM accountability**.

---

## Architecture & Module Map

| Module | What It Provides | Key Sources Synthesized |
|---|---|---|
| [`profiles.py`](profiles.py) | Curated ~600 B **Asymmetric Shallow/Deep FXMSS** profiles (`WALLET_SINGLE_UTXO_600`, `CONTRACT_BITVM_600`, `WALLET_ACTIVE_600`, `WALLET_BIPOLAR_DEEP`) + standard `UXMSS`/`BXMSS`, Kraft-McMillan completeness verifier, **100% upstream-`shrincs_verify`-compatible** keygen/sign/verify, Waystone P2MR weight pricing (`W = 468 + S`), and Yukon closed-trap / `2/R` untweaked WOTS safety auditor. | `SHRINCS.md`, `shrincs.golf@c3d4f57b`, Delving #3977 |
| [`derivation.py`](derivation.py) | Deterministic seed derivation binding `(network, subaccount_id, sf_structure)` into key identity; **256-bit random recovery subaccounts** (`m/360'/.../g1'/g2'` display projection) + seed-masked & HMAC-authenticated `OP_RETURN` announcements + **6-confirmation receive gate**; **`O(1)` self-explaining `pk_seed` reverse lookup** (zero extra witness bytes, gated by BXMSS depth DoS policy). | Delving #3583, #3666, #3810 |
| [`merkle_offload.py`](merkle_offload.py) | **Packed Sparse Merkle State Tree** (`p = 32` 1-byte counters/leaf, `Z[0..H]` zero-subtree pointers), **`O(1)`-RAM `StreamingHardwareStateAnchor`** holding only a 32-byte NV root, and lossless UXMSS counter compression (`SCZ1`: zero-RLE + zlib). | `SHRINCS/docs/state.md` |
| [`storage.py`](storage.py) | `fsync`'d append-only **`DurableStateWAL`** + atomic `O_CREAT\|O_EXCL` lockfile preventing concurrent signing, strict **Store-then-Sign** `SigningLease`, **per-UTXO / per-contract `ContractScope`** isolation, crash-stranded leaf escalation into asymmetric reserve subtrees, exact-message idempotent retry cache, and **authenticated `n`-site `RedundantStateQuorum`**. | `SHRINCS.md`, `docs/state.md`, Delving #3808, `SHRINCVM-02` |
| [`caching.py`](caching.py) | Public **`FxmsTreeCache`** (`304–1,008 B` for ~600 B asymmetric/UXMSS trees, zero secret material) and compact **`O(h)` `BdsTraversalState`** for deeper balanced `BXMSS` trees. | Blockstream Aug/Dec 2026 (`361×`), Delving #3809 (`701×`) |
| [`wallet.py`](wallet.py) | Turnkey **`ShrincsWalletStateManager`** (genesis creation, static-seed restore, crash recovery, Merkle anchor & quorum sync), **`PsbtAllOrNoneCoordinator`** (`PSBT_GLOBAL_SIGN_ALL_METHODS_OR_NONE`), **`shrimps_tier_advisor`** (3-tier SHRINCS + SHRIMPS + Stateless multi-device policy), and **`detect_shrincs_equivocation`**. | Delving #2355, #3666, #3864 |
| [`bitvm_bridge.py`](bitvm_bridge.py) | **`ShrincsStateBatchV1`** ordered continuity commitment (`WHIR-SHARD-02` pattern); **BitVM3 garbled monotonic state-leaf increment circuit**; **Exact-`240` active-slot WOTS+C compaction** (BitVM2 `507 -> 268` chunks + BitVM3 `240`-step oblivious sequential-cursor verifier); **skewed shallow/deep TapTree** (`TAKE_TIMELOCK` at depth 1, `-64 vB`/close) + **universal worst-case resource certificate**; **on-chain Bitcoin Core 31.1 `Disprove_SHRINCS_EQUIVOCATION`** 1-block SHA-256 slashing leaf; discrete parameter frontier auditor. | `SHRINCVM-05`, `HANDOFF_FROM_SHRINCS_GOLF.md`, `whir-bitvm`, `garbled-snark-verifier` |
| [`SURVEY.md`](SURVEY.md) / [`bibliography.json`](bibliography.json) | Collated state-of-the-art literature survey and 31-entry URL/commit-pinned bibliography. | Delving Bitcoin, Blockstream Research, BIP-363, Yukon |

---

## Curated ~600-Byte Asymmetric FXMSS Profiles (100% Upstream `shrincs_verify` Compatible)

Because BIP-363's FXMSS verifier (`shrincs_verify`) takes `(leaf_height, leaf_index)` directly from the signature without committing to tree shape in the public key, wallets can pair ultra-compact shallow leaves with a deeper crash-reserve subtree under the **same `sf_root`**:

| Profile | Primary Leaves (Size) | Crash/RBF Reserve Leaves (Size) | Total Leaves | Full Tree Cache | 1-in 1-out P2MR vSize |
|---|---|---|---:|---:|---:|
| **`wallet-single-utxo-600`** | `4` (`548, 564, 580, 596 B`) | `16` (`660 B`) | `20` | `624 B` | `254–266 vB` hot (`282 vB` reserve) |
| **`contract-bitvm-600`** | `2` (`564 B`) | `8` (`596 B`) | `10` | `304 B` | `258 vB` hot (`266 vB` reserve) |
| **`wallet-active-600`** | `4` (`580 B`) | `32` (`628 B`) | `36` | `1,136 B` | `262 vB` hot (`274 vB` reserve) |
| **`wallet-bipolar-deep`** | `2` (`564 B`) | `128` (`660 B`) | `130` | `4,144 B` | `258 vB` hot (`282 vB` reserve) |

---

## Quickstart

### Python API (Zero External Dependencies)

```python
from pathlib import Path
from state import (
    ContractScope,
    ShrincsWalletStateManager,
    WALLET_SINGLE_UTXO_600,
)

# 1. Create fresh wallet (genesis subaccount 0, ~548-596 B hot path + 16 crash-reserve leaves)
wallet = ShrincsWalletStateManager(
    master_seed=b"\x01" * 32,  # replace with CSRNG seed in production
    state_dir=Path("./wallet_state"),
    network="regtest",
    default_profile=WALLET_SINGLE_UTXO_600,
)

# 2. Derive a fresh per-UTXO address (O(1) reverse-lookupable from pubkey[:16])
addr = wallet.derive_receive_address()
scope = ContractScope(
    network="regtest",
    funding_txid="11" * 32,
    funding_vout=0,
    contract_id="utxo-0001",
    component_policy="stateful_only",
)

# 3. Store-then-Sign (~548 B first spend, fsync'd WAL + 32 B hardware Merkle root update)
outcome = wallet.sign_spend(addr.key_id, b"canonical-sighash-or-transcript", b"SHRINCS:tx:v1", scope)
assert outcome.signature_bytes == 548

# 4. Restoring from a static seed NEVER restores counters:
#    spins up a fresh 256-bit subaccount, waits 6 confs before vending fresh receive addresses,
#    and signs legacy coins statelessly while sweeping change back into the ~600 B stateful path!
restored = ShrincsWalletStateManager.restore_from_seed(
    master_seed=b"\x01" * 32,
    state_dir=Path("./restored_state"),
    network="regtest",
)
```

### CLI Utility

```sh
python -B -m state profiles
python -B -m state demo-wallet
python -B -m state frontier
python -B -m state security-check --wots-chain-bytes 32
python -B -m state security-check --wots-chain-bytes 16   # exits 2 (unsafe untweaked truncation)
```

---

## Explicit Security & Deployment Boundaries

Following [`AGENTS.md`](../AGENTS.md) and [`docs/SECURITY_ASSUMPTIONS.md`](../docs/SECURITY_ASSUMPTIONS.md):

1. **Local filesystem WAL vs. snapshot rollback:** `DurableStateWAL` enforces atomic single-host `Store-then-Sign` and prevents concurrent races, but **cannot alone detect whole-disk VM/OS snapshot rollback**. Production custody requires anchoring `WalCheckpoint` / `StreamingHardwareStateAnchor` in rollback-resistant hardware (TPM NV monotonic counter, secure element, or HSM) or an authenticated `RedundantStateQuorum` containing at least one rollback-resistant site.
2. **On-chain `Disprove_SHRINCS_EQUIVOCATION` slashing:** Converts detectable leaf reuse on bonded contracts into a 1-block SHA-256 on-chain slash (`~67 kvB` on unmodified Bitcoin Core 31.1), but is **defense-in-depth** — it does not prevent an unbonded attacker from forging before slashing confirms, nor eliminate BIP-341's secp256k1 key-path residual without a keypath-less covenant output (e.g., BIP-360 P2MR).
3. **Reference status:** All synthetic seeds and test vectors are public non-custody fixtures. Formal QROM multi-user security reductions for SHRINCS v0.2.0 and production hardware qualification remain open upstream obligations.
