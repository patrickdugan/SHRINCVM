# `protocols/` — SHRINCVM-07 Protocol Recreations & WHIR Verifier Port

Zero-dependency implementations of five Bitcoin smart-contract, scaling, and post-quantum verification architectures rebuilt natively on **SHRINCVM**, **SHRINCS** stateful PQ signatures (`state/` asymmetric FXMSS profiles `< 600 B`, `DurableStateWAL`, `ShrincsStateBatchV1`), and **unmodified Bitcoin Core 31.1.0** Taproot/Tapscript (`src/shrincvm/bitvm/`).

| Subpackage | Architecture Recreated / Ported | Primary Source / Reference | Core 31.1 Regtest Checks | Unit Tests |
|---|---|---|---:|---:|
| [`protocols/rubin_state`](rubin_state/README.md) | Jeremy Rubin Taproot state scripts (`OP_SHA256` bitwise Lamport + laddered WOTS + SHRINCS equivocation bond) | `rubin.io` (`signing-5-bytes`, `quantum-bitcoin`, `csfs-ctv-rekey-symmetry`, `csfs-fun`) | `17/17` (`7` mined, `9` rejected, `1` BIP-341 ctrl) | `5/5` |
| [`protocols/ark`](ark/README.md) | Ark VTXO pool, binary tree unroll, atomic connector forfeits, OOR lineage, expiry sweep, VHTLC, double-forfeit slash | `vtxo-exit-proof`, `vtxo-claim-export`, `arke`, `ark-lightning-boundary` | `24/24` (`15` mined, `9` rejected) | `5/5` |
| [`protocols/ln_dlc`](ln_dlc/README.md) | SatsHedgeZero synthetic-USD LN-DLC (`round_half_even`, dyadic CET compression, 3-of-5 SHRINCS oracle, revocation penalty) | `SatsHedgeZero` (`shz-margin`, `shz-dlc`, `shz-hdc`, `shz-pq`, `shz-pq-channel`) | `16/16` (`8` mined, `8` rejected) | `7/7` |
| [`protocols/utxoref`](utxoref/README.md) | UTXORef V1 Sweep Referee + V2 signed state checkpoint, `PublicTraceV2`, `TaprootReserveVault`, SHRINCS equivocation slash | `UTXO-Ref` (`df997c3`, `5bd12b0`, `1e703f2`) | `17/17` (`8` mined, `9` rejected) | `6/6` |
| [`protocols/whir_verifier`](whir_verifier/README.md) | WHIR IOPP verifier (KoalaBear `F_p`, Quintic `F_{p^5}`, Plonky3 Poseidon2 width-16/24) + BitVM2/3 SHRINCS bridge | `whir-bitvm`, `spartan-whir@14d6da42`, `Plonky3@458ef546`, `SatsHedgeZero-whir-prod@c6e99c5` | `14/14` (`9` mined incl. `1` BIP-341 ctrl, `4` rejected, `5` Asserts) | `7/7` |

## Shared SHRINCVM Primitives Used Across All Five Subsystems

- **Stateful ~600 B SHRINCS Authorization (`state/profiles.py`)**: `CONTRACT_BITVM_600` (`564 B` primary / `596 B` reserve) and `WALLET_SINGLE_UTXO_600` (`548 B` hot / `660 B` reserve), all verified against pinned upstream `shrincs_verify` (`SHRINCS/shrincs-bip@9a04e765`).
- **Crash-Safe Store-then-Sign State (`state/storage.py`)**: Contract-scoped `fsync` `DurableStateWAL` escalating stranded primary leaves to asymmetric reserve leaves without hitting the `5,777 B` stateless fallback.
- **BitVM2 / BitVM3 Enforcement (`state/bitvm_bridge.py`, `src/shrincvm/bitvm/`)**: Skewed shallow/deep BIP-341 TapTrees (`65 B` depth-1 settlement control blocks), universal compile-time resource certification (`max_push <= 520 B`, `peak_stack <= 1000`, `vsize < 100 kvB`), and 1-block 64-round `u4` SHA-256 `DISPROVE_SHRINCS_EQUIVOCATION` slashing (`~65.4 kvB`).

## Quick Verification

```sh
python -B -m unittest tests/test_shrincvm07_rubin_state.py tests/test_shrincvm07_ark.py tests/test_shrincvm07_ln_dlc.py tests/test_shrincvm07_utxoref.py tests/test_shrincvm07_whir_verifier.py tests/test_bundle07.py -v
python -B tools/bundle07.py --check
```

See [`research/shrincvm07/REPORT.md`](../research/shrincvm07/REPORT.md) and [`research/shrincvm07/claims.json`](../research/shrincvm07/claims.json) for full executed receipts and explicit security boundaries.
