# SatsHedgeZero LN-DLC on SHRINCVM (`protocols/ln_dlc`)

Faithful recreation of the **SatsHedgeZero** synthetic-USD / inverse BTC-USD Lightning-DLC architecture natively on **SHRINCVM** with stateful post-quantum **SHRINCS** signatures (`CONTRACT_BITVM_600` & `WALLET_SINGLE_UTXO_600`, all hot/reserve contract leaves `< 600 B`), `DurableStateWAL` Store-then-Sign persistence, asymmetric crash-reserve escalation, PQ 3-of-5 hash-quorum oracle unlocking, and BitVM2-SHRINCS equivocation slashing verified live on isolated Bitcoin Core 31.1.0 regtest.

## SatsHedgeZero Provenance Mapping

| Module in `protocols/ln_dlc/` | Ported SatsHedgeZero Source | Key Mechanics Recreated |
|---|---|---|
| `payoff.py` | `shz-margin/src/{lib,payoff,liquidation_auction}.rs` | Exact `round_half_even` inverse BTC/USD PnL, `ZeroFeePolicy` (0 bps), `VanillaBtc` v0 guard (`TaprootAsset`/`Rgb` hooks), 1x covered synthetic-USD short (no upside liquidation), adaptive dyadic binary-prefix CET compression (`1,048,576 -> 643` CETs at `<= 250 sats` error), L1 dust/fee clamping, exact rational breakpoint max-loss margin, and partial-liquidation Dutch auction tranches. |
| `oracle.py` | `shz-pq/src/oracle.rs`, `shz-hdc/src/lib.rs`, `shz-oracle/src/fraud_proofs.rs` | 3-of-5 enrolled PQ oracle committee signing `OracleStatement` with `CONTRACT_BITVM_600` SHRINCS stateful leaves (`564 B` / `596 B`), upstream `shrincs_verify`, per-CET `HMAC-SHA256` hashlock matrix (`OP_SHA256`), and SHRINCS leaf-reuse equivocation proof extraction. |
| `scripts.py` | `shz-hdc/src/lib.rs`, `shz-dlc/src/lib.rs`, `state/bitvm_bridge.py` | Pure-stock Bitcoin Core 31.1 BIP-341/342 Tapscript compilers: `CET_xxxx` (`CLTV + 3-of-5 OP_SHA256 + 2-of-2 CHECKSIG`), `REFUND_CLTV`, `COOP_2OF2`, `REVOCATION_PENALTY` (0-delay sweep), `DELAYED_TO_LOCAL` (CSV), multi-CET Buffer TapTree (lifting P2WSH's 4-CET ceiling), and BitVM2 `DISPROVE_SHRINCS_EQUIVOCATION` bond trees. |
| `channel.py` | `shz-dlc/src/lib.rs`, `shz-pq-channel/src/{lib,signing_fence}.rs` | Monotonic predecessor-chained Lightning commitment states, embedded DLC Buffer/Split carve-out, `DurableStateWAL` per-channel `ContractScope`, crash-reserve escalation (`564 B -> 596 B < 600 B`), 0-fee off-chain cooperative rollover/close, revocation secret exchange, cheat penalty detection, and channel SHRINCS equivocation detection. |
| `simulation.py` | End-to-end hedging & security study | Deterministic 8-scenario simulation (`S1` spot unchanged, `S2` +50% rally + $10M check, `S3` -35% crash, `S4` liquidation boundaries + 20-bit CET compression + Dutch auction, `S5` cooperative rollover + crash-reserve escalation, `S6` unilateral force-close + Tapscript VM CET unlock, `S7` revoked-state penalty, `S8` oracle & channel SHRINCS equivocation Tapscript VM slash). |
| `regtest.py` | `research/pq_hdc/regtest.py`, `bins/shz-cli/src/dlc_oracle_regtest.rs`, `research/shrincvm06/run_native_core31.py` | Live execution of 5 LN-DLC flows (8 mined txs + 8 rejected negative controls) on isolated pinned Bitcoin Core 31.1.0 regtest (`-listen=0 -networkactive=0`, RPC port `19132`), emitting `research/shrincvm07/results/ln_dlc.json`. |

## Cryptographic Profile & Honest Security Boundary

- **Signature Profiles:**
  - Per-contract / per-oracle stateful keys: `CONTRACT_BITVM_600` (`2` primary `564 B` leaves + `8` crash-reserve `596 B` leaves; all `10` leaves `< 600 B`, `stateful_only` scope).
  - Channel funding/recovery wallet keys: `WALLET_SINGLE_UTXO_600` (`4` hot `548..596 B` leaves + `16` reserve `660 B` leaves).
  - Hash widths: `32 B` SHA-256 (`OP_SHA256`) for CET hashlocks, revocation locks, and BitVM2 untweaked WOTS chains (`>= 128 b` classical / `>= 64 b` Grover); `16 B` tweaked BIP-363 SHRINCS FXMSS nodes (`shrincs-bip @ 9a04e765`).
- **Evidence Classification:** All simulation scenarios (`S1..S8`) and Bitcoin Core 31.1.0 regtest transactions (`F1..F5` + negative controls) are **executed** with public synthetic keys and zero custody value.
- **Explicit Residual Boundary:** Unmodified Bitcoin Core 31.1.0 natively enforces the PQ 3-of-5 `OP_SHA256` hash-quorum CET unlocking, non-matching CET rejection, CLTV/CSV timelocks, revocation penalties, and `~67 kvB` BitVM2 `DISPROVE_SHRINCS_EQUIVOCATION` slashing inside default mempool standardness (`< 100 kvB`). However, BIP-341 Taproot presigned 2-of-2 transaction authorization and P2TR outputs retain a residual secp256k1 ECC boundary until Bitcoin activates native PQ signature verification and keypath-less covenants (e.g. BIP-360 P2MR + BIP-363 SHRINCS).

## Quick Verification

```bash
python -B -m unittest tests/test_shrincvm07_ln_dlc.py -v
```
