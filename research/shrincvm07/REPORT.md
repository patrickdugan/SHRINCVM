# SHRINCVM-07 Report: Taproot State Scripts, Ark, SatsHedgeZero LN-DLC, UTXORef & WHIR Verifier Port

Baseline commit: `fade733ab90ec3044bebc739e90282f155d65d00` (`research/shrincvm-06-state-management`).
Status: **`PASS_SHRINCVM07_FIVE_PROTOCOLS_AND_WHIR_CORE31_WITH_EXPLICIT_BIP341_BOUNDARY`** (zero-dependency library modules + unfunded isolated Bitcoin Core 31.1.0 regtest verification; not production custody qualified).

## Overview

SHRINCVM-07 builds five full protocol/verifier subsystems under [`protocols/`](../../protocols/README.md) on top of SHRINCVM's `/state` wallet primitives (`< 600 B` asymmetric FXMSS SHRINCS profiles verified by pinned `shrincs-bip@9a04e765`, `DurableStateWAL`, `ShrincsStateBatchV1`) and BitVM2/BitVM3 Tapscript machinery (`src/shrincvm/bitvm/`). All `bundle05` (`28` files) and `bundle06` (`28` files) artifacts remain untouched and byte-identical.

| Subsystem | Package | Receipt | Core 31.1 Regtest Checks | Key Executed Metrics |
|---|---|---|---:|---|
| **1. Jeremy Rubin Taproot State Scripts** | [`protocols/rubin_state`](../../protocols/rubin_state/README.md) | [rubin_state.json](results/rubin_state.json) | **`17/17`** (`7` mined, `9` rejected, `1` BIP-341 ctrl) | Lamport `600 vB` update / `202 vB` slash; WOTS laddered `2,838 vB`; depth-1 settle `137 vB`; SHRINCS equiv slash `65,445 vB` |
| **2. Ark VTXO Protocol** | [`protocols/ark`](../../protocols/ark/README.md) | [ark.json](results/ark.json) | **`24/24`** (`15` mined, `9` rejected) | 2-hop & 3-hop OOR CSV exits `145 vB`; atomic Connector+Forfeit `236 vB`; depth-1 expiry sweep `138 vB`; double-forfeit slash `65,420 vB`; VHTLC `163 vB` |
| **3. SatsHedgeZero LN-DLC Simulation** | [`protocols/ln_dlc`](../../protocols/ln_dlc/README.md) | [ln_dlc.json](results/ln_dlc.json) | **`16/16`** (`8` mined, `8` rejected) | `8/8` hedge scenarios; `1,048,576 -> 643` CET compression (`99.9387%`); 3-of-5 PQ CET `344 vB` (`564–596 B` SHRINCS); 0-delay penalty `154 vB`; oracle slash `65,422 vB` |
| **4. UTXORef V1/V2 + Reserve Vault** | [`protocols/utxoref`](../../protocols/utxoref/README.md) | [utxoref.json](results/utxoref.json) | **`17/17`** (`8` mined, `9` rejected) | Coop settle `205 vB`; gate/input/wire-equiv slashes `244`/`186`/`235 vB`; SHRINCS equiv slash `65,437 vB`; vault guardian `170 vB`; recovery `146 vB` |
| **5. WHIR IOPP Verifier Port** | [`protocols/whir_verifier`](../../protocols/whir_verifier/README.md) | [whir_verifier.json](results/whir_verifier.json) | **`14/14`** (`5` Asserts, `4` mined incl. BIP-341 ctrl, `4` rejected + `1` extra slash) | Bit-for-bit pinned `spartan-whir@14d6da42` proof (`24/24`, `14/14` mutations rejected); multi-round PoW WHIR (`23/23`, `9/9` rejected); sumcheck slashes `1,717`/`1,716 vB`; SHA-256 Merkle slash `68,940 vB` |
| **Combined SHRINCVM-07 Total** | `protocols/*` | `5` JSON receipts | **`88/88` PASS** | **100% standard mempool (`< 100 kvB`), isolated `-networkactive=0`, `0` peers** |

## 1. Jeremy Rubin Taproot State Scripts (`protocols/rubin_state/`)

Audited the full `rubin.io` archive and recreated four primary Taproot state-script posts:
- *CheckSigFromStack for 5 Byte Values* (`2021-07-02`, https://rubin.io/blog/2021/07/02/signing-5-bytes/)
- *Quantum Proofing Bitcoin with a CAT* (`2021-07-06`, https://rubin.io/blog/2021/07/06/quantum-bitcoin/)
- *CSFS Re-Keying and Laddering, Deterministic Update Rekeying, & Applications to LN-Symmetry* (`2024-12-02`, https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/)
- *Fun with CSFS I* (`2025-03-05`, https://rubin.io/bitcoin/2025/03/05/csfs-fun/)

Implemented Rubin's exact bitwise `OP_SHA256` 16-bit Lamport state-value decoding script (`1,293 B` script, `528 B` witness), reuse-forgery reproduction (`4 & 2 -> 6`), dual-preimage equivocation bonds (`202 vB`), monotonic laddered WOTS multi-variable state updates with balance conservation & Rubin's `update_tag != settle_tag` anti-replay rule (`2,838 vB`), SHRINCS `CONTRACT_BITVM_600` crash-reserve escalation (`596 B`), and a 21-leaf certified skewed TapTree (`SETTLE_STATE_CSV` depth `1`, `65 B` CB, `137 vB`; `SLASH_SHRINCS_EQUIVOCATION` `65,445 vB`).

## 2. Ark on SHRINCVM (`protocols/ark/`)

Recreated Ark incorporating conventions from `vtxo-exit-proof`, `vtxo-claim-export`, `arke`, and `ark-lightning-boundary`: boarding intents, binary VTXO transaction trees, sequential connector chains, atomic 2-input connector-bound forfeits (`236 vB`, rejecting pre-confirmation and connector-stripped forgeries), multi-hop OOR virtual spends anchored in `ShrincsStateBatchV1` (`145 vB` 2-hop & 3-hop unilateral CSV exits), depth-1 round-expiry ASP sweep (`138 vB`), Arkade VHTLC (`163 vB`), and 64-round `u4` SHA-256 double-forfeit `DISPROVE_SHRINCS_EQUIVOCATION` slashing (`65,420 vB`).

## 3. SatsHedgeZero LN-DLC Simulation (`protocols/ln_dlc/`)

Ported `shz-margin`, `shz-dlc`, `shz-hdc`, `shz-pq`, and `shz-pq-channel`: exact `round_half_even` inverse BTC/USD payoff (`ZeroFeePolicy`, covered 1x synthetic-USD short never liquidating), adaptive dyadic binary-prefix CET compression (`1,048,576 -> 643` CETs at `<= 250 sats` error, `99.9387%`), rational breakpoint max-loss, Dutch auction partial liquidation (`400 -> 650 bps`), 3-of-5 SHRINCS stateful PQ oracle confederation (`14/14` signatures `564–596 B`, 100% `< 600 B`), `DurableStateWAL` crash-reserve escalation, 326-leaf Buffer TapTree (lifting P2WSH's 4-CET ceiling), 0-delay revocation penalty sweep (`154 vB`), PQ 3-of-5 CET unlock (`344 vB`), CLTV refund (`230 vB`), and oracle `DISPROVE_SHRINCS_EQUIVOCATION` slash (`65,422 vB`).

## 4. UTXORef on SHRINCVM (`protocols/utxoref/`)

Recreated `UTXO-Ref` (`df997c3`, `5bd12b0`, `1e703f2`) V1 Sweep Referee + V2 signed freshness-bounded checkpoints, bilateral PNL netting, `FundingSetV2`/`PayoutSetV2` Merkle roots, `304 B` `SettlementStatementV0`, secret-safe `PublicTraceV2`, BVM-1 bound predicate, NUMS `TaprootReserveVault`, and skewed 35-leaf assertion TapTree upgraded with SHRINCS stateful PQ signatures (`contract-bitvm-600` & `wallet-single-utxo-600` crash-reserve escalation), outpoint-scoped `DurableStateWAL`, `ShrincsStateBatchV1`, and `DISPROVE_SHRINCS_EQUIVOCATION` (`65,437 vB`), alongside cooperative settlement (`205 vB`), gate/input/wire-equivocation slashes (`244`/`186`/`235 vB`), guardian vault spend (`170 vB`), and CSV recovery (`146 vB`).

## 5. WHIR IOPP Verifier Port (`protocols/whir_verifier/`)

Ported the canonical WHIR verifier from `zk-rusto-no-bitcoino-whir` (`spartan-whir@14d6da42`, `Plonky3@458ef546`, `garbled-snark-verifier@af374b4a`) and `SatsHedgeZero-whir-prod@c6e99c5` in zero-dependency Python:
- **Exact cryptography**: KoalaBear $p = 2^{31} - 2^{24} + 1 = 2,130,706,433$, Quintic Trinomial $\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$, Plonky3 Poseidon2 width-16 (`DuplexChallenger`, PoW grinding, `TruncatedPermutation`) and width-24 (`PaddingFreeSponge`), and `MerkleTreeMmcs`.
- **Differential & multi-round verification**: Verified pinned `spartan-whir@14d6da42` control proof bit-for-bit (`1,896 B`, `215` Fiat-Shamir events, `24/24` checks, `14/14` adversarial mutations rejected) plus a self-contained multi-round PoW-grinding WHIR prover/verifier (`23/23` checks, `9/9` adversarial mutations rejected).
- **SHRINCVM BitVM2/3 integration**: `25` auditable WHIR+SHRINCS BitVM2 micro-chunks (`32 B` WOTS: `244.016 b` classical / `122.008 b` Grover), 226-AND BitVM3 garbled KoalaBear sumcheck circuit (`7,232 B`), certified 64-leaf skewed TapTree (`TAKE_TIMELOCK` depth `1`, `137 vB`; `DISPROVE_WHIR_SUMCHECK_ADD` `1,717 vB` forged & `1,716 vB` non-canonical `h0 == P`; `DISPROVE_WHIR_MERKLE_SHA256` `68,940 vB`).

## Security Boundaries & Open Obligations

Machine-readable ledger: [claims.json](claims.json).
- **BIP-341 ECC key-path & presigning residual (`executed` boundary)**: Explicitly demonstrated at `111 vB` in both `rubin_state` and `whir_verifier`; retiring all ECC residuals requires keypath-less outputs (e.g., BIP-360 P2MR) plus keypath-less covenants (`OP_CTV`/`OP_TEMPLATEHASH`).
- **Economic slashing vs durable state**: On-chain `DISPROVE_SHRINCS_EQUIVOCATION` penalizes bonded reuse after the fact; durable hardware-grade Store-then-Sign state remains required against unbonded pre-confirmation forgery.
- **Open**: Hardware NV qualification, full Poseidon2-in-Tapscript compilation, formal QROM multi-user proofs for SHRINCS v0.2.0, and live mainnet fee/censorship bounds.

## Reproduce

```sh
python -B -m unittest discover -s tests -v
python -B tools/bundle05.py --check
python -B tools/bundle06.py --check
python -B tools/bundle07.py --check
python -B tools/replay.py --check
```
