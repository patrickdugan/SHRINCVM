# SHRINCVM-08 Explicit Residual Classical-Security Assumptions

This document enumerates **every** residual classical (pre-quantum / secp256k1) and consensus-inherited security assumption that remains active when running SHRINCVM-08 on unmodified Bitcoin Core `31.1.0` (`310100`). Zero classical assumptions are hidden, suppressed, or waived.

## 1. Executed Proof of the BIP-341 CRQC Key-Path Residual (`6` Independent Controls)

Every BIP-341 Pay-to-Taproot (P2TR) output commits to a twisted secp256k1 output key:

$$Q = P + H_{\text{TapTweak}}(P \parallel m) \cdot G$$

Even when the internal key $P$ is set to a verifiably unspendable NUMS point (`BIP341_NUMS_X`), a Cryptographically Relevant Quantum Computer (CRQC) capable of solving the elliptic-curve discrete logarithm problem on `secp256k1` computes $q = \mathrm{dlog}_G(Q)$ directly from the public `scriptPubKey` and spends the output via the key path, bypassing **every** Tapscript, SHRINCS, Lamport, WOTS, WHIR, CSV, and CLTV constraint.

This exact bypass is **natively executed and mined at `111 vB` (`444 WU`)** across **6 independent Bitcoin Core `31.1.0` regtest receipts**:

| Campaign / Receipt | Control TX ID Tag | vSize | Outcome |
|---|---|---:|---|
| `SHRINCVM-05` ([native_core31_receipt.json](../shrincvm05/results/native_core31_receipt.json)) | `S7_CTRL_BIP341_KEYPATH_BYPASS` | `111 vB` | Mined (`executed` boundary) |
| `SHRINCVM-06` ([native_core31_shrincvm06.json](../shrincvm06/results/native_core31_shrincvm06.json)) | `S4_CTRL_BIP341_KEYPATH_BYPASS` | `111 vB` | Mined (`executed` boundary) |
| `SHRINCVM-07` Rubin ([rubin_state.json](../shrincvm07/results/rubin_state.json)) | `S7_CTRL_BIP341_KEYPATH_BYPASS` | `111 vB` | Mined (`executed` boundary) |
| `SHRINCVM-07` WHIR ([whir_verifier.json](../shrincvm07/results/whir_verifier.json)) | `S5_CTRL_BIP341_KEYPATH_BYPASS` | `111 vB` | Mined (`executed` boundary) |
| `SHRINCVM-08` WT3 Journey B ([unified_journey_regtest.json](results/unified_journey_regtest.json)) | `B7_CTRL_BIP341_KEYPATH_BYPASS` | `111 vB` | Mined (`executed` boundary) |
| `SHRINCVM-08` WT4 Economics ([proof_economics.json](results/proof_economics.json)) | `classical_p2tr_keypath_spend` | `111 vB` | Mined (`executed` comparator) |

## 2. Complete Catalog of Inherited Bitcoin Core `31.1.0` Assumptions (`12` Assumptions)

1. **`CA-BIP340-SCHNORR` (Classical-Required — `24` paths):** Unmodified Core `31.1.0` lacks `OP_CHECKSHRINCS`, so cooperative L1 settlement (`TAKE_TIMELOCK`, Ark `COOP_FORFEIT` / `OWNER_CSV_EXIT` / `ASP_EXPIRY_SWEEP`, LN-DLC `COOP_2OF2` / `DELAYED_TO_LOCAL` / `REFUND_CLTV`, UTXORef `settlement` / `TaprootReserveVault` guardian & recovery leaves) still enforces `OP_CHECKSIG` over BIP-340 secp256k1 Schnorr.
2. **`CA-BIP341-KEYPATH-CRQC` (Classical Residual — `17` paths):** Every P2TR output exposes a secp256k1 output key $Q$ vulnerable to CRQC key-path spend (`111 vB`) until keypath-less outputs (`BIP-360 P2MR`) activate.
3. **`CA-MISSING-COVENANTS` (Presigning Setup Residual — `14` paths):** Without `OP_CTV` / `OP_TEMPLATEHASH` / `OP_CSFS`, multi-step transaction graphs (BitVM2 `Funding → Assert → Take`, Ark binary VTXO tree edges & connectors, LN-DLC Split/Buffer/CET graphs, UTXORef assertion chains) rely on presigned Schnorr setup ceremonies (`1-of-N` honest setup assumption).
4. **`CA-BIP342-TAPSCRIPT-LIMITS` (Consensus Structural):** `<= 520 B` stack element push, `<= 1000` stack+altstack items, 4-byte signed `CScriptNum`, `OP_SUCCESS` rules. Certified across all compiled TapTrees (`max_push = 32 B`, `peak_stack <= 725`).
5. **`CA-CORE31-MEMPOOL-STANDARDNESS` (Policy Structural):** Default `400,000 WU` (`< 100 kvB`) standard transaction ceiling. All executed Assert, Take, CET, Forfeit, Exit, and 64-round `u4` SHA-256 Disprove leaves fit cleanly (`<= 69,170 vB` worst case).
6. **`CA-BIP65-CLTV` & `CA-BIP68-CSV` (Timelock Liveness):** Dispute windows (`CSV = 10` / `6` / `20` blocks) and expiry/refund locks (`CLTV`) assume honest watchers can confirm a Disprove, Penalty, or Exit transaction before timeout under bounded mempool congestion/censorship.
7. **`CA-WOTS-2R-MULTITARGET-FLOOR` (Cryptographic Bound):** Without `OP_CAT` (`CA-MISSING-OP-CAT`), Tapscript Winternitz chains use untweaked `OP_SHA256`. Under the exact `2/R` ROM chain floor plus untweaked multi-target loss across `160,200` compacted-240 links, full `32 B` chains retain `237.710 b` classical / `118.855 b` Grover security (`244.016 b` / `122.008 b` for 25-chunk WHIR). Truncating untweaked chains to `16 B` collapses security to `109.710 b` classical / `54.855 b` Grover and is **strictly rejected**.
8. **`CA-MISSING-BIP360-P2MR`:** Keypath-less Merkle-root outputs are required to close `CA-BIP341-KEYPATH-CRQC`.
9. **`CA-MISSING-OP-CAT`:** Prevents tweaked `H(pk_seed || addr || val)` WOTS links inside Tapscript without 64-round software SHA-256 emulation.
10. **`CA-MISSING-OP-CHECKSHRINCS`:** Prevents direct native L1 SHRINCS script verification; BitVM2 optimistic fraud proofs verify SHRINCS today at `~65–69 kvB` per disputed step.
11. **`CA-SIGNER-FRESHNESS-NV-BOUNDARY` (Hardware Boundary):** On-chain `DISPROVE_SHRINCS_EQUIVOCATION` (`65,421 vB`) is economic defense-in-depth penalizing bonded leaf reuse *after the fact*. Preventing unbonded pre-confirmation forgery requires durable, rollback-resistant hardware monotonic NV storage (not yet hardware-qualified; local fsync `DurableStateWAL` + 3-site authenticated quorum provide software-layer defense).
12. **Cryptographic & Complexity Open Gates (`open`):** Formal QROM multi-user security reduction for BIP-363 v0.2.0 draft & asymmetric FXMSS parameters; BitVM3 cut-and-choose / DV-SNARK garbler soundness amplification; live mainnet fee-bumping/censorship economics; and standard complexity-theoretic boundary (under hypothetical `P = NP`, polynomial-time public spending predicates lose cryptographic hardness).

## 3. Exact Remediation Path

| Target Milestone | Soft Fork / Engineering Gate | Classical Residuals Eliminated |
|---|---|---|
| **Milestone A (Today — Core `31.1.0`)** | Zero soft forks (executed in SHRINCVM-08) | All off-chain signing, state continuity, oracle votes, and Tapscript fraud/equivocation proofs are PQ SHRINCS / `OP_SHA256` (`43` native + `30` hybrid). `53` implemented paths retain documented BIP-340/341 residuals. |
| **Milestone B (Covenant + P2MR)** | `BIP-360 P2MR` + `OP_CTV`/`OP_TEMPLATEHASH` | Retires **`31`** blockers (`17` key-path + `14` presigning) → **100% PQ BitVM2/WHIR/Rubin/CET settlement** with zero ECC keys! |
| **Milestone C (Native L1 PQ)** | `+ BIP-363 OP_CHECKSHRINCS` | Retires remaining **`24`** BIP-340 Schnorr blockers → **`53/53` (`100%`)** of all implemented paths become `SHRINCS-native`! |
| **Milestone D (Production Custody)** | Hardware monotonic NV + QROM proof + BitVM3 amplification + mainnet economics | Required before any real-value deployment. |
