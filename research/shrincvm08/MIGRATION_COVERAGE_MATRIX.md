# SHRINCVM-08 Migration Coverage Matrix

Baseline: `SHRINCVM-07 @ 22a7b65201477dabf6bcc587bf8e92be780b0922`.
Evidence: [`results/authorization_inventory.json`](results/authorization_inventory.json) (WT1, AST-verified `105/105` paths, `206` symbols, `0` uncataloged entry points) · [`results/assurance_audit.json`](results/assurance_audit.json) (WT5, `105/105` explicit per-path conformance verdicts).

## 1. Repository-Wide Conformance & Classification Matrix (`105` Total Paths)

| Subsystem | `SHRINCS-native` (`CONFORMANT_SHRINCS_NATIVE`) | `hybrid` (`CONFORMANT_HYBRID_WITH_ECC_RESIDUAL`) | `classical-required` (`CONFORMANT_CLASSICAL_BOUNDARY`) | `unsupported` (`NON_CONFORMANT_BLOCKED_UNSUPPORTED`) | Total | Unified Adapter (`unified/adapters.py`) |
|---|---:|---:|---:|---:|---:|---|
| `src/shrincvm` | 16 | 3 | 4 | 0 | **23** | Core primitives + Tapscript/Taproot/BitVM |
| `state` | 11 | 2 | 0 | 0 | **13** | Consolidated inside `unified/lifecycle.py` |
| `protocols/rubin_state` | 4 | 4 | 0* | 0 | **8** | `RubinStateUnifiedAdapter` (`ProtocolId.RUBIN_STATE`) |
| `protocols/ark` | 1 | 9 | 10 | 0 | **20** | `ArkUnifiedAdapter` (`ProtocolId.ARK`) |
| `protocols/ln_dlc` | 3 | 6 | 4 | 0 | **13** | `LnDlcUnifiedAdapter` (`ProtocolId.LN_DLC`) |
| `protocols/utxoref` | 3 | 4 | 5 | 0 | **12** | `UtxoRefUnifiedAdapter` (`ProtocolId.UTXOREF`) |
| `protocols/whir_verifier` | 5 | 2 | 0* | 0 | **7** | `WhirUnifiedAdapter` (`ProtocolId.WHIR`) |
| `consensus_and_deployment` | 0 | 0 | 0 | 9 | **9** | Quantified consensus / hardware / custody gates |
| **TOTAL** | **43 (`40.95%`)** | **30 (`28.57%`)** | **23 (`21.90%`)** | **9 (`8.57%`)** | **105 (`100%`)** | **5/5 protocols unified under `UnifiedAuthority`** |

*\* `protocols/rubin_state` and `protocols/whir_verifier` reuse shared `src/shrincvm/bitvm` Taproot/Schnorr settlement primitives (`SRC-BVM-TAP-01/02`, `SRC-BVM-TS-08`), counted once under `src/shrincvm` to preserve a strict zero-duplicate partition.*

- **Implemented paths (`96` total):** `43` (`44.79%`) fully `SHRINCS-native`, `30` (`31.25%`) `hybrid` (SHRINCS PQ + `OP_SHA256` fraud/equivocation enforcement over BIP-341 Taproot anchors), `23` (`23.96%`) `classical-required` under unmodified Bitcoin Core `31.1.0`.
- **Unclassified or unverified paths:** **`0`**. Every supported path (`96/96`) has an explicit conformance verdict backed by executed unit tests and/or isolated Bitcoin Core `31.1.0` regtest receipts (`178` executed Core 31.1 tx checks across `shrincvm05`–`08`).

## 2. Quantified Migration Blockers & Soft-Fork Unlock Tiers (`62` Non-Native Paths)

| Blocker Code | Count | Share of `62` Non-Native | Affected Classes | What Unlocks Full PQ Migration |
|---|---:|---:|---|---|
| `BIP340_SCHNORR_AUTH_REQUIRED` | 24 | `38.71%` | `classical-required`, `hybrid` | `BIP-363 OP_CHECKSHRINCS` (direct L1 spend, Ark coop/exit/sweep, LN-DLC funding/close, UTXORef vault) |
| `BIP341_KEYPATH_CRQC_RESIDUAL` | 17 | `27.42%` | `hybrid`, `classical-required`, `unsupported` | `BIP-360 P2MR` (keypath-less TapTree output removing `Q = P + H(P\|\|m)G`) |
| `NO_COVENANT_PRESIGNING_REQUIRED` | 14 | `22.58%` | `hybrid`, `classical-required`, `unsupported` | `OP_CTV` / `OP_TEMPLATEHASH` (eliminates BitVM2, Ark tree, and LN-DLC presigned setup graphs) |
| `NO_OP_CHECKSHRINCS` | 1 | `1.61%` | `unsupported` | `BIP-363 OP_CHECKSHRINCS` soft fork |
| `NO_OP_CAT_TWEAKED_HASH` | 1 | `1.61%` | `unsupported` | `OP_CAT` (enables tweaked WOTS chains; until then full `32 B` untweaked `OP_SHA256` chains are mandatory) |
| `NO_TAPSCRIPT_POSEIDON2_ARITH` | 1 | `1.61%` | `unsupported` | Full multi-round Poseidon2-in-Tapscript compiler or native hash/field opcode |
| `NO_HARDWARE_MONOTONIC_NV` | 1 | `1.61%` | `unsupported` | Hardware secure-element monotonic NV / flash-wear qualification |
| `UNBUILT_BITVM3_AMPLIFICATION` | 1 | `1.61%` | `unsupported` | Cut-and-choose / DV-SNARK garbler-cheating soundness amplification |
| `UNQUALIFIED_MAINNET_CUSTODY` | 1 | `1.61%` | `unsupported` | Independent cryptographic audit, QROM multi-user proof, mainnet fee/censorship hardening |
| `DEFERRED_THRESHOLD_AND_ASSETS` | 1 | `1.61%` | `unsupported` | Multi-party threshold SHRINCS & Taproot Assets / RGB collateral hooks |

### Strategic Unlock Summary
1. **Unmodified Bitcoin Core `31.1.0` (Today — Executed):** `43` `SHRINCS-native` + `30` `hybrid` paths operational; `100%` of state authorization, `5` protocols, WHIR sumcheck/Merkle disproves, and `DISPROVE_SHRINCS_EQUIVOCATION` (`65.4 kvB`) pass default `< 100 kvB` mempool standardness.
2. **Tier 1 Soft-Fork Unlock (`BIP-360 P2MR` + `OP_CTV`/`OP_TEMPLATEHASH`):** Clears **`31/62` (`50.0%`)** of all non-native blockers (`17` key-path + `14` presigning), making BitVM2/WHIR/Rubin/CET settlement **100% ECC-free** without requiring `OP_CHECKSHRINCS`.
3. **Tier 2 Soft-Fork Unlock (`+ BIP-363 OP_CHECKSHRINCS`):** Clears the remaining **`24`** direct L1 Schnorr blockers — eliminating **`55/62` (`88.7%`)** of all non-native paths and **`53/53` (`100%`)** of implemented non-native paths!
4. **Tier 3 Engineering & Qualification Gates (`7` remaining `unsupported` items):** Hardware monotonic NV, formal QROM multi-user proofs, `OP_CAT`/Poseidon2-in-Tapscript, BitVM3 amplification, threshold/asset extensions, and mainnet custody qualification.
