# SHRINCVM-09 Per-Application Compatibility Matrix & Comparable Resource Measurements

Baseline: `SHRINCVM-08 @ 6016a2ca9618f4ba55fcd23e741ee582a7736abf`.
Executed Evidence: [`results/sdk_applications_regtest.json`](results/sdk_applications_regtest.json) (WT3, isolated Core `31.1.0` regtest port `19312`) · [`results/sdk_assurance.json`](results/sdk_assurance.json) (WT4, isolated Core `31.1.0` regtest port `19322`, cross-linked to AST-verified `unified/inventory.py`).

## 1. Per-Application SDK Compatibility Matrix (`5/5` Conformant)

| Application (`AppId`) | SDK Module | Core VM (`INV-1..9`, WAL, DA, `<600 B`) | Proof Backends Admitted | Crash-Reserve Escalation (`<600 B`) | Live Core `31.1.0` Regtest | Boundary Flags (`4/4 False`) | Conformance Verdict |
|---|---|---:|---|---:|---:|---:|---|
| **`rubin_state`** | `sdk/apps/rubin_app.py` | PASS (`548–564 B`) | `whir_multiround_pow`, `bitvm2_dispute_dag` | PASS | `7` mined, `11` neg rej | Enforced | `CONFORMANT_WITH_ECC_RESIDUAL` |
| **`ark`** | `sdk/apps/ark_app.py` | PASS (`548–580 B`) | `whir_multiround_pow`, `bitvm2_dispute_dag` | PASS | `15` mined, `9` neg rej | Enforced | `CONFORMANT_WITH_ECC_RESIDUAL` |
| **`utxoref`** | `sdk/apps/utxoref_app.py` | PASS (`564 B`) | `whir_control_spartan`, `whir_multiround_pow`, `bitvm2_dispute_dag` | PASS | `7` mined, `11` neg rej | Enforced | `CONFORMANT_WITH_ECC_RESIDUAL` |
| **`ln_settlement`** | `sdk/apps/ln_settlement_app.py` | PASS (`564–596 B`) | `whir_multiround_pow`, `bitvm3_garbled_circuit`, `bitvm2_dispute_dag` | PASS (`596 B`) | `8` mined, `10` neg rej | Enforced | `CONFORMANT_WITH_ECC_RESIDUAL` |
| **`lightninger_beta`** | `sdk/apps/lightninger_beta.py` | PASS (`564–596 B`) | `whir_batch_ladder` (`r1_f6_4_p16`, `K={1,2,4}`) | PASS (`596 B`) | `10` mined, `18` neg rej (`17/17` Beta controls) | Enforced | `CONFORMANT_WITH_ECC_RESIDUAL` |
| **Totals (`5` Apps)** | `sdk/apps/*` | **5/5 PASS (`100% <600 B`)** | **5/5 backend modes** | **5/5 PASS** | **`47` mined, `59` neg rej (`33` L1 + `26` SDK/Gate)** | **100% `False`** | **5/5 Qualified (Test/Regtest Only)** |

## 2. Comparable Resource Measurements Under Identical SDK Instrumentation

*(Consensus metrics — SHRINCS sig bytes, Core `31.1.0` `vSize`/`WU`, proof bytes, negative rejections — are deterministic `executed` invariants; `verify_ms`, `peak_ram_kib`, and `wall_ms` are host-calibrated `executed` measurements on Windows AMD64 / Python 3.12.10 and explicitly non-consensus.)*

| Application | SHRINCS Sig B (`<600`) | L1 Txs Mined | L1 vSize `min..max` (Total vB / Total WU) | Neg Rej | Proof Bytes | Durable Disk B (`WAL+Ledger+DA`) | Peak RAM (`tracemalloc` KiB) | Proof Verify ms (Host) | End-to-End Wall ms (Host) |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| `rubin_state` | `548..564` | 7 | `137..65,445` (`71,877 vB` / `287,502 WU`) | 11 | `275,315` | `629,850` | `4,302.9` | `83,247.7` | `146,029.4` |
| `ark` | `548..580` | 15 | `129..65,413` (`69,829 vB` / `279,300 WU`) | 9 | `275,429` | `670,621` | `4,635.3` | `41,642.9` | `203,448.2` |
| `utxoref` | `564` | 7 | `146..65,436` (`68,292 vB` / `273,153 WU`) | 11 | `316,005` | `691,761` | `3,894.9` | `35,999.0` | `86,083.4` |
| `ln_settlement` | `564..596` | 8 | `153..65,421` (`68,599 vB` / `274,385 WU`) | 10 | `312,047` | `760,031` | `6,048.4` | `36,098.4` | `71,813.7` |
| `lightninger_beta` | `564..596` | 10 | `153..193` (`1,877 vB` / `7,508 WU`) | 18 | `21,280` | `884,639` | `3,265.0` | `83,748.1` | `104,880.4` |

**Key Resource Observations:**
- **Hot-path L1 footprint vs Dispute footprint:** Cooperative/batch-anchor settlements across all 5 apps stay compact (`129–344 vB`, with Lightninger BETA-01 achieving `4.0x` L1 `OP_RETURN` anchor amortization and `2.724x` WHIR bandwidth compression under `K={1,2,4}` zero-swap batching); only worst-case disputed BitVM2 `DISPROVE_SHRINCS_EQUIVOCATION` leaves reach `65,413–65,445 vB` (still `34.5%` below Core `31.1.0`'s `100 kvB` standardness ceiling).
- **Peak memory footprint:** Every single migrated application — including real WHIR IOPP proving/verifying, BitVM2 Tapscript compilation, and BitVM3 garbled circuits — stays within **`3.27–6.05 MiB`** Python `tracemalloc` peak heap!
- **Stateful signature efficiency:** `100%` of application signatures fit within **`548–596 B`** (`< 600 B`, `9.7x–10.5x` smaller than the `5,777 B` emergency stateless fallback) and verify against pinned upstream `shrincs_verify` (`9a04e765`).

## 3. Quantified Residual Classical-Security Assumptions Per Application (`62` Operations)

Cross-linked to the AST-verified `105`-path `unified/inventory.py` (`43` native, `30` hybrid, `23` classical-required, `9` unsupported repo-wide) plus Lightninger BETA-01's `9`-operation catalog (`4` atomic predicates + `OP_RETURN` anchor + `CSV(6)` close):

| Application | `SHRINCS-native` | `hybrid` | `classical-required` | Impl Ops | BIP-341 `111 vB` Key-Path Residual | BIP-340 Schnorr L1 Ops | Presigning Setup Ops | Tier 1 Unlock (`BIP-360 P2MR + OP_CTV/TEMPLATEHASH`) | Tier 2 Unlock (`+ BIP-363 OP_CHECKSHRINCS`) |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| `rubin_state` | 4 (`50.00%`) | 4 (`50.00%`) | 0 (`0.00%`) | 8 | 2 | 0* | 2 | Retires 4 -> **`8/8` (`100.00%`, `+50.00 pp`)** | `100.00%` (collapses `65.4 kvB` disprove) |
| `ark` | 1 (`5.00%`) | 9 (`45.00%`) | 10 (`50.00%`) | 20 | 2 | 12 | 5 | Retires 7 -> **`8/20` (`40.00%`, `+35.00 pp`)** | Retires 12 -> **`20/20` (`100.00%`, `+60.00 pp`)** |
| `utxoref` | 3 (`25.00%`) | 4 (`33.33%`) | 5 (`41.67%`) | 12 | 3 | 5 | 1 | Retires 4 -> **`7/12` (`58.33%`, `+33.33 pp`)** | Retires 5 -> **`12/12` (`100.00%`, `+41.67 pp`)** |
| `ln_settlement` | 3 (`23.08%`) | 6 (`46.15%`) | 4 (`30.77%`) | 13 | 3 | 4 | 3 | Retires 6 -> **`9/13` (`69.23%`, `+46.15 pp`)** | Retires 4 -> **`13/13` (`100.00%`, `+30.77 pp`)** |
| `lightninger_beta` | 4 (`44.44%`) | 3 (`33.33%`) | 2 (`22.22%`) | 9 | 1 | 3 | 1 | Retires 2 -> **`6/9` (`66.67%`, `+22.23 pp`)** | Retires 3 -> **`9/9` (`100.00%`, `+33.33 pp`)** |
| **5-App Aggregate** | **15 (`24.19%`)** | **26 (`41.94%`)** | **21 (`33.87%`)** | **62** | **11** | **24** | **12** | **Retires 23 -> `38/62` (`61.29%`, `+37.10 pp`)** | **Retires 24 -> `62/62` (`100.00%`, `+38.71 pp`)** |

**Explicit Non-Software Gates Shared Across All 5 Applications (`open`):**
1. **BIP-341 CRQC Key-Path Residual:** Executed live at **`111 vB`** in BOTH `sdk_applications_regtest.json` (`c9aa5355...`) and `sdk_assurance.json` (`6a7711cd...`).
2. **Off-Chain WHIR vs L1 Consensus (`UNSUP-05`):** `stock_consensus_verifies_whir_proof = False`; WHIR proofs are verified off-chain via `ProofAdmissionGate` and anchored via `OP_RETURN` / BitVM2 Tapscript disproves.
3. **Hardware Monotonic NV (`UNSUP-06`):** `hardware_monotonic_nv_qualified = False`; software fsync WAL + 3-site quorum + on-chain equivocation slashing provide defense-in-depth, not hardware fault-injection immunity.
4. **No Live Money or Production Custody (`UNSUP-08`):** `custody_authorized = False`, `mainnet_allowed = False`, `testnet4_deployment_approved = False`.
