# SHRINCVM-09 PI Dependency Graph & Worktree Partition Plan

Baseline commit: `6016a2ca9618f4ba55fcd23e741ee582a7736abf` (`research/shrincvm-08-unified-qualification`).
Integration branch: `research/shrincvm-09-app-sdk`.
Cross-repo conformance target: `SatsHedgeZero LIGHTNINGER-BETA-01 @ beb17f4` (built on `WHIR-BATCH-01 @ c5671a8`, `LIGHTNINGER-PQ-02 @ 3d99cef`, `LIGHTNINGER-PQ-01 @ 72390d4`).

## Frozen Replay Bundles Preserved Byte-Identical
- `bundle01` (`d840f397...`), `bundle02` (`d3c3f877...`), `bundle05` (`94fa7a82...`), `bundle06` (`24b67498...`), `bundle07` (`cc01367c...`), `bundle08` (`444f1311...`), `tools/replay.py` (`34/34`).
- Zero edits to `src/shrincvm/*`, `state/*`, `protocols/*`, `unified/*`, `tools/fetch_core31.py`, `.github/workflows/{curriculum,bitvm05,shrincvm08}.yml`, or `research/shrincvm01..08/*`.

## Directed Acyclic Dependency Graph

```text
   [Checkpoint 0: SHRINCVM-08 @ 6016a2ca + SDK Scaffold]
                     /                       \
                    v                         v
     [WT1: Core VM SDK]                [WT2: BitVM / Proof Backend]
      branch: shrincvm09/wt1-core-vm    branch: shrincvm09/wt2-proof-backend
      - sdk/types.py                    - sdk/proofs/contract.py
      - sdk/runtime.py                  - sdk/proofs/whir_backend.py
      - results/sdk_core_vm.json        - sdk/proofs/bitvm_backend.py
      - tests/test_shrincvm09_core_vm   - results/sdk_proof_backend.json
                                        - tests/test_shrincvm09_proof_backend
                    \                         /
                     v                       v
           [PI Gate 1 -> Incremental Checkpoint 1 (Pushed)]
                                 |
                                 v
     [WT3: Applications + Lightninger BETA-01 Conformance]
      branch: shrincvm09/wt3-applications (Core 31.1 RPC port 19312)
      depends on: WT1 + WT2
      - sdk/apps/rubin_app.py
      - sdk/apps/ark_app.py
      - sdk/apps/utxoref_app.py
      - sdk/apps/ln_settlement_app.py
      - sdk/apps/lightninger_beta.py
      - sdk/demos.py
      - results/sdk_applications_regtest.json
      - tests/test_shrincvm09_applications.py
                                 |
                                 v
           [PI Gate 2 -> Incremental Checkpoint 2 (Pushed)]
                                 |
                                 v
     [WT4: Assurance, Hosted Core 31.1 CI & Classical Quantification]
      branch: shrincvm09/wt4-assurance (Core 31.1 RPC port 19322)
      depends on: WT1 + WT2 + WT3
      - .github/workflows/shrincvm09.yml
      - sdk/assurance.py
      - research/shrincvm09/ASSURANCE_REPORT.md
      - results/sdk_assurance.json
      - tests/test_shrincvm09_assurance.py
                                 |
                                 v
           [PI Final Gate 3 -> Developer Guide, Matrices, bundle09 & Push]
      - sdk/DEVELOPER_GUIDE.md
      - research/shrincvm09/PER_APP_COMPATIBILITY_MATRIX.md
      - research/shrincvm09/REPORT.md & claims.json
      - tools/bundle09.py + tests/test_bundle09.py + shrincvm09-replay.zip
```
