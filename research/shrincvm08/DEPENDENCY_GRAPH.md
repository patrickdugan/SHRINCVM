# SHRINCVM-08 PI Dependency Graph & Worktree Integration Plan

Baseline commit: `22a7b65201477dabf6bcc587bf8e92be780b0922` (`research/shrincvm-07-protocols-whir`).
Integration branch: `research/shrincvm-08-unified-qualification`.

## Frozen Invariants (Preserved Byte-Identical Across Every Gate)
- `tools/bundle.py` / `shrincvm01-replay.zip` (`d840f397...`)
- `tools/bundle02.py` / `shrincvm02-replay.zip` (`d3c3f877...`)
- `research/shrincvm03/bundle.cjs` & `research/shrincvm04/bundle.py`
- `tools/bundle05.py` (`28` files, `114,695 B`, `94fa7a82...`)
- `tools/bundle06.py` (`28` files, `142,734 B`, `24b67498...`)
- `tools/bundle07.py` (`51` files, `275,043 B`, `cc01367c...`)
- `tools/replay.py` (`34/34`)

## Directed Acyclic Dependency Graph

```text
  [Checkpoint 0: SHRINCVM-07 @ 22a7b652 + PI Scaffolding]
                     /                       \
                    v                         v
   [WT1: Authorization Inventory]     [WT2: Unified Wallet & State Lifecycle]
    branch: shrincvm08/wt1-inventory   branch: shrincvm08/wt2-lifecycle
    - unified/inventory.py             - unified/domain.py
    - AUTHORIZATION_INVENTORY.md       - unified/errors.py
    - results/authorization_inventory  - unified/lifecycle.py
    - tests/test_shrincvm08_inventory  - results/unified_lifecycle.json
                    \                         /
                     v                       v
         [PI Gate 1 -> Incremental Checkpoint 1 (Merged & Pushed)]
                     /                       \
                    v                         v
   [WT3: Protocol Composition]        [WT4: Proof Economics & Benchmarks]
    branch: shrincvm08/wt3-composition branch: shrincvm08/wt4-economics
    depends on: WT1 + WT2              depends on: WT1 + WT2
    - unified/adapters.py              - unified/benchmarks.py
    - unified/journey.py               - research/shrincvm08/run_benchmarks.py
    - unified/demo.py                  - BENCHMARK_FRONTIER.md
    - results/unified_journey_regtest  - results/proof_economics.json
    - tests/test_shrincvm08_composition - tests/test_shrincvm08_economics
                    \                         /
                     v                       v
         [PI Gate 2 -> Incremental Checkpoint 2 (Merged & Pushed)]
                                 |
                                 v
   [WT5: Independent Assurance & Reproducible Core 31.1 CI Provisioning]
    branch: shrincvm08/wt5-assurance
    depends on: WT1 + WT2 + WT3 + WT4 (full integrated system)
    - tools/fetch_core31.py
    - .github/workflows/curriculum.yml (Core 31.1 provisioning, zero suppression)
    - .github/workflows/shrincvm08.yml
    - ASSURANCE_AUDIT.md
    - results/assurance_audit.json
    - tests/test_shrincvm08_assurance.py
                                 |
                                 v
         [PI Final Gate 3 -> Release Artifacts, bundle08 & Final Push]
    - MIGRATION_COVERAGE_MATRIX.md
    - RESIDUAL_CLASSICAL_ASSUMPTIONS.md
    - RELEASE_READINESS_REPORT.md
    - claims.json
    - tools/bundle08.py + tests/test_bundle08.py + shrincvm08-replay.zip
```

## Qualification Rules Per PI Gate
1. Zero modifications to any file manifested in `bundle01`–`bundle07`.
2. Dedicated unit & integration tests 100% PASS; live isolated Bitcoin Core 31.1.0 regtest (`-listen=0 -networkactive=0`, `0` peers) PASS where applicable.
3. Zero external pip dependencies (Python stdlib + first-party `src/shrincvm`, `state`, `protocols`, `unified`).
4. Scrub audit clean (`0` local paths, `0` tokens/secrets, `0` external contributor handles).
5. Claims strictly bounded to demonstrated `executed` / `derived` / `model-only` / `open` evidence classes per `AGENTS.md`.
