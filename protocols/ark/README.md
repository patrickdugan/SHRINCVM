# Ark Protocol Engine on SHRINCVM (`protocols/ark`)

Executable Ark protocol recreation built natively on SHRINCVM's stateful post-quantum SHRINCS
signatures (`WALLET_SINGLE_UTXO_600` / `CONTRACT_BITVM_600`), `DurableStateWAL` Store-then-Sign
per-VTXO/round scopes, skewed BIP-341 TapTrees (`build_asymmetric_taptree`), ordered
`ShrincsStateBatchV1` OOR continuity chains, and BitVM-SHRINCS equivocation slashing.

Zero external Python dependencies (Python stdlib + `src/shrincvm` + `state` only).

## Architecture & Module Map

| Module | Responsibilities |
| --- | --- |
| `types.py` | Immutable Ark domain types (`ArkRoundConfig`, `ArkParticipant`, `BoardingIntent`, `TreeTxNode`, `ConnectorOutput`, `VtxoRecord`, `ForfeitBundle`, `OorSpendRecord`, `ExitChainProof`, `VtxoClaimManifest`, `VtxoHealthReport`, `ExitState`, `VhtlcTerms`, `VhtlcBoundaryView`). |
| `scripts.py` | BIP-341/342 Tapscript compilers (`COOP_FORFEIT` 2-of-2, `TREE_UNROLL_BRANCH` N-of-N, `OWNER_CSV_EXIT` BIP-68 CSV, `ASP_EXPIRY_SWEEP` BIP-65 CLTV, `ASP_FORFEIT_GUARD` committing owner SHRINCS pubkey hash, `CONNECTOR_SPEND`, `VHTLC_CLAIM` / `VHTLC_REFUND`), skewed TapTree builders (`build_asymmetric_taptree`), universal `certify_taptree_resources` checks, and `vtxo-claim-export` v1 `manifest_id` / `path_commitment` encoding. |
| `engine.py` | `ArkShrincsSigner` (`DurableStateWAL` Store-then-Sign + upstream `shrincs_verify` cross-check), `ArkProtocolEngine` (boarding, binary VTXO tree + Connector output chain, atomic 2-input Forfeits, multi-hop OOR/Arkoor spends with `ShrincsStateBatchV1`, 6-rule + BIP-341/340 cryptographic `verify_exit_chain`, VTXO health & CLTV sweeps, BitVM-SHRINCS double-forfeit slashing, and direction-neutral Arkade-Lightning VHTLC boundary projection). |
| `regtest.py` | Live offline (`-listen=0 -networkactive=0`) Bitcoin Core 31.1.0 regtest runner on RPC port `19122` with automatic temporary datadir cleanup, writing receipt `research/shrincvm07/results/ark.json`. |

## Protocol Mechanics & Skewed TapTrees

- **Signature Profiles & State Lifetime**:
  - User wallets use `WALLET_SINGLE_UTXO_600` (4 hot leaves: 548/564/580/596 B + 16 crash-reserve
    leaves: 660 B).
  - ASP round & SLA commitments use `CONTRACT_BITVM_600` (2 primary leaves: 564 B + 8 crash-reserve
    leaves: 596 B; all 10 leaves `< 600 B`).
  - Every VTXO, boarding intent, and round commitment binds an isolated `ContractScope` to its
    fsync'd `DurableStateWAL` (`component_policy="stateful_only"`). Crashes after `reserve` strand
    the leaf and escalate cleanly without leaf reuse.
  - All stateful SHRINCS signatures are cross-verified by unmodified pinned upstream `shrincs_verify`
    (`shrincs-bip @ 9a04e765`).
- **Skewed TapTree Structure (`build_asymmetric_taptree`)**:
  - **Round Root**: `ASP_EXPIRY_SWEEP` at depth `1` (`65 B` control block, optimizing the common
    case where all users refresh and the ASP sweeps the root in 1 tx post-expiry); `TREE_UNROLL_BRANCH`
    and `ROUND_COMMIT_GUARD` at depth `2`.
  - **Leaf VTXO**: `COOP_FORFEIT` at depth `1` (`65 B` control block, optimizing cooperative forfeit
    and OOR spends); `OWNER_CSV_EXIT` at depth `2` (`97 B`); `ASP_EXPIRY_SWEEP` and
    `ASP_FORFEIT_GUARD` at depth `3` (`129 B`).
  - **Bonded SLA Equivocation Tree**: `PRIMARY_SETTLE` at depth `1` (`65 B` control block) vs
    `DISPROVE_SHRINCS_EQUIVOCATION` (64-round `u4` SHA-256 Tapscript) and dispute leaves deeper.
  - Every TapTree is certified via `certify_taptree_resources` (`max_push <= 520 B`,
    `peak_stack <= 1000`, `worst_case_vsize < 100,000 vB`).
- **Atomic Connector + Forfeit Binding**:
  - Every refresh Forfeit spends `(old_vtxo, new_round_connector)` under BIP-341 `SIGHASH_ALL`.
  - Broadcasting a Forfeit before the new round and its Connector confirm fails (`bad-txns-inputs-missingorspent`),
    and stripping the Connector invalidates the user's signature.
- **Unilateral Exit & Exit Path Verification**:
  - `export_exit_chain` produces the exact transaction chain from confirmed round anchor through
    binary tree branches and any OOR hops down to the leaf VTXO.
  - `verify_exit_chain` enforces non-empty single-input linkage, non-inflation (`<= 21M BTC`),
    zero wait locks on unroll hops, block weight bounds, and full BIP-341 Taproot + BIP-340 Schnorr
    script validation on every hop.
- **BitVM-SHRINCS Double-Forfeit Equivocation Slashing**:
  - Reusing a SHRINCS stateful leaf across conflicting forfeit or round commitments yields a 1-step
    WOTS+C preimage via `extract_equivocation_preimage_from_sigs`, which spends the permissionless
    `DISPROVE_SHRINCS_EQUIVOCATION` leaf (`~67 kvB < 100 kvB` standard) natively on Bitcoin Core 31.1.0.

## Evidence & Security Boundary

- **Executed**: Unit tests (`tests/test_shrincvm07_ark.py`) and offline pinned Bitcoin Core 31.1.0
  regtest suite (`research/shrincvm07/results/ark.json`) verify all 5 live scenarios and negative controls.
- **Residual Boundary**: Unmodified Bitcoin Core 31.1.0 enforces Tapscript SHA-256 slashing, BIP-68
  CSV exits, BIP-65 CLTV sweeps, and 2-input connector atomicity natively. BIP-341 Taproot outputs
  and Schnorr cosigning retain the standard secp256k1 residual boundary until keypath-less PQ
  covenant output types (e.g., BIP-360 P2MR) activate.

## Running Tests & Regtest

```bash
python -B -m unittest tests/test_shrincvm07_ark.py -v
python -B -m protocols.ark.regtest
```
