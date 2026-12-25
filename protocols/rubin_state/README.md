# `protocols/rubin_state`: Jeremy Rubin Taproot State Scripts on SHRINCVM

Faithful recreation of Jeremy Rubin's Taproot state-script constructions from `rubin.io`, upgraded to **SHRINCS stateful post-quantum authorization** (`CONTRACT_BITVM_600` & `WALLET_SINGLE_UTXO_600` asymmetric FXMSS trees + fsync'd `DurableStateWAL` + 32-byte `OP_SHA256` Winternitz state transitions + skewed BIP-341 TapTree + permissionless equivocation slashing) and executed natively on isolated pinned **Bitcoin Core 31.1.0 regtest**.

## Primary Sources (Verified from `rubin.io`)

1. **Jeremy Rubin — *CheckSigFromStack for 5 Byte Values*** (`2021-07-02`, PDF edition `2026-12-18`)  
   <https://rubin.io/blog/2021/07/02/signing-5-bytes/>  
   Introduces bitwise `OP_SHA256` Lamport state decoding directly in unmodified Bitcoin Script (`OP_SWAP OP_SHA256 OP_DUP <H(K_i_1)> OP_EQUAL OP_IF OP_DROP <1<<i > OP_ADD OP_ELSE <H(K_i_0)> OP_EQUALVERIFY OP_ENDIF`), range bounds via `OP_WITHIN`, timelock binding via `OP_CHECKSEQUENCEVERIFY`, the key-reuse composition hazard (signing `4` and `2` lets a third party forge `6`), and dual-preimage equivocation bonds (`K_i_0` + `K_i_1` burns/slashes funds).
2. **Jeremy Rubin — *Quantum Proofing Bitcoin with a CAT*** (`2021-07-06`)  
   <https://rubin.io/blog/2021/07/06/quantum-bitcoin/>  
   Nests 32-byte `OP_SHA256` one-time hash-based scripts inside BIP-341 Tapscript trees (no 10 KB script limit, multiple one-time keys committed across a TapTree) and explicitly analyzes the BIP-341 Taproot key-path quantum residual (`Q = pG + H(pG || m)G`).
3. **Jeremy Rubin (with Rearden) — *CSFS Re-Keying and Laddering, Deterministic Update Rekeying, & Applications to LN-Symmetry*** (`2024-12-02`)  
   <https://rubin.io/bitcoin/2024/12/02/csfs-ctv-rekey-symmetry/>  
   Defines Taproot monotonic state-machine scripts (`update(n) -> update(m > n)` vs terminal `settlement(n)`), deterministic per-state key derivation, dual-commitment anti-replay inequality (`2DUP EQUAL NOT VERIFY`), and multi-variable laddering without `OP_CAT`.
4. **Jeremy Rubin — *Fun with CSFS I*** (`2025-03-05`)  
   <https://rubin.io/bitcoin/2025/03/05/csfs-fun/>  
   Defines NUMS-keypath *Irreplaceable Irreusable Taproot Addresses* (forcing all spend data into Tapscript) with permissionless equivocation-bond slashing.
5. **Companion context**:  
   - *Templates, Eltoo, and Covenants, Oh My!* (`2021-07-02`): <https://rubin.io/blog/2021/07/02/covenants/>  
   - *SHRINCS, wallet behavior and block capacity* (`2026-12-18`): <https://rubin.io/bitcoin/2026/12/18/shrincs-wallet-behavior/>

## Architecture

- **`lamport_state.py`**: Exact `OP_SHA256` bitwise Lamport state decoder (`compile_rubin_lamport_state_script`), reuse-forgery reproduction (`forge_reused_lamport_combination`), and permissionless per-bit equivocation slashing (`compile_rubin_lamport_equivocation_slash`).
- **`taproot_state_machine.py`**:
  - `RubinShrincsStateController`: Store-then-Sign `DurableStateWAL` + `ContractScope` driving `CONTRACT_BITVM_600` (`564 B` primary / `596 B` crash-reserve) and `WALLET_SINGLE_UTXO_600` (`548 B` hot / `660 B` reserve) signatures verified against pinned upstream `shrincs_verify`.
  - `compile_wots_state_transition_script`: Unmodified Core 31.1 Tapscript enforcing `(prev_state == cur_state) AND (cur_state < next_state <= max_state) AND (bal_a + bal_b == capacity) AND (update_tag != settle_tag)` over Bitcoin-native 32-byte `OP_SHA256` Winternitz (`w = 16`) state commitments.
  - `build_rubin_shrincs_state_taptree`: Huffman-skewed BIP-341 TapTree using `BIP341_NUMS_X` internal key, placing `SETTLE_STATE_CSV` at depth `1` (`65 B` control block), `UPDATE_WOTS_MONOTONIC_STATE` at depth `2`, `UPDATE_RUBIN_LAMPORT_STATE` at depth `3`, plus permissionless Lamport, WOTS, and SHRINCS 1-step WOTS+C (`~67 kvB` 64-round `u4` SHA-256) equivocation-bond leaves, all universally certified via `certify_taptree_resources`.
- **`regtest_runner.py`**: Isolated offline Bitcoin Core 31.1.0 regtest runner (`-listen=0 -networkactive=0`, RPC port `19112`, temporary datadir cleaned up in `finally:`) producing `research/shrincvm07/results/rubin_state.json`.

## Explicit Security & Consensus Boundaries

- **Executed on unmodified Bitcoin Core 31.1.0**: All Lamport state transitions, WOTS multi-variable state transitions, CSV delays, and Lamport/WOTS/SHRINCS equivocation slashing leaves pass default mempool standardness (`< 100 kvB`) and mine into blocks while rollback, stale state, balance inflation, tag-replay, forged preimage, premature settle, and false-slash negative controls reject natively.
- **Residual BIP-341 ECC key-path boundary**: As documented in Rubin (`2021-07-06`) and verified by Scenario 7 (`S7_CTRL_BIP341_KEYPATH_BYPASS`), any BIP-341 P2TR output retains a secp256k1 key-path spend solvable by a CRQC even with `BIP341_NUMS_X`. Eliminating this final ECC boundary requires a keypath-less output type (e.g., BIP-360 P2MR) paired with covenant opcodes (`OP_CTV` / `OP_CSFS` / `OP_INTERNALKEY`).

## Verification

```bash
python -B -m unittest tests/test_shrincvm07_rubin_state.py -v
```
