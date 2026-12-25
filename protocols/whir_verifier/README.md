# `protocols.whir_verifier`: WHIR IOPP Verifier Port in SHRINCVM

Zero-dependency pure-Python port of the canonical **WHIR IOPP & Spartan-WHIR DirectSparse verifier** integrated with SHRINCVM's stateful PQ **SHRINCS** authorization (`CONTRACT_BITVM_600`), **BitVM2** micro-chunking, stock **Bitcoin Core 31.1.0 BIP-342 Tapscript** disprove leaves, and **BitVM3** Free-XOR Half-Gates garbled circuits.

## Pinned Cryptographic Parameters & Provenance

Ported bit-for-bit from `whir-bitvm` (`zk-rusto-no-bitcoino-whir/integrations/bitvm3-nova/whir-bitvm`) and `SatsHedgeZero/crates/shz-whir`:

| Parameter | Value |
|---|---|
| Upstream Spartan-WHIR | `ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3` |
| Upstream Plonky3 / `p3-whir` | `Client-Side-Proving/Plonky3@458ef546a251ab4d9d73c453d24a414334786ca0` |
| Upstream `shz-whir` Soundness Gate | `SatsHedgeZero@c6e99c5` (theorem-backed `UniqueDecoding` / `JohnsonBound`) |
| Base Field | **KoalaBear** $p = 2^{31} - 2^{24} + 1 = 2,130,706,433$ (`two_adicity = 24`, generator `3`) |
| Extension Field | **Quintic Trinomial** $\mathbb{F}_{p^5} = \mathbb{F}_p[X] / (X^5 + X^2 - 1)$ (`~154.943` bits) |
| Fiat-Shamir Sponge & Merkle | **Poseidon2** width `16` (`DuplexChallenger`, `TruncatedPermutation` 2-to-1) & width `24` (`PaddingFreeSponge` leaf) |
| Pruned Merkle Multiproof | Binary `MerkleTreeMmcs` (`cap_height = 0`), left-to-right frontier compaction + zero-padding check |
| SHRINCS Authorization Profile | `CONTRACT_BITVM_600` (`564 B` primary / `596 B` reserve, `< 600 B`, upstream `shrincs_verify` compatible) |
| BitVM WOTS Commitments | `w = 16`, `32 B` untweaked `OP_SHA256` chains (128-bit PQ preimage floor, audited via `audit_configuration_safety`) |

## Module Layout

- `field.py` — KoalaBear ($\mathbb{F}_p$) & Quintic Trinomial ($\mathbb{F}_{p^5}$) arithmetic, multilinear extension ops, radix-2 NTT/DFT, Spartan & WHIR compact sumchecks, DirectSparse R1CS matrix eval.
- `poseidon2.py` — Exact Plonky3 KoalaBear Poseidon2 widths `16` and `24`, `DuplexChallenger` with length-binding, PoW `check_witness` / `grind_witness`, KoalaBear `SAMPLING_BITS_M` rejection resampling, and `compute_statement_digest`.
- `merkle.py` — Binary Poseidon2 `PoseidonMerkleTree` (`commit`, `open_multi_batch`, `verify_pruned_merkle_multiproof`) + single-block SHA-256 16-byte commitment tree (`sha256_whir_node`) for BitVM2 Tapscript leaves.
- `whir.py` — Complete `verify_whir_opening_core`, strict canonical `LVSW` v1 `verify_spartan_whir_lvsw`, and matching deterministic multi-round + PoW-grinding prover/verifier (`build_whir_iopp_spec`, `prove_whir_iopp`, `verify_whir_iopp`).
- `vectors.py` — Self-contained pinned `1,896 B` control proof (`SHA-256 = cdfa3cd3fd51133f16bfad5e8dec69408b439df11c4183e827e2667aa1ffcbda`, `215` Fiat-Shamir transcript events).
- `bitvm_bridge.py` — `WhirBitVMOperator` / `WhirBitVMWatcher` (strict actor separation), auditable chunk decomposition, pure BIP-342 Tapscript disprove leaves (`compile_disprove_whir_sumcheck_add` and `compile_disprove_whir_merkle_sha256`), skewed depth-1 TapTree (`TAKE_TIMELOCK` `65 B` control block) + universal resource certificate, and BitVM3 Bristol-Fashion KoalaBear garbled circuit (`226` AND gates).
- `regtest.py` — Live isolated pinned Bitcoin Core 31.1.0 regtest harness on unique RPC port `19152` (`-listen=0 -networkactive=0`), writing `research/shrincvm07/results/whir_verifier.json`.

## Verification Commands

```bash
python -B -m unittest tests/test_shrincvm07_whir_verifier.py -v
```

## Security & Scope Boundaries

- **Executed**: Bit-for-bit differential verification of the pinned `ethereum/spartan-whir@14d6da42` proof + 14 mutations, multi-round + PoW-grinding WHIR IOPP prover/verifier + 9 mutations, BitVM3 KoalaBear garbled circuit evaluation & `Delta` recovery, `CONTRACT_BITVM_600` SHRINCS signing/verification, and live isolated Bitcoin Core 31.1.0 regtest settlement/slashing (`< 100 kvB` standard mempool policy).
- **Explicit BIP-341 Boundary**: Unmodified BIP-341 P2TR outputs retain a secp256k1 key-path predicate (explicitly demonstrated in Scenario 5); eliminating the final ECC residual requires a keypath-less covenant output class such as BIP-360 P2MR.
