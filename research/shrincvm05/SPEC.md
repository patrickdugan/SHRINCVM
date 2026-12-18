# SHRINCVM-05 Specification: SHRINCS-Authorized BitVM (C08–C11)

Baseline commit: `11383d44a9116eea665332e8e474b27823c83363` (`research/shrincvm-04-circuit`).
Pinned upstream SHRINCS: `SHRINCS/shrincs-bip@9a04e765197b8699ba694a9e4be7e29d257aae34` (v0.2.0 draft).
Pinned Bitcoin Core: `v31.1.0` (`310100`, Linux x86_64 SHA-256 `986e63b3...`, Windows x86_64 SHA-256 `f79eeb94...`).

## 1. Design Summary

**SHRINCVM-BitVM** is a BitVM variant whose computation assertions are authorized by real upstream **SHRINCS** hash-based signatures (`pk_seed || sl_root || sf_root`, 48-byte public key, 564-byte balanced depth-2 stateful signatures with 5,777-byte SLH-DSA stateless fallback) and adjudicated through **two complementary, verifiable BitVM tracks**:

1. **BitVM2 Chunked Tapscript Disprove (Native on Unmodified Bitcoin Core 31.1)**
   - Decomposes the **entire** real balanced depth-2 stateful SHRINCS verification (501 chunks) plus the bounded SHRINCVM program trace (6 chunks) into **507 individually disprovable micro-chunks** (`2^9 = 512` Taproot leaves -> 9-level Merkle path, 321-byte control block).
   - Exploits SHRINCS's 64-byte block-aligned domain prefix (`pk_seed || zeros(48)`): because `pk_seed` is a public contract parameter, its SHA-256 midstate `M_seed = SHA256_compress(IV, pk_seed || 0^48)` is a public constant, reducing **every** `F` (WOTS+C chain link), `H` (FXMSS/XMSS/FORS Merkle parent), and `H_grind` call to **one single 64-byte SHA-256 compression block**.
   - Commits intermediate chunk states using **Bitcoin-native `OP_SHA256` Winternitz OTS** (`w = 16`, 4-bit nibbles + big-endian checksum nibbles, 32-byte SHA-256 hash chains -> 128-bit quantum Grover preimage security, zero RIPEMD-160 dependency).
   - Compiles each disputed SHA-256 chunk (`F`, `H`, `H_grind + sum==240`) into **pure stock BIP 342 Tapscript** using a 4-bit nibble (`u4`) branch-free lookup-table compiler (~265–272 KB script, ~67–69 kvB witness weight, peak stack 724 <= 1,000), passing **both default Bitcoin Core 31.1 mempool policy (`testmempoolaccept`) and block consensus (`generateblock`)** with >30 kvB headroom under the 100 kvB standardness ceiling.
   - Extends cleanly to the 5,777-byte **stateless SLH-DSA fallback** via the exact same single-block SHA-256 chunk primitive: 2,872 cached-midstate blocks + 507 stateful/exec chunks = 3,379 chunks (`2^12 = 4,096` Taproot leaves -> 12-level Merkle path, 417-byte control block).

2. **BitVM3 Garbled-Circuit Verifier (C08 Static Boolean Netlist + C09 Free-XOR Half-Gates)**
   - Completes C08 Stage 2 with a **zero-host-shortcut** fixed-schedule Boolean stateful SHRINCS verifier: marker check (`253`), leaf-index range check (`0..3`), `H_msg_sf`, `H_grind`, 32x4-bit binary adder tree checking WOTS+C constant sum `== 240`, all `32 x 15 = 480` fixed WOTS+C chain slots with Boolean `digit <= j` comparators and 128-bit conditional muxes, `T_sf`, 2-level FXMSS swap muxes and `H` nodes, and 128-bit `sf_root` equality.
   - Replaces the C08 352-AND prefix adder with a 1-AND-per-bit ripple-carry full adder (`cout = ((a ^ cin) & (b ^ cin)) ^ cin`, 31 AND / 124 XOR per 32-bit addition; 22,696 AND / 98,976 XOR per SHA-256 block) plus cached `pk_seed` midstate (501 blocks), cutting the full stateful verifier from `213,930,668` total AND gates (`213,866,496` SHA-only) to **`11,434,868` total AND gates** (including all `64,172` control gates — an **18.709x reduction**).
   - Implements Zahur-Rosulek-Evans **Free-XOR + Half-Gates** garbling directly over compiled Bristol-Fashion static netlists (`32 bytes / AND gate`), yielding an exact derived **`365,915,776`-byte (~349.0 MiB)** garbled table for the complete stateful SHRINCS verifier (vs multi-GB Groth16 circuits), and exercises real garbled execution of the full 22,828-AND WOTS+C `F` slot, 22,952-AND FXMSS `H` node, WOTS+C `sum==240`, malformed-garbler detection, and input-label equivocation recovery.

## 2. Frozen Wire & Bit-Order Interface (C08 Stage 2)

- **Bit order**: MSB-first within every byte (`(byte >> (7 - i)) & 1`); big-endian across multi-byte fields and SHA-256 32-bit words.
- **Public key (`48 B`)**: `pk_seed[0:16] || sl_root[16:32] || sf_root[32:48]`.
- **Stateful signature (`564 B`, balanced depth 2)**: `indicator[0:1] || R[1:17] || leaf_index[17:18] || counter[18:20] || wots_nodes[20:532] (32x16B) || auth_path[532:564] (2x16B)`.
- **Message profiles**:
  - Claim profile: fixed `264 B` message with fixed context `SHRINCVM:claim:v2` (`17 B`).
  - Recovery profile: fixed `172 B` message with fixed context `SHRINCVM:recovery:v2` (`20 B`).
- **Oblivious fixed topology**: every positive and negative evaluation executes all `501` SHA-256 blocks (cached midstate) or `984` blocks (uncached comparator) unconditionally; rejection arises strictly from the final Boolean `AND(indicator_ok, leaf_ok, sum_ok, root_ok)`.

## 3. Native Bitcoin Core 31.1 Transaction Graph (C10)

| Transaction | Input / Output Policy | Enforced Predicate |
|---|---|---|
| `Funding` | Funds P2TR output (`1,000,000 sat`) | Commits TapTree leaf `ASSERT_WOTS` under `BIP341_NUMS_X` |
| `Assert` | Spends `Funding` -> Assert P2TR (`900,000 sat`, `100,000 sat` fee) | `ASSERT_WOTS`: Operator must reveal valid `OP_SHA256` WOTS preimages for every committed chunk boundary on-chain + Operator Schnorr sig |
| `Take` | Spends `Assert` -> Claimant (`895,000 sat`, `5,000 sat` fee) | `TAKE_TIMELOCK`: `10 OP_CHECKSEQUENCEVERIFY OP_DROP <committee_pk> OP_CHECKSIG` (presigned 1-of-N setup ceremony binds Claimant destination) |
| `Disprove_SHRINCS_F` | Spends `Assert` -> Watcher (`700,000 sat`, `200,000 sat` fee) | Permissionless (no sig): verifies `node_in` & `node_out` WOTS via `OP_SHA256`, runs 64-round `u4` SHA-256 compression, checks `computed != committed` |
| `Disprove_SHRINCS_H` | Spends `Assert` -> Watcher (`700,000 sat`, `200,000 sat` fee) | Permissionless: verifies `left`, `right`, `parent` WOTS, runs 64-round `u4` SHA-256 compression, checks `computed != committed` |
| `Disprove_SHRINCS_GRIND_SUM` | Spends `Assert` -> Watcher (`700,000 sat`, `200,000 sat` fee) | Permissionless: verifies `msg_digest`, `counter`, `grind_out` WOTS, runs 64-round `u4` SHA-256 + checks `computed != committed OR sum(32 nibbles) != 240` |
| `Disprove_SHRINCS_ROOT` | Spends `Assert` -> Watcher (`890,000 sat`, `10,000 sat` fee) | Permissionless: verifies `computed_sf_root` WOTS, checks `computed_sf_root != pk.sf_root` |
| `Disprove_EXEC_STEP_1` | Spends `Assert` -> Watcher (`890,000 sat`, `10,000 sat` fee) | Permissionless: verifies `TRACE:1` & `TRACE:2` WOTS, decodes signed ints, computes `MUL 2` via `OP_DUP OP_ADD`, checks `computed != val_out` |
| `Disprove_EQUIVOCATION` | Spends `Assert` -> Watcher (`885,000 sat`, `15,000 sat` fee) | Permissionless: verifies two WOTS openings under the same WOTS public key, checks `v1 != v2` |

## 4. Exact Consensus & Post-Quantum Authority Boundary

Every SHRINCS verification chunk, Winternitz commitment, and computation fraud proof above is **100% hash-based (`OP_SHA256` + pure Script arithmetic) and natively enforced by unmodified Bitcoin Core 31.1**.

Two explicit residual ECC dependencies remain under **unmodified** Bitcoin Core 31.1 consensus (demonstrated natively by Scenario 7):
1. **BIP 341 Taproot key-path discrete logarithm**: Any P2TR output key `Q = P + H(P||root)G` remains a secp256k1 point; a CRQC capable of computing `dlog(Q)` can bypass the script tree via key-path spend even when `P` is a NUMS point.
2. **BitVM2 presigned graph binding**: Without covenants (`OP_CTV` / `OP_TEMPLATEHASH`), linking `Funding -> Assert -> Take` and binding Claimant's destination relies on presigned `OP_CHECKSIG` committee signatures (1-of-N honest setup assumption).

**Crucial architectural takeaway**: Adding **only** a keypath-less covenant output class (e.g., witness version committing directly to a Tapscript Merkle root without a key-path point + `OP_CTV`/`OP_TEMPLATEHASH`) removes **both** ECC residuals completely — achieving **100% post-quantum SHRINCS-BitVM without requiring a dedicated `OP_CHECKSHRINCS` consensus opcode**.
