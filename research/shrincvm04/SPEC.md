# SHRINCVM-04 / C08: SHA circuit and verifier preflight

Baseline b038776ed6a3d70688940fc1430e387004becc45; pinned upstream SHRINCS 9a04e765197b8699ba694a9e4be7e29d257aae34. The C07 real reference artifact (run 48990656126, artifact 16623782027) was downloaded and its ZIP SHA-256 verified. It contains six signed vectors and 44 successful proposed-relation checks. pins.json commits the exact message and signature digests read from that artifact. Hosted replay regenerates those vectors using the frozen C07 bundle.

## Frozen relations

The 48-byte key is seed || stateless root || stateful root. Restrict the stateful relation to balanced depth two, indicator 253, one-byte leaf index 0..3, 16-byte randomizer, 2-byte grinding counter, 32 16-byte WOTS+C nodes and 2 16-byte authentication nodes, 564 bytes in total. Stateless marker 255, 16-byte randomizer, 10 FORS paths of 14 nodes, and 5 XMSS layers of 35 WOTS-TW nodes plus 9 authentication nodes, 5777 bytes. The separate policy bit permits or forbids fallback. The two fixed message/context shapes are 264 bytes with claim:v2 and 172 bytes with recovery:v2; the actual context strings include SHRINCVM:. Arbitrary message lengths, generic FXMSS shapes and a circuit JSON parser are outside this stage.

The SHA component computes SHA-256 from padded input bytes through the full message schedule and 64 rounds, with word XOR/AND banks and a five-stage prefix adder. Shifts and rotations are wire permutations with zero padding. Each binary adder uses 224 XOR and 352 AND gates when counting every 32-bit bank including constant lanes and unused final propagates. The compressor has 600 binary additions, plus 22528 other XOR and 6144 other AND gates: 156928 XOR, 217344 AND per compression. This is a specific unoptimized circuit accounting, not a minimal circuit. The implementation checks its gate count for every block. It evaluates gates using packed bits, so these are logical Boolean counts, not CPU instruction counts or garbling measurements.

## Source-to-component map

| Upstream function | SHA input and verification work |
|---|---|
| H_msg_sf | inner: randomizer, seed, stateful root, leaf height/index, contextualized message including stateless root; outer includes leaf again |
| H_grind | seed padded to 64 bytes, 10-byte address prefix, digest, eight zeros, two-byte counter |
| wots_c_map_digest | 32 four-bit digits, sum must equal 240; host arithmetic |
| F / wots_c_chain_iter | 102-byte padded-seed/address/node; 240 executed links on accepted constant-sum path, fixed unroll 480 |
| T_sf / fxmss_pubkey_from_sig | 598-byte WOTS aggregation, two 118-byte parent hashes |
| H_msg_sl | inner includes stateful root in contextualized message; outer appends four zeros |
| fors_pubkey_from_sig | 10 F leaves, 130 H parents, one 246-byte T_k |
| wots_tw_pubkey_from_sig | per layer, 32 message digits + 3 checksum digits; at most 525 F links and one 646-byte T_sl |
| xmss_pubkey_from_sig / hypertree_verify | 9 H parents per layer, 5 layers; final root comparison |

Padding uses 1 marker byte and 8 length bytes. Hash counters include every input block and all domain/address bytes. The cached-seed scenario subtracts one compression for each seeded hash and adds one shared compression per verification; it is arithmetic only. The executed gates deliberately do not use caching. Fixed unroll budgets reserve every chain position and exclude selection muxes, parser, checksum/sum, addresses, equality and wiring. They are SHA-only envelopes, not full-circuit size claims.

## Acceptance

1. 1004 public adder controls, 18 SHA length/padding controls and known abc digest.
2. All six exact signed vectors verify using the pinned reference with each SHA call evaluated by the Boolean component and independently checked against hashlib.
3. 48 negative cases reject: component marker, malformed length, context, policy, key, key length and per-profile leaf or fallback policy. The policy mutation on counters 0 and 4 also evaluates SHA gates; other negative cases use the instrumented ordinary reference hash or reject at the restricted host shape boundary. Wrong-context controls call the upstream relation directly so the shape gate cannot hide context binding.
4. Fixed envelopes and measured call accounting kept distinct. Reproduce the prior C07 native/archive checks before the new tests. Maximum two workers, 2 GiB address space, 60 minutes campaign CPU, 600 seconds runner CPU limit.

The SHA component is executable; its output feeds the reference verifier rather than a supplied acceptance bit. The upstream Python parser, branching, path selection and comparison still execute on the host. No full Boolean verifier or native consensus claim follows. The next step is a fixed circuit for parser and chain/path control, then bounded garbling and witness ownership. No funded transactions, multisig or BIP448.
