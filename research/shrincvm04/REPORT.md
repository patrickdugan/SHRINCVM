# SHRINCVM-04 / C08 checkpoint: Boolean SHA component

Implementation commit: [102d1493f3f11aacff5fd19803dd64162c4b00f7](https://github.com/patrickdugan/SHRINCVM/commit/102d1493f3f11aacff5fd19803dd64162c4b00f7).
Baseline: b038776ed6a3d70688940fc1430e387004becc45.
Status: PASS_SHA_COMPONENT_HOST_COMPOSITION. Full Boolean verifier and native consensus enforcement remain open.

## Executed evidence

[Hosted C08 run 48993315635](https://github.com/patrickdugan/SHRINCVM/actions/runs/48993315635) completed successfully. The existing curriculum workflow also passed ([48993315560](https://github.com/patrickdugan/SHRINCVM/actions/runs/48993315560)). The C07 review regenerated the original six signed vectors under the byte-pinned reference. Their message and signature digests match the frozen pins obtained from the verified C07 artifact. The runner substituted the executable Boolean SHA implementation for the reference module's SHA function; it compared every resulting digest with hashlib. The original reference verifier still supplied parsing, addresses, control flow, checksum and final comparisons.

- 1,004 modular-adder controls, 18 SHA padding/length controls and the abc known-answer check passed.
- 6/6 real SHRINCS vectors accepted; 48/48 specified negative controls rejected.
- 8,109 SHA compression blocks evaluated in the positive lane. Two selected policy mutations evaluated another 2,847 blocks. Remaining negative controls use ordinary instrumented reference hashes or reject at the restricted shape gate.
- Runner elapsed time: 17.046 seconds; peak RSS: 24,396 KiB (one hosted run; packed-word gate simulation).
- The public-fixture receipt was downloaded from artifact 16624791854, and the ZIP and inner JSON hashes independently verified.

## Compression and gate accounting

Each SHA compression in the implemented schedule evaluates 156,928 XOR and 217,344 AND gates, including constant lanes and redundant propagation wires. All counts below are SHA-only. Rotations and shifts are free wiring under this Boolean accounting; none of these numbers measures CPU cycles, circuit serialization, quantum resources or actual garbling cost.

| Counter | Message role | Signature bytes | Actual blocks | Cached-seed projection | Fixed unroll blocks | Actual AND | Actual XOR |
|---:|---|---:|---:|---:|---:|---:|---:|
| 0 | claim | 564 | 504 | 261 | 984 | 109541376 | 79091712 |
| 1 | claim | 564 | 504 | 261 | 984 | 109541376 | 79091712 |
| 2 | recovery | 564 | 503 | 260 | 983 | 109324032 | 78934784 |
| 3 | claim | 564 | 504 | 261 | 984 | 109541376 | 79091712 |
| 4 | fallback | 5777 | 3017 | 1537 | 5687 | 655726848 | 473451776 |
| 5 | fallback | 5777 | 3077 | 1567 | 5687 | 668767488 | 482867456 |

The stateful accepted path has exactly 240 F links because the WOTS+C digit sum is fixed at 240. A uniform per-chain unroll reserves 480 F links. The fallback executes 1300/1330 F calls (including 10 FORS leaves), with 175 H calls each. A full-slot envelope reserves at most 2635 F calls. Each executed SHA call is accounted for with its actual message size, address, domain and padding. The cached-seed column is a projection, not an evaluated optimization.

For the 264-byte claim, the unoptimized stateful SHA-only fixed envelope is 213,866,496 AND + 154,417,152 XOR. The stateless envelope is 1,236,035,328 AND + 892,449,536 XOR. The fixed-envelope cached-seed projections are 501 and 2872 compression blocks respectively. Additional control gates must be budgeted separately.

## Evidence boundaries and choices

The shape is deliberately restricted to the pinned balanced-depth-two profile, with 48-byte public keys, 128-bit internal hash nodes, 564-byte stateful and 5777-byte stateless signatures. Claim/recovery messages have fixed lengths 264/172 bytes and fixed contexts. The implementation uses a 32-bit packed evaluator; there is no serialized full verifier circuit, circuit JSON parser, independent full verifier implementation, actual garbling, or native Bitcoin spending predicate. The two gate-mode negatives cover policy mutation; the other 46 negative cases are host/reference checks. The seed-midstate savings and fixed-unroll budgets remain arithmetic projections.

Direct Git transport from this execution environment failed with "Could not resolve host: github.com"; repository writes used the authorized GitHub connector. The source archive and downloaded hosted receipt are separate immutable members of the reproducibility record.

## Reproduce

From the repository root, with Python 3.12 and the pinned upstream dependency:

```sh
(cd research/shrincvm04 && sha256sum -c bundle.json.sha256 && python -B bundle.py)
python -B tools/fetch_reference.py
python -B research/shrincvm03/review/replay.py --real /tmp/svm04-real.json
python -B research/shrincvm04/run.py /tmp/svm04-real.json /tmp/svm04-receipt.json
python -B research/shrincvm04/verify_receipt.py /tmp/svm04-receipt.json
```

The archived ZIP hash and its exact inner receipt hash are checked by verify_receipt.py. Timing is logged separately, not part of the deterministic JSON. A bounded fast profiling option exists, but its receipt cannot satisfy the gate-evaluated replay hash.

See NEXT_GOAL.md for the next C08 stage. No funded transactions, multisig, BIP 448, or EspressoVM/YaRN integration was introduced.
