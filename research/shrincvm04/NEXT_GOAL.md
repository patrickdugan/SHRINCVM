# Next C08 stage: fixed stateful verifier control

Read AGENTS.md and the frozen SPEC.md and REPORT.md. Start from the verified final C08 branch head. Preserve the prior receipt and archive.

Goal: convert the balanced-depth-two stateful verifier's data-dependent host controls into explicit fixed Boolean operations and determine whether the resource envelope is tolerable before compiling any full circuit.

1. Freeze a fixed-length byte-vector interface for the public key, stateful signature, claim message/context, and expected policy. Keep recovery as a separate fixed profile. Specify bit/byte order, public/variable inputs, permitted marker and index range, and all comparisons.
2. Add counted Boolean equality, bounded addition, digit-sum validation and mux components. Execute exhaustive small-width tests and differential tests at the actual width. No external Boolean acceptance shortcuts.
3. Use fixed per-chain slots with explicit select gates and the exact reference address encoding, then fixed two-level Merkle path selection. Exercise valid public fixtures and the existing negative matrix. Check digest equality against the pinned reference for every path. Track invalid paths without leaking an accepting result.
4. Compare the measured gate schedule to the SHA-only C08 envelope. Evaluate a separately labeled seed-midstate optimization and lower-AND adder candidate only after known-answer and differential checks. Keep gate evaluation, circuit compilation and garbling costs distinct.
5. Only after a successful small component preflight, assess a complete static verifier representation and its peak memory. The stateless fallback remains an explicit separate gate. Do not claim a full verifier when any condition is computed by the host.

Use CPU only, at most two workers, 2 GiB address-space budget and 60 minutes campaign CPU. No funded transactions or external services beyond pinned source acquisition and the GitHub handoff. If compilation is infeasible, preserve resource measurements and a bounded partial result. Push a research branch, verify remote commit and replay archives, and open a draft PR. C09 witness ownership and C10 actual Bitcoin enforcement remain separate.
