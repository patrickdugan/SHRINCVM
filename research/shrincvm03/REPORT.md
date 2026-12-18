# SHRINCVM-03: Bitcoin authority inventory (partial)

Baseline: `f9d0cbd689ebdff9a4ffb18f3edae020aa853a20`. Prior campaign 02 push CI verified successful (run 48970517905). The earlier bundle and receipts remain in the parent tree.

## Executed scope

The bounded runner derived the candidate P2WSH script and comparator scripts, generated 15 serialized synthetic transactions with complete non-ECC witnesses, and passed 39 deterministic serialization and predicate-model checks. The source input is the frozen campaign-02 honest transcript, checked against its published SHA-256. All synthetic amounts conserve 102,000 sat input = 100,000 sat output + 2,000 sat fee. The raw fixture outpoint is an invented identifier, not a funded UTXO. The independent nonuniform outpoint exercise checks display-to-wire byte order.

The script candidate has two actual branches: a cooperative secp256k1 CHECKSIG branch and a delayed bearer-token hashlock branch. The watcher challenge branch is absent and explicitly listed as such. The host policy can bind the complete statement, while the proposed UTXO has no predicate enforcing that signature or the dispute. A fixed SIGHASH_ALL ECC signature would commit to the selected transaction; the ECC path remains independent of SHRINCS. The recovery control reuses exactly the same public bearer witness with a different destination. These are intentionally incomplete comparator scripts, never a custody recommendation.

The signed deadline of 100 model ticks maps to height 200 under the chosen synthetic origin of height 100. With nLockTime 200 and nonfinal sequence, the earliest eligible inclusion is height 201. The script model separates the 520-byte consensus element boundary from stricter P2WSH relay policy; dummy 564 and 5,777-byte items can be divided into transport chunks, which do not supply any signature verification. Native policy and block acceptance remain unmeasured.

## Native blocker and prepared replay

The execution container had 4,820 MiB available RAM and approximately 30 GiB free disk; neither bitcoind nor bitcoin-cli was installed. git ls-remote failed with `Could not resolve host: github.com`; curl to bitcoincore.org returned error 6 `Could not resolve host: bitcoincore.org`; direct Core archive acquisition also failed. No native execution, ECC signature generation, actual block validation, or live funds occurred. The V8 model tests ran in the connected tool runtime; the committed Node runner uses node:crypto rather than the tool-side SHA implementation. Both native and offline JavaScript sources received syntax checks. The native runner remains unexecuted and must be reviewed against actual Core RPC behavior.

The Core 31.1 binary/archive pins come from the earlier dependency manifest recorded in input.json. This is provenance reuse only, independent of EspressoVM architecture. The prepared optional runner verifies the binary SHA-256 and version before launching an isolated regtest node, generates public-fixture funding, and records exact raw transactions, witnesses, mempool responses and block RPC results. The synthetic ECC test obtains a real signature only inside that native run. A rejected generateblock RPC is not automatically proof of consensus rejection. No native results are claimed here.

## Replay

From this directory with Node 18+:

```sh
node replay.cjs
node bundle.cjs --check
# Optional, after independently obtaining the exact pinned Core 31.1 binary:
node native.cjs /absolute/path/to/bitcoind /tmp/shrincvm03-native.json
```

Use a CPU-only isolated environment, at most two workers, a 2 GiB memory budget and a ten-minute wall timeout for the native runner. The supplied CI job uses the archive and binary pins, memory and time limits, and exports native responses as an artifact if available. Review each native outcome independently. The JSON replay archive stores campaign-only source and public artifacts with SHA-256 and lengths. Prior campaign archives are preserved separately; their checksums remain the prior evidence.

## Decision

`BLOCKED_CONSENSUS_AUTHORITY`. The existing comparator's cooperative ECC and delayed bearer paths do not enforce the admitted claim, its economic output, or the challenge decision. This is a scoped authority gap, not an impossibility theorem for all stock-Script designs. Full verifier circuit, transaction-context binding at the consensus boundary, native replay, watcher witness ownership, signer freshness and scheme-level security remain open. No multisig, BIP 448 or EspressoVM architecture work was introduced.

## First hosted native attempt

[Run 48974281229](https://github.com/patrickdugan/SHRINCVM/actions/runs/48974281229) passed the offline replay job, including both previous campaigns and the new archive. The native job verified the archive and executable pins, started Core 31.1 (310100) with networking disabled and zero peers, and then stopped at wallet funding: RPC -6, fee estimation failed because fallbackfee was disabled. Zero native transaction controls completed. The downloaded artifact ZIP SHA-256 is `70110285a8d77bbafbcb5b0f080e5fe402ab0fb2a85049d774fe284115f8105b`; its decoded receipt is preserved as native_initial.json. The runner now enables an explicit 0.0002 BTC/kB fallback fee for synthetic regtest funding and emits errors and per-case summaries to the hosted log. The revised native results need separate inspection; the original failing run remains part of the evidence.

## Second hosted native attempt

[Run 48974483186](https://github.com/patrickdugan/SHRINCVM/actions/runs/48974483186) passed the pinned acquisition and isolated node startup after the fee fix. Funding then failed the exact scriptPubKey and amount lookup. The downloaded artifact ZIP SHA-256 is `151ff862b569b28f09c0f713241fb46eb34d4b71dacdfce46c599b0cb4342e7b`; its receipt is preserved as native_attempt2.json. A likely cause is decodescript's preferred SegWit representation for a bare public-key CHECKSIG script. The next runner constructs the precise v0 P2WSH address from its committed 32-byte script hash, independently checks the resulting scriptPubKey with Core validateaddress, and reports the actual outputs if the lookup still fails. No native transaction controls completed in attempt 2.
