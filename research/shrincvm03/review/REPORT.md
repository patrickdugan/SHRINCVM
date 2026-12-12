# Native receipt and C07 checkpoint

The third hosted native run succeeded at [84afdb58](https://github.com/patrickdugan/SHRINCVM/commit/84afdb58ec05422a2fbeaed24fcee87f22c59e02). [Run 48974655768](https://github.com/patrickdugan/SHRINCVM/actions/runs/48974655768) completed both replay and native03 jobs. The exact artifact ZIP is preserved in native-hosted.zip, with SHA256 18537602cfba9178a79be271dedc9421902561bdac3b35fcede226a283e3db96. It records the verified Core 31.1 binary and zero network peers before and after the isolated exercise. Prior funding failures are preserved in the parent campaign.

## Observed Core results

| Control | Mempool | Block |
|---|---|---|
| ECC only; no host PQ authorization | accepted | not attempted |
| Same ECC witness with new destination | rejected | not attempted |
| Hashlock original destination | accepted | not attempted |
| Hashlock alternate destination | accepted | included at 104 |
| Delayed recovery before height | rejected | not attempted |
| Delayed recovery at next block | accepted | not attempted |
| Wrong locktime / final sequence | rejected | not attempted |
| Delayed recovery alternate destination | accepted | included at 201 |
| 80-byte witness element | accepted | included |
| 81 / 520-byte element | nonstandard | both included |
| 521 / 564 / 5777-byte single element | nonstandard | all TestBlockValidity script failures: Push value size limit exceeded |
| 564 / 5777 bytes split into chunks | nonstandard | both included |

The last two chunked cases carry dummy bytes and exercise transport only; neither verifies SHRINCS. The native ECC test covers the ECC-only comparator, while the compound candidate's ECC branch is identified by inspection. The receipt has 17 total cases, seven allowed by mempool, seven actual block inclusions and three explicit script-limit block failures (counts overlap).

An independent offline parser and checker ran against the downloaded artifact. It passed **143 checks** covering txid/wtxid recomputation, witness/script hashes, outpoint, amount, vsize, fee, exact case matrix, destination substitutions and locktime. This independently validates structure and consistency of the imported observations. It does not rerun consensus or verify the hosted machine's chain history. Raw funding transactions and mined blocks themselves were not included in the original receipt.

## Proposed v2 authority lane

See [SPEC.md](SPEC.md). The bounded new model exercises the F/A branch relation in 44 cases, with 10 accepting and 34 rejecting. It covers unsigned or mutated claims, wrong destination and amount, signature-context separation, challenge time, public fraud witnesses, fallback policy and omitted routes. An unchallenged false claim remains an accepting timeout, and fraud after the deadline can race a timeout.

The local model used a synthetic exact-signature oracle; its bytes have no cryptographic significance. A separate replay runner uses the pinned upstream implementation, a fresh public teaching seed and an isolated sequence of four stateful signatures plus two stateless signatures. Hosted results are recorded separately from local model results. Native enforcement remains BLOCKED_CONSENSUS_AUTHORITY under stock Core. The proposed F/A relation is still a typed host model, not a consensus patch.

## Reproduce

The two-part replay bundle consists of review-replay.zip (source, public expected outputs and SHA256 manifest) and native-hosted.zip (original CI artifact). Both are frozen. From the repository root:
```sh
python3 -B research/shrincvm03/review/replay.py
python3 -B tools/fetch_reference.py
python3 -B research/shrincvm03/review/replay.py --real /tmp/svm04-real.json
```

The first command extracts into a disposable directory and checks every manifested byte against the archive and external native artifact. The second replay optionally uses the existing verified dependency. These are bounded CPU tasks. A full circuit, raw wire parser and native implementation require additional work.
