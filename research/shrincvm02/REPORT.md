# SHRINCVM-02: real signatures admit bounded execution claims

Date: 2026-12-12. Baseline: `13ae0859004a62e442c0af8e8427ce8052940793`.

The campaign connects pinned upstream SHRINCS verification to the host dispute
API. All twelve preregistered acceptance requirements pass, with 75 detailed
cases. A correctly signed false computation enters the game and its committed
invalid-step witness reaches `SETTLED_CHALLENGER`.

The transcript, unsigned vectors and acceptance matrix were frozen in
[commit b4c1c5b](https://github.com/patrickdugan/SHRINCVM/commit/b4c1c5b65c4cbcc40d5a7f6f750959d124d147c7)
before connecting the signer. The [baseline inventory](baseline_inventory.json)
also records their exact hashes and checks the original campaign's receipts.

## Results

| Check | Result | Scope |
|---|---:|---|
| Preregistered acceptance matrix | 12/12 passed | The twelve requirements retained from campaign 01 |
| Detailed integration cases | 75/75 passed | Real signatures plus host admission, dispute and modeled recovery |
| Full Python suite | 71 passed | Includes 15 independent integration review tests |
| Clean archive replay | Passed | 57 manifested files; unit suite and both campaigns' receipts reproduced |
| Original receipt files | 11 unchanged | Byte hashes checked before each integration run |
| Original replay archive | SHA-256 unchanged | `d840f39764d2c8f81c148b0301a56456b99585d4008c065d317e0b0c475c9888` |

Counts use different units and overlap in coverage. The full deterministic
[integration receipt](results/reference_integration.json) preserves every expected
and observed result. [Signed vectors](fixtures/signed_transcripts.json) contain
the complete public messages and signatures, plus a valid foreign-key control.

The successful generation run took **8.185 seconds**, with **16,868 KiB peak
resident memory**, on hosted Linux x86_64 / Python 3.12.16. This is one instrumented
fixture run. The runner used one worker and applied a 2 GiB address-space limit
and a 900-second wall-clock limit. Initial preflight found approximately 9.69 GB
of available memory and 15.76 GB of free disk. There was no GPU workload.

## What the signature binds

The frozen format has 20 fields. Its default honest and false-claim messages each
occupy 768 canonical ASCII JSON bytes. The signed statement includes the network,
funding outpoint, destination script, amount, sequence, contract/session identity,
roles, program, input, output claim, trace root, deadline and signature policy.

`AdmissionGate` receives its expected key and non-claim context from a trusted
caller. That policy accepts changes to the claimed output and trace root so the
dispute can evaluate competing execution claims in isolated scenarios. A gate
records one accepted claim; a different validly signed claim then rejects as
`SESSION_ALREADY_ADMITTED`.

For each field, the runner changes its encoded value and checks the original
signature against the changed bytes. All 20 mutations reject for the stateful
signature. The same direct-reference exercise runs on the stateless fallback.
Schema rejection and policy rejection are recorded separately where applicable.
The direct checks ensure that an early policy rejection cannot hide an unsigned
field in the reference relation.

The signature context is fixed to `SHRINCVM:admission:v1`. Context derivation for
trace openings commits to every field except the trace root and claimed output,
which avoids a circular commitment. Those two fields remain in the full signed
message. [TRANSCRIPT.md](TRANSCRIPT.md) specifies encoding, ranges and omissions.

## Signed execution and dispute

The program computes `(2, 5, 10, 9, 45)`. The false trace is
`(2, 5, 11, 10, 50)`, with an incorrect multiplication followed by locally valid
remaining transitions. Both claims receive real stateful signatures on distinct
fixture leaves.

The honest claim enters the host game and reaches `SETTLED_CLAIMANT` at expiry.
For the false claim, the watcher supplies the committed states at indices 1 and
2. The verifier checks their Merkle openings, evaluates the multiplication and
returns `FRAUD_PROVED`. The receipt includes the full witness paths. An altered
opening rejects while leaving the game open.

An exact repeat of an admitted claim verifies its signature before returning the
existing game. A malformed signature cannot borrow a prior admission through the
cache. Fresh admission requires at least ten model ticks before the signed
deadline; a valid repeat can retrieve its already settled game after that deadline.

## Stateful signing and recovery

The public fixture key has four balanced-tree leaves. Counters 0 through 3 produce
564-byte signatures; counter 4 reaches the 5,777-byte stateless fallback after
the stateful leaves are consumed. The fallback message uses the same complete
transcript format and its permitted component policy.

`GuardedSigner` reuses the original burn journal. The modeled store contains that
journal and exact released signature bytes. An externally current checkpoint
binds the complete image, its version and the journal position. Every attempt is
recorded before invoking the reference signer. Stateful interruptions keep the
leaf consumed. Stateless attempts advance a separate budget counter first.

The duplicate-release tests compare actual signature bytes before and after
recovery, and confirm that no fresh signing call occurs. A consumed leaf rejects
a new request across session boundaries. Restoring an older image under the
current checkpoint fails. Stored signatures also undergo reference verification
when loaded from the cache.

The negative control restores the old checkpoint together with the old image.
That allows another modeled attempt. The result keeps the external freshness
premise visible. These Python memory objects supply no physical rollback
resistance, distributed ordering or non-clonable secret storage.

The corpus uses a public seed already present in campaign 01. Each replay defines
an isolated synthetic history. Its per-instance state tests establish no secrecy
or historical non-reuse property for the published key across the corpus.

## Review findings and retained diagnostic

The initial P08 probe selected a request already cached under a different leaf.
It reached `CACHE_REQUEST_MISMATCH` before reaching the intended fresh-request
leaf conflict. The [initial probe](results/initial_probe.json) retains the failed
harness expectation. P08 now supplies a fresh conflicting request, while D13
preserves the original cache-conflict schedule. The frozen requirement remains
rejection before another reference signing call.

Independent review identified the initial placement of the challenge-window
check as inconsistent with exact replay after settlement. The check now governs
new admission; reference signature verification still precedes the cache branch.
The reviewer supplied a regression case for retrieving a settled game after
expiry. [REVIEW.md](REVIEW.md) records the analysis and test coverage.

## Evidence boundary

The executed result covers the host API's admission and the selected dispute
relation. Bitcoin has not validated a SHRINCVM transaction in this campaign.
The amount denotes one proposed output; funding value, fees and current UTXO
spendability require a transaction adapter.

Admission history belongs to one in-memory gate instance. Global exclusion of
conflicting claims across restarts or concurrent instances needs a persistent
session rule. The host supplies the clock and independently provisioned policy.
Challenger identity remains a caller-supplied actor tag checked against the
configured role set. These premises appear alongside the storage assumption in
the receipt's qualification fields.

Full scheme-level security reductions, native spending authority and deployment
qualification remain open. The source pin comes from campaign 01's
[source registry](../../docs/SOURCES.md); the fixture adds no new cryptographic
security exponent or calendar guarantee.

## Reproduction

From the repository root, acquire the pinned reference before running the suite:

```sh
python3 -B tools/fetch_reference.py
python3 -B -m unittest discover -s tests -v
python3 -B tools/replay.py --check
python3 -B tools/run_reference.py --check
python3 -B tools/run_integration.py --check
python3 -B tools/bundle02.py --check
python3 -B tools/bundle02.py --verify research/shrincvm02/bundle/shrincvm02-replay.zip
```

The campaign-02 archive includes the first-party sources and public receipts from
both campaigns. Previous archives and external dependencies stay outside it.
Extract into an empty directory, acquire the pinned reference there and repeat the
tests and receipt checks. `SHRINCVM_REFERENCE` can point the independent review
tests at an existing verified checkout; runners accept `--reference`.

The next work order is [SHRINCVM-03](NEXT_GOAL.md), which investigates the actual
Bitcoin spending authority for the signed claim and dispute outcome.
