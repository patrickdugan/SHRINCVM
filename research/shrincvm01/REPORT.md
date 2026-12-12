# SHRINCVM-01 baseline report

Date: 2026-12-12. Branch: `research/shrincvm-01-curriculum`.

The first campaign supplies a twelve-module curriculum, an executable SHRINCS
reference lane and finite models for the protocol questions. Its next gate is
real-signature admission to a canonical dispute transcript.

## Executed evidence

| Check | Result | Interpretation |
|---|---:|---|
| Python unit suite | 38 passed | Journal, dispute, resource assumptions, source pins and archive checks |
| Offline receipt cases | 34 passed | 13 authority, 15 dispute and 6 resource-model cases |
| Pinned reference cases | 63 passed | Five signatures with validity, mutation, format and component-binding controls |
| Source acquisition | Commit and 3 file hashes verified | Source module, specification and state guide |
| Clean archive replay | Passed | Extracted unit suite, all offline receipts and all reference receipts reproduced |

Execution environment: hosted Linux x86_64, Python 3.12.16. The commands use the
standard library and run bounded CPU work. This campaign has no GPU experiment or
funded transaction. The archived CI workflow repeats the same checks on Python
3.12; its hosted run status is reported in the GitHub handoff.

The unit suite and receipt cases overlap in coverage and have different counting
units. Their totals stay separate. Passing those checks establishes the behavior
of the selected fixtures under the documented assumptions.

## Reference signatures

The adapter loads upstream commit
`9a04e765197b8699ba694a9e4be7e29d257aae34` after verifying the source file digests.
Its fixture uses a balanced FXMSS tree of depth two and a public deterministic
seed. The recorded public key is 48 bytes long.

| Counter | Path | Signature bytes |
|---:|---|---:|
| 0 | Stateful | 564 |
| 1 | Stateful | 564 |
| 2 | Stateful | 564 |
| 3 | Stateful | 564 |
| 4 | Stateless after exhaustion | 5,777 |

Each vector has checks for message and context substitution, a changed signature,
truncation, appended data, public-seed substitution, mutation of either component
root, malformed public-key length and an oversized context. Additional cases
check stateful exhaustion and rejected signer inputs. The complete signatures
are in [reference_vectors.json](fixtures/reference_vectors.json); the public seed
allows anyone to regenerate them. Their keys provide no secrecy.

The reference code supplies no durable state. This campaign keeps its execution
separate from the journal and dispute models. Upstream's signature targets and
proof status are recorded in [the source registry](../../docs/SOURCES.md).

## Authority and dispute models

The journal binds a leaf to a message and context. Its modeled caller must persist
the burn and trusted checkpoint before invoking a signer. Crash recovery never
grants a second `NEW_BURN` for that retained record. A released artifact can be
checked against its stored digest; durable retrieval of its bytes remains a
future integration task.

The checkpoint negative control restores both the old journal and old checkpoint.
That schedule grants another burn. This result records the need for an enforced
source of freshness. A caller that controls all restored state falls outside the
protective assumption.

The computation fixture evaluates a four-step program from input 2:

```text
ADD 3, MUL 2, ADD -1, MUL 5
```

Its honest trace is `(2, 5, 10, 9, 45)`. A faulty trace
`(2, 5, 11, 10, 50)` preserves the later transitions after introducing an error at
the multiplication step. The receipt includes the complete Merkle openings needed
to expose that transition. Boundary challenges check the initial input and
declared output.

Authentication is an assumed ledger of approved statement digests. It contains no
SHRINCS verification. Current context binds the fixture's game, roles, input,
program and deadline. Funding outpoints, destination scripts, amounts, transaction
sequence and network binding enter in SHRINCVM-02.

Two further controls preserve failure conditions:

- A false claim settles for the claimant when its watcher supplies no challenge
  before expiry.
- The Boolean `pq_or_ecc` policy accepts a valid ECC authorization with PQ
  authorization absent. A concrete transaction graph must account for that route.

These are executed host models. Bitcoin script execution and settlement remain
open gates in [the claim ledger](claims.json).

## Resource arithmetic

The calculator takes a complete coherent iteration cost, search width and fleet
size. Multi-target inputs require an explicit shared-oracle assumption. It rejects
unpriced independent-key pooling and unsupported numeric ranges.

Under the continuous-fleet model, reducing both depth and logical qubits per
worker by 40% gives a `2.151657...` elapsed-time gain at a fixed total qubit budget.
An integer fleet of one worker remains one worker after that footprint change;
its modeled gain is `1/0.6`. The receipt records both calculations.

Every scenario keeps the scheme-level security exponent and calendar forecast
unset. A complete SHRINCS forgery circuit, preprocessing tradeoff and multi-user
reduction are open obligations. [Security assumptions](../../docs/SECURITY_ASSUMPTIONS.md)
also contains the classical public-verifier implication of P=NP and the
oracle-relative boundary for quantum-computable one-way functions.

## Review and resolved implementation issues

Independent review identified nonfinite resource outputs at extreme inputs and
malformed identifier types in the dispute context. Range checks and strict
context validation now reject those inputs, with regression cases in the suite.
The first combined unit invocation also exposed a package-import dependency in
two test modules. Their source-path setup now supports the documented command
without package installation or an environment override.

Source review tightened state ordering to durable burn before signature
generation. It also retained the distinction between an oracle-relative theorem
and an implementable cryptographic replacement. Exact numerical forgery bounds
from the security-analysis PDFs await theorem extraction and independent replay.

## Reproduce

From the repository root:

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/replay.py --check
python3 -B tools/fetch_reference.py
python3 -B tools/run_reference.py --check
python3 -B tools/bundle.py --check
python3 -B tools/bundle.py --verify research/shrincvm01/bundle/shrincvm01-replay.zip
```

To inspect the archive independently, extract it into an empty directory and run
the unit suite and offline replay there. Its `MANIFEST.json` records each file's
SHA-256 and length. The upstream checkout is acquired separately using the exact
pin; a reference run also works with `--reference /absolute/path/to/shrincs-bip`.
Artifact generation uses explicit `--write` commands, while handoff validation
uses `--check`.

## Remaining gates

SHRINCVM-02 has a fixed acceptance matrix in [GOAL.md](GOAL.md). It connects real
reference signatures to frozen transcript bytes and requires a signed false claim
to remain challengeable. The model will still depend on the stated checkpoint
premise. Native Bitcoin authority, full-profile circuits, witness availability and
scheme-level security arguments have their own later curriculum modules.
