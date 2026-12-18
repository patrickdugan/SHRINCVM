# SHRINCVM curriculum

SHRINCVM studies how a SHRINCS signature can authorize a computation claim in a
BitVM-style dispute protocol, and how Bitcoin would enforce the resulting
spending rule. The first campaign supplies a reference-signature lane and a
bounded protocol model. [Campaign 02](../research/shrincvm02/REPORT.md) now connects
real signature verification to the host admission boundary.

Read [the architecture](ARCHITECTURE.md), [security assumptions](SECURITY_ASSUMPTIONS.md)
and [versioned sources](SOURCES.md) alongside the exercises. The current work order
is [campaign SHRINCVM-02](../research/shrincvm02/GOAL.md). Its
[next goal](../research/shrincvm02/NEXT_GOAL.md) investigates Bitcoin authority.

## Evidence vocabulary

| Label | Meaning |
|---|---|
| Executed | A named command produced the recorded observation on the stated inputs. |
| Model-only | A result follows from an implemented model and its declared assumptions. |
| Derived | Arithmetic or a mathematical implication follows from explicit premises. |
| Proposed | An exercise or protocol exists as a specification. |
| Open | A security argument, implementation or enforcement obligation remains unfinished. |

Record these labels per claim. A single campaign can contain several evidence
classes. Its receipt must preserve every unmet gate.

The supplied deterministic keys are public fixtures. Anyone reading them can sign
with them. Verification exercises establish compatibility and rejection behavior;
security statements require the reductions and threat models in the source ledger.

## Work order

| Module | Question | Prerequisite | First-campaign coverage |
|---|---|---|---|
| SHRINCVM-C00 | Which construction and source version are we evaluating? | None | Source pins and claim boundaries |
| SHRINCVM-C01 | Can the pinned implementation sign, verify and reach its fallback? | 00 | Separate upstream reference lane |
| SHRINCVM-C02 | Does the signer consume state safely through interruption? | 00 | Bounded state model |
| SHRINCVM-C03 | What exact statement does each actor authorize? | 00, 02 | Transcript and authority model |
| SHRINCVM-C04 | Can an observer identify and challenge a false transition? | 03 | Toy computation and dispute model |
| SHRINCVM-C05 | What do distributed quantum scenarios imply under stated premises? | 00 | Ideal-search calculator |
| SHRINCVM-C06 | Can a real SHRINCS signature bind the protocol transcript? | 01, 03, 04 | Executed host integration in campaign 02 |
| SHRINCVM-C07 | Which Bitcoin predicate enforces each spending branch? | 06 | Executed in campaign 03 (`BLOCKED_CONSENSUS_AUTHORITY` on bare comparator; F/A v2 proposed) |
| SHRINCVM-C08 | Can a reproducible circuit verify the selected SHRINCS profile? | 01, 06 | Executed in campaigns 04–05 (`11,434,868` AND zero-shortcut stateful verifier + Bristol netlists) |
| SHRINCVM-C09 | Can every dispute witness be obtained by its assigned actor? | 04, 07, 08 | Executed in campaign 05 (BitVM3 Half-Gates + BitVM2 507-chunk `OP_SHA256` WOTS protocol) |
| SHRINCVM-C10 | Does a native checker enforce the full transaction graph? | 07, 09 | Executed in campaign 05 on pinned Bitcoin Core 31.1 regtest (23/23 checks; explicit BIP 341 boundary) |
| SHRINCVM-C11 | Which security statement survives independent replay and review? | Relevant preceding gates | Campaign 05 ledger & security review complete; production custody & scheme proofs open |

Modules C05 and the mathematical portion of C11 can proceed while the protocol
implementation develops. Multisignature aggregation and BIP 448 application work
remain deferred. Source review may record their constraints so that future work
starts from an accurate consensus model.

## SHRINCVM-C00: establish the source contract

**Exercise.** Name the profile, component roots, hash widths, lifetime and fallback
policy. Resolve each dependency to an immutable commit. Read upstream's signature
parser and its state-management guidance. Keep a claim ledger with a source and
evidence label for every numerical or security statement.

**Evidence.** [SOURCES.md](SOURCES.md), the dependency pin used by
`tools/fetch_reference.py`, and the manifest covering the local replay inputs.

**Pass gate.** The acquired source matches its pin; the report distinguishes the
upstream construction from compact stateful research candidates. Every accepted
fallback appears in the authority map.

**Useful failure.** A missing theorem, unverified concrete bound or changed source
version becomes an open claim. Record the exact gap before continuing with claims
that depend on it.

## SHRINCVM-C01: exercise reference signatures

**Exercise.** Fetch the pinned upstream implementation. Use public deterministic
keys and messages to exercise the small balanced tree fixture, including all four
stateful leaves and the stateless path reached after exhaustion. Change the
message, public key, signature and component root in separate rejection cases.

The small tree is a teaching fixture. Its measured signature size and key lifetime
belong to that fixture. The profile in the upstream specification has its own
parameters and security analysis [SHRINCS_SPEC].

**Commands.** Acquire the pinned source with `tools/fetch_reference.py`, then use:

```sh
python3 tools/run_reference.py --reference /path/to/shrincs-bip --check
```

**Evidence.** `research/shrincvm01/fixtures/reference_vectors.json` and
`research/shrincvm01/results/reference.json`, with source provenance and the exact
parameter values. The core replay bundle excludes the acquired upstream checkout.

**Pass gate.** All declared positive vectors verify; each declared rejection case
rejects for the intended reason. Component-root controls match the pinned
component-selection semantics. The fallback receipt identifies the component that
authorized it. Replaying the pinned source reproduces the deterministic receipt.

**Useful failure.** A mismatch is a reference or adapter discrepancy until its
cause is established. Preserve the smallest failing vector.

## SHRINCVM-C02: consume signing state

**Exercise.** Explore interruption around reservation, durable burn, signature
production and release. The bootstrap records an artifact digest for idempotent
release. A fresh message must acquire fresh signing state. Enumerate the modeled
rollback cases and state the rule for a leaf stranded by interruption.

**Evidence.** The state cases in `results/authority.json`, reached through the core
replay. Record which model supplies a fresh checkpoint and who holds it.

**Pass gate.** Every modeled path that releases an artifact has the required prior
state transition. Conflicting leaf reuse rejects. Recovery against a fresh
checkpoint rejects a stale signer snapshot; restoring both snapshot and checkpoint
reproduces the negative control that permits reuse. Repeated release preserves the
authorized message and artifact digest.

**Boundary.** The bootstrap assumes an external fresh checkpoint. Deployment needs
an enforceable source of freshness, durable storage semantics and a stated
adversary model. Once bytes have left a signer, later cancellation cannot erase
the recipient's copy [SHRINCS_STATE].

## SHRINCVM-C03: bind authority to a transcript

**Exercise.** Specify a canonical public statement. Identify its contract, session,
program and transaction context. Bind the claimed execution to the same statement
that the signer approved. Draw the actor and witness map from
[ARCHITECTURE.md](ARCHITECTURE.md), then attempt context substitution and replay.

**Evidence.** `results/authority.json` and `results/dispute.json`, including each
accepted action's policy and each rejected substitution. The implementation defines
the bootstrap codec.

**Pass gate.** Mutating any field treated as authoritative invalidates the binding.
The result lists all context that the model omits. Every actor's permitted action
has a verifier and a corresponding witness source.

**Boundary.** This first model uses a mock authorization ledger. The next campaign
will connect the real reference verifier to its transcript. Keep that missing
integration explicit in the summary receipt.

## SHRINCVM-C04: challenge a computation claim

**Exercise.** Commit to a small deterministic execution trace. Exercise an honest
claim, false transition, substituted trace, invalid opening and the modeled
challenge deadlines. Track who can reconstruct the evidence needed to challenge.

**Evidence.** `results/dispute.json`, containing the original claim, challenged
transition and expected terminal state. The receipt identifies the toy transition
function and its fixed trace limits.

**Pass gate.** The declared honest cases complete and all included adversarial
cases reach the specified outcome. A challenged step must agree with its
authenticated trace opening. The result must retain timeout and data-availability
assumptions.

**Useful failure.** A valid signature on a false claim still creates a dispute.
Failure to obtain the necessary witness exposes a protocol liveness or
accountability gap. Record it as a blocked gate [BITVM_ORIGINAL].

## SHRINCVM-C05: budget quantum attacks

**Exercise.** Sweep hash width, coherent oracle cost, independent worker count and
the number of valid marked targets. Compare a fixed number of workers with a fixed
total logical-qubit budget. Apply the user's 40% depth and width reduction as
separate circuit assumptions.

**Evidence.** `results/resources.json`. Each scenario names its mathematical model,
units and exclusions. Ideal search may be expressed in query counts; a wall-clock
scenario needs an explicit query rate.

**Pass gate.** The calculator preserves square-root parallel scaling under the
declared unstructured-search model. Multi-target speedups require a predicate that
can recognize those targets at the stated oracle cost. Salted or independently
tweaked keys need their own accounting. A cached classical public key does not
preserve a coherent search state [ZALKA, NIST_PQC].

**Boundary.** Circuit estimates depend on reversible evaluation, uncomputation,
error correction and the available gate schedule [AMY_HASH]. The bootstrap's
scenario arithmetic establishes no forgery algorithm for the complete scheme.
Calendar migration guarantees remain outside its results.

## SHRINCVM-C06: connect signatures to the dispute

**Executed checkpoint.** Campaign 02 passed the fixed twelve-case matrix and
75 detailed cases. Its [report](../research/shrincvm02/REPORT.md) records the real
signature gate, frozen 20-field transcript and modeled recovery boundary.

**Exercise.** Implement the next goal in [GOAL.md](../research/shrincvm01/GOAL.md).
Replace the mock authorization path with an adapter that verifies an upstream
SHRINCS signature over canonical transcript bytes. Use the current model's
computation and state cases as the integration boundary.

**Evidence.** A new campaign should record `transcript_vectors.json`,
`reference_integration.json`, negative vectors and a dependency manifest. Keep the
original campaign receipts intact.

**Pass gate.** Honest claims with reference signatures enter the dispute protocol;
invalid signatures fail before admission. A correctly signed false execution
claim remains challengeable. Context mutations, stale state and fallback routing
receive independent controls. Every result names the root that supplied authority.

**Boundary.** Integration establishes the tested host behavior under the selected
model. Bitcoin enforcement is the subject of C07 and C10.

## SHRINCVM-C07: establish Bitcoin enforceability

**Exercise.** Enumerate the transaction graph and every spending route. For each
route list the exact Script predicate, public data, secret witness, time condition
and actor able to satisfy it. State the selected consensus version and upgrade
assumptions. Inspect key paths, recovery routes and emergency exits.

**Evidence.** A branch table, serialized transactions with synthetic outpoints,
script bytes, a witness-knowledge map and a feasibility report.

**Pass gate.** Every authority claim maps to an actual consensus predicate or a
precisely specified proposed rule. An independent ECC-controlled spending route
must be counted in the security model. Current upgrade placeholders that accept
unknown key types cannot serve as evidence of SHRINCS verification
[BIP341, BIP342, BIP348].

**Useful failure.** `BLOCKED_CONSENSUS_AUTHORITY` is a valid research result when a
required spending condition lacks a construction under the chosen rules.

## SHRINCVM-C08: build a verifier circuit

**Exercise.** Choose a single pinned signature profile and compile its complete
verification relation, including parsing and the accepted fallback behavior.
Publish a resource preflight before full compilation. Start with bounded inputs
and record all restrictions.

**Evidence.** Source-to-circuit mapping, deterministic circuit digest, gate counts,
input encoding, peak memory and positive/negative relation vectors.

**Pass gate.** The circuit and reference verifier agree on the admitted domain.
Length errors, malformed encodings and each component's failure path receive
controls. A reduced circuit keeps its restrictions in its name and receipt.

**Boundary.** A truth-table or reduced-size match establishes that finite relation.
The full target profile requires separate measurements and review.

## SHRINCVM-C09: assign dispute witnesses

**Exercise.** If the chosen BitVM construction uses garbling, enumerate every
label, commitment opening, challenged wire and terminal branch witness. Identify
who learns each value and at what point. Include malformed garbler outputs and
withheld evaluator data in the scenario matrix.

**Evidence.** A complete witness inventory and small real protocol transcripts.
Every transcript includes hashes of the relevant circuit and commitments.

**Pass gate.** Each actor can construct its assigned witness using only its
permitted view. Honest rejection and malicious-prover cases remain distinguishable
through the full dispute path. Corruption thresholds and data availability appear
as explicit premises.

**Useful failure.** A successful test that silently supplies a secret to the wrong
actor fails the knowledge gate. Preserve that transcript as a counterexample.

## SHRINCVM-C10: execute the native transaction graph

**Exercise.** Run isolated, unfunded regtest scenarios after the authority and
witness gates pass. Use a pinned node binary and fixed policy settings. Produce
both an honest settlement and a forced rejection through the complete selected
graph.

**Evidence.** Raw transactions, script witnesses, node responses, block inclusion,
time conditions and per-branch resource use. Separate consensus validation from
relay policy and host-side admission.

**Pass gate.** The native checker enforces the named condition in every required
branch, with evidence available to the intended participant. Fees, witness limits,
timeouts and recovery behavior remain inside the tested range.

**Boundary.** Regtest results belong to the tested implementation and consensus
rules. Funded use requires a further authorization and review.

## SHRINCVM-C11: review the security statement

**Exercise.** Write the adversary's capabilities and the precise success event.
Cover adaptive signing, many keys, precomputation, state loss, every accepted
fallback and the proof-system assumptions. Track which lemmas have formal proofs.

For the complexity exercise, state the classical-verifier search lemma with a
polynomial witness bound. Relate it to the conditional world where P=NP. Treat
oracle-relative quantum cryptography as evidence about possible complexity worlds;
the construction and hardware required for real deployment stay separate
[KQT_2025].

**Evidence.** A claim ledger, reproducible bound calculations, formal proof source
where available, an independent replay and a review that lists every unresolved
gate.

**Pass gate.** The conclusion follows from the recorded premises. Numerical
security bounds identify their reduction and domain; a vacuous reduction bound
stays distinct from a demonstrated attack. Review may end with useful negative
results and a blocked release.

## Reproduction and handoff

The bootstrap's offline lane uses the Python standard library:

```sh
python3 -m unittest discover -s tests -v
python3 tools/replay.py --check
python3 tools/bundle.py --verify research/shrincvm01/bundle/shrincvm01-replay.zip
```

The reference lane uses its pinned source checkout and the command in module C01.
Campaign 02 adds `tools/run_integration.py --check` and
`tools/bundle02.py --check`. Its independent signature tests require the reference
checkout before the unit suite. An absent checkout explicitly skips those tests;
report that status independently.

Each campaign handoff includes its commit-pinned GitHub URL, exact commands,
test status, receipt hashes and remaining gates. Commit and push shareable partial
results before handing the work to another agent. Follow the repository's
[AGENTS.md](../AGENTS.md) when preparing the next campaign.
