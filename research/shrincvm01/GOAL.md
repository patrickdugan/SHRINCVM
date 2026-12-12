# SHRINCVM-01: seed curriculum and reproducible baseline

Status is determined by the committed receipts and test results. This goal fixes
the scope of the bootstrap and preregisters the next bounded implementation step.

Read [AGENTS.md](../../AGENTS.md), [the curriculum](../../docs/CURRICULUM.md),
[architecture](../../docs/ARCHITECTURE.md) and
[security assumptions](../../docs/SECURITY_ASSUMPTIONS.md) before extending it.

## Research question

What evidence is required to turn SHRINCS authorization into a challengeable
BitVM-style execution claim whose spending authority Bitcoin enforces?

The first campaign establishes source provenance, reference signature behavior,
a bounded authority/dispute model and transparent quantum-resource arithmetic.
Their evidence classes remain explicit. SHRINCVM owns this workstream;
comparisons with EspressoVM retain that project's distinct architecture and
receipts.

## Bootstrap deliverables

| Deliverable | Required contents |
|---|---|
| Curriculum | Dependencies, exercises, evidence artifacts, pass/fail gates and open obligations |
| Source contract | Immutable source pins, declared profiles and primary references |
| Reference lane | Public deterministic vectors, positive/negative controls, exhaustion and fallback behavior |
| Authority model | State consumption, interruption, replay and fresh-checkpoint assumptions |
| Dispute model | Honest claim, false transition, authenticated opening and declared time/data assumptions |
| Resource model | Width and fleet scenarios, explicit oracle costs, conditional multi-target accounting |
| Replay bundle | Offline core source, fixtures, manifest and deterministic receipts |
| Handoff | Remote commit verification, pinned GitHub URI, test status and next goal |

## Bootstrap acceptance

Run the standard-library checks and compare the resulting receipts:

```sh
python3 -m unittest discover -s tests -v
python3 tools/replay.py --check
python3 tools/bundle.py --check
```

For the reference lane, acquire the dependency at the recorded pin and run:

```sh
python3 tools/run_reference.py --reference /path/to/shrincs-bip --check
```

The report must identify whether the reference command ran. Check the replay
archive independently and retain useful negative results. The current mock
authorization ledger leaves real-signature integration open. Native Bitcoin
enforcement, deployment qualification and a complete scheme-level security bound
remain open after the bootstrap passes.

## Next campaign: SHRINCVM-02 transcript integration

### Fixed question

Can the pinned SHRINCS reference verifier admit the exact canonical statement used
by the bounded dispute model while preserving rejection, state and witness
boundaries?

### Scope and resources

Work in a new `research/shrincvm-02-transcript` branch from the verified bootstrap
commit. Keep its artifacts in `research/shrincvm02` and preserve the first campaign's
receipts.

Use public synthetic fixtures on hosted CPU. Start with the existing balanced
four-leaf reference fixture. Set at most two worker processes, a 2 GiB resident
memory budget and 15 minutes for each reference integration invocation. A complete
campaign may use 60 minutes of CPU execution before recording a bounded result.
Preflight the available resources and lower concurrency if the host is busy.

GPU runs, full-profile circuit compilation, live services and funded transactions
are outside this goal. Retain the network only for pinned source acquisition and
the authorized Git handoff. Multisignature and BIP 448 development stay deferred.

### Work order

1. Verify the bootstrap commit, replay archive and upstream source pin. Read the
   claim ledger and record which current checks execute the mock authorization
   path.
2. Freeze a canonical transcript codec. Document every field, range and omitted
   context. Bind the signature profile, network, funding outpoint, destination, amount,
   sequence, deadline and contract/session identifier, together with the execution
   claim. Freeze these additions before connecting the signer. Save the encoded
   bytes and their hashes as public vectors.
3. Add a verifier adapter for the pinned upstream SHRINCS implementation. Pass the
   exact canonical bytes to the signature relation. Keep parsing and component
   selection explicit.
4. Route model admission through that adapter. Keep signature verification
   separate from the execution-validity decision so a signed false claim can enter
   the challenge path.
5. Exercise stateful signing through exhaustion and the permitted stateless
   fallback. Bind both routes to the same contract policy and record which root
   supplies authority. Preserve the fresh-checkpoint assumption.
6. Run the preregistered matrix below. Save every expected outcome, actual outcome
   and minimal failing vector. Investigate discrepancies within the stated budget.
7. Rebuild the replay bundle and replay it in a clean directory. Commit and push
   shareable results. Verify the remote commit and archive. Open or update a draft
   PR and report any remaining gate.

### Preregistered acceptance matrix

| Case | Required observation |
|---|---|
| Honest claim with stateful reference signature | Admission succeeds and the modeled honest path completes |
| Correct signature over a false execution claim | Admission succeeds; the supplied valid challenge reaches the declared rejection outcome |
| One mutated authoritative transcript field | Signature admission rejects |
| Signature on another message or key | Admission rejects before dispute-state mutation |
| Malformed signature or truncated transcript | Deterministic parse or verification rejection |
| Altered trace opening | Dispute verification rejects the opening |
| Duplicate release of the same approved request | Documented replay policy returns the same authorization bytes |
| Consumed leaf presented for a new request | State policy rejects before new signing |
| Restored stale state | Checkpoint gate rejects under the modeled freshness premise |
| Stateful exhaustion followed by allowed fallback | Signature verifies through the declared fallback root and preserves transcript binding |
| Corrupted unused component root | Outcome matches the pinned component-selection semantics and is recorded explicitly |
| Cross-contract or cross-session replay | Admission rejects wherever the frozen codec claims that binding |

Freeze this matrix before changing the adapter. Additional cases may be added as
named diagnostics. Do not remove a failing acceptance case to produce a passing
campaign.

### Required artifacts

Write a report describing the implemented boundary, deterministic transcript
vectors, source hashes and a `reference_integration.json` receipt. Include the
entire acceptance matrix and the exact commands used. A separate gate section
must retain Bitcoin enforceability and the remaining security proofs as open.

If resource limits or an unresolved semantic conflict prevent completion, produce
a bounded failure receipt with the smallest reproducer and the exact next
obligation. Push that useful partial result under the same handoff rules.

### Completion statement

Successful completion supports the claim that the pinned reference-signature
adapter and bounded dispute model agree on the tested canonical statements. The
claim's scope includes the fixture parameters, checkpoint premise and test matrix.
Native consensus enforcement continues in modules SHRINCVM-C07 and SHRINCVM-C10.
