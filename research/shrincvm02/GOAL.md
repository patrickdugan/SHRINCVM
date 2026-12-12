# SHRINCVM-02: signed transcript admission

This campaign follows the work order frozen in
[campaign 01](../shrincvm01/GOAL.md) at commit
`13ae0859004a62e442c0af8e8427ce8052940793`. The branch is
`research/shrincvm-02-transcript`. Read [AGENTS.md](../../AGENTS.md).

## Question and boundary

Can the pinned SHRINCS reference relation authorize the exact canonical statement
used by the finite dispute model while preserving the original state, rejection
and witness boundaries?

The campaign integrates real signature verification at the host admission API.
Bitcoin spending authority, authenticated challenger transport and an enforced
fresh state anchor have separate gates. Every fixture uses publicly known keys.
The corpus represents isolated synthetic schedules. Historical non-reuse of the
published fixture key is outside its claims.

## Frozen inputs

- [Transcript contract](TRANSCRIPT.md) and unsigned
  [vectors](fixtures/transcript_vectors.json).
- [Acceptance matrix](acceptance.json), retaining all twelve cases from the
  campaign-01 goal.
- [Baseline inventory](baseline_inventory.json), including source hashes and the
  original replay archive digest.
- Upstream commit `9a04e765197b8699ba694a9e4be7e29d257aae34`, acquired through
  campaign 01's existing source lock and hash checks.

Commit these inputs before connecting the signer. Preserve the frozen codec and
matrix; additions enter as named diagnostics. Any change needed for correctness
receives an explicit deviation and a new source pin before signing resumes.

## Admission policy

A trusted caller provisions the expected public key and complete non-claim
context independently of the candidate message. The gate compares all transcript
fields except `trace_root` and `claimed_output` against that policy. Verification
uses the complete canonical bytes and fixed SHRINCS context
`SHRINCVM:admission:v1`.

One gate represents one configured session. A valid repeat of the same canonical
claim returns the existing game. Verification runs before that replay shortcut.
A different validly signed claim for the same configured session rejects after
the first admission. Independent gates exercise alternative claim scenarios.

The admitted game continues to use campaign 01's execution relation. A signed
false claim must enter the challenge path. Watcher identity remains a supplied
actor tag checked by the host model.

## Signer and recovery model

The signer accepts explicit counters 0 through 3 for the four stateful leaves;
counter 4 requests the stateless fallback after all four leaves are consumed.
Leaf identity belongs to the public key across contract and session scopes.

Retain the original burn journal. Model a store for the complete journal and exact
released signature bytes, protected by an externally trusted current checkpoint.
The checkpoint covers the whole stored image and the journal position. Model
burn persistence before any reference signing call. An interrupted stateful
attempt leaves its leaf consumed. Cache returns require the exact canonical
request, matching counter and a valid stored signature.

The store and checkpoint in this campaign are memory objects used to inject
recovery schedules. Their update ordering represents a storage premise. Record
that premise in every result; hardware freshness and signer non-clonability
remain open. Count stateless attempts before invoking the reference signer.

## Resources and work order

Use at most two CPU workers, at most 2 GiB resident memory, 15 minutes per
integration invocation and 60 minutes of campaign CPU time. The integration
runner uses a single worker and applies a 2 GiB address-space ceiling on Linux,
which conservatively bounds its resident footprint. Record elapsed time and peak
resident memory separately from deterministic receipts.

1. Validate the baseline and freeze this contract and matrix.
2. Implement signature verification and independently provisioned policy checks.
3. Bind the consumed state and output cache to the public key and exact request.
4. Execute every acceptance case, with each field mutation named independently.
5. Review bypass, replay and recovery schedules. Preserve useful failures.
6. Reproduce the evidence from an extracted archive, then commit and publish the
   research branch with a verified remote tree and archive.

Network use is limited to pinned dependency acquisition and GitHub handoff. GPU
work, funded settlement and full verifier circuits stay outside this campaign.
Multisig and BIP 448 applications remain deferred.

## Required evidence

Publish full signed transcript vectors and `results/reference_integration.json`,
including all acceptance IDs, expected outcomes and observations. Record original
receipt integrity. The report must give the command, environment and measured
resource use alongside the claim scope and open gates.

Success establishes that the tested host API verifies reference SHRINCS
signatures over the frozen statement before creating a dispute. The spending
predicate on a Bitcoin output remains a later research obligation.
