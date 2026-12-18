# SHRINCVM-03: enumerate Bitcoin spending authority

## Question

Which exact Bitcoin spending predicates could enforce the signed claim and
dispute outcome from SHRINCVM-02, under an explicitly selected consensus model?

Read AGENTS.md and the current campaign report. Start from the verified commit in
the handoff, create `research/shrincvm-03-authority`, and store new artifacts under
`research/shrincvm03`. Preserve both earlier campaigns' receipts and archives.

## First gate: complete branch inventory

Produce a machine-readable inventory for every proposed output and spend path.
Include the funding owner, claimant, watcher and recovery actors. Each row records
the Script or signature predicate, required knowledge, transaction-output binding,
deadline interpretation and consensus assumptions. Give every acceptance route an
explicit place, including cooperative paths and emergency exits.

Map each signed transcript field to the proposed transaction or enclosing policy.
Resolve the display-order transaction identifier, output amount, sequence and
model-tick deadline before constructing a transaction. Specify funding value and
fee conservation. Record omitted features such as additional inputs and fee
replacement as open scope.

Use the pinned BIP sources already listed in docs/SOURCES.md as the starting
references. New source versions receive their own pins and a reviewed diff.

## Native controls

Pin a Bitcoin node or script-checker version, executable hash and activation flags
before native execution. Use isolated, unfunded regtest fixtures with networking
disabled. Prefer an existing verified binary. Run a capacity preflight before
any build; heavy compilation needs a revised resource plan.

The minimum control set is:

| Control | Required record |
|---|---|
| A named legacy ECC spend path | Valid synthetic spend and a complete witness |
| Alternative authority bypass | A path that accepts while the host SHRINCS gate is absent, if the proposed output has such a path |
| Destination substitution | Effect of changing transaction outputs while retaining the claimed witness |
| Signature encoding boundary | Exact Script handling of the chosen signature representation and relevant element-size limits |
| Recovery and timeout paths | The actor's full witness and exact height/sequence conditions |
| Claimed SHRINCS requirement | Native rejection when the required authorization is absent, or a precise blocked gate if current rules supply no construction |

A Script interpreter's upgrade placeholders must be described with their actual
current behavior. Every proposed rule stays labeled as proposed until the tested
checker enforces it. A host signature check remains assigned to its host boundary.

## Resource bounds and exclusions

Use at most two CPU workers, 2 GiB resident memory and 60 minutes of campaign CPU
time. Keep each native scenario within a ten-minute wall limit. Tiny transcripts
and a bounded branch matrix are sufficient for this stage. GPU work, funded
transactions, multisig, BIP 448 applications and full garbled circuits remain
outside this goal.

## Acceptance and useful failure

Complete the branch inventory even if native enforcement is blocked. Every
successful control needs its raw script, transaction and witness, with who can
construct each value. Preserve node responses and distinguish relay policy from
consensus validation.

If the chosen rules leave an independent spending route or lack a required
transaction binding, record `BLOCKED_CONSENSUS_AUTHORITY` with the smallest
reproducer and the exact missing condition. This outcome advances the curriculum
by locating the boundary on which later circuit work depends.

Finish with an independently replayable archive. Commit and publish the research
branch, verify the remote commit and bundle, and open a draft PR. The handoff must
contain a commit-pinned GitHub URI, test status and the unresolved gates.
