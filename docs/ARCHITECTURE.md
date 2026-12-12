# SHRINCVM architecture and authority

SHRINCVM explores a BitVM-style protocol whose authorization uses SHRINCS.
The research follows the route from a signer's approval to a challengeable
execution claim and then to a Bitcoin spending predicate. Each step needs its own
evidence.

## Campaign 02 checkpoint

[SHRINCVM-02](../research/shrincvm02/REPORT.md) connects the pinned reference
verifier to the host admission API. The gate checks independently provisioned
policy and the real signature before creating the bounded dispute. Its session
registry belongs to one in-memory instance. The new signer stores exact released
bytes under a modeled current checkpoint; enforced durability remains open.

The tables below retain the bootstrap decomposition. The current signed format
is specified in [the frozen transcript contract](../research/shrincvm02/TRANSCRIPT.md).

EspressoVM and its YaRN work have separate architecture and receipts. This
repository assigns claims to SHRINCVM only when the recorded experiment establishes
them. Imported comparisons carry their original project, commit and assumptions.

## What the bootstrap contains

| Part | First-campaign implementation | Evidence boundary |
|---|---|---|
| SHRINCS signatures | Adapter for a pinned upstream implementation with public fixture keys | Reference behavior on the stated parameters |
| Stateful authorization | Bounded burn, interruption and replay model | Assumes the modeled fresh checkpoint |
| Protocol statement | Canonical transcript and mock authorization ledger | Real-signature integration is the next goal |
| Computation dispute | Small deterministic trace with challenge cases | Host model with declared data and timing assumptions |
| Quantum scenarios | Idealized query and fleet arithmetic | No full-scheme forgery cost or calendar guarantee |
| Bitcoin spending authority | Branch and feasibility work in the curriculum | Open until a complete native enforcement result exists |

The first receipts live in `research/shrincvm01/results`. Their summary must keep
reference behavior, modeled protocol checks and open integration gates visible.
See the [curriculum](CURRICULUM.md) for the sequence and
[source ledger](SOURCES.md) for primary references.

## Actor responsibilities

| Actor | Action | Required evidence or knowledge | Obligation to resolve |
|---|---|---|---|
| Funding owner | Select spending policy and authorize a particular contract | Ownership witness, policy, exact funded context | All valid spending routes preserve the selected authority |
| SHRINCS signer | Approve the canonical statement and consume signing state | Secret key material, fresh state and complete statement | Approved bytes match the released signature; state survives the stated fault model |
| Computation claimant | Publish an output claim and trace commitment | Program, admitted input and execution trace | Commitment precedes the relevant challenge and binds the claimed computation |
| Challenger | Detect and expose a false transition | Available trace data, authenticated openings and dispute rules | Every assigned challenge witness is derivable from the challenger's view |
| Host verifier | Check the signature and protocol messages | Public key, canonical statement and public evidence | Admission and state transitions follow the pinned relation |
| Bitcoin node | Validate the actual spending transaction | Script, transaction and consensus-visible witness | Consensus enforces the proposed condition on every spending route |
| Watcher or recovery actor | Act within the selected dispute and recovery windows | Available data, clocks and the required branch witness | Timing and availability assumptions hold throughout the route |

An implementation may combine several roles. Its threat model still records which
knowledge and authority each role contributes. A test harness that shares all
private values across roles cannot establish witness availability for a deployment.

## The authorization statement

The target protocol needs a versioned canonical statement whose fields cover the
following commitments. The bootstrap codec defines the subset currently modeled;
the next campaign must document any omitted field before integrating signatures.

| Commitment | Purpose |
|---|---|
| Protocol domain and version | Bind the signature to SHRINCVM's interpretation |
| Signature profile and accepted component policy | Identify the verifier and the authority roots that can succeed |
| Network and funded contract context | Constrain cross-network and cross-contract reuse |
| Session or state transition identifier | Bind approval to the intended protocol instance |
| Program and input commitment | Identify the execution being authorized |
| Claimed result and trace commitment | Bind the dispute to the signer's approved claim |
| Spending policy, outputs and allowed fees where applicable | State the economic effect approved by the owner |
| Recovery and timeout policy where applicable | Make alternate authority and timing rules reviewable |

Fix the encoding before signing. Define integer ranges, byte lengths, field order
and parsing failure. For any transcript format that permits alternate byte
representations, establish whether those representations have the same authority.
The integration tests must mutate each field that the implementation treats as
authoritative.

Future rebinding semantics need their own authorization model. The current
curriculum keeps BIP 448 applications deferred.

## Signature components and state

The upstream SHRINCS public key commits to stateful and stateless components. Its
acceptance rule allows the designated component paths described in the pinned
specification [SHRINCS_SPEC]. Record every route that can authorize a spend.
Fallback keys participate in the contract's security assumptions.

Compact HBS research profiles carry their own parameter sets and open proof gates
[HBS_05_10]. An altered profile needs a security analysis that accounts for its
specific parameters. Each exercise must name the implementation it uses.

For a stateful signer, define when a leaf becomes permanently unavailable and when
the signed bytes become externally visible. Durable state must precede signature
generation under the stated storage model [SHRINCS_STATE]. A replay cache may
return exactly the previously authorized result if policy permits it. It cannot retract a
signature already received by another actor.

The bootstrap's checkpoint models freshness. Later experiments must identify the
mechanism that keeps a restored or cloned signer from reusing old state, including
recovery from uncertain writes. Distributed allocation requires its own corruption
and ordering assumptions.

## Computation and dispute

A SHRINCS signature shows that its signer approved the signed message under the
selected scheme. The message can claim a false execution result. A dispute protocol
must therefore define the execution relation, commitment format and challenge
evidence [BITVM_ORIGINAL].

The toy lane exercises those relationships on bounded traces. Its fixed data
availability and timing premises must appear in the receipt. Circuit verification,
garbling and Bitcoin settlement remain separate curriculum gates.

Before any large garbled-circuit experiment, write a witness inventory containing:

- Each secret, public input, label and commitment opening used by a branch.
- The actor that creates it and the event at which another actor learns it.
- The exact verification predicate that consumes it.
- The alternate outcome when the value is withheld or malformed.
- The terminal Bitcoin witness, with the participant able to assemble it.

Preserve complete tiny transcripts so another implementation can reconstruct the
knowledge flow. Resource measurements follow this gate.

## Bitcoin enforcement boundary

Host verification controls software behavior. The actual UTXO follows its
consensus spending conditions. Record how each required SHRINCS or dispute check
appears in those conditions.

For the selected Bitcoin rules, enumerate key paths, script paths, recovery
routes and timeouts. Identify any route whose satisfaction relies on ECC. Review
the relevant limits and upgrade behavior directly from the pinned BIPs
[BIP341, BIP342]. In particular, an extensibility rule that accepts an unknown key
type supplies no evidence of cryptographic verification for that key type
[BIP348].

| Proposed route | Evidence required before an enforcement claim |
|---|---|
| Native SHRINCS opcode or verifier | Exact consensus rule, parser, resource limits and native positive/negative replay |
| Existing Script construction | Complete script and witness, including all terminal spending routes |
| BitVM-style challenge graph | Binding commitments, available challenge witnesses, timing assumptions and native branch execution |
| Presigned transaction graph | All signing authority, graph coverage, replacement conditions and relevant key assumptions |
| External policy service | Explicit service trust assumptions and the condition enforced by the UTXO itself |

An unresolved route receives a blocked gate. The branch table can still serve as
a useful research artifact by identifying the missing construction precisely.

## Complexity assumptions

The security ledger distinguishes current cryptographic assumptions from
hypothetical complexity worlds. If P=NP, a polynomially bounded accepting witness
for a deterministic polynomial-time classical spending predicate can be found in
polynomial time. The implication leaves the concrete runtime of that search
unspecified. A proposed defense must name the cost assumption on which it relies.

Quantum-computable cryptography in an oracle-relative P=NP world supplies a
research direction with its own model [KQT_2025]. Deployment would require a real
construction and a workable verification architecture. Relations among P, NP and
BQP alone do not assign a mining budget, hardware price or migration date.

## Release claims

The bootstrap is a curriculum with reproducible experiments. A deployment review
would need the completed scheme-level security argument, enforced signing state,
full protocol witness availability and native consensus evidence. Keep those
obligations in the claim ledger throughout development.
