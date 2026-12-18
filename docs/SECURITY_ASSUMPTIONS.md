# Security assumptions and proof obligations

SHRINCVM studies how SHRINCS authorizes a computation whose execution can be
challenged through a BitVM-style game. The first curriculum release runs bounded
models. Every promotion to a stronger claim needs evidence for the corresponding
signature profile and spending path.

Source identifiers refer to [the version registry](SOURCES.md). Classification
terms follow [AGENTS.md](../AGENTS.md): executed, model-only, derived, proposed and
open.

## Signature profiles

The upstream reference profile is the version in `SHRINCS_SPEC`. It combines a
stateful FXMSS path and a stateless path under one public key. Verification
accepts either component. Forgery through either path therefore defeats the
composite authorization predicate. A future wider stateful profile must also
specify the strength of its fallback and every recovery branch.

The compact variants in `HBS_05_10` are independent research profiles. A smaller
wire representation changes the proof obligations when it alters the reachable
message codebook, digest distribution, chain lengths or signer search. Their
reported byte counts measure their own formats. The current curriculum treats
the associated security reductions as open work.

For each profile, record the hash width, complete parameter set, domain tags,
allowed signing count, message distribution and all acceptance branches. A
proof must account for adaptive signing requests, multiple public keys and
adversarial preprocessing in the stated classical or quantum model.

### Claims pending admission

| Claim | Current class | Evidence required |
|---|---|---|
| The local protocol enforces a SHRINCS authorization before payout | Open | Exact transaction graph, Script predicates and adversarial native replay |
| An upstream conditional bound applies to a compact variant | Open | Version-matched reduction with explicit loss terms |
| A concrete security exponent covers Bitcoin-wide exposed keys | Open | Multi-user game, target accounting and preprocessing bound |
| A 192- or 256-bit variant improves the whole authorization policy | Proposed | All branches reparameterized, including recovery, plus concrete reduction |
| Current arithmetic predicts a calendar migration window | Open | Hardware and economic forecasts together with a validated attack circuit |

The main security-analysis PDF and its companion notes still need theorem-level
extraction and independent numerical replay. Earlier conversation figures enter
this registry only after that work. `SHRINCS_ANALYSIS` records this boundary.

## Signing state

An OTS leaf belongs to one public key, one profile and one authorized message.
The allocation must become durable before the signer touches its secret state.
`SHRINCS_STATE` specifies this order and assigns storage protection to the caller.

A leaf consumed during an interrupted attempt stays consumed. An idempotent
retry can return the exact previously released signature. Changing the message,
its transaction binding or an internal signing choice requires a fresh leaf
unless a profile-specific theorem permits reuse.

The model's journal can establish consistency under its listed crash schedules.
A machine snapshot that rolls back both signer and journal requires an external
freshness assumption. Replication introduces a fault threshold and a handover
protocol; every signing device that retains sufficient key material belongs in
that fault model. Storing an allocation on-chain leaves the interval before
confirmation and the behavior under reorganization to be specified.

## Bitcoin authority and disputes

For every output, list every witness that can spend it. Trace the signature or
hash preimage through consensus validation until the permitted transaction
outputs are determined. This review includes cooperative settlement, unilateral
exit, challenge, timeout, emergency recovery and fee management.

The original BitVM paper uses Taproot and signed transaction chains
(`BITVM_ORIGINAL`). Under BIP 341 the output key supplies an additional key-path
predicate. A NUMS internal key expresses an unknown discrete logarithm under the
current hardness assumption. An attacker who can solve the output key's discrete
logarithm can create a valid key-path signature (`BIP341`). A proof of a correct
SHRINCS execution inside another branch leaves that output-level predicate in
place.

A revealed witness also needs transaction binding. If a Script merely accepts a
hash preimage, possession of that preimage can authorize a transaction with an
attacker-chosen destination whenever the remaining predicates allow it. The
authority exercise must alter the destination and repeat validation.

The challenge model needs an honest participant with the required data and the
ability to submit a valid challenge within its deadline. Fees and censorship
belong in the liveness assumptions. A fraud-proof result establishes the stated
execution relation under those conditions; its settlement guarantee additionally
depends on the transaction graph.

The consensus adapter has its own resource limits. BIP 342's usual stack-element
limit is 520 bytes, below the current upstream stateful minimum. Its upgrade
placeholders can accept spends before new semantics activate. BIP 348's 48-byte
unknown-key case likewise lacks SHRINCS verification. Native integration needs a
complete rule specification and activation assumptions (`BIP342`, `BIP348`).

## Quantum search and cached targets

Let an ideal search space contain `N` inputs with `M` marked inputs. For the
standard unstructured predicate, an ideal coherent search takes on the order of
`sqrt(N/M)` oracle calls. Dividing it across `P` capable workers yields an elapsed
query depth proportional to `sqrt(N/(M P))` in the corresponding large-search
regime. Total work grows with the fleet used for this speedup (`ZALKA`).

The cost model must name the oracle. A complete reversible iteration includes
the predicate computation, its cleanup and the search operator. A logical gate,
a hash compression and a complete iteration have distinct costs. Record memory,
communication and classical preprocessing separately. NIST's evaluation guidance
and the resource analysis by Amy et al. explain why oracle counts need a circuit
and a depth limit before they support practical comparisons (`NIST_PQC`,
`AMY_HASH`).

### The 40 percent engineering scenario

Assume a circuit improvement changes its depth to `0.6 D` and its logical-qubit
footprint to `0.6 W`. With a fixed aggregate logical-qubit budget and enough
workers for the continuous approximation, the ideal elapsed-time gain is

```text
gain = (1 / 0.6) * sqrt(1 / 0.6) = 2.151657...
log2(gain) = 1.105448...
```

This is a derived comparison within that resource model. Integer worker counts
matter for small fleets. Bottlenecks in quantum error correction or routing can
also change the effective gains. A change to the predicate or to its known attack
algorithm requires a new model. The value above measures an elapsed-time
exponent and carries no scheme-level unforgeability proof.

### Public-key archives

A public-key archive supplies candidate targets and their exposure times. To
turn the archive into `M` marked points in one oracle, specify how a reversible
predicate recognizes them and what its memory access costs. Independently seeded
and addressed hash calls can require distinct oracle evaluations. Counting all
revealed keys as interchangeable targets needs its own reduction.

Target-specific classical precomputation receives a work and storage charge.
Reusable quantum progress requires coherent state retention and a checkpoint
model. Measuring a partial Grover state yields limited classical information;
it does not create a general resume file containing its amplitudes. Model a
restart as a restart until a protocol supplies another accounting rule.

For each scenario, report exposure duration and attack success probability.
State whether the attacker seeks one chosen key, any key in a fleet, a chain
preimage or an accepted signature. Those success events can have different
complexities. A threshold such as 1,280 logical qubits gives a width constraint;
elapsed time still requires the complete circuit and execution model.

## Classical breakthroughs and the public-verifier lemma

Consider a deterministic classical verifier `V(x,w)` that runs in polynomial
time. Public input `x` contains the message, public key and required context;
accepted witnesses have length bounded by a polynomial `p(|x|)`. Fix a padded
encoding for those witnesses.

**Derived lemma.** If `P = NP`, then an algorithm can find an accepted witness in
polynomial time for every satisfiable input of this form.

To see this, form the language of `(x,u)` for which some suffix extends `u` into
an accepted witness. Guessing the suffix proves membership in NP. Under `P = NP`
a polynomial-time decision procedure answers each prefix query. Starting from
the empty prefix, choose the next bit that leaves a valid completion. At most
`p(|x|)` such choices produce a witness. Each query has polynomial size.

This lemma covers ordinary classical public spending verification with bounded
witnesses. Its runtime is a polynomial in the full encoded instance size. A
practical cost forecast must supply the polynomial, constants, encoding expansion
and memory use. A proof of the class equality alone supplies none of those
benchmarks. Fine-grained exercises may study a concrete cost gap while marking
it as an assumed gap.

### Quantum complexity worlds

`KQT_2025` establishes an oracle-relative world where `P = NP` coexists with
quantum-computable, quantum-secure trapdoor one-way functions. Its construction
motivates a theoretical curriculum branch about verification costs and access to
quantum computation. The result remains an oracle separation; a concrete usable
primitive requires additional work.

`P != BQP` alone leaves quantum one-way functions unresolved. Likewise,
`P != NP` leaves average-case one-wayness unresolved. The equality `P = BQP`
concerns decision classes, so claims about sampling or handling quantum states
need additional definitions. The economics of decentralization then depends on
which participant runs each algorithm and who can obtain the necessary hardware.

## Deferred integration

Multisig, threshold custody, MuSig analogues and BIP 448 integration stay deferred
under the user's current scope. Their source pointers support future review.
The first release prioritizes single-key authority, state consumption, execution
challenges and explicit resource accounting.
