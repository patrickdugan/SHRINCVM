# SHRINCVM-02 independent boundary review

Reviewed the frozen transcript, signature admission, guarded signer and acceptance
runner. The review also checked the committed public signature vectors. Its
additional tests live in
[test_integration_review.py](../../tests/test_integration_review.py).

The current result supports the specified host integration. Source pins and the
scope of each remaining trust assumption stay part of that conclusion.

## Checks performed

| Area | Evidence and outcome |
|---|---|
| Transcript parser | Exact fields, bounded integers, canonical byte equality, duplicate rejection and immutable containers reviewed |
| Malformed field probe | 180 substitutions produced 178 declared rejections and two valid signed-64-bit mutations; no unexpected exception |
| Signature admission | Real reference verification runs before a game is created or a cached admission is returned |
| Trusted authority | The gate requires an independently supplied public key and complete non-claim context |
| Signed false claim | Valid signature admits the claim; a committed invalid-step witness reaches the challenger verdict |
| Admission replay | Exact valid repeats retain the same game, including after settlement; a different valid claim for that gate rejects |
| Signer recovery | Exact cached signature bytes can be retrieved after reconstruction without another signing invocation |
| State ownership | Restored journals must match the public-key fingerprint and the four-leaf fixture profile |
| Interrupted attempts | A persisted burn denies a later use of the same leaf across session scopes |
| Stateless accounting | The modeled attempt count advances before the reference function can run |

The independent suite uses the committed signatures. It regenerates the public
fixture key once and injects interruptions before signing. Its synthetic cache
fixtures exercise stored-byte validation without producing further signatures.

## Changes prompted by review

The first admission implementation applied its remaining-window requirement to
every call. That prevented retrieval of a previously admitted game after its
deadline. The gate now verifies an exact repeat and returns the existing game
before applying the window rule to a new admission. A regression test settles a
game, repeats admission after expiry, and checks that its state remains unchanged.
Invalid signature bytes still reject through that path.

Fresh admission uses an explicit host tick and requires the configured minimum
remaining challenge window. The tests cover the exact ten-tick boundary. Clock
provisioning remains a trusted host input.

The guarded signer scopes its journal to the cryptographic public-key fingerprint.
Its checkpoint covers the complete stored image, including exact output bytes and
the stateless attempt count. Cache replay also rechecks the signature relation.
This avoids treating an output digest alone as a recovered signature.

## Acceptance fixture correction

The retained [initial probe](results/initial_probe.json) had one failing diagnostic
expectation. Its P08 request was already in the output cache under another
counter, so the implementation rejected it at `CACHE_REQUEST_MISMATCH`. The
initial expectation had named the later leaf-conflict branch.

The final P08 supplies a fresh conflicting request for a consumed leaf and reaches
`LEAF_ALREADY_BOUND` before another signing call. Diagnostic D13 retains the
earlier cache/counter rejection. The twelve requirements in
[acceptance.json](acceptance.json) retain their frozen meaning; both rejection
routes remain visible in the evidence.

## Scope that remains open

The store and trusted anchor are memory objects. Their ordering exercises a
storage premise. They provide no physical durability or non-clonable signer.
Restoring both objects to an old state permits a new modeled attempt, as the
negative control records. A deployed signer needs one enforced per-key history
across all applications and recovery paths.

Every fixture key is public. Replaying the corpus creates isolated synthetic
histories under those keys. The tests establish behavior within each schedule;
the accumulated vector corpus has no historical non-reuse guarantee.

Each admission gate keeps one session's state in memory. Its rejection of a
conflicting valid claim applies to that instance. Restart recovery and concurrent
gate instances need a shared, persistent session rule before that behavior can
support a global equivocation claim.

Only claim admission receives the new cryptographic check. The dispute still
identifies its challenger through a caller-supplied actor tag. Authenticated
transport and witness availability require later protocol work. The host clock
also needs a concrete source when model ticks acquire a chain-time meaning.

The signed amount identifies one proposed destination value. Funding value, fee
conservation, chain membership and spendability remain outside the transcript's
verified semantics. The Bitcoin transaction graph must enforce the economic
effect separately.

Native Bitcoin validation and full verifier circuits remain future curriculum
gates. These host checks supply no new scheme-level unforgeability theorem. The
source-analysis requirements from campaign 01 continue to apply to every
signature component and fallback.

## Reproduction

Acquire the pinned reference source and retain the signed fixtures, then run:

```sh
python3 -B tools/fetch_reference.py
python3 -B -m unittest discover -s tests -p test_integration_review.py -v
```

The suite contains 15 tests. Its source requirement is explicit; a missing
dependency causes a reported skip. The CI workflow acquires the reference before
running the unit suite so these checks execute there.
