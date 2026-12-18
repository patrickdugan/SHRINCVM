# SHRINCVM-03 review: proposed funding/admission authority v2

Status: proposed consensus relation, executed bounded typed host model. No assigned witness version, activated opcode, or production custody. This is a separate SHRINCS-based BitVM research track. Previous campaign receipts stay frozen.

## Why the stock comparator failed

The pinned Core 31.1 experiment at commit 84afdb58ec05422a2fbeaed24fcee87f22c59e02 established that the ECC-only comparator can admit an ordinary ECC signature without a host PQ gate. The delayed bearer-token and direct hashlock controls accept the same witness with different transaction destinations. They do not implement the signed SHRINCS transaction policy. C07 therefore records BLOCKED_CONSENSUS_AUTHORITY for those constructions. This is not a universal impossibility result for all stock Script mechanisms.

The next candidate explicitly requires transaction context, SHRINCS verification, and an execution-dispute predicate in consensus. The rule below is an isolated research specification for a hypothetical upgraded output class. Do not fund a placeholder witness program under existing rules.

## Typed transaction and commitment domain

The model fixes regtest, one input, one output, version 2, nSequence 0xfffffffd, nLockTime 0. The consensus adapter must supply the actual prevout identifier, value, script commitment and candidate block height from the chain context. It must independently enforce the input count, output count and all Bitcoin serialization details. These are typed host inputs today.

The exact fixture Policy and Claim fields are in authority_model.py inside review-replay.zip. Policy commits the 48-byte upstream SHRINCS public key, the component acceptance rule, profile, network, session, absolute deadline, minimum remaining window, program, initial state, funding amount, admission and terminal fees, and all three destination scripts. Its digest is SHA256(domain || 00 || canonical ASCII JSON), with the policy domain SHRINCVM/policy/v2. Canonical JSON sorts keys, uses comma/colon separators and has no noninteger numbers. The fixture fixes all policy fields except key, component choice, session and deadline. General parser and encoding review remain open; the implemented model uses typed dataclasses.

The Claim commits policy digest, funding outpoint (display order txid + vout), trace commitment and claimed signed 64-bit output. The owner signs its canonical bytes using the fixed context SHRINCVM:claim:v2. The separate recovery message contains policy digest and funding outpoint under SHRINCVM:recovery:v2. The policy specifies the whole one-input/one-output template including fees; this is not a Bitcoin sighash implementation.

The F output commits the policy without the future funding outpoint, avoiding circular txid construction. A claim signs that outpoint once it is known. The A output commits the complete Claim with domain SHRINCVM/admitted/v2. The actual A outpoint comes from the consensus input, not a precomputed signature. Any third party constructing an identical A output supplies its own funds. The modeled signature is intentionally reusable for settlement of the approved A policy; UTXO uniqueness must prevent two spends of a particular coin. Global exclusion of alternate signed claims in software is outside this relation.

## Exhaustive proposed branch table for the fixture

| Consumed output | Route | Required condition and witness | New output | Who can broadcast |
|---|---|---|---|---|
| F, 102000 sat | Admit | Valid owner SHRINCS claim, matching F outpoint, matching policy, full trace opening, height <= 190 | A, 101000 sat, exact claim commitment | Holder of public claim, signature and trace |
| F | Recover | Valid owner SHRINCS recovery-domain signature, height >= 200, exact recovery template | Recovery script, 100000 sat | Holder of recovery signature |
| A, 101000 sat | Timeout | Valid committed claim signature, height >= 200, exact claimant destination | Claimant script, 100000 sat | Any holder of admitted claim and signature |
| A | Fraud | Valid committed claim signature and matching trace containing a bad transition or boundary | Watcher script, 100000 sat | Any holder of public admission data |

Every other route rejects in the proposed model. Admission burns 1000 sat as transaction fee and terminal settlement another 1000 sat; direct recovery uses 2000 sat. Each input amount and exact output script/value are tested. This candidate deliberately has no independent ECC path, general-purpose early cooperative exit, or A recovery branch. The final PAY scripts are synthetic P2WPKH examples: this study ends at destination binding, and downstream PQ custody requires independently secure recipient outputs.

At height 200 or later a valid fraud spend and timeout can compete. Fraud remains available until A is spent. Before that deadline the watcher has at least ten blocks from admission (candidate-block-height semantics, distinct from C03's CLTV fixture). The design needs timely confirmed challenges, data availability, fee/censorship bounds and reorg handling. A false claim can still settle if unchallenged. The model accepts that negative control. The entire bounded trace is carried on admission so the watcher has the opening without claimant cooperation. This costs linear data and is not the intended scalable BitVM fraud proof. C08/C09 must replace it only with a relation-preserving, available witness construction.

The four-leaf balanced SHRINCS fixture uses 128-bit internal hash values, 564-byte stateful signatures and the 5777-byte stateless fallback. Both paths must be verified in the selected scheme. The typed model accepts only these signature lengths and component marker policy. The full reference scheme parser, unforgeability and state rollback protection remain independent gates. Public fixture seeds and simulated schedules have zero custody value.

## Activation and resource boundary

Current Core has no enforcement for these F/A types. A future consensus specification would need a real output encoding, activation conditions, a bounded wire parser, chain-context semantics, verification-cost accounting, and an independently reviewed rule preventing bypass by a key path or unknown-type placeholder. This proposal does not choose or claim an activated witness version. Additional inputs, outputs, change, fee-bumping, external funds, multisig and BIP 448 are deferred. Fixed fees and full trace publication are design choices for the small fixture, not production policy.
