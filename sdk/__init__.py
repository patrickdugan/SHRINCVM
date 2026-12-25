"""SHRINCVM-09 Unified VM Application SDK.

Provides a shared, zero-dependency application layer above SHRINCVM-08:
- Core VM (`sdk.types`, `sdk.runtime`): typed transition API, durable signing-state
  lifecycle, crash/rollback recovery, backpressure/budget controls, and 9 invariants.
- Proof Backend (`sdk.proofs`): unified ProofAdmissionGate over WHIR IOPP and
  BitVM2/BitVM3 backends with reproducible SHA-256 verification receipts.
- Applications (`sdk.apps`): Rubin state scripts, Ark, UTXORef, LN settlement,
  and the cross-repo Lightninger BETA-01 conformance workload.
- Demonstrations & Assurance (`sdk.demos`, `sdk.assurance`): unified live Core 31.1
  regtest demonstrations, comparable resource metrics, and independent qualification.
"""
