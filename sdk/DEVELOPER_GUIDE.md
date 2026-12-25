# SHRINCVM-09 Unified VM Application SDK — Developer Guide

> [!CAUTION]
> **RESEARCH & QUALIFICATION SDK — NO LIVE-MONEY TRANSACTIONS OR PRODUCTION DEPLOYMENT.**
> All SDK runtime instances hard-enforce `custody_authorized = False`, `mainnet_allowed = False`, `testnet4_deployment_approved = False`, and `stock_consensus_verifies_whir_proof = False` (`sdk.types.SdkBoundaryFlags`). All keys, proofs, and Bitcoin Core `31.1.0` regtest transactions are unfunded synthetic fixtures.

## 1. Architecture Overview

The SHRINCVM-09 SDK (`sdk/`) consolidates five post-quantum Bitcoin applications (**Rubin state-script templates**, **Ark**, **UTXORef**, **LN Settlement / SatsHedgeZero LN-DLC**, and the cross-repo **Lightninger BETA-01** conformance workload) behind two narrow, fail-closed layers built above SHRINCVM-08 (`unified/`, `protocols/`, `state/`, `src/shrincvm/`):

```text
+-----------------------------------------------------------------------------+
|  Applications (sdk/apps/)                                                   |
|  RubinStateApp | ArkApp | UtxoRefApp | LnSettlementApp | LightningerBetaApp |
+-------------------------------------+---------------------------------------+
                                      | TransitionHandler + ProofRequest
             +------------------------+------------------------+
             v                                                 v
+-------------------------------+         +-----------------------------------+
| Core VM (sdk/types, runtime)  |         | Proof Admission Gate (sdk/proofs) |
| - TypedStateSchema + AssetFlow|         | - ProofAdmissionGate (fail-closed)|
| - ShrincsAppVm & VmSession    |         | - WhirProofBackend:               |
| - DurableDaStore (O_BINARY)   |         |   spartan control / PoW / K={1,2,4}|
| - AppWal + Crash/Restart      |         | - BitVmProofBackend:              |
| - 9 Invariants (INV-1..INV-9) |         |   BitVM2 240-slot + BitVM3 garbled|
| - UnifiedAuthority (<600 B)   |         | - Deterministic VerificationReceipt|
+---------------+---------------+         +-----------------+-----------------+
                \                                           /
                 v                                         v
     +-----------------------------------------------------------------+
     | SHRINCVM-08 / -07 / -06 Foundations                             |
     | unified/lifecycle.py | state/ (<600B FXMSS, WAL, Quorum) | Core |
     | Bitcoin Core 31.1.0 isolated regtest (-listen=0 -networkactive=0)|
     +-----------------------------------------------------------------+
```

## 2. Core VM: Typed Transitions, Durable Signing State & 9 Invariants

### 2.1 Core Types (`sdk/types.py`)
- **`AppId`**: `RUBIN_STATE`, `ARK`, `UTXOREF`, `LN_SETTLEMENT`, `LIGHTNINGER_BETA`, `CUSTOM` — bijective 1-to-1 mapping onto canonical `unified.domain.ProtocolId` wires (`SHRINCVM:v8:<protocol>:<role>:<network>:<contract_id>`).
- **`AssetFlow`**: `inputs_sat`, `outputs_sat`, `anchor_fee_sat`, `fee_sat` with strict non-negativity and exact conservation (`total_out + anchor_fee_sat + fee_sat == total_in`).
- **`TypedStateSchema`**: Declares `required_fields` and `optional_fields` (`dict[str, type]`), validates payloads deterministically, and validates canonical zero-effect sentinel padding (`is_sentinel_pad=True` for partial `K=4 (m=3, pad=1)` batches).
- **`AppAuthorizationPolicy`**: Fail-closed admission policy (`allowed_networks=("regtest",)`, `max_value_sat=10_000_000`, `max_fee_sat=10_000`, `max_queue_depth=16`, `max_hot_sig_bytes=599`, `component_policy="stateful_only"`, `quorum_sites=3`, `require_upstream_verify=True`, `reject_mainnet=True`).
- **`SdkError` hierarchy**: Typed HTTP-mapped errors extending `unified.errors.UnifiedStateError` (`SchemaViolationError` `422`, `BudgetExceededError` `422`, `BackpressureQueueFullError` `429`, `ReplayRejectedError` `409`, `BrokenStateBindingError` `422`, `DaIntegrityError` `500`, `HostilePolicyError` `403`, `OutpointConcurrencyError` `409`).

### 2.2 Durable Signing-State Lifecycle & Crash Recovery (`sdk/runtime.py`)
`ShrincsAppVm` owns three synchronized durable stores (written with `os.O_BINARY` + `os.fsync` + atomic `os.replace` for exact Windows/Linux determinism):
1. **`UnifiedAuthority` (`unified/lifecycle.py`)**: Store-then-Sign `DurableStateWAL` + `ExclusiveFileLock` + monotonic `fencing_epoch` + `3`-site authenticated `RedundantStateQuorum` + tamper-evident `PersistentKeyStateLedger`. Stranded primary leaves automatically escalate to asymmetric `< 600 B` reserve leaves (`CONTRACT_BITVM_600`: `564 B` primary → `596 B` reserve) without touching the `5,777 B` stateless cliff.
2. **`AppWal` (`app_wal.jsonl` + `vm_checkpoint.json`)**: Tracks admitted/pending/committed transition envelopes, committed `replay_nonce` registry across restarts, and per-`funding_outpoint` sequential lane tips `(seq, state_root)`.
3. **`DurableDaStore` (`da_store/<sha256>.blob` + `da_index.jsonl`)**: Content-addressed DA store verified byte-for-byte on every `ShrincsAppVm.restart_and_recover()`. Any 1-bit corruption raises `DaIntegrityError` fail-closed.

### 2.3 The 9 Formal Invariants Enforced on Every Transition
| ID | Invariant | Enforced By |
|---|---|---|
| `INV-1` | Monotonic epoch (`next_epoch == prev_epoch + 1`) | `StateTransitionInvariantChecker` |
| `INV-2` | Exact conservation (`sum(outputs) + anchor_fee + fee == sum(inputs)`) | `AssetFlow` + `StateTransitionInvariantChecker` |
| `INV-3` | Unique stateful leaf (zero `(sf_root, leaf_height, leaf_index)` reuse) | `UnifiedAuthority` + `detect_and_build_slash` |
| `INV-4` | Canonical `DomainTag` separation (zero cross-app replay) | `DomainTag` + `AppId` bijection |
| `INV-5` | Parent state-root continuity (`ShrincsStateBatchV1` chain) | `AppWal` + `StateTransitionInvariantChecker` |
| `INV-6` | No silent stateless cliff (`< 600 B` hot/reserve unless `delayed_recovery=True`) | `AppAuthorizationPolicy` + `UnifiedAuthority` |
| `INV-7` | Cryptographic soundness (local + pinned upstream `shrincs_verify @ 9a04e765`) | `UnifiedAuthority.verify` |
| `INV-8` | Typed state schema & canonical zero-effect sentinel padding conformance | `TypedStateSchema` |
| `INV-9` | Cross-restart replay nonce uniqueness, queue depth, value/fee budget & network guards | `ShrincsAppVm.admit_pending` |

## 3. Unified Proof-Admission Contract (`sdk/proofs/`)

All applications request and verify proofs through ONE `ProofAdmissionGate` (`sdk/proofs/bitvm_backend.py::create_default_admission_gate()`):

| Backend ID (`ProofBackendId`) | Profile / Cryptographic Engine | Soundness / Policy Gate | Consensus Boundary |
|---|---|---|---|
| `WHIR_CONTROL_SPARTAN` | Pinned `ethereum/spartan-whir@14d6da42` + `Plonky3@458ef546` (`1,896 B`, `24/24` checks) | Strict VK SHA-256 pin | Off-chain WHIR (`stock_consensus_verifies_whir_proof = False`) |
| `WHIR_MULTIROUND_POW` | KoalaBear $p = 2^{31} - 2^{24} + 1$, Quintic $\mathbb{F}_{p^5}$, Poseidon2 (`n=6`, `pow_bits=8`) | Bound to 32 B `statement_digest_hex` | Off-chain WHIR |
| `WHIR_BATCH_LADDER` | `r1_f6_4_p16` (`JohnsonBound`, `L1=100.36 b >= 100 b`, `L2=113.60 b`), `allowed_rungs=(1,2,4)` | Rejects `K=8`/`K=16`, relaxed `93.11 b`, forged sentinel pad, missing DA, wrong VK | Off-chain WHIR (`OP_RETURN` L1 anchor) |
| `BITVM2_DISPUTE_DAG` | Compacted `240`-slot SHRINCS (`268` chunks) or `25`-chunk WHIR+SHRINCS; skewed depth-1 TapTree | Full `32 B` untweaked WOTS (`16 B` & 6 Yukon traps rejected); `< 100 kvB` resource cert | Pure BIP-342 Tapscript disprove (`65.4–68.9 kvB`) on Core `31.1.0` |
| `BITVM3_GARBLED_CIRCUIT` | Free-XOR Half-Gates: `whir_koalabear_sumcheck_add` (`226` AND), `state_leaf_increment` (`45,918` AND), `BooleanShrincs240Verifier` (`7,082,362` AND / `216.14 MiB`) | Honest accept + forged reject + input-label equivocation `Delta` recovery | Off-chain garbled evaluation |

Every `verify_and_admit()` call emits an immutable `VerificationReceipt` (`receipt_version = "shrincvm09-proof-v1"`) with deterministic `content_sha256` verifiable offline via `ProofAdmissionGate.cold_replay_verify(artifact, expected_receipt)`.

## 4. Building a New Application in ~40 Lines

```python
from pathlib import Path
from sdk.types import AppAuthorizationPolicy, AppId, AssetFlow, TypedStateSchema
from sdk.runtime import SchemaTransitionHandler, ShrincsAppVm
from sdk.proofs.bitvm_backend import create_default_admission_gate
from sdk.proofs.contract import ProofBackendId, ProofRequest

# 1. Define a typed state schema & handler
schema = TypedStateSchema(
    app_id=AppId.CUSTOM,
    schema_version="v1",
    required_fields={"counter": int, "recipient_tag": str},
)
handler = SchemaTransitionHandler(app_id=AppId.CUSTOM, schema=schema)

# 2. Initialize fail-closed Core VM + Proof Admission Gate
vm = ShrincsAppVm(Path("./vm_state"), policy=AppAuthorizationPolicy())
vm.register_handler(handler)
gate = create_default_admission_gate()

# 3. Register contract-scoped <600 B SHRINCS key & open a session
txid = "11" * 32
vm.register_contract(AppId.CUSTOM, "my-app-01", f"{txid}:0", role="operator")
with vm.open_session(AppId.CUSTOM, "my-app-01") as sess:
    res = sess.submit(
        action="increment",
        next_state={"counter": 1, "recipient_tag": "alice"},
        asset_flow=AssetFlow(inputs_sat=(100_000,), outputs_sat=(99_500,), fee_sat=500),
        replay_nonce="my-app-01:seq1",
    )
    # 4. Admit a reproducible WHIR proof attesting the committed state root
    artifact, receipt = gate.prove_and_admit(
        ProofRequest(
            app_id=AppId.CUSTOM.value,
            statement_digest_hex=res.envelope.next_state_root,
            batch_k=1,
            active_slots=1,
            slot_digests=(res.envelope.next_state_root,),
        ),
        backend_id=ProofBackendId.WHIR_MULTIROUND_POW,
    )
    assert receipt.admitted and gate.cold_replay_verify(artifact, receipt).admitted
```

### Handling Abrupt Crashes & Restarts
```python
env = sess.admit(...)               # Fsyncs to app_wal.jsonl + checks INV-8/INV-9
vm.simulate_abrupt_crash(...)       # Simulates power loss before commit completes
vm2, report = ShrincsAppVm.restart_and_recover(Path("./vm_state"), handlers=[handler])
# Verifies every DA blob SHA-256, escalates stranded primary leaf to 596 B reserve leaf,
# drains pending WAL items without loss/duplication, and enforces cross-restart replay protection.
```

## 5. Cross-Repo Conformance Target: Lightninger BETA-01 (`sdk/apps/lightninger_beta.py`)

`LightningerBetaApp` recreates `patrickdugan/SatsHedgeZero`'s `LIGHTNINGER-BETA-01 @ beb17f4` workload natively on `ShrincsAppVm` + `ProofAdmissionGate`:
- **4-Predicate PQ Settlement:** Sequential state validity (`INV-1/2/5`) + `< 600 B` SHRINCS dual co-signing (`INV-3/4/6/7`, replacing ML-DSA-44) + 3-of-5 PQ oracle quorum with anti-equivocation + `r1_f6_4_p16` (`L1=100.36 b >= 100 b`) `K={1,2,4}` zero-cold-swap WHIR ladder (`2.724x` BW compression, `4.0x` L1 anchor amortization).
- **`CH_BETA_SEQ_01` (`seq 0 → 8`):** `batch_00001_seq_k4_m4` (`K=4, m=4`) → abrupt crash on `seq 4 → 5` → restart recovery (`596 B` reserve escalation + `batch_00002_seq_k1_m1`) → cross-restart `409` replay & `422` broken-binding rejections → `batch_00003_seq_k4_m3` (`K=4, m=3, pad=1` canonical sentinel) → live Core `31.1.0` optimistic `CSV(6)` close (`333 vB`) → offline cold DA replay (`3/3` PASS).
- **Complete `17/17` Operational & Cryptographic Controls:** `SVC1`–`SVC8` and `AB1`–`AB7C` verified fail-closed.

## 6. CLI Quickstart & Verification

```sh
# 1. Provision pinned upstream SHRINCS reference & Bitcoin Core 31.1.0
python -B tools/fetch_reference.py
python -B tools/fetch_core31.py
python -B tools/fetch_core31.py --check

# 2. Verify committed end-to-end 5-app demonstration receipt (or run live with --all)
python -B -m sdk.demos --verify-receipt
python -B -m sdk.demos --all --rpc-port 19312

# 3. Run independent SDK assurance & per-app classical-security audit
python -B -m sdk.assurance --check

# 4. Run full SHRINCVM-09 SDK test suite & replay bundle checks
python -B -m unittest tests/test_shrincvm09_core_vm.py tests/test_shrincvm09_proof_backend.py tests/test_shrincvm09_applications.py tests/test_shrincvm09_assurance.py tests/test_bundle09.py -v
python -B tools/bundle09.py --check
```

See [`research/shrincvm09/PER_APP_COMPATIBILITY_MATRIX.md`](../research/shrincvm09/PER_APP_COMPATIBILITY_MATRIX.md) and [`research/shrincvm09/ASSURANCE_REPORT.md`](../research/shrincvm09/ASSURANCE_REPORT.md) for per-application compatibility, comparable resource measurements, and quantified classical-security assumptions.
