# SHRINCVM

SHRINCVM studies **SHRINCS-based BitVM**: authorization of computation claims with
hash-based signatures, a protocol for challenging execution, and the Bitcoin
spending predicates needed to enforce the outcome.

The twelve-module curriculum now reaches **SHRINCVM-05 (C08–C11)**: a working
**SHRINCS-authorized BitVM variant** verified both as a zero-host-shortcut
Boolean/Half-Gates garbled circuit (`11.43M` AND gates, `349.0 MiB` table) and as
a chunked BitVM2 Tapscript dispute graph executing **natively on unmodified
Bitcoin Core 31.1.0 regtest** (`67–69 kvB` standard mempool-accepted 64-round
Tapscript SHA-256 fraud proofs for SHRINCS `F`, `H`, and `H_grind + sum==240`,
plus execution-step and WOTS equivocation slashing, with an explicit BIP 341
key-path residual boundary).

## Start here

| Document | Purpose |
|---|---|
| [Curriculum](docs/CURRICULUM.md) | Module order, exercises, evidence and acceptance gates |
| [Architecture](docs/ARCHITECTURE.md) | Actors, witness ownership and spending authority |
| [SHRINCVM-05 BitVM Spec](research/shrincvm05/SPEC.md) | SHRINCS-BitVM architecture (BitVM2 native Tapscript + BitVM3 Half-Gates) |
| [SHRINCVM-05 Report](research/shrincvm05/REPORT.md) | Executed C08–C11 evidence, Core 31.1 regtest results and security review |
| [SHRINCVM-05 Claim Ledger](research/shrincvm05/claims.json) | Machine-readable C08–C11 claim status and open obligations |
| [Security assumptions](docs/SECURITY_ASSUMPTIONS.md) | Signing state, quantum search and complexity-world boundaries |
| [Source registry](docs/SOURCES.md) | Primary references with immutable version pins |
| [Baseline report](research/shrincvm01/REPORT.md) | Executed C00–C05 evidence, limitations and reproduction |
| [Integration report](research/shrincvm02/REPORT.md) | Real signed transcripts, recovery results and review |
| [Authority report](research/shrincvm03/review/REPORT.md) | C07 Core 31.1 authority controls and proposed F/A relation |
| [SHA preflight report](research/shrincvm04/REPORT.md) | C08 Stage 1 Boolean SHA-256 component preflight |

EspressoVM retains its separate architecture and YaRN research. Comparisons with
that project require their own source pins and measurements. SHRINCVM records its
own receipts for every imported mechanism.

## Reproduce the baseline

Python 3.11 or later and Git are sufficient. The code uses the Python standard
library and runs without package installation. Acquire the pinned source before
running the complete suite so the independent signature tests execute.

```sh
python3 -B tools/fetch_reference.py
python3 -B -m unittest discover -s tests -v
python3 -B tools/replay.py --check
python3 -B tools/run_reference.py --check
python3 -B tools/run_integration.py --check
python3 -B tools/bundle02.py --check
```

All generated keys derive from published fixture seeds and have no custody value.
Each campaign run represents an isolated synthetic signing schedule.

An existing checkout can be supplied with `--reference /path/to/shrincs-bip`.
The adapter checks its commit and three file digests before importing the signer.
The dependency lives outside the replay archive; its exact acquisition pin is in
[sources.lock.json](research/shrincvm01/sources.lock.json).

The current replay ZIP contains first-party source, public vectors, tests and a
SHA-256 manifest. Verify either campaign archive using:

```sh
python3 -B tools/bundle.py --verify research/shrincvm01/bundle/shrincvm01-replay.zip
python3 -B tools/bundle02.py --verify research/shrincvm02/bundle/shrincvm02-replay.zip
```

Extract the current archive into an empty directory and acquire the pinned source
there to run the complete suite. The original archive remains byte-identical to
campaign 01; its own source snapshot supplies its original `--check` context.

## Current evidence

| Lane | What it checks | Scope |
|---|---|---|
| Reference SHRINCS | Four stateful signatures, exhaustion fallback and mutations | Executed upstream reference behavior |
| Signing journal | Burn order, crash, replay, stale checkpoint and fork cases | Serialized finite state model |
| Dispute | Four-step trace, Merkle witnesses, role checks and expiry | Host model with assumed authorization ledger |
| Signed admission | Canonical 20-field statement, real signatures and trusted session policy | Tested host integration |
| Signer recovery | Exact signature cache, key-scoped burn order and current checkpoint | Memory store model with real signing calls |
| Quantum resources | Search width, worker count and the 40% engineering scenario | Conditional ideal-search arithmetic |

The campaign-02 receipts establish tested real-signature admission to the host
dispute. Durable state requires an external freshness mechanism, while Bitcoin
settlement needs a transaction graph whose every branch enforces the stated
authority. Cryptographic security proofs and deployment qualification remain open.

Multisig, MuSig analogues and BIP 448 application work are deferred. The next
campaign enumerates the concrete Bitcoin spending authority and attempts small
native controls where the selected rules permit them.

## Research practice

Read [AGENTS.md](AGENTS.md) before extending the work. Preserve failed fixtures and
state every assumption that a successful result uses. Changes belong on research
branches with deterministic receipts, a verified bundle and a commit-pinned
handoff.
