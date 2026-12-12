# Sources and version pins

Reviewed on 2026-12-12. Repository references below resolve to the versions read
through the GitHub connector. The research curriculum keeps each dependency's
claims within its stated model.

## SHRINCS_SPEC

[SHRINCS specification v0.2.0](https://github.com/SHRINCS/shrincs-bip/blob/9a04e765197b8699ba694a9e4be7e29d257aae34/SHRINCS.md)

- Repository commit: `9a04e765197b8699ba694a9e4be7e29d257aae34`.
- File blob: `63d6e69c432cb5bc8dff6589069e332be7ff48c8`.
- Read: the specification, including its overview, parameter definitions and
  rationale. Status: Draft.
- Baseline: 48-byte public key; stateful signatures from 548 to 4,619 bytes;
  5,777-byte stateless signatures; 16-byte internal hash values. The document
  targets category 1 and describes this as 128 classical / 64 quantum security
  bits. These are the authors' targets.
- Either signature component can satisfy the composite verifier. Its stateless
  component uses an SLH-DSA parameter set outside the sets standardized in
  FIPS 205, with a stated budget of `2^40` signatures per public key.

[Upstream experimental-status notice](https://github.com/SHRINCS/shrincs-bip/blob/9a04e765197b8699ba694a9e4be7e29d257aae34/README.md)
records the implementation and proof status.

## SHRINCS_STATE

[State management guide](https://github.com/SHRINCS/shrincs-bip/blob/9a04e765197b8699ba694a9e4be7e29d257aae34/docs/state.md)

- Same repository commit as `SHRINCS_SPEC`.
- File blob: `5c1dfbd298eb6ad7469d0898fdcff2370399031a`.
- Read: signing state requirements and the store-then-sign rule.
- The guide assigns durable, rollback-resistant state management to callers of
  the reference signer. Signature generation consumes state before secret key
  operations begin. Its redundancy and offloading examples preserve a trusted
  durable state boundary.

## SHRINCS_ANALYSIS

[Security analysis repository](https://github.com/SHRINCS/Security-Analysis/tree/1507370cb408d53e527c4411de88079adf7f2972)

- Repository commit: `1507370cb408d53e527c4411de88079adf7f2972`.
- [README](https://github.com/SHRINCS/Security-Analysis/blob/1507370cb408d53e527c4411de88079adf7f2972/README.md)
  blob: `f5c0f0ebeb180c68d3e9a5bea30a387b1ce7bffb`.
- Read: README and its document inventory. It lists the main security analysis,
  classical ITSR, undetectability and adaptive reprogramming notes.
- The authors describe their work as research drafts with further review needed.
  The README requires theorem-specific models and assumptions and treats
  specification/analysis disagreements as bugs.
- Detailed PDF theorem extraction and numerical recomputation remain pending in
  SHRINCVM. Exact concrete forgery exponents stay outside this verified baseline.

## BIP341

[BIP 341: Taproot](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0341.mediawiki)

- BIPs repository commit: `c1adae92e056679a24d0849d46a9909e5f3cbf93`.
- File blob: `0764e6cb762b6c17d3b3430af5532e0c63365993`.
- Read: key-path spending and script-path validation, including internal NUMS
  keys. The output key remains an elliptic-curve point with a key-path spending
  predicate. Solving the discrete logarithm for that point supplies that path's
  signing secret; choosing a NUMS internal key does not remove the predicate.

## BIP342

[BIP 342: Tapscript](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0342.mediawiki)

- Same BIPs commit as `BIP341`.
- File blob: `d073b701ce785ab497d5d409640a16727af3a25b`.
- Read: signature opcodes, unknown key types, `OP_SUCCESSx` and resource limits.
- `OP_CHECKSIG` and `OP_CHECKSIGADD` use BIP 340 semantics for their recognized
  key type. The ordinary 520-byte stack-element limit affects the current
  SHRINCS signature format. Upgrade placeholders require activation of concrete
  semantics before they can enforce the proposed predicate.

## BIP348

[BIP 348: CHECKSIGFROMSTACK](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0348.md)

- File blob: `15173fdca25c6c7983f301a4a298bb18441ffebf`.
- Read: complete proposal. Status: Draft; deployment remains TBD.
- This proposal verifies BIP 340 signatures under 32-byte keys. Other nonempty
  key lengths invoke upgrade semantics that accept a nonempty signature without
  performing cryptographic verification. A future SHRINCS interpretation needs
  an explicit consensus specification.

## BIP448

[BIP 448: Taproot-native (Re)bindable Transactions](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0448.md)

- File blob: `06804e218fab55cc7fff15ec4128ef2ae43d13e9`.
- Read: complete proposal. Status: Draft; activation remains to be determined.
- The proposal combines BIP 446 `OP_TEMPLATEHASH`, BIP 348
  `OP_CHECKSIGFROMSTACK` and BIP 349 `OP_INTERNALKEY`.
- SHRINCVM keeps this integration as deferred work under the user's current
  scope. Its presence in the source registry records the design dependency.

## BITVM_ORIGINAL

[Robin Linus, BitVM: Compute Anything on Bitcoin](https://bitvm.org/bitvm.pdf)

- Version read: PDF dated December 12, 2023, 8 pages.
- Read: complete paper, especially Architecture and Challenges and Responses.
- The construction uses a fraud-proof game over hash commitments and timelocks,
  with transactions signed in advance and Taproot outputs. Its spending and
  challenge assumptions must be enumerated when importing the design.
- This URL can change; reproducing a historical circuit or transaction requires
  an additional repository commit and file digest. The curriculum cites the
  paper for the conceptual construction.

## ZALKA

[Christof Zalka, Grover's quantum searching algorithm is optimal](https://arxiv.org/abs/quant-ph/9711070v2)

- Version: arXiv `quant-ph/9711070v2`, revised December 2, 1999.
- Read: abstract and its optimality/parallelization statement.
- Supports the ideal unstructured-search baseline and square-root parallel
  speedup. Importing that baseline into a forgery game requires a reduction
  identifying its oracle, targets and success event.

## NIST_PQC

[NIST post-quantum security evaluation criteria](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Security-%28Evaluation-Criteria%29)

- Version: page read December 12, 2026; the URL has no immutable version tag.
- Read: resource metrics, maximum circuit depth and classical/quantum cost
  discussion.
- Supports reporting depth limits alongside total work and the cost of logical
  quantum operations. Category labels require comparison across relevant cost
  metrics.

## AMY_HASH

[Amy et al., Estimating the cost of generic quantum pre-image attacks on SHA-2 and SHA-3](https://arxiv.org/abs/1603.09383v3)

- Version: arXiv `1603.09383v3`, November 30, 2016.
- Read: abstract and its stated surface-code resource model.
- Illustrates the gap between oracle queries and a fault-tolerant circuit's
  logical-qubit-cycle cost. This historical circuit serves as a methodological
  reference; a current SHRINCS attack estimate needs its own circuit.

## KQT_2025

[Kretschmer, Qian and Tal, Quantum-Computable One-Way Functions without One-Way Functions](https://arxiv.org/abs/2411.02554v1)

- Version: arXiv `2411.02554v1`, November 4, 2024; STOC 2025 proceedings,
  pages 189–200, DOI `10.1145/3717823.3718144`.
- Read: abstract and publication information.
- Constructs a classical oracle relative to which `P = NP` and quantum-computable,
  quantum-secure trapdoor one-way functions coexist. Its implications include
  signatures and encryption with classical communication in that relativized
  world. Algorithm requirements and practical instantiation remain separate
  questions.

## HBS_05_10

[Jurassic Bitcoin HBS-05–10 research report](https://github.com/patrickdugan/jurassic-bitcoin/blob/250a2e78b10d0e1ef422cee86a4e818fa6396f43/research/hbs-05-10/README.md)

- Repository commit: `250a2e78b10d0e1ef422cee86a4e818fa6396f43`.
- File blob: `c0878c365eaef67830a774e1f4724d63d6fb77c1`.
- Read: report, qualification boundaries and upstream dependency pin.
- Its compact 293/338/404-byte research profiles have separate encoding and
  proof obligations. The report leaves adaptive strong unforgeability, multi-key
  QROM bounds, signer non-clonability and enforcement gates open.
- Historical EspressoVM experiments in that report keep their original identity
  and assumptions. This curriculum imports their stated findings as prior
  research; a SHRINCVM replay needs a fresh receipt.

## Admission of future sources

Record the exact artifact, its version and the statement it supports. Mark
whether it was read, independently recomputed or executed. An upstream theorem
receives an assumption list and a mapping to the local signature profile before
it contributes to a quantitative security claim. Source updates enter through a
reviewed diff so an improved theorem cannot silently change a previous receipt.
