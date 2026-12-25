"""Sparrow Wallet Adaptation of Stateful SHRINCS with SHRINCVM App & Dual-Mode State Management.

Provides both non-ZK deterministic Finite-State Machine (`FSM_ONLY`) and ZK-bound
(`ZK_BOUND` via WHIR IOPP + BitVM3 Free-XOR Half-Gates `state_leaf_increment`), plus
automatic `HYBRID_ESCALATING` policy for Sparrow Wallet integration with all five
SHRINCVM-09 SDK applications (`rubin_state`, `ark`, `utxoref`, `ln_settlement`,
`lightninger_beta`).

Zero third-party dependencies (Python 3.11+ stdlib + first-party SHRINCVM imports).
Research/qualification software only: `custody_authorized=False`, `mainnet_allowed=False`,
`testnet4_deployment_approved=False`, `stock_consensus_verifies_whir_proof=False`.
"""

from .app_host import (
    ALL_SUPPORTED_APP_IDS,
    SparrowAppDispatchReceipt,
    SparrowShrincsAppHost,
    build_default_app_state,
    resolve_app_id,
)
from .psbt import (
    PSBT_MAGIC,
    RBF_SEQUENCE,
    SHRINCS_PROPRIETARY_ID,
    PreflightResult,
    SparrowPsbtError,
    SparrowPsbtInputMetadata,
    SparrowPsbtInputSpec,
    SparrowPsbtOutputSpec,
    build_sparrow_shrincs_psbt,
    parse_sparrow_shrincs_psbt,
    preflight_sparrow_psbt,
)
from .state_modes import (
    DEFAULT_SPARROW_FSM_SPEC,
    DualModeStateController,
    FiniteStateMachineSpec,
    FsmMissedStateGapError,
    FsmUnenumeratedPredicateError,
    ModeComparisonReport,
    StateAdvanceArtifact,
    StateEnforcementMode,
    StateModeError,
    StateRollbackError,
    TransitionPredicateKind,
    WatchOnlyVerificationResult,
    ZkProofRejectedError,
    current_process_rss_kib,
    run_head_to_head_mode_comparison,
)
from .vault import (
    SPARROW_PROFILES,
    SPARROW_SHRINCS_CTX,
    VAULT_SCHEMA_VERSION,
    SparrowShrincsVault,
    SparrowSpendReceipt,
    resolve_sparrow_profile,
)

__all__ = [
    "ALL_SUPPORTED_APP_IDS",
    "DEFAULT_SPARROW_FSM_SPEC",
    "DualModeStateController",
    "FiniteStateMachineSpec",
    "FsmMissedStateGapError",
    "FsmUnenumeratedPredicateError",
    "ModeComparisonReport",
    "PSBT_MAGIC",
    "PreflightResult",
    "RBF_SEQUENCE",
    "SHRINCS_PROPRIETARY_ID",
    "SPARROW_PROFILES",
    "SPARROW_SHRINCS_CTX",
    "SparrowAppDispatchReceipt",
    "SparrowPsbtError",
    "SparrowPsbtInputMetadata",
    "SparrowPsbtInputSpec",
    "SparrowPsbtOutputSpec",
    "SparrowShrincsAppHost",
    "SparrowShrincsVault",
    "SparrowSpendReceipt",
    "StateAdvanceArtifact",
    "StateEnforcementMode",
    "StateModeError",
    "StateRollbackError",
    "TransitionPredicateKind",
    "VAULT_SCHEMA_VERSION",
    "WatchOnlyVerificationResult",
    "ZkProofRejectedError",
    "build_default_app_state",
    "build_sparrow_shrincs_psbt",
    "current_process_rss_kib",
    "parse_sparrow_shrincs_psbt",
    "preflight_sparrow_psbt",
    "resolve_app_id",
    "resolve_sparrow_profile",
    "run_head_to_head_mode_comparison",
]
