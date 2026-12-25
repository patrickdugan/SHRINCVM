"""Jeremy Rubin's Taproot State-Script architecture recreated and upgraded onto SHRINCVM.

Exports:
- Canonical primary-source citation registry (`RUBIN_PRIMARY_SOURCES`)
- Bitwise `OP_SHA256` Lamport state scripts & equivocation bonds (`lamport_state`)
- Rubin-SHRINCS Taproot state-machine compiler, skewed TapTree & WAL controller (`taproot_state_machine`)
- Isolated Bitcoin Core 31.1.0 regtest harness on RPC port `19112` (`regtest_runner`)
"""

from .lamport_state import (
    LamportEquivocationWitness,
    LamportStateKeypair,
    LamportStatePublicKey,
    LamportStateSignature,
    compile_rubin_lamport_equivocation_slash,
    compile_rubin_lamport_state_script,
    extract_lamport_equivocation,
    forge_reused_lamport_combination,
    lamport_script_metrics,
    verify_lamport_state_signature,
)
from .regtest_runner import (
    DEFAULT_RPC_PORT,
    RUBIN_PRIMARY_SOURCES,
    run_rubin_state_regtest,
)
from .taproot_state_machine import (
    AuthorizedStateTransition,
    RubinShrincsStateController,
    RubinTaprootStateTreeBundle,
    TaprootStateRecord,
    WotsStateTransitionKeys,
    WotsStateTransitionSignatures,
    WotsStateTransitionSigner,
    build_rubin_shrincs_state_taptree,
    compile_wots_state_transition_script,
    make_genesis_state,
    verify_wots_transition_signatures,
)

__all__ = [
    "AuthorizedStateTransition",
    "DEFAULT_RPC_PORT",
    "LamportEquivocationWitness",
    "LamportStateKeypair",
    "LamportStatePublicKey",
    "LamportStateSignature",
    "RUBIN_PRIMARY_SOURCES",
    "RubinShrincsStateController",
    "RubinTaprootStateTreeBundle",
    "TaprootStateRecord",
    "WotsStateTransitionKeys",
    "WotsStateTransitionSignatures",
    "WotsStateTransitionSigner",
    "build_rubin_shrincs_state_taptree",
    "compile_rubin_lamport_equivocation_slash",
    "compile_rubin_lamport_state_script",
    "compile_wots_state_transition_script",
    "extract_lamport_equivocation",
    "forge_reused_lamport_combination",
    "lamport_script_metrics",
    "make_genesis_state",
    "run_rubin_state_regtest",
    "verify_lamport_state_signature",
    "verify_wots_transition_signatures",
]
