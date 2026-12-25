"""SHRINCVM-07 protocol recreations & WHIR verifier port.

Subpackages:
- `protocols.rubin_state`: Jeremy Rubin Taproot state-scripts recreation on SHRINCS/SHRINCVM.
- `protocols.ark`: Ark VTXO round/exit/forfeit protocol on SHRINCS stateful signatures & TapTree.
- `protocols.ln_dlc`: SatsHedgeZero LN-DLC simulation ported to SHRINCS stateful PQ keys & BitVM.
- `protocols.utxoref`: UTXORef covenant/state-reference architecture recreated in SHRINCVM.
- `protocols.whir_verifier`: WHIR IOPP verifier ported into SHRINCVM with BitVM/SHRINCS bindings.
"""
