"""SHRINCVM-BitVM: SHRINCS-authorized BitVM variant.

Implements:
- C08: Full static Boolean verifier circuit for balanced depth-2 stateful SHRINCS
  (zero host shortcuts) plus Bristol-Fashion netlist compilation for modular subcircuits.
- C09: Free-XOR + Half-Gates Yao garbled-circuit protocol (BitVM3 track) and
  chunked Winternitz-committed dispute protocol (BitVM2 track) with strict actor
  view separation.
- C10: Pure-stock Bitcoin Tapscript SHA-256 + Winternitz OTS + dispute compiler and
  native Bitcoin Core 31.1 regtest transaction-graph execution.
"""
