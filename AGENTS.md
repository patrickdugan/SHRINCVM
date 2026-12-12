# SHRINCVM research instructions

Read this file and the current research goal before changing code. Preserve the
user's instructions and any later task constraints.

## Scope

SHRINCVM studies SHRINCS authorization in a BitVM-style dispute system. Specify
the spending authority, authenticated computation and Bitcoin enforcement for
each experiment. Keep source receipts from other projects under their own names.
EspressoVM and its YaRN work have separate architecture and evidence.

## Evidence

- Label every result as executed, model-only, derived, proposed or open.
- Pin source versions. Cite primary sources for cryptographic and consensus claims.
- State the signature profile, state lifetime, hash width and fallback branches.
- A passing toy model establishes the stated model properties. Deployment and
  cryptographic security need their own proofs and enforcement evidence.
- Record useful failures and unmet gates. Keep acceptance rules fixed during a run.
- Use public synthetic keys and messages. Keep credentials, wallet data and
  production material outside Git and all replay archives.

## Work and handoff

Default to bounded CPU exercises. Read a requested goal before scheduling GPUs,
large circuit builds, live services or funded experiments. Follow the resources
specified in that goal and the user's authorization.

Run the documented offline checks for changed behavior. Keep generated receipts
deterministic and ship a replay bundle with a file manifest. Commit and push the
shareable work to a research branch, verify the remote commit and bundle, and
include a commit-pinned GitHub URL and test status in the handoff. Use draft pull
requests for research review. If a push fails, record the exact error.
