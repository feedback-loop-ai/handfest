# Contract · Authorization of a concrete action

## Inputs, outputs and failures

`authorize` takes a chain, request, facts, usage, time and optional prior receipt digest. It returns `(Verdict, DecisionReceipt)` with a reason on denial. `verify_chain_runtime` exposes typed runtime errors for chain checks alone.

## Implementation entry points

[`authorize`](../../../crates/handfest-core/src/gate.rs#L215) · [`authorize_with_revocations`](../../../crates/handfest-core/src/gate.rs#L237)

## Compatibility

The original entry point uses an empty revocation snapshot. Callers with revocation state must supply it via `authorize_with_revocations`.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
