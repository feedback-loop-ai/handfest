# Contract · Reproducible hashes for decision receipts

## Inputs, outputs and failures

`DecisionReceipt::verify_hash()` returns a boolean. `build_denial_receipt` accepts chain IDs, actor, operation, timestamp, reason and optional predecessor and returns a receipt or `AstError`.

## Implementation entry points

[`compute_hash`](../../../crates/handfest-core/src/gate.rs#L168) · [`verify_hash`](../../../crates/handfest-core/src/gate.rs#L207) · [`build_denial_receipt`](../../../crates/handfest-core/src/gate.rs#L287)

## Compatibility

The early denial builder reuses v1 encoding. Changes to reason wording or escaping affect historical hash comparisons.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
