# Contract · Call and amount limits across a chain

## Inputs, outputs and failures

Set prior usage with `QuotaSnapshot::set_calls` and `set_sum`, then pass the snapshot to `authorize`. The result is a verdict and receipt. The snapshot remains unchanged.

## Implementation entry points

[`evaluate_quota`](../../../crates/handfest-core/src/gate.rs#L707) · [`set_calls`](../../../crates/handfest-core/src/gate.rs#L114) · [`set_sum`](../../../crates/handfest-core/src/gate.rs#L119)

## Compatibility

The v1 `LIMIT` syntax expresses both call and sum caps. Reusing the same mandate ID across requests preserves the accounting identity.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
