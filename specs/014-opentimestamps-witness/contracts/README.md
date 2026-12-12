# Contract · OpenTimestamps checkpoint adapter

## Inputs, outputs and failures

`OtsWitness` implements `CheckpointWitness`. `anchor` returns `WitnessProof` and `verify` returns unit on success. Invalid configuration, command failures and malformed evidence surface through `WitnessError`.

## Implementation entry points

[`OtsWitness`](../../../crates/handfest-ledger/src/ots.rs#L118) · [`CheckpointWitness`](../../../crates/handfest-ledger/src/witness.rs#L233)

## Compatibility

The `witness-ots` crate feature adds the adapter to `WitnessRegistry::with_defaults`. Standard ledger builds keep this feature disabled.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
