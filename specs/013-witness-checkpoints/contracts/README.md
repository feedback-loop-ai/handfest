# Contract · Checkpoint policies and verification of ledger history

## Inputs, outputs and failures

`verify_ledger_witness_checkpoints` accepts a snapshot ledger, path, registry, presence and strict coverage flags and optional expected head. It returns a verified count or `LedgerError`.

## Implementation entry points

[`verify_ledger_witness_checkpoints`](../../../crates/handfest-ledger/src/anchored.rs#L408) · [`AnchoredLedger`](../../../crates/handfest-ledger/src/anchored.rs#L59)

## Compatibility

Witnessing is opt-in. The default `Disabled` policy preserves the original receipt path. Enabling strict coverage on populated history requires matching checkpoint evidence.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
