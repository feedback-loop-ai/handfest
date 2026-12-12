# Contract · Audit retained history from the CLI

## Inputs, outputs and failures

`handfest audit --ledger PATH` reports verified receipts and optional actor history. `--verify-witness` enables `--expected-checkpoint` and structured `witness_verification_failed` errors.

## Implementation entry points

[`cmd_audit`](../../../crates/handfest-cli/src/witness.rs#L257) · [`audit_snapshot_with_witness`](../../../crates/handfest-cli/src/witness.rs#L231)

## Compatibility

Ordinary local audit remains available without the optional witness adapter. A deny-only ledger can pass witness verification without a sidecar.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
