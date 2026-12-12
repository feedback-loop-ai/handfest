# Contract · Issue and record a signed withdrawal from the CLI

## Inputs, outputs and failures

`handfest revoke` prints the signed withdrawal or, with `--out`, a recording summary. Selecting `--witness ots` requires `--ledger`. Conflicting destinations fail.

## Implementation entry points

[`cmd_revoke`](../../../crates/handfest-cli/src/revoke.rs#L48) · [`record_revocation_with_witness`](../../../crates/handfest-cli/src/witness.rs#L191)

## Compatibility

Signed withdrawals predate the optional witness adapter. Ordinary ledger operation defaults to `--witness none`.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
