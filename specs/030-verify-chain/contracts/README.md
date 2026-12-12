# Contract · Verify an ordered delegation from the CLI

## Inputs, outputs and failures

`handfest verify ROOT CHILD` prints a JSON object with status `verified` on success. A bad signature, broken link, widening or applicable withdrawal stops verification. Optional `--now` affects withdrawal timing.

## Implementation entry points

[`cmd_verify`](../../../crates/handfest-cli/src/main.rs#L478) · [`load_and_verify_revocations`](../../../crates/handfest-cli/src/revoke.rs#L217)

## Compatibility

Withdrawal evidence augments structural verification. Callers still use `check` for current permission, request facts and quota consumption.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
