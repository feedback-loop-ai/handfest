# Contract · Evaluate a direct action or mapped tool call

## Inputs, outputs and failures

`handfest check` requires `--ledger`, `--chain`, `--actor-key` and UTC `--now`. Supply action and resource flags or `--policy-map` with `--tool-name`. Permit exits 0. Denial and processing errors exit 1. Structured failures include `policy_mapping_failed` and `ledger_open_failed`.

## Implementation entry points

[`cmd_check`](../../../crates/handfest-cli/src/main.rs#L546) · [`evaluate_with_witness`](../../../crates/handfest-cli/src/witness.rs#L143)

## Compatibility

Policy mapping adds an input route to the original direct mode. Existing-ledger enforcement is opt-in through `--require-existing-ledger`.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
