# Contract · Initialize a Handfest profile and identify principals

## Inputs, outputs and failures

`handfest keyid` prints a key ID. `handfest init --principal-name NAME` with the same signer flag emits a JSON summary. `--agent-key` selects an existing agent key. The default agent name is `agent`.

## Implementation entry points

[`run_init_cli`](../../../crates/handfest-cli/src/init.rs#L103)

## Compatibility

Initialization extends standalone key identification to repeatable setup. P-256 SSH and WebAuthn inputs retain the same public profile schema.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
