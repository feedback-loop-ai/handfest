# Contract · Prepare and sign canonical terms from the CLI

## Inputs, outputs and failures

`handfest fmt FILE` prints canonical words. `sign --mandate FILE` with signer and validity flags prints signed JSON unless `--out` is set. Runtime errors exit 1 and argument errors exit 2.

## Implementation entry points

[`cmd_fmt`](../../../crates/handfest-cli/src/main.rs#L454) · [`cmd_sign`](../../../crates/handfest-cli/src/sign.rs#L63)

## Compatibility

The original local-key workflow also accepts hardware signing options. The signed file remains the interchange format for verification and checks.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
