# Contract · Create a local identity or resolve its public identifier

## Inputs, outputs and failures

`handfest keygen --out PATH` writes a private file and prints its public ID. Without a destination the output contains private material. `handfest keyid` takes one signer selection. Invalid or conflicting selections fail.

## Implementation entry points

[`cmd_keygen`](../../../crates/handfest-cli/src/main.rs#L463) · [`run_keyid_cli`](../../../crates/handfest-cli/src/keyid.rs#L189)

## Compatibility

Key generation is local Ed25519. The later keyid interface also resolves device identities without generating a replacement key.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
