# Contract · Approve grants with a FIDO2 Ed25519 credential

## Inputs, outputs and failures

`--fido2-cred` accepts a credential JSON file. `--fido2-device` supplies the path for `fido2-assert -G`. Without it the signer invokes `fido2-token -L`. Device selection, command and assertion failures surface before a grant is returned.

## Implementation entry points

[`Fido2Ed25519Signer`](../../../crates/handfest-anchors/src/fido2.rs#L279) · [`verify_fido2_ed25519`](../../../crates/handfest-anchors/src/fido2.rs#L205)

## Compatibility

The raw FIDO2 profile adds a distinct key scheme and versioned proof while retaining ordinary mandate and delegation formats.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
