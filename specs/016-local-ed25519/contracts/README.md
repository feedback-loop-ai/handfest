# Contract · Sign mandates with a local Ed25519 identity

## Inputs, outputs and failures

`sign_mandate` accepts canonical words, anchor label and ordered time bounds, producing a signed envelope or an anchor error. The low-level signer accepts equal bounds. Runtime usability is evaluated separately.

## Implementation entry points

[`sign_mandate`](../../../crates/handfest-anchors/src/lib.rs#L196) · [`Ed25519Verifier`](../../../crates/handfest-anchors/src/lib.rs#L252)

## Compatibility

Hardware adapters preserve the original local format. Withdrawal uses its own signing domain, introduced with the revocation grammar.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
