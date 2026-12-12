# Contract · Verify chains across signing schemes

## Inputs, outputs and failures

`verify_chain_with` takes an `AnchorVerifier` and an ordered slice of signed mandates. It returns an ordered vector, `EmptyChain` on empty input or `ChainHop` with a zero-based index and source. Revocation adapters have a separate verification entry point.

## Implementation entry points

[`sign_mandate_with`](../../../crates/handfest-anchors/src/signer.rs#L36) · [`verify_chain_with`](../../../crates/handfest-anchors/src/lib.rs#L584)

## Compatibility

The common signer and registry interfaces extend local Ed25519 support. Existing local envelopes keep their wire fields and the default registry handles all seven shipped schemes.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
