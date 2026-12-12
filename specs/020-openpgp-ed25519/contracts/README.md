# Contract · Issue grants with an OpenPGP signing key

## Inputs, outputs and failures

`--gpg-key` selects the exported key and signing operation. The signer returns a detached OpenPGP packet in the envelope or an error on command, packet or key mismatch. Verification requires no GnuPG process.

## Implementation entry points

[`OpenPgpEd25519Signer`](../../../crates/handfest-anchors/src/openpgp.rs#L94) · [`verify_openpgp_ed25519`](../../../crates/handfest-anchors/src/openpgp.rs#L66)

## Compatibility

The OpenPGP scheme extends the registry and supports delegations to existing local keys. Unsupported public-key algorithms require a different adapter.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
