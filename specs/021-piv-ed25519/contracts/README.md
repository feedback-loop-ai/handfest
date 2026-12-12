# Contract · Approve statements with a PIV Ed25519 key

## Inputs, outputs and failures

`--piv-pubkey` accepts the public PEM path. The default module is `/usr/lib/x86_64-linux-gnu/libykcs11.so` and default object ID is `02`. A malformed public key, command failure or invalid signature returns an anchor error.

## Implementation entry points

[`PivEd25519Signer`](../../../crates/handfest-anchors/src/piv.rs#L246) · [`verify_piv_ed25519`](../../../crates/handfest-anchors/src/piv.rs#L76)

## Compatibility

PIV adds a separate scheme to the shared statement format. Existing software identities retain their local assurance even when their raw public bytes match a PIV identity.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
