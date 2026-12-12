# Contract · Request approval through a platform authenticator

## Inputs, outputs and failures

`--webauthn-p256` and `--biometric-key` select the credential file. The helper returns JSON on standard output or exits with 2 for cancellation and 3 for unavailable verification.

## Implementation entry points

[`WebauthnP256Signer`](../../../crates/handfest-anchors/src/webauthn_p256_signer.rs#L198)

## Compatibility

The signer supplies the same version 1 assertions accepted by the portable verifier. The CLI alias and approver share the same credential format.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
