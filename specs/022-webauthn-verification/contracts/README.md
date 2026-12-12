# Contract · Verify WebAuthn P-256 approvals offline

## Inputs, outputs and failures

`WebauthnP256Verifier::default` expects the HTTPS origin derived from the supplied relying-party ID. `pinned` restricts the ID and origin. Both return verified evidence or an anchor error for malformed or mismatched assertions.

## Implementation entry points

[`WebauthnP256Verifier`](../../../crates/handfest-anchors/src/webauthn_p256.rs#L216)

## Compatibility

WebAuthn uses the shared P-256 arithmetic with its own assertion format. Existing OpenSSH P-256 credentials keep their separate signer identities.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
