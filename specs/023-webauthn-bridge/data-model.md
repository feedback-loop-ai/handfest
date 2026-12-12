# Data model · Request approval through a platform authenticator

## State and constraints

- WebauthnP256CredentialFile supplies a bridge, relying-party ID, base64 credential ID, key ID and helper selection.
- Protocol version 1 requests `rp_id`, `credential_id_b64`, `challenge_b64url`, `origin` and required user verification. The versioned reply contains `authenticator_data_b64`, `client_data_json_b64` and `signature_b64`.

## Type definitions

[`WebauthnP256CredentialFile`](../../crates/handfest-anchors/src/webauthn_p256_signer.rs#L118) · [`WebauthnBridge`](../../crates/handfest-anchors/src/webauthn_p256_signer.rs#L58) · [`HelperRequest`](../../crates/handfest-anchors/src/webauthn_p256_signer.rs#L348)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
