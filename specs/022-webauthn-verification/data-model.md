# Data model · Verify WebAuthn P-256 approvals offline

## State and constraints

- A `webauthn-p256` identity encodes an uncompressed point as 130 lowercase hexadecimal digits. WebauthnAssertionEnvelope version 1 includes the relying party, authenticator bytes, client JSON and DER signature.
- The client data is bounded to 4096 bytes and requires `webauthn.get`. Its challenge is unpadded base64url of SHA-256 over the operation prefix and signing payload.

## Type definitions

[`WebauthnAssertionEnvelope`](../../crates/handfest-anchors/src/webauthn_p256.rs#L74) · [`WebauthnRelyingParty`](../../crates/handfest-anchors/src/webauthn_p256.rs#L185)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
