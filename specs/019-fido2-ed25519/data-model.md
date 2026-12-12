# Data model · Approve grants with a FIDO2 Ed25519 credential

## State and constraints

- `Fido2CredentialFile` contains `rp_id` up to 255 bytes, `credential_id_b64` up to 1024 decoded bytes and a `fido2-ed25519` key ID.
- `Fido2AssertionEnvelope` version 1 carries the length-prefixed relying-party ID and authenticator data of 37 to 16384 bytes, followed by a 64-byte signature.

## Type definitions

[`Fido2CredentialFile`](../../crates/handfest-anchors/src/fido2.rs#L52) · [`Fido2AssertionEnvelope`](../../crates/handfest-anchors/src/fido2.rs#L73)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
