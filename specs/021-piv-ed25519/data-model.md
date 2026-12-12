# Data model · Approve statements with a PIV Ed25519 key

## State and constraints

- The RFC 8410 SubjectPublicKeyInfo is a fixed 44-byte DER structure, including a 32-byte Ed25519 point, wrapped as a PEM public key.
- The `piv-ed25519` identifier carries the public key. The 64-byte signature is stored in the signed envelope with passkey assurance.

## Type definitions

[`PivSignerConfig`](../../crates/handfest-anchors/src/piv.rs#L227) · [`PivPinSource`](../../crates/handfest-anchors/src/piv.rs#L217)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
