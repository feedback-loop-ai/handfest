# Data model · Sign mandates with a local Ed25519 identity

## State and constraints

- `Ed25519KeyFile` has a key ID and a 32-byte seed encoded as 64 lowercase hex characters. Debug output redacts the seed.
- The `ed25519` identifier carries the 32-byte public key. The 64-byte signature is stored as lowercase hexadecimal in the envelope.

## Type definitions

[`Ed25519KeyFile`](../../crates/handfest-anchors/src/lib.rs#L102) · [`Ed25519Keypair`](../../crates/handfest-anchors/src/lib.rs#L118)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
