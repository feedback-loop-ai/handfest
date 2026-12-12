# Data model · Issue grants with an OpenPGP signing key

## State and constraints

- The key selector accepts 16 or 40 hexadecimal digits and an optional trailing `!`. The resulting `openpgp-ed25519` identity carries a 32-byte public point.
- A binary version 4 detached signature uses algorithm 22 with SHA-256 or SHA-512. Two multiprecision integers encode the Ed25519 signature.

## Type definitions

[`OpenPgpPacket`](../../crates/handfest-anchors/src/openpgp.rs#L307) · [`ParsedV4Signature`](../../crates/handfest-anchors/src/openpgp.rs#L312)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
