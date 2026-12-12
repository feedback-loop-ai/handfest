# Data model · Create a local identity or resolve its public identifier

## State and constraints

- The software key file contains private material and a public key ID. The ID is the field suitable for sharing.
- A principal selection describes one supported source. Different options can refer to the same scheme, including the two biometric aliases.

## Type definitions

[`PrincipalKeyArgs`](../../crates/handfest-cli/src/keyid.rs#L51) · [`ResolvedPrincipalKey`](../../crates/handfest-cli/src/keyid.rs#L141)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
