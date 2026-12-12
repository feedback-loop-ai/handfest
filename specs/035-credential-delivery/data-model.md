# Data model · Load operator credentials after authorization

## State and constraints

- An environment name starts with an ASCII letter or underscore followed by ASCII letters, digits or underscores.
- A file uses an absolute UTF-8 path without parent traversal. The loader accepts a regular file of up to 65,536 bytes, with Unix permissions `0400` or `0600`.

## Type definitions

[`CredentialSource`](../../crates/handfest-pep/src/secret.rs#L90) · [`SecretString`](../../crates/handfest-pep/src/secret.rs#L21) · [`SecretError`](../../crates/handfest-pep/src/secret.rs#L40)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
