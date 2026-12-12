# Data model · Prepare and sign canonical terms from the CLI

## State and constraints

- SignArgs includes a mandate path, signer configuration, anchor override, two time bounds and optional output. Signing accepts UTC timestamps or Unix seconds.
- The signed file carries the canonical words, signature and anchor metadata. Its mandate ID identifies the canonical terms.

## Type definitions

[`SignArgs`](../../crates/handfest-cli/src/sign.rs#L25)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
