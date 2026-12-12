# Data model · Issue and record a signed withdrawal from the CLI

## State and constraints

- RevokeTargetArg selects a signed mandate file, a mandate digest or a key. The effective time accepts UTC, Unix seconds or `now`. The proof start defaults to the effective time.
- The signed withdrawal has a stable revocation identifier. File output can survive a later recording failure.

## Type definitions

[`RevokeTargetArg`](../../crates/handfest-cli/src/revoke.rs#L27) · [`RevokeArgs`](../../crates/handfest-cli/src/revoke.rs#L33)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
