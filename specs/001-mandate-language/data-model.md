# Data model · Canonical mandate text and identifiers

## State and constraints

- `HandfestAst` holds an optional parent digest, two actor declarations, a hop limit, actions, resource selectors, predicates and quotas. Construction normalizes collections.
- `MandateId` contains 32 digest bytes. Its display form uses the `sha256:` prefix and 64 lowercase hexadecimal digits.

## Type definitions

[`HandfestAst`](../../crates/handfest-core/src/ast/mandate.rs#L301) · [`MandateId`](../../crates/handfest-core/src/ast/mod.rs#L74) · [`KeyId`](../../crates/handfest-core/src/ast/mod.rs#L220)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
