# Data model · Authorization of a concrete action

## State and constraints

- `VerifiedMandate` pairs a validated grant with `VerifiedAnchorProof` metadata. The chain runs from root to leaf.
- `ActionRequest` includes actor key, action, resource kind and resource ID. `VerifiedFacts` maps field paths to typed scalars. The UTC decision time is an `i64`.

## Type definitions

[`VerifiedMandate`](../../crates/handfest-core/src/gate.rs#L41) · [`ActionRequest`](../../crates/handfest-core/src/gate.rs#L48) · [`VerifiedFacts`](../../crates/handfest-core/src/gate.rs#L57)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
