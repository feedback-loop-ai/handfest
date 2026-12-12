# Data model · Limits on delegated authority

## State and constraints

- A delegation edge connects a parent `HandfestAst` to one child by `MandateId`. The child's remaining depth is strictly smaller.
- Quota identity distinguishes a call limit from a sum identified by unit and field. A corresponding child cap may equal or reduce the parent cap.

## Type definitions

[`NarrowError`](../../crates/handfest-core/src/lattice/mod.rs#L21)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
