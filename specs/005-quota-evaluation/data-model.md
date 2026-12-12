# Data model · Call and amount limits across a chain

## State and constraints

- `QuotaSnapshot` indexes `MandateUsage` by `MandateId`. Absent usage reads as zero.
- Each entry holds a `u64` call count and decimal sums keyed by the pair of unit and field. Counters have no automatic time window.

## Type definitions

[`MandateUsage`](../../crates/handfest-core/src/gate.rs#L93) · [`QuotaSnapshot`](../../crates/handfest-core/src/gate.rs#L100)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
