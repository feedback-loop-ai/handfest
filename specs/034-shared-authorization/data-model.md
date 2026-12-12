# Data model · Shared authorization for a verified mandate chain

## State and constraints

- `Vec<VerifiedMandate>` is nonempty and ordered root to leaf, with matching `MandateId` values cached for receipts.
- `Clock` supplies UTC Unix seconds as `i64`. `FixedClock` supports replayable checks and `SystemClock` supplies wall time.
- The optional `RevocationSnapshot` supplements persisted revocations during evaluation.

## Type definitions

[`GateDecision`](../../crates/handfest-pep/src/engine.rs#L19) · [`PreGateDenial`](../../crates/handfest-pep/src/engine.rs#L31)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
