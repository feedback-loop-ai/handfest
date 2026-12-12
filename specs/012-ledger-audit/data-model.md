# Data model · Verified ledger replay and actor track records

## State and constraints

- `TrackRecord` contains an actor key, decision counts, distinct leaf count and optional first and last times. An absent matching history yields zero counts and absent timestamps.
- `AuditSnapshot` includes verified receipt count, optional actor statistics, stored revocations and optional ordered hashes for both chains.

## Type definitions

[`AuditSnapshot`](../../crates/handfest-ledger/src/lib.rs#L130) · [`TrackRecord`](../../crates/handfest-ledger/src/lib.rs#L140)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
