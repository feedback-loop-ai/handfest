# Data model · SQLite ledger creation, access modes and schema checks

## State and constraints

- The schema includes `receipts`, `revocations`, `quota_calls`, `quota_sums`, their required indexes and SQLite sequence state. Schema verification checks the expected objects and definitions.
- On Unix the handle registry tracks device and inode identities and can defer closing probe descriptors while another handle holds a lock.

## Type definitions

[`FileIdentity`](../../crates/handfest-ledger/src/preflight.rs#L42) · [`SchemaRow`](../../crates/handfest-ledger/src/schema.rs#L75) · [`ActiveHandleRegistry`](../../crates/handfest-ledger/src/preflight.rs#L75)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
