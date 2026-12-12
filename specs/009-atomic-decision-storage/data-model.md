# Data model · Atomic SQLite receipts and quota charges

## State and constraints

- The `receipts` sequence stores each decision with its prior and current hashes. The first receipt has no predecessor.
- `quota_calls` stores counts fitting SQLite signed integers per mandate. `quota_sums` stores canonical decimal text per mandate, unit and field.

## Type definitions

[`AtomicEvalRequest`](../../crates/handfest-ledger/src/lib.rs#L274) · [`SqliteLedger`](../../crates/handfest-ledger/src/sqlite.rs#L46) · [`ReceiptLedger`](../../crates/handfest-ledger/src/lib.rs#L165)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
