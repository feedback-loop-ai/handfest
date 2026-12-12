# Data model · Reproducible hashes for decision receipts

## State and constraints

- Chain length and string byte lengths are big-endian `u64` values. Chain IDs are fixed 32-byte digests and time is a big-endian `i64`.
- The predecessor tag is zero for absent and one for present. The verdict tag is zero for permit and one for deny followed by the length-prefixed reason.

## Type definitions

[`DecisionReceipt`](../../crates/handfest-core/src/gate.rs#L154)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
