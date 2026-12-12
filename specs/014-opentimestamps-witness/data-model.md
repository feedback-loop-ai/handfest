# Data model · OpenTimestamps checkpoint adapter

## State and constraints

- The `ots` proof carries the checkpoint digest in hex, the encoded proof and an `i64` UTC timestamp. Tests can fix time using `with_anchored_at`.
- Proof bytes must start with `OTS_PROOF_MAGIC`, include at least 34 further bytes and fit `MAX_OTS_PROOF_BYTES` of 1 MiB.

## Type definitions

[`WitnessProof`](../../crates/handfest-ledger/src/witness.rs#L110) · [`LedgerCheckpoint`](../../crates/handfest-ledger/src/witness.rs#L34)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
