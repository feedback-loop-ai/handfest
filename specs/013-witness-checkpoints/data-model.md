# Data model · Checkpoint policies and verification of ledger history

## State and constraints

- `LedgerCheckpoint` holds both sequences, receipt hash, optional revocation tip and timestamp. The empty receipt tip is 32 zero bytes.
- `StoredCheckpoint` records a sequence, optional prior record hash, record hash, checkpoint and `WitnessProof`. File storage uses JSON lines.

## Type definitions

[`LedgerCheckpoint`](../../crates/handfest-ledger/src/witness.rs#L34) · [`WitnessProof`](../../crates/handfest-ledger/src/witness.rs#L110) · [`WitnessPolicy`](../../crates/handfest-ledger/src/witness.rs#L120)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
