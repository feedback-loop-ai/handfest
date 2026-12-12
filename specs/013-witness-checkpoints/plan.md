# Implementation plan · Checkpoint policies and verification of ledger history

**Handfest** · Rust 2021 · `handfest-ledger` · [Repository pin](repos.yaml)

## Technical approach

`AnchoredLedger` checks prior checkpoints inside the write transaction, then stages required proofs before commit. File verification reads the sidecar under a consistent ledger read snapshot and uses `WitnessRegistry` to verify each proof against its checkpoint.

## Project structure

- [`crates/handfest-ledger/src/anchored.rs`](../../crates/handfest-ledger/src/anchored.rs)
- [`crates/handfest-ledger/src/witness.rs`](../../crates/handfest-ledger/src/witness.rs)
- [`crates/handfest-ledger/src/checkpoint_store.rs`](../../crates/handfest-ledger/src/checkpoint_store.rs)
- [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [012 · Verified ledger replay and actor track records](../012-ledger-audit/spec.md)
- [014 · OpenTimestamps checkpoint adapter](../014-opentimestamps-witness/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Bind receipt and revocation history to witness proofs and detect divergence from retained checkpoints. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`a34c665` · feat(ledger,cli): optional CheckpointWitness, AnchoredLedger, and witness-ots OpenTimestamps adapter

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
