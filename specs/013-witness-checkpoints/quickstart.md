# Quickstart · Checkpoint policies and verification of ledger history

## Setup

Choose `SyncStrict` or `BatchEvery` with `every_n_receipts >= 1` and `sync_revocations`. The conventional file suffix is `.checkpoints.jsonl`. Tests use local witness doubles.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-ledger --test witness_tests batch_every_policy_batches_permits_handles_revocations_and_persists_across_reopen
```

## Expected results

- The batch fixture retains its checkpoint cadence after reopening and disabled mode performs zero witness calls.
- Rollback fixtures detect missing covered entries and a failed commit leaves no orphan checkpoint.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-ledger/src/anchored.rs`](../../crates/handfest-ledger/src/anchored.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/witness.rs`](../../crates/handfest-ledger/src/witness.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/checkpoint_store.rs`](../../crates/handfest-ledger/src/checkpoint_store.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/tests/witness_tests.rs`](../../crates/handfest-ledger/tests/witness_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-ledger/tests/witness_rollback_tests.rs`](../../crates/handfest-ledger/tests/witness_rollback_tests.rs) | Verification | `a34c665` |
