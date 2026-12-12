# Requirements checklist · Checkpoint policies and verification of ledger history

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Choose when to witness

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The batch fixture retains its checkpoint cadence after reopening and disabled mode performs zero witness calls.

- [`disabled_policy_performs_zero_witness_calls_and_creates_no_sidecar`](../../../crates/handfest-ledger/tests/witness_tests.rs#L273)
- [`sync_strict_anchors_permits_and_revocations_and_fails_closed_on_witness_errors`](../../../crates/handfest-ledger/tests/witness_tests.rs#L336)
- [`batch_every_policy_batches_permits_handles_revocations_and_persists_across_reopen`](../../../crates/handfest-ledger/tests/witness_tests.rs#L423)

## US2 · Check the retained history

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Rollback fixtures detect missing covered entries and a failed commit leaves no orphan checkpoint.

- [`detects_sqlite_truncation_rewrite_and_revocation_rollback`](../../../crates/handfest-ledger/tests/witness_tests.rs#L525)
- [`batch_every_policy_enforces_tail_coverage_and_sidecar_presence_on_reads_and_writes`](../../../crates/handfest-ledger/tests/witness_rollback_tests.rs#L919)
- [`sidecar_rolls_back_cleanly_when_tx_commit_fails_leaving_no_orphan_record`](../../../crates/handfest-ledger/tests/witness_rollback_tests.rs#L275)
- [`sync_strict_and_batch_roll_back_sqlite_receipt_quota_and_revocation_on_witness_failure`](../../../crates/handfest-ledger/tests/witness_tests.rs#L915)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
