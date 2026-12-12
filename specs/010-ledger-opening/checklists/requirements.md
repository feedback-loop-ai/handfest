# Requirements checklist · SQLite ledger creation, access modes and schema checks

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Require an initialized ledger

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Only the initialized ledger in the opening fixtures accepts a subsequent receipt through existing-only access.

- [`open_existing_rejects_missing_truncated_non_sqlite_and_empty_schema`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs#L1009)
- [`open_existing_accepts_valid_initialized_ledger_and_persists_receipts`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs#L1084)
- [`schema_initialization_is_atomic_on_partial_failure_and_invisible_mid_transaction`](../../../crates/handfest-ledger/src/schema.rs#L348)

## US2 · Inspect a ledger without side effects

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The read-only refusal fixtures create zero sidecars and the active lock remains effective.

- [`open_read_only_rejects_wal_and_truncated_files_with_zero_sidecars`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs#L69)
- [`open_read_only_preserves_in_process_posix_locks_on_same_inode`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L1196)
- [`open_read_only_rejects_uncheckpointed_wal_through_symlink_and_hot_rollback_journal`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L838)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
