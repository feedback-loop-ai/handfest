# Handfest tasks · SQLite ledger creation, access modes and schema checks

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Require an initialized ledger

- [X] T001 [US1] Require an initialized ledger in [`crates/handfest-ledger/src/sqlite.rs`](../../../crates/handfest-ledger/src/sqlite.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) with `open_existing_rejects_missing_truncated_non_sqlite_and_empty_schema`.

## US2 · Inspect a ledger without side effects

- [X] T003 [US2] Inspect a ledger without side effects in [`crates/handfest-ledger/src/sqlite.rs`](../../../crates/handfest-ledger/src/sqlite.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) with `open_read_only_rejects_wal_and_truncated_files_with_zero_sidecars`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
