# Handfest tasks · Atomic SQLite receipts and quota charges

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Serialize concurrent spending

- [X] T001 [US1] Serialize concurrent spending in [`crates/handfest-ledger/src/sqlite.rs`](../../../crates/handfest-ledger/src/sqlite.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-ledger/tests/ledger_tests.rs`](../../../crates/handfest-ledger/tests/ledger_tests.rs) with `concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race`.

## US2 · Keep denied attempts visible

- [X] T003 [US2] Keep denied attempts visible in [`crates/handfest-ledger/src/sqlite.rs`](../../../crates/handfest-ledger/src/sqlite.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) with `record_denial_chains_with_evaluate_and_record_preserves_quotas_and_updates_track_record`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
