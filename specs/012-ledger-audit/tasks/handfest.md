# Handfest tasks · Verified ledger replay and actor track records

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Summarize an actor's decisions

- [X] T001 [US1] Summarize an actor's decisions in [`crates/handfest-ledger/src/audit.rs`](../../../crates/handfest-ledger/src/audit.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-ledger/tests/ledger_tests.rs`](../../../crates/handfest-ledger/tests/ledger_tests.rs) with `audit_snapshot_stays_consistent_under_concurrent_writes`.

## US2 · Withhold a report on corruption

- [X] T003 [US2] Withhold a report on corruption in [`crates/handfest-ledger/src/audit.rs`](../../../crates/handfest-ledger/src/audit.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) with `track_record_fails_closed_on_tampered_deny_row`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
