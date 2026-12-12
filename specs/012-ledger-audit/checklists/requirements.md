# Requirements checklist · Verified ledger replay and actor track records

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Summarize an actor's decisions

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The actor's permit and denial counts sum to its decision count even during concurrent writes.

- [`audit_snapshot_stays_consistent_under_concurrent_writes`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L1004)
- [`root_child_permit_and_deny_persistence_and_reopen`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L90)

## US2 · Withhold a report on corruption

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A tampered denial prevents a track record and inconsistent quota fixtures fail verification.

- [`track_record_fails_closed_on_tampered_deny_row`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs#L428)
- [`verify_integrity_catches_tail_deletion_seq_gaps_and_quota_tampering`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L637)
- [`verify_integrity_catches_quota_sums_structural_tampering`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L1354)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
