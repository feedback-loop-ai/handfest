# Handfest tasks · Durable revocation records and enforcement

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Apply stored withdrawals

- [X] T001 [US1] Apply stored withdrawals in [`crates/handfest-ledger/src/revocations.rs`](../../../crates/handfest-ledger/src/revocations.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-ledger/tests/revocation_tests.rs`](../../../crates/handfest-ledger/tests/revocation_tests.rs) with `persisted_revocation_enforces_atomically_without_consuming_quota`.

## US2 · Reject inconsistent history

- [X] T003 [US2] Reject inconsistent history in [`crates/handfest-ledger/src/revocations.rs`](../../../crates/handfest-ledger/src/revocations.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-ledger/tests/revocation_tests.rs`](../../../crates/handfest-ledger/tests/revocation_tests.rs) with `deleting_or_tampering_revocations_fails_audit_and_subsequent_authorization`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
