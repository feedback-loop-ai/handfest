# Handfest tasks · Checkpoint policies and verification of ledger history

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Choose when to witness

- [X] T001 [US1] Choose when to witness in [`crates/handfest-ledger/src/anchored.rs`](../../../crates/handfest-ledger/src/anchored.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-ledger/tests/witness_tests.rs`](../../../crates/handfest-ledger/tests/witness_tests.rs) with `disabled_policy_performs_zero_witness_calls_and_creates_no_sidecar`.

## US2 · Check the retained history

- [X] T003 [US2] Check the retained history in [`crates/handfest-ledger/src/anchored.rs`](../../../crates/handfest-ledger/src/anchored.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-ledger/tests/witness_tests.rs`](../../../crates/handfest-ledger/tests/witness_tests.rs) with `detects_sqlite_truncation_rewrite_and_revocation_rollback`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
