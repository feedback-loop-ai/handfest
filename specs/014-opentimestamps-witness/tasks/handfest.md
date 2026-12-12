# Handfest tasks · OpenTimestamps checkpoint adapter

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Stamp a digest

- [X] T001 [US1] Stamp a digest in [`crates/handfest-ledger/src/ots.rs`](../../../crates/handfest-ledger/src/ots.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-ledger/tests/ots_witness_tests.rs`](../../../crates/handfest-ledger/tests/ots_witness_tests.rs) with `ots_witness_stamps_only_32_byte_digest_verifies_and_cleans_up_temp_files`.

## US2 · Reject unusable evidence

- [X] T003 [US2] Reject unusable evidence in [`crates/handfest-ledger/src/ots.rs`](../../../crates/handfest-ledger/src/ots.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-ledger/tests/ots_witness_tests.rs`](../../../crates/handfest-ledger/tests/ots_witness_tests.rs) with `ots_witness_fails_closed_on_all_error_and_adversarial_paths`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
