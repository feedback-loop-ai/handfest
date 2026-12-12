# Handfest tasks · Reproducible hashes for decision receipts

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Reproduce a decision hash

- [X] T001 [US1] Reproduce a decision hash in [`crates/handfest-core/src/gate.rs`](../../../crates/handfest-core/src/gate.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/tests/gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs) with `gate_canonical_determinism_and_byte_for_byte_receipt_replay`.

## US2 · Record a refusal before evaluation

- [X] T003 [US2] Record a refusal before evaluation in [`crates/handfest-core/src/gate.rs`](../../../crates/handfest-core/src/gate.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/tests/gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs) with `build_denial_receipt_matches_authorize_hash_and_escapes_fields`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
