# Handfest tasks · Authorization of a concrete action

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Check the requested operation

- [X] T001 [US1] Check the requested operation in [`crates/handfest-core/src/gate.rs`](../../../crates/handfest-core/src/gate.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/tests/gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs) with `gate_chain_permit_and_deterministic_receipt_chaining`.

## US2 · Enforce proof bounds

- [X] T003 [US2] Enforce proof bounds in [`crates/handfest-core/src/gate.rs`](../../../crates/handfest-core/src/gate.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/tests/gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs) with `verify_chain_runtime_rejects_bad_anchor_id_and_validity_windows`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
