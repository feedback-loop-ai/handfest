# Handfest tasks · Call and amount limits across a chain

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Share an ancestor budget

- [X] T001 [US1] Share an ancestor budget in [`crates/handfest-core/src/gate.rs`](../../../crates/handfest-core/src/gate.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/tests/gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs) with `gate_chain_call_anti_splitting`.

## US2 · Use an exact sum boundary

- [X] T003 [US2] Use an exact sum boundary in [`crates/handfest-core/src/gate.rs`](../../../crates/handfest-core/src/gate.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/tests/gate_tests.rs`](../../../crates/handfest-core/tests/gate_tests.rs) with `gate_permits_exact_representable_boundary_sum_quota`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
