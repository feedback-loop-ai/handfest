# Handfest tasks · Limits on delegated authority

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Delegate a narrower operation

- [X] T001 [US1] Delegate a narrower operation in [`crates/handfest-core/src/lattice/mod.rs`](../../../crates/handfest-core/src/lattice/mod.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/tests/lattice_tests.rs`](../../../crates/handfest-core/tests/lattice_tests.rs) with `lattice_valid_narrowing_all_five_laws`.

## US2 · Prevent a grant from growing

- [X] T003 [US2] Prevent a grant from growing in [`crates/handfest-core/src/lattice/mod.rs`](../../../crates/handfest-core/src/lattice/mod.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/tests/lattice_tests.rs`](../../../crates/handfest-core/tests/lattice_tests.rs) with `lattice_rejects_handoff_hop_action_and_resource_widenings`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
