# Requirements checklist · Limits on delegated authority

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Delegate a narrower operation

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A valid narrowing across all five delegation laws returns success.

- [`lattice_valid_narrowing_all_five_laws`](../../../crates/handfest-core/tests/lattice_tests.rs#L67)
- [`lattice_bounded_int_and_timestamp_interval_implies_in_set`](../../../crates/handfest-core/tests/lattice_tests.rs#L751)

## US2 · Prevent a grant from growing

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Every widening fixture fails even when the remaining restrictions are valid.

- [`lattice_rejects_handoff_hop_action_and_resource_widenings`](../../../crates/handfest-core/tests/lattice_tests.rs#L126)
- [`lattice_enforces_actor_kind_preservation_on_handoff`](../../../crates/handfest-core/tests/lattice_tests.rs#L205)
- [`lattice_rejects_predicate_widenings_and_contradictions`](../../../crates/handfest-core/tests/lattice_tests.rs#L240)
- [`lattice_rejects_quota_widenings`](../../../crates/handfest-core/tests/lattice_tests.rs#L447)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
