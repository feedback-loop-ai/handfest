# Requirements checklist · Call and amount limits across a chain

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Share an ancestor budget

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A request that exceeds any ancestor budget is denied even when it fits the leaf.

- [`gate_chain_call_anti_splitting`](../../../crates/handfest-core/tests/gate_tests.rs#L262)
- [`gate_sum_quota_anti_splitting_and_fail_closed`](../../../crates/handfest-core/tests/gate_tests.rs#L283)

## US2 · Use an exact sum boundary

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The boundary fixture passes at equality and negative prior usage fails.

- [`gate_permits_exact_representable_boundary_sum_quota`](../../../crates/handfest-core/tests/gate_tests.rs#L575)
- [`gate_rejects_negative_prior_quota_snapshot_sums`](../../../crates/handfest-core/tests/gate_tests.rs#L343)
- [`gate_sum_quota_anti_splitting_and_fail_closed`](../../../crates/handfest-core/tests/gate_tests.rs#L283)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
