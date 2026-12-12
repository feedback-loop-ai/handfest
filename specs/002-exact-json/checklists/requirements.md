# Requirements checklist · Exact JSON values for policy facts

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Keep the original numeric value

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The largest tested representable decimal converts exactly and its overflowing neighbor fails.

- [`parses_and_serializes_full_rfc8259_values_and_escapes`](../../../crates/handfest-core/src/exact_json_tests.rs#L10)
- [`decimal_min_max_and_overflow_boundaries_are_exact`](../../../crates/handfest-core/src/json_num.rs#L359)

## US2 · Reject ambiguous input

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Every duplicate key fixture fails without returning a partial value.

- [`rejects_duplicate_keys_at_all_nesting_levels_including_arrays`](../../../crates/handfest-core/src/exact_json_tests.rs#L56)
- [`enforces_max_depth_on_empty_containers_at_entry`](../../../crates/handfest-core/src/exact_json_tests.rs#L226)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
