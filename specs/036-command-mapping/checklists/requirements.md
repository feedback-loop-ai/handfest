# Requirements checklist · Map command flags to actions and facts

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Resolve a command target

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Each valued argument occupies one normalized token and each colliding fact retains its policy value.

- [`policy_json_round_trip_compilation_and_file_loading`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs#L65)
- [`argv_parsing_maps_all_scalar_types_bool_switches_and_static_fact_precedence`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs#L373)

## US2 · Reject ambiguous input

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Every malformed policy or argument fixture fails before a command can be dispatched.

- [`policy_rejects_duplicate_keys_and_unknown_fields`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs#L101)
- [`argv_parsing_rejects_all_adversarial_and_malformed_inputs`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs#L474)
- [`argv_parsing_rejects_missing_values_control_chars_and_invalid_scalars`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs#L576)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
