# Requirements checklist · Mapping tool calls to requests and typed facts

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Map arguments losslessly

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The lossless conversion fixtures preserve the exact typed values.

- [`public_policy_decode_and_json_fact_scalar_helpers_work_losslessly`](../../../crates/handfest-core/src/policy_tests.rs#L494)
- [`typed_scalar_parses_decimal_and_timestamp_at_boundary_and_roundtrips_json`](../../../crates/handfest-core/src/policy_tests.rs#L119)
- [`single_pass_exact_json_decoder_accepts_aliases_and_null_optionals`](../../../crates/handfest-core/src/policy_tests.rs#L207)

## US2 · Reject incomplete mappings

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The invalid policy fixture cannot produce a compiled mapping.

- [`rejects_wrong_types_missing_facts_and_invalid_policy_configs`](../../../crates/handfest-core/src/policy_tests.rs#L9)
- [`compile_rejects_deserialized_invalid_policy_map`](../../../crates/handfest-core/src/policy_tests.rs#L472)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
