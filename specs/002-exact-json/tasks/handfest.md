# Handfest tasks · Exact JSON values for policy facts

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Keep the original numeric value

- [X] T001 [US1] Keep the original numeric value in [`crates/handfest-core/src/exact_json.rs`](../../../crates/handfest-core/src/exact_json.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/src/exact_json_tests.rs`](../../../crates/handfest-core/src/exact_json_tests.rs) with `parses_and_serializes_full_rfc8259_values_and_escapes`.

## US2 · Reject ambiguous input

- [X] T003 [US2] Reject ambiguous input in [`crates/handfest-core/src/exact_json.rs`](../../../crates/handfest-core/src/exact_json.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/src/exact_json_tests.rs`](../../../crates/handfest-core/src/exact_json_tests.rs) with `rejects_duplicate_keys_at_all_nesting_levels_including_arrays`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
