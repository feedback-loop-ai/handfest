# Handfest tasks · Mapping tool calls to requests and typed facts

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Map arguments losslessly

- [X] T001 [US1] Map arguments losslessly in [`crates/handfest-core/src/policy.rs`](../../../crates/handfest-core/src/policy.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/src/policy_tests.rs`](../../../crates/handfest-core/src/policy_tests.rs) with `public_policy_decode_and_json_fact_scalar_helpers_work_losslessly`.

## US2 · Reject incomplete mappings

- [X] T003 [US2] Reject incomplete mappings in [`crates/handfest-core/src/policy.rs`](../../../crates/handfest-core/src/policy.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/src/policy_tests.rs`](../../../crates/handfest-core/src/policy_tests.rs) with `rejects_wrong_types_missing_facts_and_invalid_policy_configs`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
