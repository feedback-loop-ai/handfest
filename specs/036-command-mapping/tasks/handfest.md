# Handfest tasks · Map command flags to actions and facts

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Resolve a command target

- [X] T001 [US1] Resolve a command target in [`crates/handfest-exec/src/argv.rs`](../../../crates/handfest-exec/src/argv.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-exec/tests/policy_and_argv_tests.rs`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs) with `policy_json_round_trip_compilation_and_file_loading`.

## US2 · Reject ambiguous input

- [X] T003 [US2] Reject ambiguous input in [`crates/handfest-exec/src/argv.rs`](../../../crates/handfest-exec/src/argv.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-exec/tests/policy_and_argv_tests.rs`](../../../crates/handfest-exec/tests/policy_and_argv_tests.rs) with `policy_rejects_duplicate_keys_and_unknown_fields`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
