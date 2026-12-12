# Handfest tasks · Evaluate a direct action or mapped tool call

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Evaluate exact request facts

- [X] T001 [US1] Evaluate exact request facts in [`crates/handfest-cli/src/main.rs`](../../../crates/handfest-cli/src/main.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `exact_decimal_facts_and_fifo_path_support`.

## US2 · Protect the usage history

- [X] T003 [US2] Protect the usage history in [`crates/handfest-cli/src/main.rs`](../../../crates/handfest-cli/src/main.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `check_rejects_conflicting_policy_map_and_facts_flags`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
