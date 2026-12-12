# Handfest tasks · Create a local identity or resolve its public identifier

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Create a private local identity

- [X] T001 [US1] Create a private local identity in [`crates/handfest-cli/src/main.rs`](../../../crates/handfest-cli/src/main.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `keygen_overwriting_world_readable_file_enforces_0600`.

## US2 · Select one identity

- [X] T003 [US2] Select one identity in [`crates/handfest-cli/src/keyid.rs`](../../../crates/handfest-cli/src/keyid.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/keyid_init_cli_tests.rs`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs) with `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
