# Handfest tasks · Verify an ordered delegation from the CLI

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Recognize the verified chain

- [X] T001 [US1] Recognize the verified chain in [`crates/handfest-cli/src/main.rs`](../../../crates/handfest-cli/src/main.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `end_to_end_keygen_fmt_sign_verify_check_and_audit`.

## US2 · Reject expanded authority

- [X] T003 [US2] Reject expanded authority in [`crates/handfest-cli/src/main.rs`](../../../crates/handfest-cli/src/main.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `verify_rejects_widened_child_and_audit_without_actor_key_succeeds`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
