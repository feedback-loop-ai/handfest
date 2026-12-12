# Handfest tasks · Initialize a Handfest profile and identify principals

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Publish the principal and agent identities

- [X] T001 [US1] Publish the principal and agent identities in [`crates/handfest-cli/src/init.rs`](../../../crates/handfest-cli/src/init.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/keyid_init_cli_tests.rs`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs) with `cli_init_bootstrap_permissions_and_public_only_profile`.

## US2 · Preserve existing grants and usage

- [X] T003 [US2] Preserve existing grants and usage in [`crates/handfest-cli/src/init.rs`](../../../crates/handfest-cli/src/init.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/keyid_init_cli_tests.rs`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs) with `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
