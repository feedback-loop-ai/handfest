# Requirements checklist · Initialize a Handfest profile and identify principals

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Publish the principal and agent identities

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The profile supplies both public identities and contains zero private key fields.

- [`cli_init_bootstrap_permissions_and_public_only_profile`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs#L361)
- [`cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs#L237)
- [`cli_keyid_and_init_support_ssh_sk_p256_via_pub_and_companion_handle`](../../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs#L87)
- [`cli_keyid_and_init_support_webauthn_p256_and_the_biometric_key_alias`](../../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs#L188)

## US2 · Preserve existing grants and usage

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Repeating initialization changes neither the existing agent identifier nor the recorded usage.

- [`cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs#L451)
- [`init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`](../../../crates/handfest-cli/src/init_tests.rs#L84)
- [`cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs#L608)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
