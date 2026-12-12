# Requirements checklist · Load operator credentials after authorization

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Supply a credential on permit

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A valid fixture value reaches its destination unchanged after the single file line ending is removed.

- [`credential_source_file_and_env_enforce_security_invariants`](../../../crates/handfest-pep/tests/pep_tests.rs#L156)
- [`permit_injects_secrets_prepends_fixed_args_and_redacts_debug`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L165)

## US2 · Stop unsafe delivery

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] No child launches in the denial or failed credential fixtures.

- [`deny_and_pre_gate_refusals_never_load_secrets_never_exec_and_preserve_quota`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L254)
- [`permit_with_unreadable_or_insecure_secret_fails_closed_without_executing`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L216)
- [`post_open_fstat_verification_rejects_mode_widening_inode_swap_and_fifo`](../../../crates/handfest-pep/src/secret.rs#L494)
- [`credential_source_file_load_hardening_rejects_symlink_ancestors_0700_non_regular_oversized_and_non_utf8`](../../../crates/handfest-pep/tests/pep_tests.rs#L419)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
