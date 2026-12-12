# Requirements checklist · Run a permitted process with a controlled environment

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Launch the configured program

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The permitted fixture executes once and an unrelated host variable is absent from the child.

- [`os_command_executor_enforces_absolute_path_and_env_clear`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L440)
- [`handfest_exec_binary_e2e_permit_env_isolation_and_quota_deny`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L573)
- [`permit_injects_secrets_prepends_fixed_args_and_redacts_debug`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L165)

## US2 · Report a refusal

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A denied invocation starts zero processes and exits with status 1.

- [`deny_and_pre_gate_refusals_never_load_secrets_never_exec_and_preserve_quota`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L254)
- [`handfest_exec_binary_e2e_permit_env_isolation_and_quota_deny`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs#L573)
- [`denied_json_and_cli_errors_are_valid_single_line_json`](../../../crates/handfest-exec/src/main.rs#L269)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
