# Handfest tasks · Run a permitted process with a controlled environment

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Launch the configured program

- [X] T001 [US1] Launch the configured program in [`crates/handfest-exec/src/executor.rs`](../../../crates/handfest-exec/src/executor.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs) with `os_command_executor_enforces_absolute_path_and_env_clear`.

## US2 · Report a refusal

- [X] T003 [US2] Report a refusal in [`crates/handfest-exec/src/executor.rs`](../../../crates/handfest-exec/src/executor.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs`](../../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs) with `deny_and_pre_gate_refusals_never_load_secrets_never_exec_and_preserve_quota`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
