# Quickstart · Run a permitted process with a controlled environment

## Setup

Supply `--chain`, `--ledger`, `--actor-key`, `--policy-map` and `--command` before `--`. The binary fixture creates its own ledger and executable.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-exec --test exec_proxy_and_cli_tests handfest_exec_binary_e2e_permit_env_isolation_and_quota_deny
```

## Expected results

- The permitted fixture executes once and an unrelated host variable is absent from the child.
- A denied invocation starts zero processes and exits with status 1.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-exec/src/executor.rs`](../../crates/handfest-exec/src/executor.rs) | Implementation | `4400ae3` |
| [`crates/handfest-exec/src/main.rs`](../../crates/handfest-exec/src/main.rs) | Implementation and checks | `4400ae3` |
| [`crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs`](../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs) | Verification | `4400ae3` |
