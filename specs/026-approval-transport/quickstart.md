# Quickstart · Request a verified signature through a Unix socket

## Setup

Configure one daemon signer and a socket with mode 0600 or 0660. Default client and daemon timeouts are 120 and 60 seconds respectively, each bounded to 1 through 86400.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-approver --test daemon_tests
```

## Expected results

- One approved request yields one verified envelope at the selected output.
- A denied request exits unsuccessfully and creates zero output files.

The selected local command passed (14 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-approver/src/daemon.rs`](../../crates/handfest-approver/src/daemon.rs) | Implementation | `044f72c` |
| [`crates/handfest-approver/src/client.rs`](../../crates/handfest-approver/src/client.rs) | Implementation | `044f72c` |
| [`crates/handfest-approver/src/protocol.rs`](../../crates/handfest-approver/src/protocol.rs) | Implementation | `044f72c` |
| [`crates/handfest-approver/src/socket.rs`](../../crates/handfest-approver/src/socket.rs) | Implementation | `044f72c` |
| [`crates/handfest-approver/src/lib.rs`](../../crates/handfest-approver/src/lib.rs) | Implementation | `38cb248` |
| [`crates/handfest-approver/src/main.rs`](../../crates/handfest-approver/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-approver/Cargo.toml`](../../crates/handfest-approver/Cargo.toml) | Configuration | `044f72c` |
| [`crates/handfest-cli/src/request.rs`](../../crates/handfest-cli/src/request.rs) | Implementation | `044f72c` |
| [`plugins/systemd/handfest-approver.service.example`](../../plugins/systemd/handfest-approver.service.example) | Implementation | `bf60f45` |
| [`crates/handfest-approver/src/socket_tests.rs`](../../crates/handfest-approver/src/socket_tests.rs) | Verification | `044f72c` |
| [`crates/handfest-approver/tests/daemon_tests.rs`](../../crates/handfest-approver/tests/daemon_tests.rs) | Verification | `044f72c` |
| [`crates/handfest-approver/tests/protocol_tests.rs`](../../crates/handfest-approver/tests/protocol_tests.rs) | Verification | `044f72c` |
| [`crates/handfest-approver/tests/socket_and_client_tests.rs`](../../crates/handfest-approver/tests/socket_and_client_tests.rs) | Verification | `044f72c` |
| [`crates/handfest-cli/tests/request_cli_tests.rs`](../../crates/handfest-cli/tests/request_cli_tests.rs) | Verification | `044f72c` |
