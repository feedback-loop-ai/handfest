# Quickstart · Approve grants through OpenSSH P-256 security keys

## Setup

Run the P-256 unit fixtures which simulate OpenSSH output. The CLI integration suite uses a fake executable.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --lib ssh_sk_p256_end_to_end_mandate_chain_authorize_and_revocation
```

## Expected results

- A supported P-256 public entry selects exactly one scheme through the shared selector.
- A mismatched namespace, application or curve produces no verified statement.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/ssh_sk_p256.rs`](../../crates/handfest-anchors/src/ssh_sk_p256.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/p256.rs`](../../crates/handfest-anchors/src/p256.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/ssh_sk.rs`](../../crates/handfest-anchors/src/ssh_sk.rs) | Implementation | `a34c665` |
| [`crates/handfest-cli/src/keyid.rs`](../../crates/handfest-cli/src/keyid.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/ssh_sk_p256_tests.rs`](../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-anchors/src/p256_tests.rs`](../../crates/handfest-anchors/src/p256_tests.rs) | Verification | `bf60f45` |
| [`crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`](../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs) | Verification | `ce157ab` |
