# Quickstart · Create a local identity or resolve its public identifier

## Setup

Use only the disposable identities in the CLI tests. The Unix fixture checks a pre-existing, broadly readable test file.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --test cli_tests keygen_overwriting_world_readable_file_enforces_0600
```

## Expected results

- The resulting file has mode 0600 and the printed identifier is usable in a grant.
- The two platform-authenticator aliases produce the same identifier and a conflicting selection fails.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/keyid.rs`](../../crates/handfest-cli/src/keyid.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/sign.rs`](../../crates/handfest-cli/src/sign.rs) | Implementation | `044f72c` |
| [`docs/reference/cli.md`](../../docs/reference/cli.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/tests/cli_tests.rs`](../../crates/handfest-cli/tests/cli_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-cli/tests/keyid_init_cli_tests.rs`](../../crates/handfest-cli/tests/keyid_init_cli_tests.rs) | Verification | `fe3438c` |
| [`crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`](../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs) | Verification | `ce157ab` |
| [`crates/handfest-cli/tests/webauthn_p256_cli_tests.rs`](../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs) | Verification | `bf60f45` |
