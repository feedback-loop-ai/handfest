# Quickstart · Initialize a Handfest profile and identify principals

## Setup

Directory precedence is `--dir`, `HANDFEST_HOME`, then `~/.handfest`. The Git override is `--allow-in-repo`. Tests use temporary directories.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --test keyid_init_cli_tests
```

## Expected results

- The profile supplies both public identities and contains zero private key fields.
- Repeating initialization changes neither the existing agent identifier nor the recorded usage.

The selected local command passed (5 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/init.rs`](../../crates/handfest-cli/src/init.rs) | Implementation | `fe3438c` |
| [`crates/handfest-cli/src/keyid.rs`](../../crates/handfest-cli/src/keyid.rs) | Implementation | `bf60f45` |
| [`README.md`](../../README.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/src/init_tests.rs`](../../crates/handfest-cli/src/init_tests.rs) | Verification | `fe3438c` |
| [`crates/handfest-cli/src/keyid_tests.rs`](../../crates/handfest-cli/src/keyid_tests.rs) | Verification | `bf60f45` |
| [`crates/handfest-cli/tests/keyid_init_cli_tests.rs`](../../crates/handfest-cli/tests/keyid_init_cli_tests.rs) | Verification | `fe3438c` |
| [`crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`](../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs) | Verification | `ce157ab` |
| [`crates/handfest-cli/tests/webauthn_p256_cli_tests.rs`](../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs) | Verification | `bf60f45` |
