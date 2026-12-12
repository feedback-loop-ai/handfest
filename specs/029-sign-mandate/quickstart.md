# Quickstart · Prepare and sign canonical terms from the CLI

## Setup

The CLI fixture uses a disposable signer and local draft. Compare the ID reported on writing with the verified chain entry.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --test cli_tests end_to_end_keygen_fmt_sign_verify_check_and_audit
```

## Expected results

- The identifier printed on file output matches the identifier returned by verification.
- No valid envelope is emitted for mismatched, missing or conflicting signer inputs.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/sign.rs`](../../crates/handfest-cli/src/sign.rs) | Implementation | `044f72c` |
| [`crates/handfest-cli/Cargo.toml`](../../crates/handfest-cli/Cargo.toml) | Configuration | `044f72c` |
| [`docs/reference/cli.md`](../../docs/reference/cli.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/src/main_tests.rs`](../../crates/handfest-cli/src/main_tests.rs) | Verification | `bf60f45` |
| [`crates/handfest-cli/tests/cli_tests.rs`](../../crates/handfest-cli/tests/cli_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-cli/tests/fido2_cli_tests.rs`](../../crates/handfest-cli/tests/fido2_cli_tests.rs) | Verification | `e218fb7` |
| [`crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`](../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs) | Verification | `ce157ab` |
| [`crates/handfest-cli/tests/piv_cli_tests.rs`](../../crates/handfest-cli/tests/piv_cli_tests.rs) | Verification | `e218fb7` |
| [`crates/handfest-cli/tests/webauthn_p256_cli_tests.rs`](../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs) | Verification | `bf60f45` |
