# Quickstart · Request approval through a platform authenticator

## Setup

The macOS bridge defaults to `handfest-touchid-helper`. Windows and WSL2 use an operator-supplied script through `powershell.exe`. Run simulated helper fixtures locally.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --lib signs_delegates_authorizes_and_revokes_end_to_end
```

## Expected results

- A valid helper response produces an independently verifiable low-S proof.
- No unsupported platform or invalid helper response yields a signed statement.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/webauthn_p256_signer.rs`](../../crates/handfest-anchors/src/webauthn_p256_signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-approver/src/signer.rs`](../../crates/handfest-approver/src/signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/webauthn_p256_signer_tests.rs`](../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs) | Verification | `bf60f45` |
| [`crates/handfest-approver/tests/webauthn_p256_tests.rs`](../../crates/handfest-approver/tests/webauthn_p256_tests.rs) | Verification | `bf60f45` |
| [`crates/handfest-cli/tests/webauthn_p256_cli_tests.rs`](../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs) | Verification | `bf60f45` |
