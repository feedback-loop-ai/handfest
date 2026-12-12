# Quickstart · Review the exact terms in a terminal or desktop prompt

## Setup

Select `tty` or `desktop` explicitly to exercise a particular channel. The test suite uses buffered terminal input and simulated desktop commands.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-approver --test prompt_and_signer_tests
```

## Expected results

- The initial review and the resulting signed grant refer to the same canonical mandate ID.
- Empty input, EOF and extra buffered lines cause zero signing calls.

The selected local command passed (12 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-approver/src/prompt.rs`](../../crates/handfest-approver/src/prompt.rs) | Implementation | `38cb248` |
| [`crates/handfest-approver/src/signer.rs`](../../crates/handfest-approver/src/signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-approver/src/daemon.rs`](../../crates/handfest-approver/src/daemon.rs) | Implementation | `044f72c` |
| [`crates/handfest-approver/tests/prompt_and_signer_tests.rs`](../../crates/handfest-approver/tests/prompt_and_signer_tests.rs) | Verification | `666ed47` |
| [`crates/handfest-approver/tests/daemon_tests.rs`](../../crates/handfest-approver/tests/daemon_tests.rs) | Verification | `044f72c` |
| [`crates/handfest-approver/tests/webauthn_p256_tests.rs`](../../crates/handfest-approver/tests/webauthn_p256_tests.rs) | Verification | `bf60f45` |
