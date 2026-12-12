# Quickstart · Verify WebAuthn P-256 approvals offline

## Setup

Use synthetic client data and the in-memory authenticator fixtures. Include both default and pinned configurations.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --lib verifies_up_uv_assertion_and_refuses_replay_onto_any_other_envelope
```

## Expected results

- Changing the terms or operation invalidates the assertion.
- Every accepted assertion satisfies both flag checks and the active origin policy.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/webauthn_p256.rs`](../../crates/handfest-anchors/src/webauthn_p256.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/p256.rs`](../../crates/handfest-anchors/src/p256.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/webauthn_p256_tests.rs`](../../crates/handfest-anchors/src/webauthn_p256_tests.rs) | Verification | `bf60f45` |
| [`crates/handfest-anchors/tests/webauthn_p256_tests.rs`](../../crates/handfest-anchors/tests/webauthn_p256_tests.rs) | Verification | `bf60f45` |
