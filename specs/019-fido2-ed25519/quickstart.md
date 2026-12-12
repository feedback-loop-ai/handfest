# Quickstart · Approve grants with a FIDO2 Ed25519 credential

## Setup

Use the bundled command-runner fixtures for single-device discovery, malformed results and raw or wrapped authenticator responses.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --test fido2_tests
```

## Expected results

- Ambiguous discovery yields no signed grant.
- Only an assertion with matching party, presence and signature can reach chain authorization.

The selected local command passed (11 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/fido2.rs`](../../crates/handfest-anchors/src/fido2.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/tests/fido2_tests.rs`](../../crates/handfest-anchors/tests/fido2_tests.rs) | Verification | `e218fb7` |
| [`crates/handfest-cli/tests/fido2_cli_tests.rs`](../../crates/handfest-cli/tests/fido2_cli_tests.rs) | Verification | `e218fb7` |
