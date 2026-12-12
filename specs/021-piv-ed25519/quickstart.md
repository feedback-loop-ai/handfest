# Quickstart · Approve statements with a PIV Ed25519 key

## Setup

Use the simulated PKCS#11 runner in the integration tests. These fixtures supply public keys and controlled signature responses.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --test piv_tests
```

## Expected results

- A matching slot produces a grant usable by the ordinary check and audit commands.
- Zero signatures from another key or scheme are accepted.

The selected local command passed (7 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/piv.rs`](../../crates/handfest-anchors/src/piv.rs) | Implementation | `ea58445` |
| [`crates/handfest-anchors/tests/piv_tests.rs`](../../crates/handfest-anchors/tests/piv_tests.rs) | Verification | `e218fb7` |
| [`crates/handfest-cli/tests/piv_cli_tests.rs`](../../crates/handfest-cli/tests/piv_cli_tests.rs) | Verification | `e218fb7` |
