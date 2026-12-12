# Quickstart · Approve grants through OpenSSH Ed25519 security keys

## Setup

Use the integration suite’s simulated command runner, public entry examples and signed assertion fixtures.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --test ssh_sk_tests
```

## Expected results

- Both supported path forms select the same public identity.
- A response missing presence yields zero verified grants.

The selected local command passed (11 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/ssh_sk.rs`](../../crates/handfest-anchors/src/ssh_sk.rs) | Implementation | `a34c665` |
| [`crates/handfest-anchors/src/signer.rs`](../../crates/handfest-anchors/src/signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-approver/src/signer.rs`](../../crates/handfest-approver/src/signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/tests/ssh_sk_tests.rs`](../../crates/handfest-anchors/tests/ssh_sk_tests.rs) | Verification | `ea58445` |
