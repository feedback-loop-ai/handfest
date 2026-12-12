# Quickstart · Verify chains across signing schemes

## Setup

Use the bundled fake signer and heterogeneous chain fixtures. They exercise the registry and direct-verifier interfaces without hardware.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --test signer_and_chain_tests
```

## Expected results

- Two valid steps produce two verified mandates in input order.
- A discrepancy on the first step yields an error at position zero.

The selected local command passed (8 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/lib.rs`](../../crates/handfest-anchors/src/lib.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/signer.rs`](../../crates/handfest-anchors/src/signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/error.rs`](../../crates/handfest-anchors/src/error.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) | Implementation | `ce157ab` |
| [`crates/handfest-anchors/Cargo.toml`](../../crates/handfest-anchors/Cargo.toml) | Configuration | `a3698af` |
| [`docs/status.md`](../../docs/status.md) | Reference | `bf60f45` |
| [`crates/handfest-anchors/tests/signer_and_chain_tests.rs`](../../crates/handfest-anchors/tests/signer_and_chain_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-anchors/tests/anchors_tests.rs`](../../crates/handfest-anchors/tests/anchors_tests.rs) | Verification | `344df89` |
| [`crates/handfest-anchors/tests/revocation_tests.rs`](../../crates/handfest-anchors/tests/revocation_tests.rs) | Verification | `ea58445` |
