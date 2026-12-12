# Quickstart · Sign mandates with a local Ed25519 identity

## Setup

Run the in-memory keypair fixtures with no operator key files or external signing tools.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-anchors --test anchors_tests
```

## Expected results

- A verified grant preserves the exact canonical text and the derived public identifier.
- Changing one authenticated field or the statement type invalidates the proof.

The selected local command passed (11 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-anchors/src/lib.rs`](../../crates/handfest-anchors/src/lib.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/lower_hex.rs`](../../crates/handfest-anchors/src/lower_hex.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/signer.rs`](../../crates/handfest-anchors/src/signer.rs) | Implementation | `bf60f45` |
| [`crates/handfest-anchors/src/revocation.rs`](../../crates/handfest-anchors/src/revocation.rs) | Implementation | `ce157ab` |
| [`crates/handfest-anchors/tests/anchors_tests.rs`](../../crates/handfest-anchors/tests/anchors_tests.rs) | Verification | `344df89` |
| [`crates/handfest-anchors/tests/revocation_tests.rs`](../../crates/handfest-anchors/tests/revocation_tests.rs) | Verification | `ea58445` |
