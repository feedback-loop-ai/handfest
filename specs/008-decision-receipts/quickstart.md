# Quickstart · Reproducible hashes for decision receipts

## Setup

Use the gate replay and fixed digest fixtures. Set the predecessor to `None` for the first receipt.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --test gate_tests build_denial_receipt_matches_authorize_hash_and_escapes_fields
```

## Expected results

- Replay of the reference chain reproduces its exact expected digest.
- Equivalent refusal inputs produce byte-identical hashes across both paths.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/src/gate_format.rs`](../../crates/handfest-core/src/gate_format.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/tests/gate_tests.rs`](../../crates/handfest-core/tests/gate_tests.rs) | Verification | `344df89` |
