# Quickstart · Authorization of a concrete action

## Setup

Use the deterministic chain, proof windows, facts and explicit timestamps in `gate_tests.rs`.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --test gate_tests gate_chain_denials
```

## Expected results

- A request that satisfies every hop receives a permit and a failing hop causes denial.
- Each invalid proof or broken delegation fixture produces a refusal even for an otherwise covered operation.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/src/gate_errors.rs`](../../crates/handfest-core/src/gate_errors.rs) | Implementation | `344df89` |
| [`crates/handfest-core/src/gate_format.rs`](../../crates/handfest-core/src/gate_format.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/src/lib.rs`](../../crates/handfest-core/src/lib.rs) | Implementation | `a34c665` |
| [`docs/security-model.md`](../../docs/security-model.md) | Reference | `e87afed` |
| [`crates/handfest-core/tests/gate_tests.rs`](../../crates/handfest-core/tests/gate_tests.rs) | Verification | `344df89` |
