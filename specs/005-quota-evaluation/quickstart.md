# Quickstart · Call and amount limits across a chain

## Setup

Use the gate fixtures with explicit prior counters and decimal facts. No SQLite database is needed for these checks.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --test gate_tests gate_sum_quota_anti_splitting_and_fail_closed
```

## Expected results

- A request that exceeds any ancestor budget is denied even when it fits the leaf.
- The boundary fixture passes at equality and negative prior usage fails.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/src/ast/decimal.rs`](../../crates/handfest-core/src/ast/decimal.rs) | Implementation | `344df89` |
| [`crates/handfest-core/tests/gate_tests.rs`](../../crates/handfest-core/tests/gate_tests.rs) | Verification | `344df89` |
