# Quickstart · Exact JSON values for policy facts

## Setup

Use `DEFAULT_MAX_JSON_DEPTH` of 128 or pass an explicit limit to the depth-aware parser. Unit fixtures include nested arrays and boundary amounts.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --lib rejects_duplicate_keys_at_all_nesting_levels_including_arrays
```

## Expected results

- The largest tested representable decimal converts exactly and its overflowing neighbor fails.
- Every duplicate key fixture fails without returning a partial value.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/exact_json.rs`](../../crates/handfest-core/src/exact_json.rs) | Implementation | `631936b` |
| [`crates/handfest-core/src/json_num.rs`](../../crates/handfest-core/src/json_num.rs) | Implementation and checks | `344df89` |
| [`crates/handfest-core/src/ast/decimal.rs`](../../crates/handfest-core/src/ast/decimal.rs) | Implementation | `344df89` |
| [`crates/handfest-core/src/exact_json_tests.rs`](../../crates/handfest-core/src/exact_json_tests.rs) | Verification | `631936b` |
