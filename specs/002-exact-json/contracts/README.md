# Contract · Exact JSON values for policy facts

## Inputs, outputs and failures

`parse_exact_json(&str)` returns `Result<ExactJson, JsonError>`. `parse_canonical_json_int` yields an optional integer and `parse_json_decimal` reports `NumberError` on failed conversion.

## Implementation entry points

[`parse_exact_json`](../../../crates/handfest-core/src/exact_json.rs#L227) · [`parse_exact_json_with_max_depth`](../../../crates/handfest-core/src/exact_json.rs#L233)

## Compatibility

The shared codec preserves numeric text for downstream adapters. Object ordering and string escaping can change when a caller serializes the parsed value.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
