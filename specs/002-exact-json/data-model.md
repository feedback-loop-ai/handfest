# Data model · Exact JSON values for policy facts

## State and constraints

- `ExactJson` represents null, booleans, strings, arrays, numbers and objects. Objects use a `BTreeMap` and serialize in key order.
- Canonical integers fit `i64` and exclude negative zero. A `Decimal` carries an `i128` mantissa with at most 28 fractional digits.

## Type definitions

[`ExactJson`](../../crates/handfest-core/src/exact_json.rs#L58) · [`JsonNumber`](../../crates/handfest-core/src/exact_json.rs#L20) · [`JsonError`](../../crates/handfest-core/src/exact_json.rs#L115)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
