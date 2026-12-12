# Quickstart · Mapping tool calls to requests and typed facts

## Setup

Use the inline tool policies and JSON values in `policy_tests.rs`. These fixtures run without a tool process.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --lib rejects_wrong_types_missing_facts_and_invalid_policy_configs
```

## Expected results

- The lossless conversion fixtures preserve the exact typed values.
- The invalid policy fixture cannot produce a compiled mapping.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/policy.rs`](../../crates/handfest-core/src/policy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-core/src/policy_decode.rs`](../../crates/handfest-core/src/policy_decode.rs) | Implementation | `4400ae3` |
| [`crates/handfest-core/src/policy_tests.rs`](../../crates/handfest-core/src/policy_tests.rs) | Verification | `4400ae3` |
