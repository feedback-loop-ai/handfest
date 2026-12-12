# Quickstart · Resolve HTTP routes and extract policy facts

## Setup

Use the fixture with `POST /v1/accounts/{account_id}/transfers`, its 4,096-byte body limit and a static environment fact.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-http --test policy_and_http1_tests policy_map_
```

## Expected results

- The fixture preserves all nine fractional digits and resolves the resource as `acct-42`.
- Reversing the valid fixture yields one identical match and every ambiguous fixture fails.

The selected local command passed (3 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-http/src/policy.rs`](../../crates/handfest-http/src/policy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/policy_decode.rs`](../../crates/handfest-http/src/policy_decode.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/policy_extract.rs`](../../crates/handfest-http/src/policy_extract.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/policy_upstream.rs`](../../crates/handfest-http/src/policy_upstream.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/lib.rs`](../../crates/handfest-http/src/lib.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/Cargo.toml`](../../crates/handfest-http/Cargo.toml) | Configuration | `4400ae3` |
| [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../../crates/handfest-http/tests/policy_and_http1_tests.rs) | Verification | `4400ae3` |
