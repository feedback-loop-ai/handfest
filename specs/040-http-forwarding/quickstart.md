# Quickstart · Authorize and forward an HTTP request

## Setup

Use the local payment server fixture with its signed test chain, SQLite ledger and optional `upstream_auth`.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-http --test proxy_e2e_tests
```

## Expected results

- The permit fixture records one receipt and the upstream receives one request with the operator credential.
- The refusal fixtures produce zero upstream hits, including when a client removes a required header through Connection.

The selected local command passed (18 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/http1.rs`](../../crates/handfest-http/src/http1.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/policy_upstream.rs`](../../crates/handfest-http/src/policy_upstream.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/tests/proxy_e2e_tests.rs`](../../crates/handfest-http/tests/proxy_e2e_tests.rs) | Verification | `a34c665` |
