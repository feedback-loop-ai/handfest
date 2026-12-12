# Quickstart · Send HTTP and HTTPS requests and validate responses

## Setup

The CLI uses `--timeout-secs` with a default of 30 and minimum of 1. Curl tests inject a recording command runner.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-http --test curl_transport_tests
```

## Expected results

- The runner fixture observes zero credential values in arguments and zero leftover body files.
- A response failing the proxy checks reaches the client as HTTP 502.

The selected local command passed (11 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-http/src/transport.rs`](../../crates/handfest-http/src/transport.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/http1_wire.rs`](../../crates/handfest-http/src/http1_wire.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/tests/curl_transport_tests.rs`](../../crates/handfest-http/tests/curl_transport_tests.rs) | Verification | `4400ae3` |
| [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../../crates/handfest-http/tests/policy_and_http1_tests.rs) | Verification | `4400ae3` |
| [`crates/handfest-http/tests/proxy_e2e_tests.rs`](../../crates/handfest-http/tests/proxy_e2e_tests.rs) | Verification | `a34c665` |
