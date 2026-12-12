# Quickstart · Receive bounded HTTP requests on loopback

## Setup

Set `--bind` to a loopback address and provide `--chain`, `--ledger`, `--actor-key` and `--policy-map`. The CLI test allocates local sockets.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-http --test proxy_e2e_tests cli_binary_rejects_non_loopback_and_serves_loopback_requests
```

## Expected results

- A valid fixture completes one request and response exchange per accepted connection.
- All invalid framing fixtures stop before forwarding and non-loopback startup fails.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-http/src/http1_wire.rs`](../../crates/handfest-http/src/http1_wire.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/http1.rs`](../../crates/handfest-http/src/http1.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/http1_target.rs`](../../crates/handfest-http/src/http1_target.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/main.rs`](../../crates/handfest-http/src/main.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../../crates/handfest-http/tests/policy_and_http1_tests.rs) | Verification | `4400ae3` |
| [`crates/handfest-http/tests/proxy_e2e_tests.rs`](../../crates/handfest-http/tests/proxy_e2e_tests.rs) | Verification | `a34c665` |
