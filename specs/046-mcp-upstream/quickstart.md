# Quickstart · Manage the upstream MCP process and its streams

## Setup

Use the in-memory backpressure fixtures or the subprocess smoke fixture. Library callers can configure the EOF grace period with `with_shutdown_timeout`.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-mcp --test session_transport_tests
```

## Expected results

- The saturated writer fixture delivers a response or reaches its shutdown deadline without deadlocking.
- The queued request fixture consumes zero quota and the blocked child fixture terminates.

The selected local command passed (19 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-mcp/src/transport.rs`](../../crates/handfest-mcp/src/transport.rs) | Implementation | `344df89` |
| [`crates/handfest-mcp/src/main.rs`](../../crates/handfest-mcp/src/main.rs) | Implementation and checks | `38cb248` |
| [`crates/handfest-mcp/src/session.rs`](../../crates/handfest-mcp/src/session.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/src/transport_tests.rs`](../../crates/handfest-mcp/src/transport_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/src/session_tests.rs`](../../crates/handfest-mcp/src/session_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/common/mod.rs`](../../crates/handfest-mcp/tests/common/mod.rs) | Verification | `4400ae3` |
| [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-mcp/tests/session_transport_tests.rs`](../../crates/handfest-mcp/tests/session_transport_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round7_tests.rs`](../../crates/handfest-mcp/tests/round7_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round10_tests.rs`](../../crates/handfest-mcp/tests/round10_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round12_tests.rs`](../../crates/handfest-mcp/tests/round12_tests.rs) | Verification | `631936b` |
