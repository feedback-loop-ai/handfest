# Quickstart · Frame and correlate MCP requests over stdio

## Setup

Use the in-memory pipe fixtures. The library accepts a positive byte limit through `with_max_line_bytes`.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-mcp --test round7_tests round9_
```

## Expected results

- A numeric client identifier of `1` survives an upstream `1.0` and remains distinct from a string identifier with the same digit.
- One valid cancellation reaches its active target and malformed cancellation fixtures produce zero forwarded cancellations.

The selected local command passed (3 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-mcp/src/session.rs`](../../crates/handfest-mcp/src/session.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/src/framing.rs`](../../crates/handfest-mcp/src/framing.rs) | Implementation | `631936b` |
| [`crates/handfest-mcp/src/exact_json.rs`](../../crates/handfest-mcp/src/exact_json.rs) | Implementation and checks | `631936b` |
| [`crates/handfest-mcp/src/lib.rs`](../../crates/handfest-mcp/src/lib.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/Cargo.toml`](../../crates/handfest-mcp/Cargo.toml) | Configuration | `4400ae3` |
| [`crates/handfest-mcp/src/framing_tests.rs`](../../crates/handfest-mcp/src/framing_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/src/session_tests.rs`](../../crates/handfest-mcp/src/session_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/common/mod.rs`](../../crates/handfest-mcp/tests/common/mod.rs) | Verification | `4400ae3` |
| [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-mcp/tests/round7_tests.rs`](../../crates/handfest-mcp/tests/round7_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round11_tests.rs`](../../crates/handfest-mcp/tests/round11_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/case_collision_tests.rs`](../../crates/handfest-mcp/tests/case_collision_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/session_transport_tests.rs`](../../crates/handfest-mcp/tests/session_transport_tests.rs) | Verification | `344df89` |
