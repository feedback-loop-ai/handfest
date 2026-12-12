# Quickstart · Filter MCP tool discovery by the active chain

## Setup

Use the fake upstream and chained pull request policy fixture. The revocation fixture updates the local ledger while the proxy remains active.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-mcp --test mcp_tests tools_list_
```

## Expected results

- The response contains exactly the eligible intersection in upstream order.
- A valid reply under an inactive chain has zero tools and a malformed tool name returns error `-32603`.

The selected local command passed (4 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-mcp/src/proxy.rs`](../../crates/handfest-mcp/src/proxy.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/src/session.rs`](../../crates/handfest-mcp/src/session.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/src/mapping.rs`](../../crates/handfest-mcp/src/mapping.rs) | Implementation | `631936b` |
| [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-mcp/tests/round10_tests.rs`](../../crates/handfest-mcp/tests/round10_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round11_tests.rs`](../../crates/handfest-mcp/tests/round11_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/case_collision_tests.rs`](../../crates/handfest-mcp/tests/case_collision_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/revocation_mcp_tests.rs`](../../crates/handfest-mcp/tests/revocation_mcp_tests.rs) | Verification | `ea58445` |
| [`crates/handfest-mcp/tests/denial_receipt_tests.rs`](../../crates/handfest-mcp/tests/denial_receipt_tests.rs) | Verification | `a34c665` |
