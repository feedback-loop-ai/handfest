# Quickstart · Authorize MCP tool calls and record refusals

## Setup

Use a signed pull request fixture with `--policy-map` and a local ledger. Repeat `--revocation` to supply additional signed revocations.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-mcp --test denial_receipt_tests
```

## Expected results

- One permit produces one upstream invocation with identical request content and a persisted receipt.
- The missing repository fixture has one recorded refusal, zero upstream calls and no quota consumption.

The selected local command passed (7 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-mcp/src/proxy.rs`](../../crates/handfest-mcp/src/proxy.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/src/mapping.rs`](../../crates/handfest-mcp/src/mapping.rs) | Implementation | `631936b` |
| [`crates/handfest-mcp/src/adapters.rs`](../../crates/handfest-mcp/src/adapters.rs) | Implementation and checks | `4400ae3` |
| [`crates/handfest-mcp/src/framing.rs`](../../crates/handfest-mcp/src/framing.rs) | Implementation | `631936b` |
| [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-mcp/tests/denial_receipt_tests.rs`](../../crates/handfest-mcp/tests/denial_receipt_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-mcp/tests/case_collision_tests.rs`](../../crates/handfest-mcp/tests/case_collision_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round10_tests.rs`](../../crates/handfest-mcp/tests/round10_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round11_tests.rs`](../../crates/handfest-mcp/tests/round11_tests.rs) | Verification | `344df89` |
| [`crates/handfest-mcp/tests/round12_tests.rs`](../../crates/handfest-mcp/tests/round12_tests.rs) | Verification | `631936b` |
| [`crates/handfest-mcp/tests/revocation_mcp_tests.rs`](../../crates/handfest-mcp/tests/revocation_mcp_tests.rs) | Verification | `ea58445` |
