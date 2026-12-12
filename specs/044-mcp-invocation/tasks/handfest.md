# Handfest tasks · Authorize MCP tool calls and record refusals

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Dispatch an approved tool

- [X] T001 [US1] Dispatch an approved tool in [`crates/handfest-mcp/src/proxy.rs`](../../../crates/handfest-mcp/src/proxy.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-mcp/tests/mcp_tests.rs`](../../../crates/handfest-mcp/tests/mcp_tests.rs) with `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`.

## US2 · Audit a rejected invocation

- [X] T003 [US2] Audit a rejected invocation in [`crates/handfest-mcp/src/proxy.rs`](../../../crates/handfest-mcp/src/proxy.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-mcp/tests/denial_receipt_tests.rs`](../../../crates/handfest-mcp/tests/denial_receipt_tests.rs) with `merge_pr_missing_repo_records_exact_receipt_in_sqlite_and_custom_ledger_without_upstream`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
