# Handfest tasks · Filter MCP tool discovery by the active chain

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · List eligible tools

- [X] T001 [US1] List eligible tools in [`crates/handfest-mcp/src/proxy.rs`](../../../crates/handfest-mcp/src/proxy.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-mcp/tests/mcp_tests.rs`](../../../crates/handfest-mcp/tests/mcp_tests.rs) with `tools_list_filters_to_conjunctive_chain_intersection_and_mapped_tools_only`.

## US2 · Hide unavailable tools

- [X] T003 [US2] Hide unavailable tools in [`crates/handfest-mcp/src/proxy.rs`](../../../crates/handfest-mcp/src/proxy.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-mcp/tests/revocation_mcp_tests.rs`](../../../crates/handfest-mcp/tests/revocation_mcp_tests.rs) with `mcp_proxy_enforces_live_ledger_revocation_and_hides_tools`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
