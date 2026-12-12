# Requirements checklist · Filter MCP tool discovery by the active chain

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · List eligible tools

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The response contains exactly the eligible intersection in upstream order.

- [`tools_list_filters_to_conjunctive_chain_intersection_and_mapped_tools_only`](../../../crates/handfest-mcp/tests/mcp_tests.rs#L265)
- [`round10_tools_list_filters_static_resource_id_mismatch_and_expired_chain_once`](../../../crates/handfest-mcp/tests/round10_tests.rs#L306)
- [`round11_tools_list_filters_dynamic_resource_kind_and_decidable_where_clauses`](../../../crates/handfest-mcp/tests/round11_tests.rs#L526)

## US2 · Hide unavailable tools

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A valid reply under an inactive chain has zero tools and a malformed tool name returns error `-32603`.

- [`mcp_proxy_enforces_live_ledger_revocation_and_hides_tools`](../../../crates/handfest-mcp/tests/revocation_mcp_tests.rs#L96)
- [`tools_list_hides_tools_for_expired_not_yet_valid_and_unbound_proof_chains`](../../../crates/handfest-mcp/tests/mcp_tests.rs#L1689)
- [`round10_tools_list_rejects_malformed_names_and_nested_key_collisions_with_32603`](../../../crates/handfest-mcp/tests/round10_tests.rs#L233)
- [`round11_tools_list_validates_next_cursor_and_meta`](../../../crates/handfest-mcp/tests/round11_tests.rs#L586)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
