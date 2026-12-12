# Requirements checklist · Authorize MCP tool calls and record refusals

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Dispatch an approved tool

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] One permit produces one upstream invocation with identical request content and a persisted receipt.

- [`tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`](../../../crates/handfest-mcp/tests/mcp_tests.rs#L315)
- [`fact_spoofing_defense_static_facts_and_clock_always_win`](../../../crates/handfest-mcp/tests/mcp_tests.rs#L521)
- [`maps_all_five_fact_types_losslessly_with_static_resource_and_override`](../../../crates/handfest-mcp/tests/case_collision_tests.rs#L431)

## US2 · Audit a rejected invocation

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The missing repository fixture has one recorded refusal, zero upstream calls and no quota consumption.

- [`merge_pr_missing_repo_records_exact_receipt_in_sqlite_and_custom_ledger_without_upstream`](../../../crates/handfest-mcp/tests/denial_receipt_tests.rs#L384)
- [`mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons`](../../../crates/handfest-mcp/tests/denial_receipt_tests.rs#L548)
- [`record_denial_ledger_failure_returns_32603_and_typed_ledger_error_without_upstream`](../../../crates/handfest-mcp/tests/denial_receipt_tests.rs#L1000)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
