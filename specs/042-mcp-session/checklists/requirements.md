# Requirements checklist · Frame and correlate MCP requests over stdio

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Correlate a reply

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A numeric client identifier of `1` survives an upstream `1.0` and remains distinct from a string identifier with the same digit.

- [`jsonrpc_id_restricts_numbers_to_plain_ieee754_safe_integers`](../../../crates/handfest-mcp/src/framing_tests.rs#L106)
- [`round9_rejects_negative_zero_ids_and_matches_upstream_float_int`](../../../crates/handfest-mcp/tests/round7_tests.rs#L862)
- [`round9_emits_client_integer_id_for_tools_list_result_and_error`](../../../crates/handfest-mcp/tests/round7_tests.rs#L974)

## US2 · Keep requests separate

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] One valid cancellation reaches its active target and malformed cancellation fixtures produce zero forwarded cancellations.

- [`duplicate_active_and_queued_request_ids_rejected_at_admission`](../../../crates/handfest-mcp/src/session_tests.rs#L371)
- [`case_a_client_envelope_rejects_case_colliding_top_level_keys_with_32600`](../../../crates/handfest-mcp/tests/case_collision_tests.rs#L158)
- [`round11_malformed_cancel_reason_and_meta_preserve_active_request_and_do_not_forward`](../../../crates/handfest-mcp/tests/round11_tests.rs#L145)
- [`round11_valid_cancel_reason_and_meta_cancels_and_forwards`](../../../crates/handfest-mcp/tests/round11_tests.rs#L313)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
