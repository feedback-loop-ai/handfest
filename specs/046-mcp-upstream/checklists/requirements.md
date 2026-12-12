# Requirements checklist · Manage the upstream MCP process and its streams

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Relay through busy pipes

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The saturated writer fixture delivers a response or reaches its shutdown deadline without deadlocking.

- [`send_upstream_never_blocks_when_writer_queue_is_full_and_wakes_on_drain`](../../../crates/handfest-mcp/src/transport_tests.rs#L213)
- [`send_upstream_fails_closed_when_pending_overflow_reaches_cap`](../../../crates/handfest-mcp/src/transport_tests.rs#L272)
- [`full_writer_queue_does_not_block_upstream_response_or_shutdown_timeout`](../../../crates/handfest-mcp/tests/session_transport_tests.rs#L518)

## US2 · End a broken session

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The queued request fixture consumes zero quota and the blocked child fixture terminates.

- [`queued_tools_call_drains_pending_upstream_eof_before_consuming_sqlite_quota`](../../../crates/handfest-mcp/tests/session_transport_tests.rs#L996)
- [`poll_upstream_eof_detects_eof_in_o1_even_when_buffered_events_and_event_rx_are_full`](../../../crates/handfest-mcp/src/transport_tests.rs#L556)
- [`subprocess_kills_blocked_upstream_without_hanging_on_client_eof_and_error`](../../../crates/handfest-mcp/tests/mcp_tests.rs#L1316)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
