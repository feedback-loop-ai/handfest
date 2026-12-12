# Handfest tasks · Manage the upstream MCP process and its streams

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Relay through busy pipes

- [X] T001 [US1] Relay through busy pipes in [`crates/handfest-mcp/src/transport.rs`](../../../crates/handfest-mcp/src/transport.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-mcp/src/transport_tests.rs`](../../../crates/handfest-mcp/src/transport_tests.rs) with `send_upstream_never_blocks_when_writer_queue_is_full_and_wakes_on_drain`.

## US2 · End a broken session

- [X] T003 [US2] End a broken session in [`crates/handfest-mcp/src/transport.rs`](../../../crates/handfest-mcp/src/transport.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-mcp/tests/session_transport_tests.rs`](../../../crates/handfest-mcp/tests/session_transport_tests.rs) with `queued_tools_call_drains_pending_upstream_eof_before_consuming_sqlite_quota`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
