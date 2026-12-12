# Handfest tasks · Frame and correlate MCP requests over stdio

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Correlate a reply

- [X] T001 [US1] Correlate a reply in [`crates/handfest-mcp/src/session.rs`](../../../crates/handfest-mcp/src/session.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-mcp/src/framing_tests.rs`](../../../crates/handfest-mcp/src/framing_tests.rs) with `jsonrpc_id_restricts_numbers_to_plain_ieee754_safe_integers`.

## US2 · Keep requests separate

- [X] T003 [US2] Keep requests separate in [`crates/handfest-mcp/src/session.rs`](../../../crates/handfest-mcp/src/session.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-mcp/src/session_tests.rs`](../../../crates/handfest-mcp/src/session_tests.rs) with `duplicate_active_and_queued_request_ids_rejected_at_admission`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
