# Handfest tasks · Refresh MCP mandate files during a session

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Activate a replacement

- [X] T001 [US1] Activate a replacement in [`crates/handfest-mcp/src/reloader.rs`](../../../crates/handfest-mcp/src/reloader.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-mcp/tests/hot_reload_tests.rs`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs) with `hot_reload_honours_replaced_mandate_with_bumped_quota_and_extended_window`.

## US2 · Recover from an invalid replacement

- [X] T003 [US2] Recover from an invalid replacement in [`crates/handfest-mcp/src/reloader.rs`](../../../crates/handfest-mcp/src/reloader.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-mcp/tests/hot_reload_tests.rs`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs) with `hot_reload_fails_closed_records_audited_denials_and_recovers`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
