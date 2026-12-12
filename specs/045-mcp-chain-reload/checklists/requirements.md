# Requirements checklist · Refresh MCP mandate files during a session

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Activate a replacement

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The counting verifier runs once on initial load and once on a valid replacement across repeated requests.

- [`hot_reload_honours_replaced_mandate_with_bumped_quota_and_extended_window`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs#L247)
- [`hot_reload_fast_path_skips_reverification_when_file_metadata_is_unchanged`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs#L422)
- [`from_chain_files_fails_immediately_on_tampered_empty_directory_or_mismatched_actor`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs#L456)

## US2 · Recover from an invalid replacement

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The invalid interval produces zero forwarded calls and access resumes on a successful reload.

- [`hot_reload_fails_closed_records_audited_denials_and_recovers`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs#L290)
- [`hot_reload_cancelled_and_in_flight_tools_list_return_empty_after_tamper`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs#L687)
- [`hot_reload_rejects_mid_verify_symlink_swap_without_poisoning_fingerprint`](../../../crates/handfest-mcp/tests/hot_reload_tests.rs#L545)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
