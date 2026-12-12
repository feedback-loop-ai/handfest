# Requirements checklist · Request a verified signature through a Unix socket

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Receive the approved terms

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] One approved request yields one verified envelope at the selected output.

- [`happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate`](../../../crates/handfest-approver/tests/daemon_tests.rs#L142)
- [`daemon_serializes_concurrent_requests_one_at_a_time`](../../../crates/handfest-approver/tests/daemon_tests.rs#L384)
- [`handfest_request_writes_verified_signed_mandate_on_approval`](../../../crates/handfest-cli/tests/request_cli_tests.rs#L43)

## US2 · Handle denied or incomplete requests

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A denied request exits unsuccessfully and creates zero output files.

- [`handfest_request_exits_nonzero_on_denial_and_never_writes_out_file`](../../../crates/handfest-cli/tests/request_cli_tests.rs#L115)
- [`client_rejects_tampered_mismatched_and_empty_responses_from_rogue_socket`](../../../crates/handfest-approver/tests/socket_and_client_tests.rs#L127)
- [`protocol_rejects_oversized_truncated_utf8_and_control_byte_frames`](../../../crates/handfest-approver/tests/protocol_tests.rs#L80)
- [`client_shared_deadline_bounds_silent_peer_write_plus_read`](../../../crates/handfest-approver/tests/socket_and_client_tests.rs#L537)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
