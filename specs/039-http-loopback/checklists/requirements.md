# Requirements checklist · Receive bounded HTTP requests on loopback

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Serve a local request

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A valid fixture completes one request and response exchange per accepted connection.

- [`http1_wire_chunked_sanitization_and_roundtrip_work`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L460)
- [`serve_connection_enforces_wire_smuggling_and_relays_loopback_http`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L497)

## US2 · Refuse invalid framing

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] All invalid framing fixtures stop before forwarding and non-loopback startup fails.

- [`cli_binary_rejects_non_loopback_and_serves_loopback_requests`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L579)
- [`http1_wire_parser_rejects_smuggling_and_enforces_limits`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L379)
- [`path_normalization_and_query_parser_reject_traversal_and_collisions`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L322)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
