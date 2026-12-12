# Handfest tasks · Receive bounded HTTP requests on loopback

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Serve a local request

- [X] T001 [US1] Serve a local request in [`crates/handfest-http/src/http1_wire.rs`](../../../crates/handfest-http/src/http1_wire.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs) with `http1_wire_chunked_sanitization_and_roundtrip_work`.

## US2 · Refuse invalid framing

- [X] T003 [US2] Refuse invalid framing in [`crates/handfest-http/src/http1_wire.rs`](../../../crates/handfest-http/src/http1_wire.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-http/tests/proxy_e2e_tests.rs`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs) with `cli_binary_rejects_non_loopback_and_serves_loopback_requests`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
