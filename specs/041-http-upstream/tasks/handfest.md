# Handfest tasks · Send HTTP and HTTPS requests and validate responses

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Deliver an HTTPS request

- [X] T001 [US1] Deliver an HTTPS request in [`crates/handfest-http/src/transport.rs`](../../../crates/handfest-http/src/transport.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-http/tests/curl_transport_tests.rs`](../../../crates/handfest-http/tests/curl_transport_tests.rs) with `curl_transport_enforces_tls12_stdin_config_zero_argv_secrets_and_0600_temp_body_cleanup`.

## US2 · Reject incomplete responses

- [X] T003 [US2] Reject incomplete responses in [`crates/handfest-http/src/transport.rs`](../../../crates/handfest-http/src/transport.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-http/tests/curl_transport_tests.rs`](../../../crates/handfest-http/tests/curl_transport_tests.rs) with `both_transports_enforce_upstream_request_url_target_and_host_consistency`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
