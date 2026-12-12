# Requirements checklist · Send HTTP and HTTPS requests and validate responses

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Deliver an HTTPS request

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The runner fixture observes zero credential values in arguments and zero leftover body files.

- [`curl_transport_enforces_tls12_stdin_config_zero_argv_secrets_and_0600_temp_body_cleanup`](../../../crates/handfest-http/tests/curl_transport_tests.rs#L145)
- [`curl_transport_cleans_up_temp_file_on_command_failure_and_enforces_response_caps`](../../../crates/handfest-http/tests/curl_transport_tests.rs#L289)

## US2 · Reject incomplete responses

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A response failing the proxy checks reaches the client as HTTP 502.

- [`both_transports_enforce_upstream_request_url_target_and_host_consistency`](../../../crates/handfest-http/tests/curl_transport_tests.rs#L335)
- [`round2_transports_reject_101_excessive_1xx_and_bodyless_payloads`](../../../crates/handfest-http/tests/curl_transport_tests.rs#L402)
- [`round4_curl_enforces_response_framing_and_content_length_invariants`](../../../crates/handfest-http/tests/curl_transport_tests.rs#L621)
- [`round4_proxy_maps_upstream_response_postcondition_failure_to_502`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L1529)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
