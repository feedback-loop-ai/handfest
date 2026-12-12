# Requirements checklist · Authorize and forward an HTTP request

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Use the operator identity

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The permit fixture records one receipt and the upstream receives one request with the operator credential.

- [`permit_injects_bearer_header_strips_client_auth_and_hop_headers_and_records_receipt`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L199)
- [`handle_request_validates_headers_and_injected_secret_before_transport`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L988)

## US2 · Return an audited denial

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The refusal fixtures produce zero upstream hits, including when a client removes a required header through Connection.

- [`deny_returns_403_with_receipt_hash_never_hits_upstream_and_never_loads_secret`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L288)
- [`quota_exhaustion_and_revocation_block_upstream_calls`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L393)
- [`content_type_charset_enforces_strict_utf8_only_and_rejects_utf7_and_malformed_params`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L1249)
- [`round3_proxy_blocks_connection_content_type_and_encoding_stripping`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs#L1315)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
