# Handfest tasks · Authorize and forward an HTTP request

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Use the operator identity

- [X] T001 [US1] Use the operator identity in [`crates/handfest-http/src/proxy.rs`](../../../crates/handfest-http/src/proxy.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-http/tests/proxy_e2e_tests.rs`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs) with `permit_injects_bearer_header_strips_client_auth_and_hop_headers_and_records_receipt`.

## US2 · Return an audited denial

- [X] T003 [US2] Return an audited denial in [`crates/handfest-http/src/proxy.rs`](../../../crates/handfest-http/src/proxy.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-http/tests/proxy_e2e_tests.rs`](../../../crates/handfest-http/tests/proxy_e2e_tests.rs) with `deny_returns_403_with_receipt_hash_never_hits_upstream_and_never_loads_secret`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
