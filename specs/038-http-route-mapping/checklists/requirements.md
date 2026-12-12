# Requirements checklist · Resolve HTTP routes and extract policy facts

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Map a transfer

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The fixture preserves all nine fractional digits and resolves the resource as `acct-42`.

- [`policy_map_parses_single_pass_roundtrips_and_extracts_lossless_facts`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L18)
- [`resource_id_and_denial_resource_id_cover_static_and_query_sources`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L614)

## US2 · Exclude ambiguous matches

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Reversing the valid fixture yields one identical match and every ambiguous fixture fails.

- [`policy_map_rejects_duplicate_json_keys_unknown_fields_bad_urls_and_ambiguous_routes`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L102)
- [`policy_map_rejects_ambiguous_overlapping_and_malformed_routes`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L163)
- [`route_specificity_is_order_independent_and_body_rejects_dup_and_case_colliding_keys`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L257)
- [`single_case_mismatched_query_and_body_keys_trigger_configured_collision_guards`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs#L507)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
