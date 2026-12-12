# Handfest tasks · Resolve HTTP routes and extract policy facts

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Map a transfer

- [X] T001 [US1] Map a transfer in [`crates/handfest-http/src/policy.rs`](../../../crates/handfest-http/src/policy.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs) with `policy_map_parses_single_pass_roundtrips_and_extracts_lossless_facts`.

## US2 · Exclude ambiguous matches

- [X] T003 [US2] Exclude ambiguous matches in [`crates/handfest-http/src/policy.rs`](../../../crates/handfest-http/src/policy.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../../../crates/handfest-http/tests/policy_and_http1_tests.rs) with `policy_map_rejects_duplicate_json_keys_unknown_fields_bad_urls_and_ambiguous_routes`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
