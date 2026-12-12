# Handfest tasks · Canonical mandate text and identifiers

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Normalize a mandate

- [X] T001 [US1] Normalize a mandate in [`crates/handfest-core/src/cnl.rs`](../../../crates/handfest-core/src/cnl.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/tests/core_tests.rs`](../../../crates/handfest-core/tests/core_tests.rs) with `canonical_round_trip_and_idempotence`.

## US2 · Check the exact text for signing

- [X] T003 [US2] Check the exact text for signing in [`crates/handfest-core/src/cnl.rs`](../../../crates/handfest-core/src/cnl.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/tests/core_tests.rs`](../../../crates/handfest-core/tests/core_tests.rs) with `parse_canonical_rejects_non_canonical_order_whitespace_and_pluralization`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
