# Handfest tasks · Authority and timing for mandate and key revocation

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Withdraw a grant

- [X] T001 [US1] Withdraw a grant in [`crates/handfest-core/src/revocation.rs`](../../../crates/handfest-core/src/revocation.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-core/tests/revocation_tests.rs`](../../../crates/handfest-core/tests/revocation_tests.rs) with `canonical_round_trip_mandate_and_key_with_and_without_reason`.

## US2 · Check who can revoke

- [X] T003 [US2] Check who can revoke in [`crates/handfest-core/src/revocation.rs`](../../../crates/handfest-core/src/revocation.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-core/tests/revocation_tests.rs`](../../../crates/handfest-core/tests/revocation_tests.rs) with `revocation_snapshot_validates_proof_bindings_and_rejects_mismatches`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
