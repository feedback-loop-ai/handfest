# Requirements checklist · Authority and timing for mandate and key revocation

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Withdraw a grant

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The timing fixture allows the chain before activation and denies descendants at activation.

- [`canonical_round_trip_mandate_and_key_with_and_without_reason`](../../../crates/handfest-core/tests/revocation_tests.rs#L118)
- [`mandate_revocation_authority_cascade_and_effective_time`](../../../crates/handfest-core/tests/revocation_tests.rs#L392)

## US2 · Check who can revoke

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] An unrelated signer cannot revoke the targeted mandate or key in the chain fixtures.

- [`revocation_snapshot_validates_proof_bindings_and_rejects_mismatches`](../../../crates/handfest-core/tests/revocation_tests.rs#L318)
- [`unauthorized_third_party_and_downstream_mandate_revocations_are_ignored`](../../../crates/handfest-core/tests/revocation_tests.rs#L540)
- [`key_kill_switch_authority_cascade_and_cycle_defense`](../../../crates/handfest-core/tests/revocation_tests.rs#L597)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
