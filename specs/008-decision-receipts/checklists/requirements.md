# Requirements checklist · Reproducible hashes for decision receipts

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Reproduce a decision hash

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Replay of the reference chain reproduces its exact expected digest.

- [`gate_canonical_determinism_and_byte_for_byte_receipt_replay`](../../../crates/handfest-core/tests/gate_tests.rs#L461)
- [`expired_proof_precedence_pins_independent_golden_chain_ids_and_receipt_hash`](../../../crates/handfest-core/tests/gate_tests.rs#L1573)

## US2 · Record a refusal before evaluation

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Equivalent refusal inputs produce byte-identical hashes across both paths.

- [`build_denial_receipt_matches_authorize_hash_and_escapes_fields`](../../../crates/handfest-core/tests/gate_tests.rs#L1001)
- [`build_denial_receipt_enforces_rfc3339_timestamp_bounds`](../../../crates/handfest-core/tests/gate_tests.rs#L1063)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
