# Requirements checklist · Authorization of a concrete action

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Check the requested operation

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A request that satisfies every hop receives a permit and a failing hop causes denial.

- [`gate_chain_permit_and_deterministic_receipt_chaining`](../../../crates/handfest-core/tests/gate_tests.rs#L126)
- [`gate_chain_denials`](../../../crates/handfest-core/tests/gate_tests.rs#L156)
- [`evaluate_predicate_if_known_covers_context_time_known_and_unknown_facts`](../../../crates/handfest-core/tests/gate_tests.rs#L1634)

## US2 · Enforce proof bounds

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Each invalid proof or broken delegation fixture produces a refusal even for an otherwise covered operation.

- [`verify_chain_runtime_rejects_bad_anchor_id_and_validity_windows`](../../../crates/handfest-core/tests/gate_tests.rs#L1327)
- [`gate_denies_leaf_proof_signer_mismatch_and_broken_attenuation`](../../../crates/handfest-core/tests/gate_tests.rs#L533)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
