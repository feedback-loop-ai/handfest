# Requirements checklist · Verify chains across signing schemes

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Verify a mixed chain

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Two valid steps produce two verified mandates in input order.

- [`verify_chain_with_verifies_heterogeneous_chain_and_rejects_tampered_envelopes`](../../../crates/handfest-anchors/tests/signer_and_chain_tests.rs#L381)
- [`verify_chain_and_verify_chain_with_dispatch_registry_and_fail_closed`](../../../crates/handfest-anchors/tests/signer_and_chain_tests.rs#L305)
- [`sign_mandate_with_custom_passkey_signer_and_boxed_trait_object`](../../../crates/handfest-anchors/tests/signer_and_chain_tests.rs#L177)

## US2 · Identify a failing step

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A discrepancy on the first step yields an error at position zero.

- [`verify_chain_with_enforces_liskov_postconditions_on_direct_non_registry_verifier`](../../../crates/handfest-anchors/tests/signer_and_chain_tests.rs#L500)
- [`anchor_registry_enforces_window_and_ast_postconditions`](../../../crates/handfest-anchors/tests/anchors_tests.rs#L803)
- [`registry_enforces_liskov_postconditions_on_revocation_verifiers`](../../../crates/handfest-anchors/tests/revocation_tests.rs#L319)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
