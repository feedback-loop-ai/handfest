# Handfest tasks · Verify chains across signing schemes

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Verify a mixed chain

- [X] T001 [US1] Verify a mixed chain in [`crates/handfest-anchors/src/lib.rs`](../../../crates/handfest-anchors/src/lib.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/tests/signer_and_chain_tests.rs`](../../../crates/handfest-anchors/tests/signer_and_chain_tests.rs) with `verify_chain_with_verifies_heterogeneous_chain_and_rejects_tampered_envelopes`.

## US2 · Identify a failing step

- [X] T003 [US2] Identify a failing step in [`crates/handfest-anchors/src/lib.rs`](../../../crates/handfest-anchors/src/lib.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/tests/signer_and_chain_tests.rs`](../../../crates/handfest-anchors/tests/signer_and_chain_tests.rs) with `verify_chain_with_enforces_liskov_postconditions_on_direct_non_registry_verifier`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
