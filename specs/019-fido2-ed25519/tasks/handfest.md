# Handfest tasks · Approve grants with a FIDO2 Ed25519 credential

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Choose a device

- [X] T001 [US1] Choose a device in [`crates/handfest-anchors/src/fido2.rs`](../../../crates/handfest-anchors/src/fido2.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/tests/fido2_tests.rs`](../../../crates/handfest-anchors/tests/fido2_tests.rs) with `discover_fido2_device_handles_all_outputs_and_failures`.

## US2 · Check the relying party

- [X] T003 [US2] Check the relying party in [`crates/handfest-anchors/src/fido2.rs`](../../../crates/handfest-anchors/src/fido2.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/tests/fido2_tests.rs`](../../../crates/handfest-anchors/tests/fido2_tests.rs) with `fido2_signer_cbor_stdout_end_to_end_verify_chain_and_authorize`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
