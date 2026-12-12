# Handfest tasks · Approve statements with a PIV Ed25519 key

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Select a published slot key

- [X] T001 [US1] Select a published slot key in [`crates/handfest-anchors/src/piv.rs`](../../../crates/handfest-anchors/src/piv.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/tests/piv_tests.rs`](../../../crates/handfest-anchors/tests/piv_tests.rs) with `spki_der_and_pem_parser_accepts_valid_rfc8410_and_rejects_malformed_inputs`.

## US2 · Detect a slot mismatch

- [X] T003 [US2] Detect a slot mismatch in [`crates/handfest-anchors/src/piv.rs`](../../../crates/handfest-anchors/src/piv.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/tests/piv_tests.rs`](../../../crates/handfest-anchors/tests/piv_tests.rs) with `piv_signer_config_validation_fails_closed`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
