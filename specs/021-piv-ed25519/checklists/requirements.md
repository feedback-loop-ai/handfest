# Requirements checklist · Approve statements with a PIV Ed25519 key

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Select a published slot key

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A matching slot produces a grant usable by the ordinary check and audit commands.

- [`spki_der_and_pem_parser_accepts_valid_rfc8410_and_rejects_malformed_inputs`](../../../crates/handfest-anchors/tests/piv_tests.rs#L199)
- [`cli_piv_sign_verify_check_and_audit_end_to_end`](../../../crates/handfest-cli/tests/piv_cli_tests.rs#L188)

## US2 · Detect a slot mismatch

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Zero signatures from another key or scheme are accepted.

- [`piv_signer_config_validation_fails_closed`](../../../crates/handfest-anchors/tests/piv_tests.rs#L346)
- [`piv_signer_fails_closed_on_pkcs11_errors_and_bad_signatures`](../../../crates/handfest-anchors/tests/piv_tests.rs#L569)
- [`piv_verifier_enforces_cross_scheme_and_signer_isolation`](../../../crates/handfest-anchors/tests/piv_tests.rs#L731)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
