# Requirements checklist · Prepare and sign canonical terms from the CLI

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Produce a signed file

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The identifier printed on file output matches the identifier returned by verification.

- [`end_to_end_keygen_fmt_sign_verify_check_and_audit`](../../../crates/handfest-cli/tests/cli_tests.rs#L70)
- [`cli_sign_flags_enforce_mutual_exclusion_and_default_anchor_id`](../../../crates/handfest-cli/src/main_tests.rs#L365)
- [`cli_sign_flags_reject_conflict_or_missing_and_parse_keyid`](../../../crates/handfest-cli/src/main_tests.rs#L438)

## US2 · Reject an inconsistent signer

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] No valid envelope is emitted for mismatched, missing or conflicting signer inputs.

- [`run_sign_rejects_missing_or_both_key_sources_defensively`](../../../crates/handfest-cli/src/main_tests.rs#L622)
- [`cli_sign_fido2_rejects_mismatched_mandate_signer`](../../../crates/handfest-cli/tests/fido2_cli_tests.rs#L597)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
