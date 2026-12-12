# Handfest tasks · Prepare and sign canonical terms from the CLI

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Produce a signed file

- [X] T001 [US1] Produce a signed file in [`crates/handfest-cli/src/main.rs`](../../../crates/handfest-cli/src/main.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `end_to_end_keygen_fmt_sign_verify_check_and_audit`.

## US2 · Reject an inconsistent signer

- [X] T003 [US2] Reject an inconsistent signer in [`crates/handfest-cli/src/sign.rs`](../../../crates/handfest-cli/src/sign.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/src/main_tests.rs`](../../../crates/handfest-cli/src/main_tests.rs) with `run_sign_rejects_missing_or_both_key_sources_defensively`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
