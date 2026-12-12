# Handfest tasks · Issue and record a signed withdrawal from the CLI

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Withdraw a grant

- [X] T001 [US1] Withdraw a grant in [`crates/handfest-cli/src/revoke.rs`](../../../crates/handfest-cli/src/revoke.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/revocation_cli_tests.rs`](../../../crates/handfest-cli/tests/revocation_cli_tests.rs) with `cli_revoke_verify_check_and_audit_end_to_end`.

## US2 · Keep ledger files intact

- [X] T003 [US2] Keep ledger files intact in [`crates/handfest-cli/src/revoke.rs`](../../../crates/handfest-cli/src/revoke.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/witness_cli_tests.rs`](../../../crates/handfest-cli/tests/witness_cli_tests.rs) with `revoke_out_rejects_ledger_and_all_sidecar_paths_without_clobbering`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
