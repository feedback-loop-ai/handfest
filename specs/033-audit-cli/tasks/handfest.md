# Handfest tasks · Audit retained history from the CLI

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Inspect recorded activity

- [X] T001 [US1] Inspect recorded activity in [`crates/handfest-cli/src/witness.rs`](../../../crates/handfest-cli/src/witness.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `audit_missing_ledger_does_not_create_file_and_reads_readonly_dir`.

## US2 · Verify retained history

- [X] T003 [US2] Verify retained history in [`crates/handfest-cli/src/witness.rs`](../../../crates/handfest-cli/src/witness.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/cli_tests.rs`](../../../crates/handfest-cli/tests/cli_tests.rs) with `audit_missing_ledger_does_not_create_file_and_reads_readonly_dir`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
