# Requirements checklist · Audit retained history from the CLI

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Inspect recorded activity

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The successful report can be read from a read-only directory and a failed lookup creates zero ledgers.

- [`audit_missing_ledger_does_not_create_file_and_reads_readonly_dir`](../../../crates/handfest-cli/tests/cli_tests.rs#L583)
- [`verify_rejects_widened_child_and_audit_without_actor_key_succeeds`](../../../crates/handfest-cli/tests/cli_tests.rs#L241)
- [`end_to_end_keygen_fmt_sign_verify_check_and_audit`](../../../crates/handfest-cli/tests/cli_tests.rs#L70)

## US2 · Verify retained history

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A jointly rolled-back pair cannot pass with the newer retained checkpoint.

- [`audit_missing_ledger_does_not_create_file_and_reads_readonly_dir`](../../../crates/handfest-cli/tests/cli_tests.rs#L583)
- [`audit_verify_witness_expected_checkpoint_defeats_joint_rollback_and_reports_proof_failure_json`](../../../crates/handfest-cli/tests/witness_cli_tests.rs#L764)
- [`audit_verify_witness_rejects_forged_revocation_signature_as_json`](../../../crates/handfest-cli/tests/witness_cli_tests.rs#L1310)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
