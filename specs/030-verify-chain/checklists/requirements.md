# Requirements checklist · Verify an ordered delegation from the CLI

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Recognize the verified chain

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A valid chain of N grants returns N identifiers and verification fails at the relevant withdrawal time.

- [`end_to_end_keygen_fmt_sign_verify_check_and_audit`](../../../crates/handfest-cli/tests/cli_tests.rs#L70)
- [`cli_verify_effective_time_third_party_dos_and_target_key_stdout`](../../../crates/handfest-cli/tests/revocation_cli_tests.rs#L228)

## US2 · Reject expanded authority

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A widened child yields zero successful chain results.

- [`verify_rejects_widened_child_and_audit_without_actor_key_succeeds`](../../../crates/handfest-cli/tests/cli_tests.rs#L241)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
