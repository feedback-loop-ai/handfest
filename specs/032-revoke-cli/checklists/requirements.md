# Requirements checklist · Issue and record a signed withdrawal from the CLI

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Withdraw a grant

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A recorded, applicable and effective withdrawal prevents a successful check of the target.

- [`cli_revoke_verify_check_and_audit_end_to_end`](../../../crates/handfest-cli/tests/revocation_cli_tests.rs#L151)
- [`cli_verify_effective_time_third_party_dos_and_target_key_stdout`](../../../crates/handfest-cli/tests/revocation_cli_tests.rs#L228)
- [`cli_revoke_target_key_effective_now_stdout`](../../../crates/handfest-cli/tests/revocation_cli_tests.rs#L333)

## US2 · Keep ledger files intact

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Each protected destination in the fixture retains its original contents.

- [`revoke_out_rejects_ledger_and_all_sidecar_paths_without_clobbering`](../../../crates/handfest-cli/tests/witness_cli_tests.rs#L456)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
