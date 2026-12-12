# Requirements checklist · Approve grants through OpenSSH P-256 security keys

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Use an enrolled P-256 key

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A supported P-256 public entry selects exactly one scheme through the shared selector.

- [`unified_ssh_sk_any_dispatches_both_ed25519_and_p256_and_rejects_other_types`](../../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L710)
- [`cli_ssh_sk_p256_end_to_end_sign_verify_check_revoke_and_audit`](../../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs#L127)

## US2 · Keep withdrawal signatures distinct

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A mismatched namespace, application or curve produces no verified statement.

- [`ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace`](../../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L351)
- [`adversarial_wrong_curve_domain_replay_assurance_and_signer_mismatch_fail_closed`](../../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L572)
- [`signer_fails_closed_on_unknown_prefix_and_mismatched_application`](../../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs#L678)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
