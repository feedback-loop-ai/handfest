# Requirements checklist · Create a local identity or resolve its public identifier

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Create a private local identity

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The resulting file has mode 0600 and the printed identifier is usable in a grant.

- [`keygen_overwriting_world_readable_file_enforces_0600`](../../../crates/handfest-cli/tests/cli_tests.rs#L723)
- [`end_to_end_keygen_fmt_sign_verify_check_and_audit`](../../../crates/handfest-cli/tests/cli_tests.rs#L70)

## US2 · Select one identity

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The two platform-authenticator aliases produce the same identifier and a conflicting selection fails.

- [`cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`](../../../crates/handfest-cli/tests/keyid_init_cli_tests.rs#L237)
- [`cli_keyid_and_init_support_ssh_sk_p256_via_pub_and_companion_handle`](../../../crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs#L87)
- [`cli_keyid_and_init_support_webauthn_p256_and_the_biometric_key_alias`](../../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs#L188)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
