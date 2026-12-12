# Requirements checklist · Request approval through a platform authenticator

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Request a verified approval

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A valid helper response produces an independently verifiable low-S proof.

- [`signs_delegates_authorizes_and_revokes_end_to_end`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs#L155)
- [`high_s_helper_signatures_are_normalized_before_release`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs#L515)
- [`cli_keyid_and_init_support_webauthn_p256_and_the_biometric_key_alias`](../../../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs#L188)

## US2 · Respect a cancelled prompt

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] No unsupported platform or invalid helper response yields a signed statement.

- [`helper_failures_surface_as_typed_refusals`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs#L352)
- [`nothing_a_helper_returns_is_trusted`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs#L424)
- [`bridges_fail_closed_on_hosts_that_cannot_run_them`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs#L261)
- [`windows_hello_bridge_runs_its_helper_script_through_powershell`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs#L315)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
