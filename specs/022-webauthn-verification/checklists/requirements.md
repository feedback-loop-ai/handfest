# Requirements checklist · Verify WebAuthn P-256 approvals offline

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Bind the assertion to its statement

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Changing the terms or operation invalidates the assertion.

- [`verifies_up_uv_assertion_and_refuses_replay_onto_any_other_envelope`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L192)
- [`revocations_verify_under_their_own_challenge_domain_only`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L834)

## US2 · Enforce the intended origin

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Every accepted assertion satisfies both flag checks and the active origin policy.

- [`pinned_verifier_accepts_only_its_relying_party_and_configured_origin`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L786)
- [`refuses_assertions_missing_user_verification_or_user_presence`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L225)
- [`refuses_foreign_key_tampered_auth_data_and_high_s_signatures`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs#L432)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
