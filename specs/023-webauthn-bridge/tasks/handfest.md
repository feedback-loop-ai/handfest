# Handfest tasks · Request approval through a platform authenticator

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Request a verified approval

- [X] T001 [US1] Request a verified approval in [`crates/handfest-anchors/src/webauthn_p256_signer.rs`](../../../crates/handfest-anchors/src/webauthn_p256_signer.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/src/webauthn_p256_signer_tests.rs`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs) with `signs_delegates_authorizes_and_revokes_end_to_end`.

## US2 · Respect a cancelled prompt

- [X] T003 [US2] Respect a cancelled prompt in [`crates/handfest-anchors/src/webauthn_p256_signer.rs`](../../../crates/handfest-anchors/src/webauthn_p256_signer.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/src/webauthn_p256_signer_tests.rs`](../../../crates/handfest-anchors/src/webauthn_p256_signer_tests.rs) with `helper_failures_surface_as_typed_refusals`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
