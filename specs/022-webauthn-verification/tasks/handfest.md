# Handfest tasks · Verify WebAuthn P-256 approvals offline

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Bind the assertion to its statement

- [X] T001 [US1] Bind the assertion to its statement in [`crates/handfest-anchors/src/webauthn_p256.rs`](../../../crates/handfest-anchors/src/webauthn_p256.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/src/webauthn_p256_tests.rs`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs) with `verifies_up_uv_assertion_and_refuses_replay_onto_any_other_envelope`.

## US2 · Enforce the intended origin

- [X] T003 [US2] Enforce the intended origin in [`crates/handfest-anchors/src/webauthn_p256.rs`](../../../crates/handfest-anchors/src/webauthn_p256.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/src/webauthn_p256_tests.rs`](../../../crates/handfest-anchors/src/webauthn_p256_tests.rs) with `pinned_verifier_accepts_only_its_relying_party_and_configured_origin`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
