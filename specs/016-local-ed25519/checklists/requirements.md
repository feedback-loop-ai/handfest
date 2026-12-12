# Requirements checklist · Sign mandates with a local Ed25519 identity

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Issue canonical terms

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A verified grant preserves the exact canonical text and the derived public identifier.

- [`keypair_generation_hex_roundtrip_and_strict_validation`](../../../crates/handfest-anchors/tests/anchors_tests.rs#L62)
- [`sign_and_verify_roundtrip_produces_valid_verified_mandate`](../../../crates/handfest-anchors/tests/anchors_tests.rs#L107)
- [`refuses_non_canonical_input_on_sign_and_verify`](../../../crates/handfest-anchors/tests/anchors_tests.rs#L270)

## US2 · Distinguish a grant from its withdrawal

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Changing one authenticated field or the statement type invalidates the proof.

- [`envelope_metadata_tampering_invalidates_signature_and_equal_window_is_signable`](../../../crates/handfest-anchors/tests/anchors_tests.rs#L396)
- [`cross_domain_replay_between_mandate_and_revocation_fails_closed`](../../../crates/handfest-anchors/tests/revocation_tests.rs#L80)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
