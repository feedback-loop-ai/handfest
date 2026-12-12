# Handfest tasks · Sign mandates with a local Ed25519 identity

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Issue canonical terms

- [X] T001 [US1] Issue canonical terms in [`crates/handfest-anchors/src/lib.rs`](../../../crates/handfest-anchors/src/lib.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/tests/anchors_tests.rs`](../../../crates/handfest-anchors/tests/anchors_tests.rs) with `keypair_generation_hex_roundtrip_and_strict_validation`.

## US2 · Distinguish a grant from its withdrawal

- [X] T003 [US2] Distinguish a grant from its withdrawal in [`crates/handfest-anchors/src/lib.rs`](../../../crates/handfest-anchors/src/lib.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/tests/anchors_tests.rs`](../../../crates/handfest-anchors/tests/anchors_tests.rs) with `envelope_metadata_tampering_invalidates_signature_and_equal_window_is_signable`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
