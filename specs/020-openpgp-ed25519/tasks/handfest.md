# Handfest tasks · Issue grants with an OpenPGP signing key

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Use a signing subkey

- [X] T001 [US1] Use a signing subkey in [`crates/handfest-anchors/src/openpgp.rs`](../../../crates/handfest-anchors/src/openpgp.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/tests/openpgp_tests.rs`](../../../crates/handfest-anchors/tests/openpgp_tests.rs) with `real_gpg_2_4_8_export_and_detached_signature_verify_end_to_end`.

## US2 · Refuse an unsupported certificate or packet

- [X] T003 [US2] Refuse an unsupported certificate or packet in [`crates/handfest-anchors/src/openpgp.rs`](../../../crates/handfest-anchors/src/openpgp.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/tests/openpgp_tests.rs`](../../../crates/handfest-anchors/tests/openpgp_tests.rs) with `public_key_extraction_handles_single_key_mixed_subkeys_and_rejects_malformed_exports`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
