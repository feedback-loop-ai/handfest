# Requirements checklist · Issue grants with an OpenPGP signing key

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Use a signing subkey

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] An OpenPGP grant can serve as the first step of a mixed two-step authorization.

- [`real_gpg_2_4_8_export_and_detached_signature_verify_end_to_end`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L230)
- [`heterogeneous_openpgp_root_to_ed25519_leaf_chain_authorizes_end_to_end`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L422)
- [`openpgp_revocation_signs_and_verifies_via_registry`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L1312)

## US2 · Refuse an unsupported certificate or packet

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Neither a different key type nor a changed packet yields an accepted proof.

- [`public_key_extraction_handles_single_key_mixed_subkeys_and_rejects_malformed_exports`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L706)
- [`public_key_extraction_rejects_matched_non_ed25519_invalid_point_and_oversized_packet`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L1216)
- [`adversarial_signature_packets_and_envelope_tampering_fail_closed`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L850)
- [`verifies_sha256_sha512_all_packet_header_formats_and_short_mpis`](../../../crates/handfest-anchors/tests/openpgp_tests.rs#L311)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
