# Requirements checklist · Approve grants with a FIDO2 Ed25519 credential

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Choose a device

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Ambiguous discovery yields no signed grant.

- [`discover_fido2_device_handles_all_outputs_and_failures`](../../../crates/handfest-anchors/tests/fido2_tests.rs#L841)
- [`cli_fido2_explicit_device_and_mixed_delegation_chain`](../../../crates/handfest-cli/tests/fido2_cli_tests.rs#L327)
- [`fido2_signer_auto_discovery_raw_auth_data_and_large_extensions`](../../../crates/handfest-anchors/tests/fido2_tests.rs#L373)

## US2 · Check the relying party

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Only an assertion with matching party, presence and signature can reach chain authorization.

- [`fido2_signer_cbor_stdout_end_to_end_verify_chain_and_authorize`](../../../crates/handfest-anchors/tests/fido2_tests.rs#L277)
- [`fido2_verifier_rejects_missing_up_flag`](../../../crates/handfest-anchors/tests/fido2_tests.rs#L433)
- [`fido2_verifier_rejects_rpid_hash_mismatch_and_invalid_rpid`](../../../crates/handfest-anchors/tests/fido2_tests.rs#L472)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
