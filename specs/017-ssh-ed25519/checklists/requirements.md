# Requirements checklist · Approve grants through OpenSSH Ed25519 security keys

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Recognize an OpenSSH identity

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Both supported path forms select the same public identity.

- [`parse_openssh_pub_derives_key_id_and_handles_comments_and_apps`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L263)
- [`ssh_sk_signer_from_key_path_resolves_pub_and_companion_without_reading_private_key`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L412)

## US2 · Require evidence of presence

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A response missing presence yields zero verified grants.

- [`verifier_rejects_missing_up_bit_wrong_namespace_reserved_hash_magic_version_and_trailing_bytes`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L674)
- [`ssh_sk_signer_fails_closed_on_command_error_bad_pem_or_mismatched_output`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs#L560)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
