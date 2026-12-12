# Handfest tasks · Approve grants through OpenSSH Ed25519 security keys

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Recognize an OpenSSH identity

- [X] T001 [US1] Recognize an OpenSSH identity in [`crates/handfest-anchors/src/ssh_sk.rs`](../../../crates/handfest-anchors/src/ssh_sk.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/tests/ssh_sk_tests.rs`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs) with `parse_openssh_pub_derives_key_id_and_handles_comments_and_apps`.

## US2 · Require evidence of presence

- [X] T003 [US2] Require evidence of presence in [`crates/handfest-anchors/src/ssh_sk.rs`](../../../crates/handfest-anchors/src/ssh_sk.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/tests/ssh_sk_tests.rs`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs) with `verifier_rejects_missing_up_bit_wrong_namespace_reserved_hash_magic_version_and_trailing_bytes`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
