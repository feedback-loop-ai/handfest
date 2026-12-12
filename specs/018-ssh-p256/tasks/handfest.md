# Handfest tasks · Approve grants through OpenSSH P-256 security keys

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Use an enrolled P-256 key

- [X] T001 [US1] Use an enrolled P-256 key in [`crates/handfest-anchors/src/ssh_sk_p256.rs`](../../../crates/handfest-anchors/src/ssh_sk_p256.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-anchors/src/ssh_sk_p256_tests.rs`](../../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs) with `unified_ssh_sk_any_dispatches_both_ed25519_and_p256_and_rejects_other_types`.

## US2 · Keep withdrawal signatures distinct

- [X] T003 [US2] Keep withdrawal signatures distinct in [`crates/handfest-anchors/src/ssh_sk_p256.rs`](../../../crates/handfest-anchors/src/ssh_sk_p256.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-anchors/src/ssh_sk_p256_tests.rs`](../../../crates/handfest-anchors/src/ssh_sk_p256_tests.rs) with `ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
