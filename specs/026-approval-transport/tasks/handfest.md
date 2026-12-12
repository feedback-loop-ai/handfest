# Handfest tasks · Request a verified signature through a Unix socket

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Receive the approved terms

- [X] T001 [US1] Receive the approved terms in [`crates/handfest-approver/src/daemon.rs`](../../../crates/handfest-approver/src/daemon.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-approver/tests/daemon_tests.rs`](../../../crates/handfest-approver/tests/daemon_tests.rs) with `happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate`.

## US2 · Handle denied or incomplete requests

- [X] T003 [US2] Handle denied or incomplete requests in [`crates/handfest-approver/src/daemon.rs`](../../../crates/handfest-approver/src/daemon.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-cli/tests/request_cli_tests.rs`](../../../crates/handfest-cli/tests/request_cli_tests.rs) with `handfest_request_exits_nonzero_on_denial_and_never_writes_out_file`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
