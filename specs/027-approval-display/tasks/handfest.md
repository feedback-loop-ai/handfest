# Handfest tasks · Review the exact terms in a terminal or desktop prompt

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Review the canonical grant

- [X] T001 [US1] Review the canonical grant in [`crates/handfest-approver/src/prompt.rs`](../../../crates/handfest-approver/src/prompt.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-approver/tests/daemon_tests.rs`](../../../crates/handfest-approver/tests/daemon_tests.rs) with `happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate`.

## US2 · Decline ambiguous input

- [X] T003 [US2] Decline ambiguous input in [`crates/handfest-approver/src/prompt.rs`](../../../crates/handfest-approver/src/prompt.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-approver/tests/prompt_and_signer_tests.rs`](../../../crates/handfest-approver/tests/prompt_and_signer_tests.rs) with `tty_prompt_approves_only_exact_yes_and_fails_closed_otherwise`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
