# Requirements checklist · Review the exact terms in a terminal or desktop prompt

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Review the canonical grant

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The initial review and the resulting signed grant refer to the same canonical mandate ID.

- [`happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate`](../../../crates/handfest-approver/tests/daemon_tests.rs#L142)
- [`wysiwys_prompt_view_rejects_ansi_newlines_bidi_inverted_window_and_mismatched_id`](../../../crates/handfest-approver/tests/prompt_and_signer_tests.rs#L514)
- [`daemon_signs_with_the_biometric_bridge_only_after_operator_approval`](../../../crates/handfest-approver/tests/webauthn_p256_tests.rs#L169)

## US2 · Decline ambiguous input

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Empty input, EOF and extra buffered lines cause zero signing calls.

- [`tty_prompt_approves_only_exact_yes_and_fails_closed_otherwise`](../../../crates/handfest-approver/tests/prompt_and_signer_tests.rs#L63)
- [`tty_prompt_fails_closed_on_eof_without_newline_and_multi_line_buffered_input`](../../../crates/handfest-approver/tests/prompt_and_signer_tests.rs#L369)
- [`tty_deny_eof_empty_and_wrong_input_never_invoke_signer_over_socket`](../../../crates/handfest-approver/tests/daemon_tests.rs#L192)
- [`desktop_prompt_enforces_default_cancel_timeouts_and_exact_osascript_match`](../../../crates/handfest-approver/tests/prompt_and_signer_tests.rs#L401)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
